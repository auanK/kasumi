#include "application/profile/connection.hpp"

#include "application/observation/history.hpp"
#include "application/profile/support.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "platform/workspace.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <utility>

namespace kasumi::application::profile_detail {

std::expected<std::optional<std::filesystem::path>, ProfileError>
capture_rclone_working_dir(std::string_view destination) {
    if (!transport::is_rclone_location(destination)) {
        return std::nullopt;
    }
    if (auto launch_dir = platform::path::environment_value(
            transport::rclone_start_directory_env);
        launch_dir && launch_dir->is_absolute()) {
        return launch_dir;
    }
    std::error_code error;
    auto directory = std::filesystem::current_path(error);
    if (error || !directory.is_absolute()) {
        return fail_profile(ProfileErrorCode::ConfigFailure,
                            "cannot resolve the working directory for rclone");
    }
    return directory;
}

std::expected<ProfileConnectionReport, ProfileError>
probe_connection(std::string_view profile_name,
                 const std::string& remote,
                 const transport::TransportOptions& options,
                 const runtime::vault::KeyBytes& key,
                 const state_storage::StoredState* accepted) {
    ProfileConnectionReport report{
        .profile_name = std::string{profile_name},
        .remote_dir = remote,
    };
    auto opened = transport::open_transport(remote, options);
    if (!opened) {
        report.transport_ok = false;
        report.ready = false;
        report.vault_state = RemoteVaultState::TransportFailure;
        report.detail = transport::describe(opened.error());
        return report;
    }

    auto workspace = platform::create_workspace("kasumi-profile-test");
    if (!workspace) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            "failed to prepare temporary workspace: " +
                                workspace.error());
    }
    struct WorkspaceGuard {
        platform::Workspace& ws;
        ~WorkspaceGuard() noexcept {
            platform::cleanup_workspace(ws);
        }
    } ws_guard{*workspace};

    // Probe authenticated history via scoped prefix reads first so large
    // authenticated vaults do not trigger a full object listing.
    history_storage::KnownHistoryFrontier frontier;
    if (accepted) {
        frontier.history_root = accepted->history_root;
        if (!accepted->retention_id.empty()) {
            frontier.accepted_retention =
                history_storage::retention::RetentionReference{
                    .sequence = accepted->retention_sequence,
                    .retention_id = accepted->retention_id};
        }
    }
    const auto observed = observation::history::observe(
        *opened, key, workspace->root, false, accepted ? &frontier : nullptr);
    if (!observed) {
        if (observed.error().code ==
            observation::history::ErrorCode::TransportFailure) {
            report.transport_ok = false;
            report.ready = false;
            report.vault_state = RemoteVaultState::TransportFailure;
            report.detail = observed.error().detail;
            return report;
        }
        report.transport_ok = true;
        report.ready = false;
        report.vault_state = RemoteVaultState::KeyMismatchOrInvalidHistory;
        report.detail = observed.error().detail;
        return report;
    }

    if (observed->history_present) {
        if (accepted && !accepted->history_root.empty() &&
            observed->history_root != accepted->history_root) {
            report.transport_ok = true;
            report.vault_state = RemoteVaultState::KeyMismatchOrInvalidHistory;
            report.detail =
                "remote vault history identity does not match local vault";
            return report;
        }
        if (accepted && !frontier.accepted_retention &&
            !std::ranges::contains(observed->reachable_commit_ids,
                                   accepted->commit_id)) {
            report.transport_ok = true;
            report.vault_state = RemoteVaultState::KeyMismatchOrInvalidHistory;
            report.detail =
                "remote vault does not contain the accepted local commit";
            return report;
        }
        report.transport_ok = true;
        report.ready = true;
        report.vault_state = RemoteVaultState::AuthenticatedVault;
        report.head_count = observed->logical_heads.size();
        report.history_root = observed->history_root;
        if (observed->retention) {
            const auto ref = observed->retention->reference();
            report.retention_sequence = ref.sequence;
            report.retention_id = ref.retention_id;
        }
        report.detail = "authenticated existing remote vault";
        return report;
    }

    if (accepted) {
        report.transport_ok = true;
        report.vault_state = RemoteVaultState::KeyMismatchOrInvalidHistory;
        report.detail =
            "remote history is missing for the accepted local vault";
        return report;
    }

    auto listed = transport::list(*opened);
    if (!listed) {
        if (listed.error().code == transport::ErrorCode::StorageNotFound) {
            report.transport_ok = true;
            report.ready = true;
            report.vault_state = RemoteVaultState::EmptyReadyForInit;
            report.detail =
                "remote destination is reachable and uninitialized/empty "
                "(ready for initial sync)";
            return report;
        }
        report.transport_ok = false;
        report.ready = false;
        report.vault_state = RemoteVaultState::TransportFailure;
        report.detail = transport::describe(listed.error());
        return report;
    }

    if (listed->empty()) {
        report.transport_ok = true;
        report.ready = true;
        report.vault_state = RemoteVaultState::EmptyReadyForInit;
        report.detail =
            "remote destination is reachable and empty (ready for initial "
            "sync)";
        return report;
    }

    report.transport_ok = true;
    report.ready = false;
    report.vault_state = RemoteVaultState::KeyMismatchOrInvalidHistory;
    report.detail =
        "remote destination contains objects that could not be "
        "authenticated with this profile's key (verify password/salt or "
        "remote_dir)";
    return report;
}

} // namespace kasumi::application::profile_detail

namespace kasumi::application {

std::expected<ProfileConnectionReport, ProfileError>
test_profile_connection(const ExecutionEnvironment& environment,
                        std::string_view profile_name,
                        Credentials credentials,
                        std::stop_token stop_token) {
    return test_profile_connection(environment,
                                   profile_name,
                                   ProfileConnectionOverrides{},
                                   std::move(credentials),
                                   stop_token);
}

std::expected<ProfileConnectionReport, ProfileError>
test_profile_connection(const ExecutionEnvironment& environment,
                        std::string_view profile_name,
                        const ProfileConnectionOverrides& overrides,
                        Credentials credentials,
                        std::stop_token stop_token) {
    const platform::cancellation::ScopedStopToken stop_scope{stop_token};
    struct CredsGuard {
        Credentials& creds;
        ~CredsGuard() noexcept {
            wipe_credentials(creds);
        }
    } creds_guard{credentials};

    if (!runtime::is_valid_profile_name(profile_name)) {
        return profile_detail::fail_profile(ProfileErrorCode::InvalidName,
                                            "invalid profile name");
    }
    auto runtime_res = runtime::resolve(environment.app_data_dir,
                                        profile_name,
                                        runtime::AccessMode::ReadOnly,
                                        false);
    if (!runtime_res) {
        return std::unexpected(
            profile_detail::map_runtime_error(runtime_res.error()));
    }

    auto effective_local_dir = runtime_res->local_dir;
    if (overrides.local_dir) {
        if (auto valid = validate_profile_field(
                ProfileField::LocalPath,
                platform::path::to_utf8(*overrides.local_dir));
            !valid) {
            return std::unexpected(valid.error());
        }
        effective_local_dir = *overrides.local_dir;
    }

    auto effective_remote = runtime_res->storage_location;
    auto effective_working_dir = runtime_res->rclone_working_dir;
    if (overrides.remote_dir) {
        if (auto valid = validate_profile_field(ProfileField::RemotePath,
                                                *overrides.remote_dir);
            !valid) {
            return std::unexpected(valid.error());
        }
        if (*overrides.remote_dir != effective_remote) {
            auto captured = profile_detail::capture_rclone_working_dir(
                *overrides.remote_dir);
            if (!captured) {
                return std::unexpected(captured.error());
            }
            effective_working_dir = std::move(*captured);
        }
        effective_remote = *overrides.remote_dir;
    }

    auto effective_rclone_config = runtime_res->rclone_config;
    if (overrides.clear_rclone_config) {
        effective_rclone_config.reset();
    } else if (overrides.rclone_config) {
        if (auto valid = validate_profile_field(
                ProfileField::RcloneConfig,
                platform::path::to_utf8(*overrides.rclone_config));
            !valid) {
            return std::unexpected(valid.error());
        }
        effective_rclone_config = *overrides.rclone_config;
    }

    auto effective_bandwidth_limit = runtime_res->bandwidth_limit;
    if (overrides.clear_bandwidth_limit) {
        effective_bandwidth_limit.reset();
    } else if (overrides.bandwidth_limit) {
        if (auto valid = validate_profile_field(ProfileField::BandwidthLimit,
                                                *overrides.bandwidth_limit);
            !valid) {
            return std::unexpected(valid.error());
        }
        effective_bandwidth_limit = *overrides.bandwidth_limit;
    }

    runtime::vault::KeyBytes key{};
    profile_detail::KeyBytesWiper key_wiper{key};
    auto key_res = detail::resolve_vault_key<ProfileError>(
        credentials,
        *runtime_res,
        key,
        detail::VaultKeyPolicy<ProfileError>{
            .read_only = true,
            .missing_code = ProfileErrorCode::CredentialFailure,
            .mismatch_code = ProfileErrorCode::CredentialFailure,
            .io_code = ProfileErrorCode::StorageFailure,
            .credential_code = ProfileErrorCode::CredentialFailure,
            .missing_detail =
                "credentials are required to test remote vault connection",
        },
        [](ProfileErrorCode code, std::string detail) {
            return ProfileError{.code = code, .detail = std::move(detail)};
        });
    if (!key_res) {
        return std::unexpected(key_res.error());
    }

    return profile_detail::probe_connection(
        profile_name,
        effective_remote,
        {.forbidden_executable_root = effective_local_dir,
         .rclone_config = effective_rclone_config,
         .bandwidth_limit = effective_bandwidth_limit,
         .rclone_working_dir = effective_working_dir},
        key);
}

} // namespace kasumi::application
