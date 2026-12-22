#include "application/remote_access.hpp"

#include "application/detail.hpp"
#include "history_storage/detail.hpp"

#include <utility>

namespace kasumi::application::remote_access {

std::expected<runtime::RuntimeData, Error>
resolve_runtime(const ExecutionEnvironment& environment,
                std::string_view profile_name) {
    auto resolved = runtime::resolve(environment.app_data_dir,
                                     profile_name,
                                     runtime::AccessMode::ReadOnly,
                                     false);
    if (!resolved) {
        const auto& err = resolved.error();
        return std::unexpected(
            Error{detail::map_runtime_error_code(err.code,
                                                 ErrorCode::InvalidProfile,
                                                 ErrorCode::ProfileNotFound,
                                                 ErrorCode::RuntimeFailure,
                                                 ErrorCode::RuntimeFailure,
                                                 ErrorCode::RuntimeFailure),
                  err.detail});
    }
    return std::move(*resolved);
}

std::expected<history_storage::RemoteLayout, Error>
resolve_layout(const Credentials& credentials,
               const runtime::RuntimeData& runtime_data,
               runtime::vault::KeyBytes& output) {
    auto key = detail::resolve_vault_key<Error>(
        credentials,
        runtime_data,
        output,
        detail::VaultKeyPolicy<Error>{
            .read_only = true,
            .missing_code = ErrorCode::CredentialsRequired,
            .mismatch_code = ErrorCode::CredentialFailure,
            .io_code = ErrorCode::RuntimeFailure,
            .credential_code = ErrorCode::CredentialFailure,
            .missing_detail =
                "credentials are required to inspect remote history",
        },
        [](ErrorCode code, std::string msg) {
            return Error{code, std::move(msg)};
        });
    if (!key) {
        return std::unexpected(std::move(key.error()));
    }
    return history_storage::derive_remote_layout(output);
}

std::expected<transport::Transport, Error>
open_transport(const runtime::RuntimeData& runtime_data,
               const std::optional<std::string>& bandwidth_limit,
               transport::SharedRclonePool* shared_rclone_pool) {
    auto opened = transport::open_transport(
        runtime_data.storage_location,
        transport::TransportOptions{
            .forbidden_executable_root = runtime_data.local_dir,
            .rclone_config = runtime_data.rclone_config,
            .bandwidth_limit = bandwidth_limit ? bandwidth_limit
                                               : runtime_data.bandwidth_limit,
            .rclone_working_dir = runtime_data.rclone_working_dir,
            .shared_rclone_pool = shared_rclone_pool,
        });
    if (!opened) {
        return std::unexpected(
            Error{ErrorCode::RuntimeFailure, "failed to open remote storage"});
    }
    return std::move(*opened);
}

std::expected<transport::Transport, Error>
borrow_or_open_transport(transport::Transport* cache,
                         const runtime::RuntimeData& runtime_data,
                         const std::optional<std::string>& bandwidth_limit,
                         transport::SharedRclonePool* shared_rclone_pool) {
    if (cache && transport::valid(*cache)) {
        return transport::borrow_transport(*cache);
    }
    auto opened =
        open_transport(runtime_data, bandwidth_limit, shared_rclone_pool);
    if (!opened || !cache) {
        return opened;
    }
    *cache = std::move(*opened);
    return transport::borrow_transport(*cache);
}

constexpr std::size_t maximum_physical_object_count = 1'000'000;

std::expected<std::vector<std::string>, std::string>
list_identifiers(transport::Transport& storage,
                 bool allow_storage_not_found,
                 std::string_view context_label) {
    auto listed = transport::list(storage);
    if (!listed) {
        if (allow_storage_not_found &&
            listed.error().code == transport::ErrorCode::StorageNotFound) {
            return std::vector<std::string>{};
        }
        return std::unexpected("failed to list remote " +
                               std::string{context_label} + ": " +
                               transport::describe(listed.error()));
    }
    if (listed->size() > maximum_physical_object_count) {
        return std::unexpected("remote " + std::string{context_label} +
                               " exceeds defensive limit");
    }
    history_storage::detail::sort_unique(*listed);
    return std::move(*listed);
}

} // namespace kasumi::application::remote_access
