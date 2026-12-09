#include "application/profile.hpp"
#include "application/profile/key.hpp"

#include "application/detail.hpp"
#include "application/profile/connection.hpp"
#include "application/profile/file_entry.hpp"
#include "application/profile/support.hpp"
#include "core/history.hpp"
#include "core/ignore.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/cancellation.hpp"
#include "platform/durability.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "platform/profile_lock.hpp"
#include "runtime/error.hpp"
#include "runtime/paths.hpp"
#include "runtime/profile.hpp"
#include "runtime/vault.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"
#ifdef KASUMI_MUTATION_FAULT_TESTS
#include "application/profile_fault_test.hpp"
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <format>
#include <monocypher.h>
#include <optional>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace kasumi::application {

namespace {

using profile_detail::EntryState;
using profile_detail::fail_profile;
using profile_detail::has_reparse_point;
using profile_detail::is_plain_dir;
using profile_detail::is_plain_file;
using profile_detail::map_runtime_error;
using profile_detail::OptionalKeyWiper;
using profile_detail::path_missing;
using profile_detail::query_entry;
using profile_detail::wipe_optional_key;

using platform::private_storage::query_directory_identity;

bool valid_retention_policy(const Profile& profile) noexcept {
    return profile.min_history_depth > 0 &&
           profile.min_history_depth <= history::maximum_graph_depth &&
           profile.min_history_age_hours > 0;
}

struct ScopedConfigLock {
    std::intptr_t handle = platform::invalid_profile_lock;

    explicit ScopedConfigLock(
        std::intptr_t lock_handle = platform::invalid_profile_lock) noexcept
        : handle(lock_handle) {
    }

    ~ScopedConfigLock() {
        platform::release_profile_lock(handle);
    }

    ScopedConfigLock(const ScopedConfigLock&) = delete;
    ScopedConfigLock& operator=(const ScopedConfigLock&) = delete;

    ScopedConfigLock(ScopedConfigLock&& other) noexcept
        : handle(std::exchange(other.handle, platform::invalid_profile_lock)) {
    }

    ScopedConfigLock& operator=(ScopedConfigLock&& other) noexcept {
        if (this != &other) {
            platform::release_profile_lock(handle);
            handle =
                std::exchange(other.handle, platform::invalid_profile_lock);
        }
        return *this;
    }
};

// Six-clone contention with OS vault RPCs can exceed 2 s under CI load;
// keep waits bounded at 10 s.
std::expected<ScopedConfigLock, ProfileError> acquire_config_lock(
    const std::filesystem::path& app_data_dir,
    std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
    namespace storage = platform::private_storage;
    std::error_code status_error;
    auto status = std::filesystem::symlink_status(app_data_dir, status_error);
    const bool missing =
        status_error == std::errc::no_such_file_or_directory ||
        (!status_error &&
         status.type() == std::filesystem::file_type::not_found);
    if (status_error && !missing) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            "could not inspect configuration directory: " +
                                status_error.message());
    }
    if (missing) {
        auto created = storage::create_directory(app_data_dir);
        status_error.clear();
        status = std::filesystem::symlink_status(app_data_dir, status_error);
        if (!created &&
            (status_error ||
             status.type() != std::filesystem::file_type::directory)) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                created.error());
        }
    }
    if (status_error ||
        status.type() != std::filesystem::file_type::directory) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            "configuration path is not a plain directory");
    }
#if defined(_WIN32)
    if (!storage::query_directory_identity(app_data_dir).valid) {
        return fail_profile(
            ProfileErrorCode::StorageFailure,
            "configuration path is not an accessible plain directory");
    }
#endif
    if (auto locks_ready = runtime::ensure_private_subdir(
            app_data_dir, runtime::locks_directory(app_data_dir));
        !locks_ready) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            locks_ready.error().detail);
    }
    const auto lock_path = runtime::config_lock_path(app_data_dir);
    const auto start = std::chrono::steady_clock::now();
    std::string last_error;
    while (true) {
        auto lock_res = platform::acquire_profile_lock(lock_path);
        if (lock_res) {
            return ScopedConfigLock(*lock_res);
        }
        last_error = lock_res.error();
        if (std::chrono::steady_clock::now() - start >= timeout) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return fail_profile(ProfileErrorCode::LockFailure,
                        "could not acquire configuration lock: " + last_error);
}

// Config writers hold config.lock while consulting or changing this
// reservation.
std::filesystem::path deletion_intent(const ExecutionEnvironment& environment,
                                      std::string_view name) {
    return runtime::profile_delete_pending_path(
        environment.app_data_dir, runtime::fold_profile_name(name));
}

std::expected<void, ProfileError>
check_deletion_reservation(const ExecutionEnvironment& environment,
                           std::string_view name) {
    if (query_entry(deletion_intent(environment, name)).state !=
        EntryState::Absent) {
        return fail_profile(
            ProfileErrorCode::StorageFailure,
            "profile deletion is pending; retry profile delete");
    }
    return {};
}

auto find_profile(std::vector<runtime::ProfileData>& profiles,
                  std::string_view name) {
    return std::ranges::find_if(profiles, [&](const auto& p) {
        return p.name == name;
    });
}

auto find_profile_name_conflict(std::vector<runtime::ProfileData>& profiles,
                                std::string_view name,
                                std::string_view except = {}) {
    const auto folded = runtime::fold_profile_name(name);
    return std::ranges::find_if(profiles, [&](const auto& profile) {
        return profile.name != except &&
               runtime::fold_profile_name(profile.name) == folded;
    });
}

std::expected<void, ProfileError>
validate_profile_locations(const Profile& profile) {
    if (auto valid =
            validate_profile_field(ProfileField::LocalPath,
                                   platform::path::to_utf8(profile.local_dir));
        !valid) {
        return valid;
    }
    return validate_profile_field(ProfileField::RemotePath, profile.remote_dir);
}

std::optional<std::string> find_active_local_dir_overlap_locked(
    const std::vector<runtime::ProfileData>& profiles,
    const std::filesystem::path& candidate,
    std::string_view exclude_name = {}) {
    if (candidate.empty()) {
        return std::nullopt;
    }
    for (const auto& existing : profiles) {
        if (!exclude_name.empty() && existing.name == exclude_name) {
            continue;
        }
        if (existing.paused) {
            continue;
        }
        if (local_dirs_conflict(existing.local_dir, candidate)) {
            return existing.name;
        }
    }
    return std::nullopt;
}

struct LockedConfig {
    ScopedConfigLock lock;
    std::filesystem::path config_path;
    std::vector<runtime::ProfileData> profiles;
};

std::expected<LockedConfig, ProfileError>
load_profiles_locked(const std::filesystem::path& app_data_dir,
                     bool not_found_as_empty = false,
                     std::string_view not_found_detail = {}) {
    auto lock = acquire_config_lock(app_data_dir);
    if (!lock) {
        return std::unexpected(lock.error());
    }
    auto config_path = app_data_dir / "config.toml";
    auto profiles_res = runtime::load_profiles(config_path);
    std::vector<runtime::ProfileData> profiles;
    if (!profiles_res) {
        if (not_found_as_empty &&
            profiles_res.error().code == runtime::ErrorCode::ConfigNotFound) {
            return LockedConfig{
                .lock = std::move(*lock),
                .config_path = std::move(config_path),
                .profiles = {},
            };
        }
        if (!not_found_detail.empty() &&
            profiles_res.error().code == runtime::ErrorCode::ConfigNotFound) {
            return fail_profile(ProfileErrorCode::NotFound,
                                std::string(not_found_detail));
        }
        return std::unexpected(map_runtime_error(profiles_res.error()));
    }
    return LockedConfig{
        .lock = std::move(*lock),
        .config_path = std::move(config_path),
        .profiles = std::move(*profiles_res),
    };
}

runtime::KeyStorage to_runtime_key_storage(KeyStorage storage) noexcept {
    switch (storage) {
        case KeyStorage::Vault:
            return runtime::KeyStorage::Vault;
        case KeyStorage::File:
            return runtime::KeyStorage::File;
        case KeyStorage::Memory:
            return runtime::KeyStorage::Memory;
    }
    return runtime::KeyStorage::Vault;
}

KeyStorage to_app_key_storage(runtime::KeyStorage storage) noexcept {
    switch (storage) {
        case runtime::KeyStorage::Vault:
            return KeyStorage::Vault;
        case runtime::KeyStorage::File:
            return KeyStorage::File;
        case runtime::KeyStorage::Memory:
            return KeyStorage::Memory;
    }
    return KeyStorage::Vault;
}

std::expected<runtime::vault::KeyBytes, runtime::Error>
resolve_profile_credentials(const ProfileCredentials& credentials) {
    if (const auto* hex = std::get_if<MasterKeyHex>(&credentials)) {
        return runtime::vault::decode_hex(hex->value);
    }
    if (const auto* bytes = std::get_if<MasterKeyBytes>(&credentials)) {
        return bytes->bytes;
    }
    if (const auto* pair = std::get_if<PasswordPair>(&credentials)) {
        return runtime::vault::derive(pair->password, pair->salt_password);
    }
    return std::unexpected(runtime::Error{
        .code = runtime::ErrorCode::KeyInvalid, .detail = "uninitialized"});
}
} // namespace

std::string normalize_local_dir_for_compare(const std::filesystem::path& path) {
    if (path.empty()) {
        return {};
    }
    auto s = platform::path::to_utf8(path.lexically_normal());
    std::ranges::replace(s, '\\', '/');
#ifdef _WIN32
    for (auto& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
#endif
    while (s.size() > 1U && s.back() == '/') {
        if (s.size() == 3U && s[1] == ':') {
            break;
        }
        s.pop_back();
    }
    return s;
}

bool local_dirs_overlap(const std::filesystem::path& a,
                        const std::filesystem::path& b) {
    const auto na = normalize_local_dir_for_compare(a);
    const auto nb = normalize_local_dir_for_compare(b);
    if (na.empty() || nb.empty()) {
        return false;
    }
    if (na == nb) {
        return true;
    }
    const std::string pa = na.back() == '/' ? na : na + '/';
    const std::string pb = nb.back() == '/' ? nb : nb + '/';
    return nb.starts_with(pa) || na.starts_with(pb);
}

bool local_dirs_conflict(const std::filesystem::path& a,
                         const std::filesystem::path& b) {
    if (!local_dirs_overlap(a, b)) {
        return false;
    }
    // Resolve directory names before matching the case-sensitive ignore rules.
    const bool a_is_outer = normalize_local_dir_for_compare(a).size() <
                            normalize_local_dir_for_compare(b).size();
    const auto& outer = a_is_outer ? a : b;
    const auto& inner = a_is_outer ? b : a;
    const auto ignore_file = outer / ".kasumiignore";
    if (!is_plain_file(query_entry(ignore_file))) {
        return true;
    }
    const auto rules = ignore::load_ignore_list(ignore_file);
    if (rules.parse_error) {
        return true;
    }
    std::error_code ec;
    const auto resolved_outer = std::filesystem::weakly_canonical(outer, ec);
    if (ec) {
        return true;
    }
    const auto resolved_inner = std::filesystem::weakly_canonical(inner, ec);
    if (ec) {
        return true;
    }
    auto prefix = normalize_local_dir_for_compare(resolved_outer);
    if (prefix.empty()) {
        return true;
    }
    if (prefix.back() != '/') {
        prefix += '/';
    }
    if (!normalize_local_dir_for_compare(resolved_inner).starts_with(prefix)) {
        return true;
    }
    auto logical_inner =
        platform::path::to_utf8(resolved_inner.lexically_normal());
    std::ranges::replace(logical_inner, '\\', '/');
    const std::string_view path(logical_inner);
    const auto relative = path.substr(prefix.size());
    // The scanner stops at the first protected directory on the path.
    for (auto end = relative.find('/');; end = relative.find('/', end + 1)) {
        const auto match =
            ignore::inspect_ignore(relative.substr(0, end), true, rules);
        if (match.matched && !match.reserved_internal &&
            match.disposition == ignore::IgnoreDisposition::IgnoredProtected) {
            return false;
        }
        if (end == std::string_view::npos) {
            return true;
        }
    }
}

std::string_view to_string(KeyStorage storage) noexcept {
    return runtime::to_string(to_runtime_key_storage(storage));
}

std::expected<void, ProfileError>
validate_profile_field(ProfileField field, std::string_view value) {
    if (field == ProfileField::Name) {
        if (!runtime::is_valid_profile_name(value)) {
            return fail_profile(ProfileErrorCode::InvalidName,
                                "invalid profile name");
        }
    } else if (field == ProfileField::LocalPath) {
        const auto path = platform::path::from_utf8(value);
        if (!path.is_absolute()) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                "local path must be absolute");
        }
        const auto entry = query_entry(path);
        if (entry.state == EntryState::Present && !is_plain_dir(entry)) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                "local path exists and is not a directory");
        }
    } else if (field == ProfileField::BandwidthLimit) {
        if (const auto valid = transport::validate_bandwidth_limit(value);
            !valid) {
            return fail_profile(ProfileErrorCode::ConfigFailure,
                                valid.error().message);
        }
    } else if (field == ProfileField::RcloneConfig) {
        if (value.empty() ||
            std::isspace(static_cast<unsigned char>(value.front())) != 0 ||
            std::isspace(static_cast<unsigned char>(value.back())) != 0 ||
            std::ranges::any_of(value, [](unsigned char ch) noexcept {
                return ch <= 0x1fU || ch == 0x7fU;
            })) {
            return fail_profile(ProfileErrorCode::ConfigFailure,
                                "rclone_config must be an absolute path");
        }
        const auto path = platform::path::from_utf8(value);
        if (!path.is_absolute()) {
            return fail_profile(ProfileErrorCode::ConfigFailure,
                                "rclone_config must be an absolute path");
        }
        std::error_code error;
        if (std::filesystem::is_directory(path, error)) {
            return fail_profile(ProfileErrorCode::ConfigFailure,
                                "rclone_config must point to a file, not a "
                                "directory");
        }
    } else if (auto valid = transport::validate_transport_location(value);
               !valid) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            transport::describe(valid.error()));
    }
    return {};
}

std::expected<void, ProfileError>
validate_optional_profile_settings(const Profile& profile) {
    if (profile.bandwidth_limit) {
        if (const auto valid = validate_profile_field(
                ProfileField::BandwidthLimit, *profile.bandwidth_limit);
            !valid) {
            return valid;
        }
    }
    if (profile.transfer_concurrency && (*profile.transfer_concurrency < 1U ||
                                         *profile.transfer_concurrency > 16U)) {
        return fail_profile(ProfileErrorCode::ConfigFailure,
                            "transfer_concurrency must be between 1 and 16");
    }
    if (profile.rclone_config) {
        if (const auto valid = validate_profile_field(
                ProfileField::RcloneConfig,
                platform::path::to_utf8(*profile.rclone_config));
            !valid) {
            return valid;
        }
    }
    if (profile.sync_interval_seconds &&
        (*profile.sync_interval_seconds != 0U &&
         (*profile.sync_interval_seconds < 10U ||
          *profile.sync_interval_seconds > 86400U))) {
        return fail_profile(
            ProfileErrorCode::ConfigFailure,
            "sync_interval_seconds must be 0 or between 10 and 86400");
    }
    return {};
}

static Profile profile_from_config(const runtime::ProfileData& p) {
    return Profile{
        .name = p.name,
        .local_dir = p.local_dir,
        .remote_dir = p.remote_dir,
        .min_history_depth = p.min_history_depth,
        .min_history_age_hours = p.min_history_age_hours,
        .key_storage = to_app_key_storage(p.key_storage),
        .bandwidth_limit = p.bandwidth_limit,
        .transfer_concurrency = p.transfer_concurrency,
        .rclone_config = p.rclone_config,
        .watch_enabled = p.watch_enabled,
        .sync_interval_seconds = p.sync_interval_seconds,
        .paused = p.paused,
        .icon = p.icon,
    };
}

std::expected<std::vector<Profile>, ProfileError>
list_profiles(const ExecutionEnvironment& environment) {
    auto config_path = environment.app_data_dir / "config.toml";
    auto profiles_res = runtime::load_profiles(config_path);

    if (!profiles_res) {
        if (profiles_res.error().code == runtime::ErrorCode::ConfigNotFound) {
            return std::vector<Profile>{};
        }
        return std::unexpected(map_runtime_error(profiles_res.error()));
    }

    std::vector<Profile> result;
    result.reserve(profiles_res->size());
    for (const auto& p : *profiles_res) {
        result.push_back(profile_from_config(p));
    }
    return result;
}

std::expected<void, ProfileError>
create_profile(const ExecutionEnvironment& environment,
               Profile profile,
               ProfileCredentials credentials,
               bool verify,
               std::stop_token stop_token) {
    const platform::cancellation::ScopedStopToken stop_scope{stop_token};
    std::expected<runtime::vault::KeyBytes, runtime::Error> master_key_res =
        std::unexpected(runtime::Error{.code = runtime::ErrorCode::KeyInvalid,
                                       .detail = "uninitialized"});

    auto do_create = [&]() -> std::expected<void, ProfileError> {
        if (!runtime::is_valid_profile_name(profile.name)) {
            return fail_profile(ProfileErrorCode::InvalidName,
                                "invalid profile name");
        }
        if (!valid_retention_policy(profile)) {
            return fail_profile(ProfileErrorCode::ConfigFailure,
                                "invalid retention policy");
        }
        if (const auto valid = validate_profile_locations(profile); !valid) {
            return valid;
        }
        if (const auto valid = validate_optional_profile_settings(profile);
            !valid) {
            return valid;
        }

        master_key_res = resolve_profile_credentials(credentials);

        if (!master_key_res) {
            return std::unexpected(map_runtime_error(master_key_res.error()));
        }

        const auto rclone_working_dir =
            profile_detail::capture_rclone_working_dir(profile.remote_dir);
        if (!rclone_working_dir) {
            return std::unexpected(rclone_working_dir.error());
        }

        if (verify) {
            auto checked = profile_detail::probe_connection(
                profile.name,
                profile.remote_dir,
                {.forbidden_executable_root = profile.local_dir,
                 .rclone_config = profile.rclone_config,
                 .bandwidth_limit = profile.bandwidth_limit,
                 .rclone_working_dir = *rclone_working_dir},
                *master_key_res,
                nullptr);
            if (!checked)
                return std::unexpected(checked.error());
            if (!checked->ready) {
                const auto code =
                    checked->vault_state ==
                            RemoteVaultState::KeyMismatchOrInvalidHistory
                        ? ProfileErrorCode::CredentialFailure
                        : ProfileErrorCode::StorageFailure;
                return fail_profile(code, checked->detail);
            }
        }

        auto loaded = load_profiles_locked(environment.app_data_dir, true);
        if (!loaded) {
            return std::unexpected(loaded.error());
        }
        auto& profiles = loaded->profiles;
        const auto& config_path = loaded->config_path;

        if (find_profile_name_conflict(profiles, profile.name) !=
            profiles.end()) {
            return fail_profile(ProfileErrorCode::AlreadyExists,
                                "profile already exists");
        }
        if (!profile.paused) {
            if (const auto overlap = find_active_local_dir_overlap_locked(
                    profiles, profile.local_dir)) {
                return fail_profile(
                    ProfileErrorCode::ConfigFailure,
                    "local directory overlaps active profile '" + *overlap +
                        "'");
            }
        }

        if (auto available =
                check_deletion_reservation(environment, profile.name);
            !available) {
            return available;
        }
        auto paths_res = runtime::resolve_profile_paths(
            environment.app_data_dir, profile.name);
        if (!paths_res) {
            return std::unexpected(map_runtime_error(paths_res.error()));
        }

        if (query_entry(paths_res->profile_dir).state != EntryState::Absent ||
            query_entry(paths_res->key_path).state != EntryState::Absent) {
            return fail_profile(
                ProfileErrorCode::StorageFailure,
                "profile infrastructure already exists on disk");
        }

        if (verify && platform::cancellation::requested()) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                "profile verification cancelled");
        }

        auto ensure_res = runtime::ensure_profile_directory(*paths_res);
        if (!ensure_res) {
            return std::unexpected(map_runtime_error(ensure_res.error()));
        }

        bool vault_written = false;
        auto rollback_failure = [&](ProfileErrorCode code, std::string detail) {
            if (vault_written) {
                if (auto del_vault =
                        runtime::vault::delete_vault(paths_res->key_path);
                    !del_vault) {
                    detail += "; keyring rollback also failed: " +
                              del_vault.error().detail;
                }
            }
            if (auto remove_res = runtime::remove_profile_directory(*paths_res);
                !remove_res) {
                detail +=
                    "; rollback also failed: " + remove_res.error().detail;
            }
            return fail_profile(code, std::move(detail));
        };

        if (profile.key_storage == KeyStorage::File) {
            if (!runtime::vault::write(paths_res->key_path, *master_key_res)) {
                return rollback_failure(ProfileErrorCode::StorageFailure,
                                        "failed to save vault");
            }
        } else if (profile.key_storage == KeyStorage::Vault) {
            if (auto vault_res = runtime::vault::write_vault(
                    paths_res->key_path, *master_key_res);
                !vault_res) {
                return rollback_failure(ProfileErrorCode::StorageFailure,
                                        vault_res.error().detail);
            }
            vault_written = true;
        }

        if (!state_storage::initialize(paths_res->database_path)) {
            return rollback_failure(ProfileErrorCode::StorageFailure,
                                    "failed to initialize profile database");
        }

        profiles.push_back(runtime::ProfileData{
            profile.name,
            profile.local_dir,
            profile.remote_dir,
            profile.min_history_depth,
            profile.min_history_age_hours,
            to_runtime_key_storage(profile.key_storage),
            profile.bandwidth_limit,
            profile.transfer_concurrency,
            profile.rclone_config,
            profile.watch_enabled,
            profile.sync_interval_seconds,
            profile.paused,
            profile.icon,
            *rclone_working_dir,
        });
        if (auto save_res = runtime::save_profiles(config_path, profiles);
            !save_res) {
            return rollback_failure(ProfileErrorCode::ConfigFailure,
                                    save_res.error().detail);
        }

        return {};
    };

    auto result = do_create();

    wipe_credentials(credentials);
    if (master_key_res) {
        crypto::secure_memory::wipe(master_key_res->data(),
                                    master_key_res->size());
    }

    return result;
}

struct ScopedProfileLock {
    std::intptr_t handle = -1;
    ScopedProfileLock() = default;
    explicit ScopedProfileLock(std::intptr_t value) noexcept : handle(value) {
    }
    ScopedProfileLock(const ScopedProfileLock&) = delete;
    ScopedProfileLock& operator=(const ScopedProfileLock&) = delete;
    ScopedProfileLock(ScopedProfileLock&& other) noexcept
        : handle(std::exchange(other.handle, -1)) {
    }
    ScopedProfileLock& operator=(ScopedProfileLock&& other) noexcept {
        if (this != &other) {
            if (handle >= 0) {
                platform::release_profile_lock(handle);
            }
            handle = std::exchange(other.handle, -1);
        }
        return *this;
    }
    ~ScopedProfileLock() noexcept {
        if (handle >= 0) {
            platform::release_profile_lock(handle);
        }
    }
};

std::string format_profile_lock_error(const ExecutionEnvironment& environment,
                                      std::string_view profile_name,
                                      std::string_view lock_error) {
    if (lock_error == "profile is already in use by another execution") {
        if (const auto active_op = active_profile_operation(
                inspect_profile_activity(environment, profile_name))) {
            return std::format("{} (running {})", lock_error, *active_op);
        }
    }
    return std::string{lock_error};
}

std::expected<ScopedProfileLock, ProfileError>
acquire_target_profile_lock(const ExecutionEnvironment& environment,
                            std::string_view profile_name) {
    if (auto locks_ready = runtime::ensure_private_subdir(
            environment.app_data_dir,
            runtime::locks_directory(environment.app_data_dir));
        !locks_ready) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            locks_ready.error().detail);
    }
    const auto lock_path =
        runtime::profile_lock_path(environment.app_data_dir, profile_name);
    auto profile_lock = platform::acquire_profile_lock(lock_path);
    if (!profile_lock) {
        return fail_profile(ProfileErrorCode::LockFailure,
                            format_profile_lock_error(environment,
                                                      profile_name,
                                                      profile_lock.error()));
    }
    return ScopedProfileLock{*profile_lock};
}

std::expected<void, ProfileError>
update_profile(const ExecutionEnvironment& environment,
               Profile profile,
               bool allow_empty_local,
               const Profile* expected,
               Credentials credentials) {
    struct CredentialsGuard {
        Credentials& value;
        ~CredentialsGuard() noexcept {
            wipe_credentials(value);
        }
    } credentials_guard{credentials};
    if (!valid_retention_policy(profile)) {
        return fail_profile(ProfileErrorCode::ConfigFailure,
                            "invalid retention policy");
    }
    if (const auto valid = validate_profile_locations(profile); !valid) {
        return valid;
    }
    if (const auto valid = validate_optional_profile_settings(profile);
        !valid) {
        return valid;
    }

    auto loaded = load_profiles_locked(environment.app_data_dir);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }

    auto it = find_profile(loaded->profiles, profile.name);
    if (it == loaded->profiles.end()) {
        return fail_profile(ProfileErrorCode::NotFound, "profile not found");
    }

    if (auto available = check_deletion_reservation(environment, profile.name);
        !available) {
        return available;
    }
    const auto settings = [](const Profile& p) {
        return std::tie(p.name,
                        p.local_dir,
                        p.remote_dir,
                        p.min_history_depth,
                        p.min_history_age_hours,
                        p.key_storage,
                        p.bandwidth_limit,
                        p.transfer_concurrency,
                        p.rclone_config,
                        p.watch_enabled,
                        p.sync_interval_seconds,
                        p.paused,
                        p.icon);
    };
    if (expected && settings(*expected) != settings(profile_from_config(*it))) {
        return fail_profile(ProfileErrorCode::LockFailure,
                            "profile changed during update");
    }
    const auto old_storage = it->key_storage;
    const auto new_storage = to_runtime_key_storage(profile.key_storage);
    auto profile_lock = acquire_target_profile_lock(environment, profile.name);
    if (!profile_lock) {
        return std::unexpected(profile_lock.error());
    }

    if (!profile.paused) {
        const bool local_dir_changed =
            normalize_local_dir_for_compare(profile.local_dir) !=
            normalize_local_dir_for_compare(it->local_dir);
        const bool unpausing = it->paused;
        if (local_dir_changed || unpausing) {
            if (const auto overlap = find_active_local_dir_overlap_locked(
                    loaded->profiles, profile.local_dir, profile.name)) {
                return fail_profile(
                    ProfileErrorCode::ConfigFailure,
                    "local directory overlaps active profile '" + *overlap +
                        "'");
            }
        }
    }
    if (!allow_empty_local && profile.local_dir.lexically_normal() !=
                                  it->local_dir.lexically_normal()) {
        if (auto paths_res = runtime::resolve_profile_paths(
                environment.app_data_dir, profile.name);
            paths_res && state_storage::validate(paths_res->database_path)) {
            const auto persisted =
                state_storage::load_state(paths_res->database_path);
            if (persisted && *persisted &&
                (*persisted)->tree.rows.size() > 1U) {
                const auto entry = query_entry(profile.local_dir);
                bool empty_target = entry.state == EntryState::Absent;
                if (is_plain_dir(entry)) {
                    std::error_code dir_ec;
                    std::filesystem::directory_iterator dir_it(
                        profile.local_dir, dir_ec);
                    empty_target =
                        !dir_ec &&
                        dir_it == std::filesystem::directory_iterator{};
                }
                if (empty_target) {
                    return fail_profile(
                        ProfileErrorCode::StorageFailure,
                        "cannot point a profile with synchronized history to "
                        "a missing or empty local directory (move "
                        "synchronized files first, clone the profile instead, "
                        "or pass --allow-empty-local)");
                }
                if (is_plain_dir(entry)) {
                    std::size_t tracked_count = 0;
                    std::size_t matched_count = 0;
                    for (const auto& row : (*persisted)->tree.rows) {
                        if (row.path.empty()) {
                            continue;
                        }
                        ++tracked_count;
                        const auto candidate_entry =
                            query_entry(profile.local_dir /
                                        platform::path::from_utf8(row.path));
                        if (candidate_entry.state != EntryState::Absent) {
                            ++matched_count;
                        }
                    }
                    if (tracked_count > 0 &&
                        (matched_count == 0 ||
                         (tracked_count >= 4U &&
                          matched_count * 4U < tracked_count))) {
                        return fail_profile(
                            ProfileErrorCode::StorageFailure,
                            std::format(
                                "cannot point a profile with synchronized "
                                "history to an unrelated local directory "
                                "(matched {} of {} tracked entries; move "
                                "synchronized files first, clone the profile "
                                "instead, or pass --allow-empty-local)",
                                matched_count,
                                tracked_count));
                    }
                }
            }
        }
    }

    auto rclone_working_dir = it->rclone_working_dir;
    if (profile.remote_dir != it->remote_dir) {
        auto captured =
            profile_detail::capture_rclone_working_dir(profile.remote_dir);
        if (!captured) {
            return std::unexpected(captured.error());
        }
        rclone_working_dir = std::move(*captured);
    }

    it->local_dir = profile.local_dir;
    it->remote_dir = profile.remote_dir;
    it->min_history_depth = profile.min_history_depth;
    it->min_history_age_hours = profile.min_history_age_hours;
    it->key_storage = new_storage;
    it->bandwidth_limit = profile.bandwidth_limit;
    it->transfer_concurrency = profile.transfer_concurrency;
    it->rclone_config = profile.rclone_config;
    it->rclone_working_dir = std::move(rclone_working_dir);
    it->watch_enabled = profile.watch_enabled;
    it->sync_interval_seconds = profile.sync_interval_seconds;
    it->paused = profile.paused;
    it->icon = profile.icon;

    auto save_res =
        runtime::save_profiles(loaded->config_path, loaded->profiles);
    if (!save_res) {
        return std::unexpected(map_runtime_error(save_res.error()));
    }

    if (old_storage != new_storage) {
        if (auto paths_res = runtime::resolve_profile_paths(
                environment.app_data_dir, profile.name)) {
            if (old_storage == runtime::KeyStorage::Vault) {
                static_cast<void>(
                    runtime::vault::delete_vault(paths_res->key_path));
            } else if (old_storage == runtime::KeyStorage::File) {
                std::error_code ec;
                const auto st =
                    std::filesystem::symlink_status(paths_res->key_path, ec);
                if (!ec && !std::filesystem::is_symlink(st) &&
                    std::filesystem::is_regular_file(st)) {
                    std::filesystem::remove(paths_res->key_path, ec);
                }
            }
        }
    }

    return {};
}

std::expected<void, ProfileError>
set_profile_paused(const ExecutionEnvironment& environment,
                   std::string_view profile_name,
                   bool paused) {
    if (!runtime::is_valid_profile_name(profile_name)) {
        return fail_profile(ProfileErrorCode::InvalidName,
                            "invalid profile name");
    }
    auto loaded = load_profiles_locked(environment.app_data_dir);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }
    auto it = find_profile(loaded->profiles, profile_name);
    if (it == loaded->profiles.end()) {
        return fail_profile(ProfileErrorCode::NotFound, "profile not found");
    }
    if (it->paused == paused) {
        return {};
    }
    if (!paused) {
        if (const auto overlap = find_active_local_dir_overlap_locked(
                loaded->profiles, it->local_dir, profile_name)) {
            return fail_profile(ProfileErrorCode::ConfigFailure,
                                "local directory overlaps active profile '" +
                                    *overlap + "'");
        }
    }
    it->paused = paused;
    auto save_res =
        runtime::save_profiles(loaded->config_path, loaded->profiles);
    if (!save_res) {
        return std::unexpected(map_runtime_error(save_res.error()));
    }
    return {};
}

std::expected<void, ProfileError>
profile_detail::store_profile_key(const ExecutionEnvironment& environment,
                                  std::string_view profile_name,
                                  ProfileCredentials credentials,
                                  bool allow_replace) {
    std::expected<runtime::vault::KeyBytes, runtime::Error> master_key_res =
        std::unexpected(runtime::Error{.code = runtime::ErrorCode::KeyInvalid,
                                       .detail = "uninitialized"});

    auto do_set = [&]() -> std::expected<void, ProfileError> {
        if (!runtime::is_valid_profile_name(profile_name)) {
            return fail_profile(ProfileErrorCode::InvalidName,
                                "invalid profile name");
        }
        master_key_res = resolve_profile_credentials(credentials);
        if (!master_key_res) {
            return std::unexpected(map_runtime_error(master_key_res.error()));
        }
        auto loaded = load_profiles_locked(environment.app_data_dir);
        if (!loaded) {
            return std::unexpected(loaded.error());
        }
        const auto it = find_profile(loaded->profiles, profile_name);
        if (it == loaded->profiles.end()) {
            return fail_profile(ProfileErrorCode::NotFound,
                                "profile not found");
        }
        if (it->key_storage == runtime::KeyStorage::Memory) {
            return fail_profile(
                ProfileErrorCode::ConfigFailure,
                "profile uses 'memory' key_storage and does not persist keys");
        }
        auto paths_res = runtime::resolve_profile_paths(
            environment.app_data_dir, profile_name);
        if (!paths_res) {
            return std::unexpected(map_runtime_error(paths_res.error()));
        }
        if (auto locks_ready = runtime::ensure_private_subdir(
                environment.app_data_dir,
                runtime::locks_directory(environment.app_data_dir));
            !locks_ready) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                locks_ready.error().detail);
        }
        const auto lock_path =
            runtime::profile_lock_path(environment.app_data_dir, profile_name);
        auto profile_lock = platform::acquire_profile_lock(lock_path);
        if (!profile_lock) {
            return fail_profile(
                ProfileErrorCode::LockFailure,
                format_profile_lock_error(
                    environment, profile_name, profile_lock.error()));
        }
        struct LockGuard {
            std::intptr_t handle;
            ~LockGuard() noexcept {
                platform::release_profile_lock(handle);
            }
        } lock_guard{*profile_lock};

        if (auto ensure_res = runtime::ensure_profile_directory(*paths_res);
            !ensure_res) {
            return std::unexpected(map_runtime_error(ensure_res.error()));
        }
        auto existing_key =
            it->key_storage == runtime::KeyStorage::Vault
                ? runtime::vault::read_vault(paths_res->key_path)
                : runtime::vault::read_only(paths_res->key_path);
        std::optional<
            crypto::secure_memory::WipeGuard<runtime::vault::KeyBytes>>
            existing_guard;
        if (existing_key) {
            existing_guard.emplace(*existing_key);
            if (crypto_verify32(existing_key->data(), master_key_res->data()) ==
                0) {
                return {};
            }
            if (!allow_replace) {
                return fail_profile(
                    ProfileErrorCode::AlreadyExists,
                    "a different key is already stored for this profile; "
                    "replacing it does not re-encrypt the vault and will break "
                    "access unless the new key matches the vault");
            }
        } else if (existing_key.error().code !=
                       runtime::ErrorCode::KeyNotFound &&
                   existing_key.error().code !=
                       runtime::ErrorCode::KeyInvalid) {
            return std::unexpected(map_runtime_error(existing_key.error()));
        }

        const auto accepted =
            state_storage::load_state(paths_res->database_path);
        if (!accepted) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                "cannot verify the accepted local vault: " +
                                    accepted.error());
        }
        const transport::TransportOptions options{
            .forbidden_executable_root = it->local_dir,
            .rclone_config = it->rclone_config,
            .bandwidth_limit = it->bandwidth_limit,
            .rclone_working_dir = it->rclone_working_dir};
        const auto candidate =
            profile_detail::probe_connection(profile_name,
                                             it->remote_dir,
                                             options,
                                             *master_key_res,
                                             *accepted ? &**accepted : nullptr);
        if (!candidate) {
            return std::unexpected(candidate.error());
        }
        if (!candidate->ready) {
            const std::string prefix =
                (candidate->transport_ok &&
                 candidate->vault_state ==
                     RemoteVaultState::KeyMismatchOrInvalidHistory)
                    ? "cannot save profile key: key does not match the remote "
                      "vault (" +
                          candidate->detail + ")"
                    : "cannot save profile key: " + candidate->detail;
            return fail_profile(candidate->transport_ok
                                    ? ProfileErrorCode::CredentialFailure
                                    : ProfileErrorCode::StorageFailure,
                                prefix);
        }
        if (!*accepted && existing_key &&
            candidate->vault_state == RemoteVaultState::AuthenticatedVault) {
            const auto previous = profile_detail::probe_connection(
                profile_name, it->remote_dir, options, *existing_key);
            if (!previous) {
                return std::unexpected(previous.error());
            }
            if (!previous->transport_ok) {
                return fail_profile(ProfileErrorCode::StorageFailure,
                                    "cannot verify the currently stored key: " +
                                        previous->detail);
            }
            if (previous->vault_state == RemoteVaultState::AuthenticatedVault) {
                return fail_profile(
                    ProfileErrorCode::CredentialFailure,
                    "replacement key identifies a different vault at this "
                    "destination");
            }
        }
        if (platform::cancellation::requested()) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                "key verification was cancelled");
        }

        std::expected<void, runtime::Error> write_res;
        if (it->key_storage == runtime::KeyStorage::Vault) {
            write_res = runtime::vault::write_vault(paths_res->key_path,
                                                    *master_key_res);
        } else {
            write_res =
                runtime::vault::write(paths_res->key_path, *master_key_res);
        }
        if (!write_res) {
            return std::unexpected(map_runtime_error(write_res.error()));
        }
        return {};
    };

    auto result = do_set();
    wipe_credentials(credentials);
    if (master_key_res) {
        crypto::secure_memory::wipe(master_key_res->data(),
                                    master_key_res->size());
    }
    return result;
}

std::expected<void, ProfileError>
delete_profile(const ExecutionEnvironment& environment,
               std::string_view profile_name) {
    auto loaded = load_profiles_locked(environment.app_data_dir);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }

    auto paths =
        runtime::resolve_profile_paths(environment.app_data_dir, profile_name);
    if (!paths) {
        return std::unexpected(map_runtime_error(paths.error()));
    }
    const auto intent = deletion_intent(environment, profile_name);
    const auto retired =
        paths->profile_dir.parent_path() /
        (".retired-" + runtime::fold_profile_name(profile_name));
    const auto pending = query_entry(intent);
    auto it = find_profile(loaded->profiles, profile_name);
    if (it == loaded->profiles.end() && pending.state == EntryState::Absent) {
        return fail_profile(ProfileErrorCode::NotFound, "profile not found");
    }
    auto profile_lock = acquire_target_profile_lock(environment, profile_name);
    if (!profile_lock) {
        return std::unexpected(profile_lock.error());
    }

    namespace ps = platform::private_storage;
    const auto failure = [](std::string detail) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            std::move(detail));
    };
    bool requires_vault = false;
    if (pending.state == EntryState::Absent) {
        if (query_entry(retired).state != EntryState::Absent) {
            return failure("unexpected retired profile directory");
        }
        requires_vault = it->key_storage == runtime::KeyStorage::Vault;
        const auto record =
            std::string(requires_vault ? "V" : "P").append(profile_name);
        if (auto saved = ps::write_atomically(intent, record); !saved) {
            return failure(saved.error());
        }
    } else {
        auto input = ps::open_regular_file(intent);
        std::vector<std::uint8_t> recorded(profile_name.size() + 1);
        if (!input || input->size != recorded.size() ||
            !ps::read_regular_file_exact(*input, recorded) ||
            (recorded.front() != 'V' && recorded.front() != 'P') ||
            !std::ranges::equal(std::span(recorded).subspan(1), profile_name)) {
            return failure("invalid deletion intent or profile name spelling");
        }
        requires_vault = recorded.front() == 'V';
    }

    // Removing the configuration commits the deletion. Until then the
    // active database and credentials are intact. Retry cleanup by name.
    if (it != loaded->profiles.end()) {
        loaded->profiles.erase(it);
        if (auto saved =
                runtime::save_profiles(loaded->config_path, loaded->profiles);
            !saved) {
            return std::unexpected(map_runtime_error(saved.error()));
        }
    }
    // A previous save may have installed the config but failed its directory
    // flush.
    if (auto synced = platform::durability::sync_parent_directory(intent);
        !synced) {
        return failure(synced.error());
    }
    if (query_entry(paths->profile_dir).state != EntryState::Absent) {
        if (auto moved = platform::durability::retire_directory(
                paths->profile_dir, retired);
            !moved) {
            return failure(moved.error());
        }
    }
    if (auto erased =
            runtime::vault::delete_vault(paths->key_path, requires_vault);
        !erased) {
        return std::unexpected(map_runtime_error(erased.error()));
    }
    if (query_entry(retired).state != EntryState::Absent) {
        if (auto secured = ps::protect_tree(retired); !secured) {
            return failure(secured.error());
        }
        std::error_code ec;
        std::filesystem::remove_all(retired, ec);
        if (ec) {
            return failure(ec.message());
        }
    }
    if (query_entry(retired.parent_path()).state != EntryState::Absent) {
        if (auto synced = platform::durability::sync_parent_directory(retired);
            !synced) {
            return failure(synced.error());
        }
    }
    std::error_code ec;
    std::filesystem::remove(intent, ec);
    if (ec) {
        return failure(ec.message());
    }
    if (auto synced = platform::durability::sync_parent_directory(intent);
        !synced) {
        return failure(synced.error());
    }
    return {};
}

std::expected<void, ProfileError>
rename_profile(const ExecutionEnvironment& environment,
               std::string_view current_name,
               std::string_view new_name) {
    if (!runtime::is_valid_profile_name(new_name)) {
        return fail_profile(ProfileErrorCode::InvalidName,
                            "invalid profile name");
    }

    auto loaded = load_profiles_locked(environment.app_data_dir);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }

    auto it_current = find_profile(loaded->profiles, current_name);
    if (it_current == loaded->profiles.end()) {
        return fail_profile(ProfileErrorCode::NotFound, "profile not found");
    }

    if (new_name == current_name ||
        find_profile_name_conflict(loaded->profiles, new_name, current_name) !=
            loaded->profiles.end()) {
        return fail_profile(ProfileErrorCode::AlreadyExists,
                            "a profile with this name already exists");
    }

    for (auto name : {current_name, new_name}) {
        if (auto available = check_deletion_reservation(environment, name);
            !available) {
            return available;
        }
    }
    const bool case_only = runtime::fold_profile_name(current_name) ==
                           runtime::fold_profile_name(new_name);
    const auto first_lock_name =
        current_name <= new_name ? current_name : new_name;
    const auto second_lock_name =
        current_name <= new_name ? new_name : current_name;
    auto first_lock = acquire_target_profile_lock(environment, first_lock_name);
    if (!first_lock) {
        return std::unexpected(first_lock.error());
    }
    ScopedProfileLock second_lock;
    std::error_code ec;
    const auto lock_path = [&](std::string_view name) {
        return runtime::profile_lock_path(environment.app_data_dir, name);
    };
    const auto second_lock_path = lock_path(second_lock_name);
    if (!case_only ||
        platform::private_storage::is_reparse_or_symlink(second_lock_path) ||
        !std::filesystem::equivalent(
            lock_path(first_lock_name), second_lock_path, ec)) {
        auto second =
            acquire_target_profile_lock(environment, second_lock_name);
        if (!second) {
            return std::unexpected(second.error());
        }
        second_lock = std::move(*second);
    }

    auto old_paths_res =
        runtime::resolve_profile_paths(environment.app_data_dir, current_name);
    auto new_paths_res =
        runtime::resolve_profile_paths(environment.app_data_dir, new_name);

    if (!old_paths_res || !new_paths_res) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            "failed to resolve paths");
    }

    const auto destination = query_entry(new_paths_res->profile_dir);
    if (destination.state != EntryState::Absent &&
        !(case_only && is_plain_dir(destination) &&
          std::filesystem::equivalent(
              old_paths_res->profile_dir, new_paths_res->profile_dir, ec))) {
        return fail_profile(ProfileErrorCode::StorageFailure,
                            "physical destination already exists");
    }

    bool phys_renamed = false;
    const auto old_status =
        std::filesystem::symlink_status(old_paths_res->profile_dir, ec);
    if (ec && !path_missing(ec)) {
        return fail_profile(ProfileErrorCode::StorageFailure, ec.message());
    }
    if (!ec && old_status.type() != std::filesystem::file_type::not_found) {
        auto ren_res =
            runtime::rename_profile_directory(*old_paths_res, *new_paths_res);
        if (!ren_res) {
            return std::unexpected(map_runtime_error(ren_res.error()));
        }
        phys_renamed = true;
    }

    bool vault_copied = false;
    const auto rollback_rename_phys = [&](std::string& detail) {
        if (vault_copied) {
            if (auto rb_vault =
                    runtime::vault::delete_vault(new_paths_res->key_path);
                !rb_vault) {
                detail +=
                    " (vault rollback failed: " + rb_vault.error().detail + ")";
            }
        }
        if (phys_renamed) {
            auto rb_res = runtime::rename_profile_directory(*new_paths_res,
                                                            *old_paths_res);
            if (!rb_res) {
                detail +=
                    " (directory rollback failed: " + rb_res.error().detail +
                    ")";
            }
        }
    };
    if (it_current->key_storage == runtime::KeyStorage::Vault
#if defined(_WIN32)
        && !case_only // Credential Manager keys use the same folded name.
#endif
    ) {
        auto vault_key = runtime::vault::read_vault(old_paths_res->key_path);
        if (vault_key) {
            profile_detail::KeyBytesWiper key_wiper{*vault_key};
            if (auto write_res = runtime::vault::write_vault(
                    new_paths_res->key_path, *vault_key);
                !write_res) {
                std::string detail = write_res.error().detail;
                rollback_rename_phys(detail);
                return fail_profile(ProfileErrorCode::StorageFailure, detail);
            }
            vault_copied = true;
        } else if (vault_key.error().code != runtime::ErrorCode::KeyNotFound) {
            std::string detail = vault_key.error().detail;
            rollback_rename_phys(detail);
            return fail_profile(ProfileErrorCode::CredentialFailure, detail);
        }
    }

    it_current->name = std::string(new_name);

    auto save_res =
        runtime::save_profiles(loaded->config_path, loaded->profiles);
    if (!save_res) {
        std::string detail = save_res.error().detail;
        rollback_rename_phys(detail);
        return fail_profile(ProfileErrorCode::StorageFailure, detail);
    }

    if (vault_copied) {
        static_cast<void>(
            runtime::vault::delete_vault(old_paths_res->key_path));
    }

    return {};
}

std::expected<void, ProfileError>
clone_profile(const ExecutionEnvironment& environment,
              std::string_view source_profile_name,
              std::string_view destination_profile_name) {
    return clone_profile(environment,
                         source_profile_name,
                         destination_profile_name,
                         std::nullopt,
                         std::nullopt);
}

std::expected<void, ProfileError>
clone_profile(const ExecutionEnvironment& environment,
              std::string_view source_profile_name,
              std::string_view destination_profile_name,
              std::optional<std::filesystem::path> local_dir,
              std::optional<std::string> remote_dir) {
    if (!runtime::is_valid_profile_name(destination_profile_name)) {
        return fail_profile(ProfileErrorCode::InvalidName,
                            "invalid profile name");
    }
    if (local_dir) {
        if (auto valid = validate_profile_field(
                ProfileField::LocalPath, platform::path::to_utf8(*local_dir));
            !valid) {
            return valid;
        }
    }
    if (remote_dir) {
        if (auto valid =
                validate_profile_field(ProfileField::RemotePath, *remote_dir);
            !valid) {
            return valid;
        }
    }

    auto loaded = load_profiles_locked(
        environment.app_data_dir, false, "source profile not found");
    if (!loaded) {
        return std::unexpected(loaded.error());
    }

    auto source_it = find_profile(loaded->profiles, source_profile_name);
    if (source_it == loaded->profiles.end()) {
        return fail_profile(ProfileErrorCode::NotFound,
                            "source profile not found");
    }

    if (find_profile_name_conflict(loaded->profiles,
                                   destination_profile_name) !=
        loaded->profiles.end()) {
        return fail_profile(ProfileErrorCode::AlreadyExists,
                            "a profile with this name already exists");
    }

    if (auto available =
            check_deletion_reservation(environment, destination_profile_name);
        !available) {
        return available;
    }
    auto source_paths_res = runtime::resolve_profile_paths(
        environment.app_data_dir, source_profile_name);
    if (!source_paths_res) {
        return std::unexpected(map_runtime_error(source_paths_res.error()));
    }

    auto dest_paths_res = runtime::resolve_profile_paths(
        environment.app_data_dir, destination_profile_name);
    if (!dest_paths_res) {
        return std::unexpected(map_runtime_error(dest_paths_res.error()));
    }

    if (query_entry(dest_paths_res->profile_dir).state != EntryState::Absent) {
        return std::unexpected(ProfileError{
            .code = ProfileErrorCode::StorageFailure,
            .detail =
                "destination profile infrastructure already exists on disk",
        });
    }

    std::optional<runtime::vault::KeyBytes> master_key;
    OptionalKeyWiper key_wiper{master_key};

    if (source_it->key_storage == runtime::KeyStorage::File) {
        auto master_key_res =
            runtime::vault::read_only(source_paths_res->key_path);
        if (!master_key_res) {
            return std::unexpected(map_runtime_error(master_key_res.error()));
        }
        master_key = *master_key_res;
        crypto::secure_memory::wipe(master_key_res->data(),
                                    master_key_res->size());
    } else if (source_it->key_storage == runtime::KeyStorage::Vault) {
        auto master_key_res =
            runtime::vault::read_vault(source_paths_res->key_path);
        if (!master_key_res) {
            return std::unexpected(map_runtime_error(master_key_res.error()));
        }
        master_key = *master_key_res;
        crypto::secure_memory::wipe(master_key_res->data(),
                                    master_key_res->size());
    }

    for (const auto& directory : {environment.app_data_dir,
                                  dest_paths_res->profile_dir.parent_path()}) {
        auto ensure_res =
            platform::private_storage::ensure_directory(directory);
        if (!ensure_res) {
            return fail_profile(ProfileErrorCode::StorageFailure,
                                ensure_res.error());
        }
    }
    auto created = platform::private_storage::create_directory(
        dest_paths_res->profile_dir);
    if (!created) {
        return fail_profile(ProfileErrorCode::StorageFailure, created.error());
    }
    const auto clone_identity =
        query_directory_identity(dest_paths_res->profile_dir);
    using OwnedFile = platform::private_storage::PrivateOutputFile;
    using FileIdentity = platform::private_storage::FileIdentity;
    std::vector<std::pair<std::filesystem::path, FileIdentity>> clone_files;
    auto remember_clone_file = [&](const std::filesystem::path& path,
                                   bool required) {
        const auto info = query_entry(path);
        if (info.state == EntryState::Absent) {
            return !required;
        }
        if (!is_plain_file(info)) {
            return false;
        }
        const auto identity =
            platform::private_storage::query_file_identity(path);
        if (!identity.valid) {
            return false;
        }
        clone_files.emplace_back(path, identity);
        return true;
    };
    auto rollback_directory = [&]() -> std::expected<void, std::string> {
        const auto dir_info = query_entry(dest_paths_res->profile_dir);
        if (dir_info.state == EntryState::Absent) {
            return {};
        }
        if (dir_info.state != EntryState::Present || !clone_identity.valid ||
            !dir_info.directory || dir_info.link ||
            !(query_directory_identity(dest_paths_res->profile_dir) ==
              clone_identity)) {
            return std::unexpected("destination directory ownership changed");
        }
        std::vector<OwnedFile> files;
        std::error_code error;
        std::filesystem::directory_iterator entry(dest_paths_res->profile_dir,
                                                  error);
        const std::filesystem::directory_iterator end;
        while (!error && entry != end) {
            const auto path = entry->path();
            const auto name = path.filename();
            const bool known =
                name == "key.bin" || name == "db.sqlite" ||
                name == "db.sqlite-wal" || name == "db.sqlite-shm" ||
                name == "db.sqlite-journal" || name == "custom-icon.png" ||
                name == "custom-icon.ico" || name == "custom-icon.webp" ||
                name == "custom-icon.jpg" || name == "custom-icon.bmp" ||
                name == "custom-icon.svg";
            const auto info = query_entry(path);
            if (!known || !is_plain_file(info)) {
                return std::unexpected("destination contains unknown data");
            }
            const auto owned =
                std::ranges::find_if(clone_files, [&](const auto& candidate) {
                    return candidate.first == path;
                });
            const auto current_identity =
                platform::private_storage::query_file_identity(path);
            if (owned == clone_files.end() || !current_identity.valid ||
                !(current_identity == owned->second)) {
                return std::unexpected("destination file ownership changed");
            }
            files.push_back(OwnedFile{
                .path = path,
                .identity = current_identity,
            });
            entry.increment(error);
        }
        if (error || !(query_directory_identity(dest_paths_res->profile_dir) ==
                       clone_identity)) {
            return std::unexpected("could not verify destination directory");
        }
        for (auto& file : files) {
            // shortcut: POSIX unlink/rmdir are name-based; broker cleanup if
            // same-UID races enter scope.
            const auto result =
                platform::private_storage::remove_private_file_if_owned(file);
            if (result ==
                platform::private_storage::CleanupResult::IdentityMismatch) {
                return std::unexpected("destination file ownership changed");
            }
            if (result ==
                platform::private_storage::CleanupResult::AccessDenied) {
                return std::unexpected(
                    "access denied removing owned destination file");
            }
            if (result != platform::private_storage::CleanupResult::Removed &&
                result !=
                    platform::private_storage::CleanupResult::AlreadyAbsent) {
                return std::unexpected(
                    "failed to remove owned destination file");
            }
        }
#if defined(_WIN32)
        const auto directory = CreateFileW(
            dest_paths_res->profile_dir.c_str(),
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (directory == INVALID_HANDLE_VALUE) {
            return std::unexpected(
                "could not open destination directory for rollback");
        }
        FILE_ID_INFO directory_id{};
        FILE_ATTRIBUTE_TAG_INFO directory_attributes{};
        bool directory_verified =
            GetFileInformationByHandleEx(
                directory, FileIdInfo, &directory_id, sizeof(directory_id)) &&
            GetFileInformationByHandleEx(directory,
                                         FileAttributeTagInfo,
                                         &directory_attributes,
                                         sizeof(directory_attributes)) &&
            (directory_attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) !=
                0 &&
            (directory_attributes.FileAttributes &
             FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        if (directory_verified) {
            std::uint64_t id_low = 0;
            std::uint64_t id_high = 0;
            std::memcpy(
                &id_low, directory_id.FileId.Identifier, sizeof(id_low));
            std::memcpy(&id_high,
                        directory_id.FileId.Identifier + sizeof(id_low),
                        sizeof(id_high));
            directory_verified = directory_id.VolumeSerialNumber ==
                                     clone_identity.volume_or_dev &&
                                 id_low == clone_identity.file_id_low &&
                                 id_high == clone_identity.file_id_high;
        }
        if (!directory_verified) {
            CloseHandle(directory);
            return std::unexpected("destination directory ownership changed");
        }
        FILE_DISPOSITION_INFO disposition{TRUE};
        const bool removed = SetFileInformationByHandle(
            directory, FileDispositionInfo, &disposition, sizeof(disposition));
        CloseHandle(directory);
        if (!removed) {
            return std::unexpected(
                "failed to remove owned destination directory");
        }
#else
        if (!(query_directory_identity(dest_paths_res->profile_dir) ==
              clone_identity) ||
            has_reparse_point(dest_paths_res->profile_dir)) {
            return std::unexpected("destination directory ownership changed");
        }
        std::filesystem::remove(dest_paths_res->profile_dir, error);
        if (error) {
            return std::unexpected(error.message());
        }
#endif
        const auto remaining =
            std::filesystem::symlink_status(dest_paths_res->profile_dir, error);
        if (error == std::errc::no_such_file_or_directory ||
            (!error &&
             remaining.type() == std::filesystem::file_type::not_found)) {
            return {};
        }
        return std::unexpected(error ? error.message()
                                     : "destination directory remains");
    };
    if (!clone_identity.valid) {
        return fail_profile(
            ProfileErrorCode::StorageFailure,
            "could not verify ownership of destination directory");
    }

    bool vault_written = false;
    const auto fail_with_rollback = [&](std::string detail) {
        if (vault_written) {
            if (auto vault_rb =
                    runtime::vault::delete_vault(dest_paths_res->key_path);
                !vault_rb) {
                detail +=
                    "; vault rollback also failed: " + vault_rb.error().detail;
            }
        }
        if (auto remove_res = rollback_directory(); !remove_res) {
            detail += "; rollback also failed: " + remove_res.error();
        }
        return fail_profile(ProfileErrorCode::StorageFailure,
                            std::move(detail));
    };

    bool write_ok = false;
    FileIdentity key_identity;
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_clone_fault_stage ==
        fault_test::CloneFaultStage::FailKeyWrite) {
        if (fault_test::g_clone_fault_observer) {
            fault_test::g_clone_fault_observer(
                fault_test::CloneFaultStage::FailKeyWrite);
        }
        write_ok = false;
    } else
#endif
    {
        if (source_it->key_storage == runtime::KeyStorage::File) {
            auto write_res = runtime::vault::write_new(
                dest_paths_res->key_path, *master_key, key_identity);
            write_ok = write_res.has_value();
            if (key_identity.valid) {
                clone_files.emplace_back(dest_paths_res->key_path,
                                         key_identity);
            }
            write_ok = write_ok && key_identity.valid;
        } else if (source_it->key_storage == runtime::KeyStorage::Vault) {
            auto write_res = runtime::vault::write_vault(
                dest_paths_res->key_path, *master_key);
            write_ok = write_res.has_value();
            vault_written = write_ok;
        } else {
            write_ok = true;
        }
    }
    wipe_optional_key(master_key);
    if (!write_ok) {
        return fail_with_rollback(source_it->key_storage ==
                                              runtime::KeyStorage::File &&
                                          !key_identity.valid
                                      ? "failed to save or verify cloned key"
                                      : "failed to save vault");
    }

    bool db_ok = false;
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_clone_fault_stage ==
        fault_test::CloneFaultStage::FailDatabaseInit) {
        if (fault_test::g_clone_fault_observer) {
            fault_test::g_clone_fault_observer(
                fault_test::CloneFaultStage::FailDatabaseInit);
        }
        db_ok = false;
    } else
#endif
    {
        db_ok = state_storage::initialize(dest_paths_res->database_path);
    }
    const auto sidecars =
        detail::sqlite_sidecar_paths(dest_paths_res->database_path);
    const bool database_files_owned =
        db_ok && remember_clone_file(dest_paths_res->database_path, true) &&
        remember_clone_file(sidecars[0], false) &&
        remember_clone_file(sidecars[1], false) &&
        remember_clone_file(sidecars[2], false);
    if (!database_files_owned) {
        return fail_with_rollback("failed to initialize profile database");
    }

    bool copied_custom_icon = false;
    if (source_it->icon.starts_with("custom:")) {
        constexpr std::array<std::string_view, 6> kIconExts{
            ".png", ".ico", ".webp", ".jpg", ".bmp", ".svg"};
        for (const auto ext : kIconExts) {
            const auto icon_filename = std::string("custom-icon").append(ext);
            const auto src_icon = source_paths_res->profile_dir / icon_filename;
            auto icon_input =
                platform::private_storage::open_regular_file(src_icon);
            if (!icon_input || icon_input->size == 0 ||
                icon_input->size > 512ULL * 1024ULL) {
                continue;
            }
            std::string icon_bytes(static_cast<std::size_t>(icon_input->size),
                                   '\0');
            if (!platform::private_storage::read_regular_file_exact(
                    *icon_input,
                    std::span<std::uint8_t>(
                        reinterpret_cast<std::uint8_t*>(icon_bytes.data()),
                        icon_bytes.size()))) {
                continue;
            }
            const auto dest_icon = dest_paths_res->profile_dir / icon_filename;
            if (!platform::private_storage::write_atomically(dest_icon,
                                                             icon_bytes) ||
                !remember_clone_file(dest_icon, true)) {
                return fail_with_rollback("failed to copy custom profile icon");
            }
            copied_custom_icon = true;
            break;
        }
    }

    auto cloned_profile = *source_it;
    cloned_profile.name = std::string(destination_profile_name);
    cloned_profile.paused = true;
    if (local_dir) {
        cloned_profile.local_dir = std::move(*local_dir);
    }
    if (remote_dir && *remote_dir != cloned_profile.remote_dir) {
        auto captured = profile_detail::capture_rclone_working_dir(*remote_dir);
        if (!captured) {
            return fail_with_rollback(captured.error().detail);
        }
        cloned_profile.remote_dir = std::move(*remote_dir);
        cloned_profile.rclone_working_dir = std::move(*captured);
    }
    if (cloned_profile.icon.starts_with("custom:") && !copied_custom_icon) {
        cloned_profile.icon.clear();
    }
    loaded->profiles.push_back(std::move(cloned_profile));

    std::expected<void, runtime::Error> save_res;
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_clone_fault_stage ==
        fault_test::CloneFaultStage::FailConfigSave) {
        if (fault_test::g_clone_fault_observer) {
            fault_test::g_clone_fault_observer(
                fault_test::CloneFaultStage::FailConfigSave);
        }
        save_res = std::unexpected(runtime::Error{
            runtime::ErrorCode::IoFailure, "injected config save failure"});
    } else if (fault_test::g_clone_fault_stage ==
               fault_test::CloneFaultStage::FailRollbackRemove) {
        save_res = std::unexpected(runtime::Error{
            runtime::ErrorCode::IoFailure, "injected config save failure"});
    } else
#endif
    {
        save_res =
            runtime::save_profiles(loaded->config_path, loaded->profiles);
    }

    if (!save_res) {
        std::string detail = save_res.error().detail;
        std::expected<void, runtime::Error> remove_res;
#ifdef KASUMI_MUTATION_FAULT_TESTS
        if (fault_test::g_clone_fault_stage ==
            fault_test::CloneFaultStage::FailRollbackRemove) {
            if (fault_test::g_clone_fault_observer) {
                fault_test::g_clone_fault_observer(
                    fault_test::CloneFaultStage::FailRollbackRemove);
            }
            remove_res = std::unexpected(
                runtime::Error{runtime::ErrorCode::IoFailure,
                               "injected rollback deletion failure"});
        } else
#endif
        {
            auto rollback_res = rollback_directory();
            if (!rollback_res) {
                remove_res = std::unexpected(runtime::Error{
                    runtime::ErrorCode::IoFailure, rollback_res.error()});
            }
        }
        if (!remove_res) {
            detail += "; rollback also failed: " + remove_res.error().detail;
        }
        if (vault_written) {
            if (auto vault_rb =
                    runtime::vault::delete_vault(dest_paths_res->key_path);
                !vault_rb) {
                detail +=
                    "; vault rollback also failed: " + vault_rb.error().detail;
            }
        }
        return fail_profile(ProfileErrorCode::ConfigFailure, detail);
    }

    return {};
}

std::expected<void, ProfileError> check_os_vault_available() {
    auto res = runtime::vault::check_vault_available();
    if (!res) {
        return std::unexpected(
            ProfileError{.code = ProfileErrorCode::CredentialFailure,
                         .detail = std::move(res.error().detail)});
    }
    return {};
}

} // namespace kasumi::application
