#ifndef KASUMI_RUNTIME_PATHS_HPP
#define KASUMI_RUNTIME_PATHS_HPP

#include "runtime/error.hpp"

#include <expected>
#include <filesystem>
#include <string_view>

namespace kasumi::runtime {

// Paths shared across all profiles.
struct GlobalPaths {
    // Root directory for application data.
    std::filesystem::path app_data_dir;
    // Global profiles configuration file.
    std::filesystem::path config_path;
    // Directory containing per-profile state.
    std::filesystem::path profiles_dir;
    // Directory containing disk commit/head caches.
    std::filesystem::path cache_dir;
    // Directory containing process and deletion locks.
    std::filesystem::path locks_dir;
    // Directory containing background daemon state and logs.
    std::filesystem::path daemon_dir;
    // Directory containing embedded Web UI configuration and auth state.
    std::filesystem::path web_dir;
};

// Uses the system default directory.
GlobalPaths default_global_paths();

// Derives paths from app_data_dir.
GlobalPaths global_paths_from_root(const std::filesystem::path& app_data_dir);

std::filesystem::path
locks_directory(const std::filesystem::path& app_data_dir);
std::filesystem::path
config_lock_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
machine_id_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
machine_id_lock_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
profile_lock_path(const std::filesystem::path& app_data_dir,
                  std::string_view profile_name);
std::filesystem::path
profile_delete_pending_path(const std::filesystem::path& app_data_dir,
                            std::string_view folded_profile_name);
std::filesystem::path
commit_cache_root(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_directory(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_config_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_lock_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_control_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_log_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_rotated_log_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
daemon_startup_error_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
web_directory(const std::filesystem::path& app_data_dir);
std::filesystem::path
web_config_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
web_password_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
web_sessions_path(const std::filesystem::path& app_data_dir);
std::filesystem::path
web_bootstrap_token_path(const std::filesystem::path& app_data_dir);

// Creates a private subdirectory under app_data_dir when absent without mutating
// existing directory ACLs.
std::expected<void, Error>
ensure_private_subdir(const std::filesystem::path& app_data_dir,
                      const std::filesystem::path& subdir);

// Internal paths for a profile.
struct ProfilePaths {
    // Directory for internal profile state.
    std::filesystem::path profile_dir;
    // Profile state database.
    std::filesystem::path database_path;
    // Local profile key.
    std::filesystem::path key_path;
};

// Resolves secure paths under app_data_dir.
std::expected<ProfilePaths, Error>
resolve_profile_paths(const std::filesystem::path& app_data_dir,
                      std::string_view profile_name);

// Creates the internal profile directory when absent.
std::expected<void, Error> ensure_profile_directory(const ProfilePaths& paths);

// Removes internal profile state.
std::expected<void, Error> remove_profile_directory(const ProfilePaths& paths);

// Moves internal state to the new profile.
std::expected<void, Error>
rename_profile_directory(const ProfilePaths& source,
                         const ProfilePaths& destination);

} // namespace kasumi::runtime

#endif
