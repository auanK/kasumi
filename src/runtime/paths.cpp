#include "runtime/paths.hpp"

#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "runtime/profile.hpp"
#include "runtime/vault.hpp"

#if !defined(_WIN32)
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <string>
#include <system_error>
#include <vector>

namespace kasumi::runtime {

GlobalPaths global_paths_from_root(const std::filesystem::path& app_data_dir) {
    return GlobalPaths{.app_data_dir = app_data_dir,
                       .config_path = app_data_dir / "config.toml",
                       .profiles_dir = app_data_dir / "profiles",
                       .cache_dir = app_data_dir / "cache",
                       .locks_dir = app_data_dir / "locks",
                       .daemon_dir = app_data_dir / "daemon",
                       .web_dir = app_data_dir / "web"};
}

std::filesystem::path
locks_directory(const std::filesystem::path& app_data_dir) {
    return app_data_dir / "locks";
}

std::filesystem::path
config_lock_path(const std::filesystem::path& app_data_dir) {
    return locks_directory(app_data_dir) / "config.lock";
}

std::filesystem::path
machine_id_path(const std::filesystem::path& app_data_dir) {
    return app_data_dir / "machine.id";
}

std::filesystem::path
machine_id_lock_path(const std::filesystem::path& app_data_dir) {
    return locks_directory(app_data_dir) / "machine.id.lock";
}

std::filesystem::path
profile_lock_path(const std::filesystem::path& app_data_dir,
                  std::string_view profile_name) {
    return locks_directory(app_data_dir) /
           ("profile-" + std::string{profile_name} + ".lock");
}

std::filesystem::path
profile_delete_pending_path(const std::filesystem::path& app_data_dir,
                            std::string_view folded_profile_name) {
    return locks_directory(app_data_dir) /
           ("profile-" + std::string{folded_profile_name} + ".delete-pending");
}

std::filesystem::path
commit_cache_root(const std::filesystem::path& app_data_dir) {
    return app_data_dir / "cache";
}

std::filesystem::path
daemon_directory(const std::filesystem::path& app_data_dir) {
    return app_data_dir / "daemon";
}

std::filesystem::path
daemon_config_path(const std::filesystem::path& app_data_dir) {
    return daemon_directory(app_data_dir) / "daemon.json";
}

std::filesystem::path
daemon_lock_path(const std::filesystem::path& app_data_dir) {
    return locks_directory(app_data_dir) / "daemon.lock";
}

std::filesystem::path
daemon_control_path(const std::filesystem::path& app_data_dir) {
    return daemon_directory(app_data_dir) / "control.json";
}

std::filesystem::path
daemon_log_path(const std::filesystem::path& app_data_dir) {
    return daemon_directory(app_data_dir) / "daemon.log";
}

std::filesystem::path
daemon_rotated_log_path(const std::filesystem::path& app_data_dir) {
    return daemon_directory(app_data_dir) / "daemon.log.1";
}

std::filesystem::path
daemon_startup_error_path(const std::filesystem::path& app_data_dir) {
    return daemon_directory(app_data_dir) / "startup.err";
}

std::filesystem::path web_directory(const std::filesystem::path& app_data_dir) {
    return app_data_dir / "web";
}

std::filesystem::path
web_config_path(const std::filesystem::path& app_data_dir) {
    return web_directory(app_data_dir) / "web.json";
}

std::filesystem::path
web_password_path(const std::filesystem::path& app_data_dir) {
    return web_directory(app_data_dir) / "password.json";
}

std::filesystem::path
web_sessions_path(const std::filesystem::path& app_data_dir) {
    return web_directory(app_data_dir) / "sessions.json";
}

std::filesystem::path
web_bootstrap_token_path(const std::filesystem::path& app_data_dir) {
    return web_directory(app_data_dir) / "bootstrap.token";
}

namespace {

bool is_plain_directory_no_reparse(const std::filesystem::path& path,
                                   const std::filesystem::file_status& st) noexcept {
    return std::filesystem::is_directory(st) &&
           !platform::private_storage::is_reparse_or_symlink(path);
}

std::expected<void, Error>
ensure_plain_directory_without_reacl(const std::filesystem::path& path,
                                     std::string_view label) {
    std::error_code ec;
    auto status = std::filesystem::symlink_status(path, ec);
    const bool missing =
        ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found);
    if (ec && !missing) {
        return fail(ErrorCode::IoFailure, ec.message());
    }
    if (!missing) {
        if (!is_plain_directory_no_reparse(path, status)) {
            return fail(ErrorCode::IoFailure,
                        std::string{label} + " is not a plain directory");
        }
        return {};
    }
    auto created = platform::private_storage::create_directory(path);
    if (!created) {
        std::error_code recheck_ec;
        const auto recheck = std::filesystem::symlink_status(path, recheck_ec);
        if (!recheck_ec && is_plain_directory_no_reparse(path, recheck)) {
            return {};
        }
        return fail(ErrorCode::IoFailure, created.error());
    }
    if (platform::private_storage::is_reparse_or_symlink(path)) {
        return fail(ErrorCode::IoFailure,
                    std::string{label} + " is not a plain directory");
    }
    return {};
}

} // namespace

std::expected<void, Error>
ensure_private_subdir(const std::filesystem::path& app_data_dir,
                      const std::filesystem::path& subdir) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(subdir, ec);
    const bool missing =
        ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found);
    if (ec && !missing) {
        return fail(ErrorCode::IoFailure, ec.message());
    }
    if (!missing) {
        if (!is_plain_directory_no_reparse(subdir, status)) {
            return fail(ErrorCode::IoFailure,
                        "private subdirectory path is not a plain directory");
        }
        return {};
    }
    if (!app_data_dir.empty()) {
        std::error_code parent_ec;
        const auto app_status =
            std::filesystem::symlink_status(app_data_dir, parent_ec);
        const bool app_missing =
            parent_ec == std::errc::no_such_file_or_directory ||
            (!parent_ec &&
             app_status.type() == std::filesystem::file_type::not_found);
        if (app_missing && !app_data_dir.parent_path().empty()) {
            std::filesystem::create_directories(app_data_dir.parent_path(),
                                                parent_ec);
            if (parent_ec) {
                return fail(ErrorCode::IoFailure, parent_ec.message());
            }
        }
        if (auto root_ok = ensure_plain_directory_without_reacl(
                app_data_dir, "application data path");
            !root_ok) {
            return root_ok;
        }
    }
    return ensure_plain_directory_without_reacl(subdir,
                                                "private subdirectory path");
}

GlobalPaths default_global_paths() {
    std::filesystem::path app_dir;
#if defined(_WIN32)
    if (const auto appdata = platform::path::environment_value("APPDATA");
        appdata && appdata->is_absolute()) {
        app_dir = *appdata / "kasumi";
    }
#else
    if (const auto xdg = platform::path::environment_value("XDG_CONFIG_HOME");
        xdg && xdg->is_absolute()) {
        app_dir = *xdg / "kasumi";
    } else if (const auto home = platform::path::environment_value("HOME");
               home && home->is_absolute()) {
        app_dir = *home / ".config" / "kasumi";
    } else {
        long size = ::sysconf(_SC_GETPW_R_SIZE_MAX);
        if (size <= 0 || size > 65536L) {
            size = 16384L;
        }
        std::vector<char> buffer(static_cast<std::size_t>(size));
        struct passwd pwd{};
        struct passwd* result = nullptr;
        if (::getpwuid_r(
                ::geteuid(), &pwd, buffer.data(), buffer.size(), &result) ==
                0 &&
            result != nullptr && pwd.pw_dir != nullptr &&
            pwd.pw_dir[0] == '/') {
            app_dir = std::filesystem::path{pwd.pw_dir} / ".config" / "kasumi";
        }
    }
#endif
    if (app_dir.empty()) {
        std::error_code ec;
        const auto current = std::filesystem::current_path(ec);
        if (!ec && !current.empty()) {
            app_dir = current / ".kasumi_data";
        } else {
            return {};
        }
    }
    return global_paths_from_root(app_dir);
}

std::expected<ProfilePaths, Error>
resolve_profile_paths(const std::filesystem::path& app_data_dir,
                      std::string_view profile_name) {
    if (!is_valid_profile_name(profile_name)) {
        return fail(ErrorCode::InvalidProfileName, "invalid profile name");
    }

    auto paths = global_paths_from_root(app_data_dir);
    std::error_code error;
    const auto absolute_root =
        std::filesystem::absolute(paths.profiles_dir, error);
    if (error) {
        return fail(ErrorCode::IoFailure, error.message());
    }
    const auto root = absolute_root.lexically_normal();
    const auto candidate =
        (root / std::string(profile_name)).lexically_normal();
    const auto relative = std::filesystem::relative(candidate, root, error);
    if (error || relative.empty() || relative.is_absolute() ||
        *relative.begin() == "..") {
        return fail(ErrorCode::PathEscape,
                    "profile directory escapes profiles directory");
    }

    return ProfilePaths{.profile_dir = candidate,
                        .database_path = candidate / "db.sqlite",
                        .key_path = candidate / "key.bin"};
}

std::expected<void, Error> ensure_profile_directory(const ProfilePaths& paths) {
    const auto profiles = paths.profile_dir.parent_path();
    const auto application = profiles.parent_path();
    const auto app_parent = application.parent_path();
    if (!app_parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(app_parent, ec);
        if (ec) {
            return fail(ErrorCode::IoFailure, ec.message());
        }
    }
    for (const auto& directory : {application, profiles, paths.profile_dir}) {
        if (auto secured =
                platform::private_storage::ensure_directory(directory);
            !secured) {
            return fail(ErrorCode::IoFailure, secured.error());
        }
    }
    return {};
}

std::expected<void, Error> remove_profile_directory(const ProfilePaths& paths) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(paths.profile_dir, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        status.type() == std::filesystem::file_type::not_found) {
        return vault::delete_vault(paths.key_path);
    }
    if (ec) {
        return fail(ErrorCode::IoFailure, ec.message());
    }
    if (auto secured =
            platform::private_storage::protect_tree(paths.profile_dir);
        !secured) {
        return fail(ErrorCode::IoFailure, secured.error());
    }
    std::filesystem::remove_all(paths.profile_dir, ec);
    if (ec) {
        return fail(ErrorCode::IoFailure, ec.message());
    }
    return vault::delete_vault(paths.key_path);
}

std::expected<void, Error>
rename_profile_directory(const ProfilePaths& source,
                         const ProfilePaths& destination) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(source.profile_dir, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) {
        return {};
    }
    if (ec) {
        return fail(ErrorCode::IoFailure, ec.message());
    }
    if (!std::filesystem::is_directory(status) ||
        platform::private_storage::is_reparse_or_symlink(source.profile_dir)) {
        return fail(ErrorCode::IoFailure,
                    "source profile path must be a plain directory");
    }
    if (auto secured =
            platform::private_storage::protect_tree(source.profile_dir);
        !secured) {
        return fail(ErrorCode::IoFailure, secured.error());
    }
    if (auto parent = platform::private_storage::protect_directory(
            destination.profile_dir.parent_path());
        !parent) {
        return fail(ErrorCode::IoFailure, parent.error());
    }
    std::filesystem::rename(source.profile_dir, destination.profile_dir, ec);
    if (ec) {
        return fail(ErrorCode::IoFailure, ec.message());
    }
    return {};
}

} // namespace kasumi::runtime
