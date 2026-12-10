#pragma once

#include "daemon/web/settings.hpp"

#include "application/credentials.hpp"
#include "application/profile.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/path.hpp"
#include "platform/profile_lock.hpp"
#include "runtime/paths.hpp"
#include "runtime/profile.hpp"
#include "runtime/vault.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <functional>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>

namespace kasumi::application::daemon_detail {
using Json = nlohmann::json;

inline std::optional<std::string>
find_active_local_dir_overlap(const ExecutionEnvironment& env,
                              const std::filesystem::path& candidate,
                              std::string_view exclude_name = {}) {
    if (candidate.empty()) {
        return std::nullopt;
    }
    const auto profiles = list_profiles(env);
    if (!profiles) {
        return std::nullopt;
    }
    for (const auto& existing : *profiles) {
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

struct InternalProfileLockGuard {
    std::function<void(std::string_view, bool)> tracker;
    std::string profile_name;

    InternalProfileLockGuard(
        std::function<void(std::string_view, bool)> tracker_fn,
        std::string_view name)
        : tracker(std::move(tracker_fn)), profile_name(name) {
        if (tracker && !profile_name.empty())
            tracker(profile_name, true);
    }

    ~InternalProfileLockGuard() noexcept {
        if (tracker && !profile_name.empty()) {
            try {
                tracker(profile_name, false);
            } catch (...) {
            }
        }
    }

    InternalProfileLockGuard(const InternalProfileLockGuard&) = delete;
    InternalProfileLockGuard&
    operator=(const InternalProfileLockGuard&) = delete;
};

struct HttpError {
    int status;
    std::string message;
    std::string code{};
    std::string active_operation{};
};

// Keep the parsed body owned by the handler until all credentials have been
// consumed.
inline auto parse_body(const httplib::Request& req,
                       std::size_t max_bytes = 65536U) {
    if (req.body.size() > max_bytes)
        throw HttpError{413, "payload too large", "payload_too_large"};
    auto destroy = +[](Json* doc) {
        scrub_json(doc);
        delete doc;
    };
    std::unique_ptr<Json, decltype(destroy)> body(new Json, destroy);
    if (req.body.empty())
        *body = Json::object();
    else
        *body = Json::parse(
            req.body,
            [](int depth, Json::parse_event_t event, Json&) {
                constexpr int max_container_depth = 64;
                if (depth >= max_container_depth &&
                    (event == Json::parse_event_t::object_start ||
                     event == Json::parse_event_t::array_start)) {
                    throw HttpError{400, "JSON nesting limit exceeded",
                                    "invalid_request"};
                }
                return true;
            },
            false);
    if (!body->is_object())
        throw HttpError{400, "expected a JSON object", "invalid_request"};
    return body;
}

inline ProfileCredentials credential_input(const Json& body) {
    if (body.contains("master_key")) {
        auto key = runtime::vault::decode_hex(
            body.at("master_key").get_ref<const std::string&>());
        if (!key)
            throw HttpError{400, "invalid master key", "invalid_credentials"};
        crypto::secure_memory::WipeGuard wipe(*key);
        return MasterKeyBytes{*key};
    }
    auto key = runtime::vault::derive(
        body.at("password").get_ref<const std::string&>(),
        body.at("salt_password").get_ref<const std::string&>());
    if (!key)
        throw HttpError{
            400, "invalid profile credentials", "invalid_credentials"};
    crypto::secure_memory::WipeGuard wipe(*key);
    return MasterKeyBytes{*key};
}

// Validate before composing the lock path, and keep the same handle until the
// operation returns.
inline auto with_profile_lock(const ExecutionEnvironment& environment,
                              const std::string& name,
                              auto&& operation) {
    if (!runtime::is_valid_profile_name(name))
        throw HttpError{400, "invalid profile name"};
    if (auto locks_ready = runtime::ensure_private_subdir(
            environment.app_data_dir,
            runtime::locks_directory(environment.app_data_dir));
        !locks_ready) {
        throw HttpError{500, locks_ready.error().detail};
    }
    auto handle = platform::acquire_profile_lock(
        runtime::profile_lock_path(environment.app_data_dir, name));
    if (!handle)
        throw HttpError{409, "profile busy", "lock_busy", "external"};
    auto release = +[](std::intptr_t* h) {
        platform::release_profile_lock(*h);
    };
    std::unique_ptr<std::intptr_t, decltype(release)> held(&*handle, release);
    return operation();
}

inline HttpError http_error(const ProfileError& error) {
    using E = ProfileErrorCode;
    const std::string_view detail(error.detail);
    switch (error.code) {
        case E::LockFailure:
            return {409, error.detail, "lock_busy", "external"};
        case E::AlreadyExists:
            if (detail.find("local_dir overlaps") != std::string_view::npos) {
                return {409, error.detail, "duplicate_profile_paths"};
            }
            return {409, error.detail, "profile_already_exists"};
        case E::NotFound:
            return {404, error.detail, "profile_not_found"};
        case E::CredentialFailure:
            return {403, error.detail, "invalid_credentials"};
        case E::InvalidName:
            return {400, error.detail, "invalid_profile_name"};
        case E::InvalidPath:
            return {400, error.detail, "invalid_path"};
        case E::StorageFailure:
            if (detail.find("empty local directory") !=
                std::string_view::npos) {
                return {400, error.detail, "empty_local_blocked"};
            }
            if (detail.find("unrelated local directory") !=
                std::string_view::npos) {
                return {400, error.detail, "unrelated_local_dir"};
            }
            if (detail.find("backend_unavailable") != std::string_view::npos) {
                return {422, error.detail, "backend_unavailable"};
            }
            return {400, error.detail, "storage_failure"};
        case E::ConfigFailure:
        default:
            if (detail.find("path escapes") != std::string_view::npos ||
                detail.find("names the synchronized root") !=
                    std::string_view::npos) {
                return {400, error.detail, "invalid_path"};
            }
            if (detail.find("sync_interval_seconds") !=
                std::string_view::npos) {
                return {400, error.detail, "sync_interval_invalid"};
            }
            if (detail.find("transfer_concurrency") != std::string_view::npos) {
                return {400, error.detail, "concurrency_invalid"};
            }
            if (detail.find("rclone_config") != std::string_view::npos) {
                return {400, error.detail, "rclone_config_invalid"};
            }
            if (detail.find("bandwidth") != std::string_view::npos) {
                return {400, error.detail, "bandwidth_limit_invalid"};
            }
            if (detail.find("backend_unavailable") != std::string_view::npos) {
                return {422, error.detail, "backend_unavailable"};
            }
            return {400, error.detail, "config_failure"};
    }
}

template <typename T> T require(std::expected<T, ProfileError> value) {
    if (!value)
        throw http_error(value.error());
    if constexpr (!std::is_void_v<T>)
        return std::move(*value);
}

template <typename Fn> httplib::Server::Handler json_route(Fn fn) {
    return [fn = std::move(fn)](const httplib::Request& req,
                                httplib::Response& res) {
        Json result = fn(req);
        res.set_content(
            result.dump(-1, ' ', false, Json::error_handler_t::replace),
            "application/json");
    };
}
} // namespace kasumi::application::daemon_detail
