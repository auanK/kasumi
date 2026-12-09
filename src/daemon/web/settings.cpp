#include "daemon/web/settings.hpp"

#include "crypto/secure_memory.hpp"
#include "daemon/ipc_security.hpp"
#include "platform/private_storage.hpp"
#include "platform/random.hpp"
#include "runtime/paths.hpp"
#include "runtime/vault.hpp"

#include <algorithm>
#include <charconv>
#include <nlohmann/json.hpp>

namespace kasumi::application::daemon_detail {

using json = nlohmann::json;
using crypto::secure_memory::WipeGuard;

constexpr std::size_t max_web_password_size = 1024;

bool valid_web_username(std::string_view username) noexcept {
    return username.size() <= 256 &&
           username.find_first_not_of(' ') != std::string_view::npos &&
           std::ranges::none_of(username, [](unsigned char ch) {
               return ch < 0x20 || ch == 0x7f;
           });
}

bool valid_new_web_password(std::string_view password) noexcept {
    return password.size() <= max_web_password_size &&
           static_cast<std::size_t>(
               std::ranges::count_if(password, [](unsigned char ch) {
                   return (ch & 0xc0U) != 0x80U;
               })) >= runtime::vault::MINIMUM_WEB_PASSWORD_SIZE;
}

bool is_loopback_bind(std::string_view bind) noexcept {
    return bind == "127.0.0.1" || bind == "::1";
}

bool is_wildcard_bind(std::string_view bind) noexcept {
    return bind == "0.0.0.0" || bind == "::";
}

bool is_ipv4_literal(std::string_view value) noexcept {
    if (value.empty() || value.size() > 15)
        return false;
    int parts = 0;
    std::size_t pos = 0;
    while (pos <= value.size()) {
        const std::size_t dot = value.find('.', pos);
        const auto part = dot == std::string_view::npos
                              ? value.substr(pos)
                              : value.substr(pos, dot - pos);
        if (part.empty() || part.size() > 3)
            return false;
        if (part.size() > 1 && part.front() == '0')
            return false;
        int octet = -1;
        const auto [end, ec] =
            std::from_chars(part.data(), part.data() + part.size(), octet);
        if (ec != std::errc{} || end != part.data() + part.size() ||
            octet < 0 || octet > 255)
            return false;
        ++parts;
        if (dot == std::string_view::npos)
            break;
        pos = dot + 1;
        if (pos == value.size())
            return false;
    }
    return parts == 4;
}

bool is_ipv6_literal(std::string_view value) noexcept {
    if (value.size() < 2 || value.size() > 45 ||
        value.find(':') == std::string_view::npos)
        return false;
    if (value.find("::") != value.rfind("::"))
        return false;
    for (const char ch : value) {
        const auto uc = static_cast<unsigned char>(ch);
        const bool is_hex = (uc >= '0' && uc <= '9') ||
                            (uc >= 'a' && uc <= 'f') ||
                            (uc >= 'A' && uc <= 'F');
        if (!is_hex && ch != ':' && ch != '.')
            return false;
    }
    return true;
}

bool is_valid_bind_address(std::string_view bind) noexcept {
    return is_ipv4_literal(bind) || is_ipv6_literal(bind);
}

bool is_valid_allowed_host(std::string_view entry) noexcept {
    if (entry.empty() || entry.size() > 256)
        return false;
    return std::ranges::none_of(entry, [](unsigned char ch) {
        return ch <= 0x20 || ch == 0x7f || ch == '/' || ch == '\\';
    });
}

std::expected<json, std::string>
read_optional(const std::filesystem::path& path,
              std::uint64_t max_bytes) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) && !ec)
        return json(nullptr);
    auto input = platform::private_storage::open_regular_file(path);
    if (!input || input->size > max_bytes)
        return std::unexpected("cannot read web configuration");
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(input->size));
    WipeGuard wipe(bytes);
    if (!platform::private_storage::read_regular_file_exact(*input, bytes))
        return std::unexpected("cannot read web configuration");
    auto parsed = json::parse(bytes, nullptr, false);
    if (!parsed.is_object())
        return std::unexpected("invalid web configuration");
    return parsed;
}

std::expected<WebListenerConfig, std::string> parse_web_listener(const json& config) {
    WebListenerConfig listener;
    if (config.is_null())
        return listener;
    try {
        listener.bind = config.value("bind", listener.bind);
        const auto port =
            config.value("port", static_cast<std::int64_t>(listener.port));
        if (port < 0 || port > 65535 || !is_valid_bind_address(listener.bind))
            return std::unexpected("invalid web listener");
        listener.port = static_cast<int>(port);
        listener.allowed_hosts =
            config.value("allowed_hosts", listener.allowed_hosts);
        for (const auto& host : listener.allowed_hosts) {
            if (!is_valid_allowed_host(host))
                return std::unexpected("invalid allowed host entry");
        }
        listener.skip_host_check =
            config.value("skip_host_check", listener.skip_host_check);
    } catch (const nlohmann::json::exception&) {
        return std::unexpected("invalid web configuration");
    }
    return listener;
}

std::string_view auth_field(const json& body, const char* name) {
    const auto it = body.find(name);
    return it != body.end() && it->is_string()
               ? std::string_view(it->get_ref<const std::string&>())
               : std::string_view{};
}

void scrub_json(json* value) noexcept {
    if (value->is_string()) {
        auto& s = value->get_ref<std::string&>();
        crypto::secure_memory::wipe(s.data(), s.size());
    } else if (value->is_structured()) {
        for (auto& child : *value)
            scrub_json(&child);
    }
}

} // namespace kasumi::application::daemon_detail

namespace kasumi::application {

std::expected<std::string, DaemonError>
set_web_password(const ExecutionEnvironment& environment,
                 std::string_view password,
                 std::optional<std::string_view> username) {
    using crypto::secure_memory::WipeGuard;
    using daemon_detail::encode_hex;
    using json = nlohmann::json;

    if (!daemon_detail::valid_new_web_password(password)) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::InvalidCredential,
            .detail =
                "web password requires 8 characters and at most 1024 bytes",
        });
    }
    if (auto web_ready = runtime::ensure_private_subdir(
            environment.app_data_dir,
            runtime::web_directory(environment.app_data_dir));
        !web_ready) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "cannot create web directory: " +
                      web_ready.error().detail,
        });
    }
    std::string account = "admin";
    if (username) {
        account = *username;
    } else {
        auto previous = daemon_detail::read_optional(
            runtime::web_password_path(environment.app_data_dir));
        if (!previous) {
            return std::unexpected(DaemonError{
                .code = DaemonErrorCode::StorageFailure,
                .detail = previous.error(),
            });
        }
        if (previous->is_object())
            account = daemon_detail::auth_field(*previous, "username").empty()
                          ? "admin"
                          : std::string{daemon_detail::auth_field(*previous,
                                                                  "username")};
        daemon_detail::scrub_json(&*previous);
    }
    if (!daemon_detail::valid_web_username(account)) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::InvalidCredential,
            .detail = "invalid Web UI username",
        });
    }
    auto salt = platform::random::hex_id(32);
    if (!salt) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "random source unavailable",
        });
    }
    WipeGuard wipe_salt(*salt);
    auto key = runtime::vault::derive_web_password_verifier(password, *salt);
    if (!key) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::InvalidCredential,
            .detail = "cannot derive password verifier",
        });
    }
    WipeGuard wipe(*key);
    auto encoded = encode_hex(*key);
    WipeGuard wipe_encoded(encoded);
    auto verifier =
        json{{"username", account}, {"salt", *salt}, {"hash", encoded}};
    auto serialized = verifier.dump();
    WipeGuard wipe_serialized(serialized);
    daemon_detail::scrub_json(&verifier);

    if (!platform::private_storage::write_atomically(
            runtime::web_password_path(environment.app_data_dir), serialized)) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "cannot store web password",
        });
    }
    std::error_code ec;
    std::filesystem::remove(
        runtime::web_bootstrap_token_path(environment.app_data_dir), ec);
    std::filesystem::remove(
        runtime::web_sessions_path(environment.app_data_dir), ec);
    return account;
}

std::expected<WebListenerConfig, DaemonError>
read_web_listener_config(const ExecutionEnvironment& environment) {
    auto config = daemon_detail::read_optional(
        runtime::web_config_path(environment.app_data_dir));
    if (!config) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::ConfigFailure,
            .detail = config.error(),
        });
    }
    auto parsed = daemon_detail::parse_web_listener(*config);
    if (!parsed) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::ConfigFailure,
            .detail = parsed.error(),
        });
    }
    return *parsed;
}

std::expected<WebListenerConfig, DaemonError>
write_web_listener_config(const ExecutionEnvironment& environment,
                          const WebListenerConfig& config) {
    using json = nlohmann::json;
    if (config.port < 0 || config.port > 65535 ||
        !daemon_detail::is_valid_bind_address(config.bind)) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::ConfigFailure,
            .detail = "invalid web listener bind address or port",
        });
    }
    for (const auto& host : config.allowed_hosts) {
        if (!daemon_detail::is_valid_allowed_host(host)) {
            return std::unexpected(DaemonError{
                .code = DaemonErrorCode::ConfigFailure,
                .detail = "invalid allowed host entry",
            });
        }
    }
    if (!daemon_detail::is_loopback_bind(config.bind)) {
        auto verifier = daemon_detail::read_optional(
            runtime::web_password_path(environment.app_data_dir));
        if (!verifier || verifier->is_null()) {
            return std::unexpected(DaemonError{
                .code = DaemonErrorCode::InvalidCredential,
                .detail =
                    "configure a web password before binding outside loopback",
            });
        }
    }
    if (auto web_ready = runtime::ensure_private_subdir(
            environment.app_data_dir,
            runtime::web_directory(environment.app_data_dir));
        !web_ready) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "cannot create web directory: " +
                      web_ready.error().detail,
        });
    }
    const auto serialized = json{{"bind", config.bind},
                                 {"port", config.port},
                                 {"allowed_hosts", config.allowed_hosts},
                                 {"skip_host_check", config.skip_host_check}}
                                .dump(2) +
                            "\n";
    if (!platform::private_storage::write_atomically(
            runtime::web_config_path(environment.app_data_dir), serialized)) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "cannot store web listener configuration",
        });
    }
    return config;
}

std::expected<DaemonTrayConfig, DaemonError>
read_daemon_tray_config(const ExecutionEnvironment& environment) {
    const auto normalized_dir = environment.app_data_dir.empty()
                                    ? default_execution_environment().app_data_dir
                                    : environment.app_data_dir;
    auto config =
        daemon_detail::read_optional(runtime::daemon_config_path(normalized_dir));
    if (!config) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::ConfigFailure,
            .detail = config.error(),
        });
    }
    DaemonTrayConfig out;
    if (config->is_null()) {
        return out;
    }
    try {
        if (config->contains("tray_enabled")) {
            if (!(*config)["tray_enabled"].is_boolean()) {
                return std::unexpected(DaemonError{
                    .code = DaemonErrorCode::ConfigFailure,
                    .detail = "invalid daemon configuration: tray_enabled must be boolean",
                });
            }
            out.enabled = (*config)["tray_enabled"].get<bool>();
        }
    } catch (const nlohmann::json::exception&) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::ConfigFailure,
            .detail = "invalid daemon configuration",
        });
    }
    return out;
}

std::expected<DaemonTrayConfig, DaemonError>
write_daemon_tray_config(const ExecutionEnvironment& environment,
                         const DaemonTrayConfig& config) {
    using json = nlohmann::json;
    const auto normalized_dir = environment.app_data_dir.empty()
                                    ? default_execution_environment().app_data_dir
                                    : environment.app_data_dir;
    auto existing =
        daemon_detail::read_optional(runtime::daemon_config_path(normalized_dir));
    if (!existing) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::ConfigFailure,
            .detail = existing.error(),
        });
    }
    json doc = existing->is_object() ? *existing : json::object();
    doc["tray_enabled"] = config.enabled;

    if (auto daemon_ready = runtime::ensure_private_subdir(
            normalized_dir, runtime::daemon_directory(normalized_dir));
        !daemon_ready) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "cannot create daemon directory: " +
                      daemon_ready.error().detail,
        });
    }
    const auto serialized = doc.dump(2) + "\n";
    if (!platform::private_storage::write_atomically(
            runtime::daemon_config_path(normalized_dir), serialized)) {
        return std::unexpected(DaemonError{
            .code = DaemonErrorCode::StorageFailure,
            .detail = "cannot store daemon configuration",
        });
    }
    return config;
}

} // namespace kasumi::application
