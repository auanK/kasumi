#pragma once

#include "application/daemon.hpp"

#include <cstdint>
#include <nlohmann/json_fwd.hpp>

namespace kasumi::application::daemon_detail {

bool valid_web_username(std::string_view username) noexcept;
bool valid_new_web_password(std::string_view password) noexcept;
bool is_loopback_bind(std::string_view bind) noexcept;
bool is_wildcard_bind(std::string_view bind) noexcept;
bool is_ipv4_literal(std::string_view value) noexcept;
bool is_ipv6_literal(std::string_view value) noexcept;

std::expected<nlohmann::json, std::string>
read_optional(const std::filesystem::path& path, std::uint64_t max_bytes = 16384);

std::expected<WebListenerConfig, std::string>
parse_web_listener(const nlohmann::json& config);

std::string_view auth_field(const nlohmann::json& body, const char* name);

void scrub_json(nlohmann::json* value) noexcept;

} // namespace kasumi::application::daemon_detail
