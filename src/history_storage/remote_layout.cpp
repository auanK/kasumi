#include "history_storage/remote_layout.hpp"

#include <algorithm>
#include <cstddef>

namespace kasumi::application::history_storage {

namespace {

constexpr std::size_t kHashHexSize = 64;

bool valid_lower_hex(std::string_view value) noexcept {
    return std::ranges::all_of(value, [](char character) {
        return (character >= '0' && character <= '9') ||
               (character >= 'a' && character <= 'f');
    });
}

bool valid_lower_hex_of_length(std::string_view value,
                               std::size_t expected_length) noexcept {
    return value.size() == expected_length && valid_lower_hex(value);
}

bool valid_k2_gc_token_path(std::string_view identifier,
                            std::string_view mid_component) noexcept {
    // Shape: k2/<8hex>/gc/<4hex>/<mid_component>/<32hex>
    constexpr std::string_view kRoot = "k2/";
    constexpr std::string_view kGc = "/gc/";
    if (!identifier.starts_with(kRoot)) {
        return false;
    }
    std::size_t offset = kRoot.size();
    if (identifier.size() < offset + 8U + kGc.size() + 4U + 2U +
                                mid_component.size() + 32U) {
        return false;
    }
    if (!valid_lower_hex(identifier.substr(offset, 8U))) {
        return false;
    }
    offset += 8U;
    if (identifier.substr(offset, kGc.size()) != kGc) {
        return false;
    }
    offset += kGc.size();
    if (!valid_lower_hex(identifier.substr(offset, 4U))) {
        return false;
    }
    offset += 4U;
    if (offset >= identifier.size() || identifier[offset] != '/') {
        return false;
    }
    ++offset;
    if (identifier.substr(offset, mid_component.size()) != mid_component) {
        return false;
    }
    offset += mid_component.size();
    if (offset >= identifier.size() || identifier[offset] != '/') {
        return false;
    }
    ++offset;
    const auto token = identifier.substr(offset);
    return valid_lower_hex_of_length(token, 32U);
}

} // namespace

RemoteLayout derive_remote_layout(
    std::span<const std::uint8_t, crypto::KEY_SIZE> master_key) {
    const auto ns8 = crypto::namespace_identifier(master_key, "vault", 8);
    const auto v2_4 = crypto::namespace_identifier(master_key, "v2", 4);
    RemoteLayout layout;
    layout.root_prefix = "k2/";
    layout.objects_prefix = layout.root_prefix + ns8 + "/";
    layout.history_prefix = layout.objects_prefix;
    layout.commits_prefix = layout.objects_prefix + "commits/";
    layout.heads_prefix = layout.objects_prefix + "heads/";
    layout.gc_prefix = layout.objects_prefix + "gc/" + v2_4 + "/";
    layout.barriers_prefix = layout.gc_prefix + "barriers/";
    layout.writers_prefix = layout.gc_prefix + "writers/";
    layout.probes_prefix = layout.gc_prefix + "probes/";
    layout.activity_prefix = layout.objects_prefix + "activity/" + v2_4 + "/";
    return layout;
}

std::string content_object(const RemoteLayout& layout,
                           std::string_view content_hex) {
    return layout.objects_prefix + std::string{content_hex};
}

std::optional<std::string> parse_content_object(const RemoteLayout& layout,
                                                std::string_view identifier) {
    if (!identifier.starts_with(layout.objects_prefix)) {
        return std::nullopt;
    }
    const auto body = identifier.substr(layout.objects_prefix.size());
    if (!valid_hex_hash(body)) {
        return std::nullopt;
    }
    return std::string{body};
}

bool is_content_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept {
    if (!identifier.starts_with(layout.objects_prefix)) {
        return false;
    }
    return valid_hex_hash(identifier.substr(layout.objects_prefix.size()));
}

std::string head_object(const RemoteLayout& layout,
                        const retention::PhysicalHeadReference& reference) {
    return layout.heads_prefix + reference.head_id + "-" +
           reference.ciphertext_tag;
}

std::optional<retention::PhysicalHeadReference>
parse_head_object(const RemoteLayout& layout, std::string_view identifier) {
    if (!identifier.starts_with(layout.heads_prefix)) {
        return std::nullopt;
    }
    const auto body = identifier.substr(layout.heads_prefix.size());
    constexpr std::size_t kExpectedSize =
        kHashHexSize + 1U + retention::ciphertext_tag_hex_size;
    if (body.size() != kExpectedSize || body[kHashHexSize] != '-') {
        return std::nullopt;
    }
    retention::PhysicalHeadReference result{
        .head_id = std::string{body.substr(0, kHashHexSize)},
        .ciphertext_tag = std::string{body.substr(kHashHexSize + 1U)},
    };
    return retention::valid_physical_head_reference(result)
               ? std::optional{std::move(result)}
               : std::nullopt;
}

std::string commit_object(const RemoteLayout& layout,
                          const HeadReference& reference) {
    return layout.commits_prefix + reference.commit_id + "_" +
           reference.ciphertext_id;
}

std::optional<HeadReference> parse_commit_object(const RemoteLayout& layout,
                                                 std::string_view identifier) {
    if (!identifier.starts_with(layout.commits_prefix)) {
        return std::nullopt;
    }
    const auto body = identifier.substr(layout.commits_prefix.size());
    if (body.size() != kHashHexSize * 2U + 1U || body[kHashHexSize] != '_') {
        return std::nullopt;
    }
    HeadReference result{
        .commit_id = std::string{body.substr(0, kHashHexSize)},
        .ciphertext_id = std::string{body.substr(kHashHexSize + 1U)},
    };
    return valid(result) ? std::optional{std::move(result)} : std::nullopt;
}

bool is_control_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept {
    return identifier.starts_with(layout.barriers_prefix) ||
           identifier.starts_with(layout.writers_prefix) ||
           identifier.starts_with(layout.probes_prefix);
}

bool is_history_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept {
    return identifier.starts_with(layout.commits_prefix) ||
           identifier.starts_with(layout.heads_prefix);
}

bool is_activity_object(const RemoteLayout& layout,
                        std::string_view identifier) noexcept {
    return identifier.starts_with(layout.activity_prefix);
}

bool valid_hex_hash(std::string_view value) noexcept {
    return valid_lower_hex_of_length(value, kHashHexSize);
}

bool valid_writer_identifier(std::string_view identifier) noexcept {
    return valid_k2_gc_token_path(identifier, "writers");
}

bool valid_writer_identifier(const RemoteLayout& layout,
                             std::string_view identifier) noexcept {
    if (!identifier.starts_with(layout.writers_prefix)) {
        return false;
    }
    return valid_lower_hex_of_length(
        identifier.substr(layout.writers_prefix.size()), 32U);
}

bool valid_barrier_identifier(std::string_view identifier) noexcept {
    return valid_k2_gc_token_path(identifier, "barriers");
}

bool valid_barrier_identifier(const RemoteLayout& layout,
                              std::string_view identifier) noexcept {
    if (!identifier.starts_with(layout.barriers_prefix)) {
        return false;
    }
    return valid_lower_hex_of_length(
        identifier.substr(layout.barriers_prefix.size()), 32U);
}

bool is_unknown_physical_object(const RemoteLayout& layout,
                                std::string_view identifier) noexcept {
    return !is_history_object(layout, identifier) &&
           !is_control_object(layout, identifier) &&
           !is_activity_object(layout, identifier) &&
           !is_content_object(layout, identifier);
}

} // namespace kasumi::application::history_storage
