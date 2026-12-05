#include "history_storage/remote_layout.hpp"

#include <algorithm>
#include <array>
#include <charconv>

namespace kasumi::application::history_storage {

namespace {

constexpr std::size_t HASH_HEX_SIZE = 64;
constexpr std::size_t SEQUENCE_WIDTH = 20;

bool valid_lower_hex(std::string_view value) noexcept {
    return std::ranges::all_of(value, [](char character) {
        return (character >= '0' && character <= '9') ||
               (character >= 'a' && character <= 'f');
    });
}

std::optional<HeadReference> parse_head_reference(std::string_view identifier,
                                                  std::string_view prefix,
                                                  char separator) {
    if (!identifier.starts_with(prefix)) {
        return std::nullopt;
    }
    const auto body = identifier.substr(prefix.size());
    if (body.size() != 129 || body[64] != separator) {
        return std::nullopt;
    }
    HeadReference result{
        .commit_id = std::string{body.substr(0, 64)},
        .ciphertext_id = std::string{body.substr(65)},
    };
    return valid(result) ? std::optional{std::move(result)} : std::nullopt;
}

} // namespace

RemoteLayout derive_remote_layout(
    std::span<const std::uint8_t, crypto::KEY_SIZE> master_key) {
    auto ns = [&](std::string_view label, std::size_t bytes = 8) {
        return crypto::namespace_identifier(master_key, label, bytes);
    };
    const auto v1_hash = ns("v1", 4);
    RemoteLayout layout;
    layout.history_prefix = ns("history") + "/";
    layout.commits_prefix = layout.history_prefix + ns("commits") + "/";
    layout.heads_prefix = layout.history_prefix + ns("heads") + "/";
    layout.epochs_prefix =
        layout.history_prefix + ns("epochs") + "/" + v1_hash + "/";
    layout.gc_prefix = layout.history_prefix + ns("gc") + "/" + v1_hash + "/";
    layout.barriers_prefix = layout.gc_prefix + ns("barriers") + "/";
    layout.writers_prefix = layout.gc_prefix + ns("writers") + "/";
    layout.probes_prefix = layout.gc_prefix + ns("probes") + "/";
    layout.activity_prefix = ns("activity") + "/" + v1_hash + "/";
    return layout;
}

std::string marker_object(const RemoteLayout& layout,
                          const HeadReference& reference) {
    return layout.heads_prefix + reference.commit_id + "-" +
           reference.ciphertext_id;
}

std::optional<HeadReference> parse_marker_object(const RemoteLayout& layout,
                                                 std::string_view identifier) {
    return parse_head_reference(identifier, layout.heads_prefix, '-');
}

std::string commit_object(const RemoteLayout& layout,
                          const HeadReference& reference) {
    return layout.commits_prefix + reference.commit_id + "_" +
           reference.ciphertext_id;
}

std::optional<HeadReference> parse_commit_object(const RemoteLayout& layout,
                                                 std::string_view identifier) {
    return parse_head_reference(identifier, layout.commits_prefix, '_');
}

std::string epoch_object(const RemoteLayout& layout,
                         std::uint64_t sequence,
                         std::string_view epoch_id) {
    auto sequence_text = std::to_string(sequence);
    if (sequence_text.size() < SEQUENCE_WIDTH) {
        sequence_text.insert(
            sequence_text.begin(), SEQUENCE_WIDTH - sequence_text.size(), '0');
    }
    return layout.epochs_prefix + sequence_text + '-' + std::string{epoch_id};
}

std::string epoch_object(const RemoteLayout& layout,
                         const epoch::Reference& reference) {
    return epoch_object(layout, reference.sequence, reference.epoch_id);
}

std::optional<epoch::Reference>
parse_epoch_object(const RemoteLayout& layout, std::string_view identifier) {
    if (!identifier.starts_with(layout.epochs_prefix)) {
        return std::nullopt;
    }
    const auto body = identifier.substr(layout.epochs_prefix.size());
    const auto expected_size = SEQUENCE_WIDTH + 1 + HASH_HEX_SIZE;
    if (body.size() != expected_size || body[SEQUENCE_WIDTH] != '-') {
        return std::nullopt;
    }

    const auto sequence_text = body.substr(0, SEQUENCE_WIDTH);
    if (!std::ranges::all_of(sequence_text, [](char c) {
            return c >= '0' && c <= '9';
        })) {
        return std::nullopt;
    }

    std::uint64_t sequence = 0;
    const auto parsed =
        std::from_chars(sequence_text.data(),
                        sequence_text.data() + sequence_text.size(),
                        sequence);
    if (parsed.ec != std::errc{} ||
        parsed.ptr != sequence_text.data() + sequence_text.size()) {
        return std::nullopt;
    }

    const auto epoch_id = body.substr(SEQUENCE_WIDTH + 1, HASH_HEX_SIZE);
    epoch::Reference result{.sequence = sequence,
                            .epoch_id = std::string{epoch_id}};
    return valid_hex_hash(result.epoch_id) ? std::optional{std::move(result)}
                                           : std::nullopt;
}

bool is_control_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept {
    return identifier.starts_with(layout.barriers_prefix) ||
           identifier.starts_with(layout.writers_prefix) ||
           identifier.starts_with(layout.probes_prefix);
}

bool is_history_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept {
    return identifier.starts_with(layout.history_prefix);
}

bool is_activity_object(const RemoteLayout& layout,
                        std::string_view identifier) noexcept {
    return identifier.starts_with(layout.activity_prefix);
}

bool valid_hex_hash(std::string_view value) noexcept {
    return value.size() == HASH_HEX_SIZE && valid_lower_hex(value);
}

bool valid_writer_identifier(std::string_view identifier) noexcept {
    constexpr std::array<std::size_t, 5> component_sizes{8, 8, 4, 8, 32};
    std::size_t offset = 0;
    for (std::size_t index = 0; index < component_sizes.size(); ++index) {
        const auto component =
            identifier.substr(offset, component_sizes[index]);
        if (component.size() != component_sizes[index] ||
            !valid_lower_hex(component)) {
            return false;
        }
        offset += component_sizes[index];
        if (index + 1 < component_sizes.size()) {
            if (offset >= identifier.size() || identifier[offset] != '/') {
                return false;
            }
            ++offset;
        }
    }
    return offset == identifier.size();
}

namespace {

bool valid_prefixed_token(std::string_view prefix,
                          std::string_view identifier) noexcept {
    if (!identifier.starts_with(prefix)) {
        return false;
    }
    const auto token = identifier.substr(prefix.size());
    return token.size() == 32 && valid_lower_hex(token);
}

} // namespace

bool valid_writer_identifier(const RemoteLayout& layout,
                             std::string_view identifier) noexcept {
    return valid_prefixed_token(layout.writers_prefix, identifier);
}

bool valid_barrier_identifier(std::string_view identifier) noexcept {
    const auto pos = identifier.rfind('/');
    if (pos == std::string_view::npos) {
        return false;
    }
    const auto token = identifier.substr(pos + 1);
    return token.size() == 32 && valid_lower_hex(token);
}

bool valid_barrier_identifier(const RemoteLayout& layout,
                              std::string_view identifier) noexcept {
    return valid_prefixed_token(layout.barriers_prefix, identifier);
}

bool is_unknown_physical_object(const RemoteLayout& layout,
                                std::string_view identifier) noexcept {
    return !is_history_object(layout, identifier) &&
           !is_activity_object(layout, identifier) &&
           !valid_hex_hash(identifier);
}

} // namespace kasumi::application::history_storage
