#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_REMOTE_LAYOUT_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_REMOTE_LAYOUT_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/retention.hpp"
#include "crypto/key_derivation.hpp"

#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace kasumi::application::history_storage {

struct RemoteLayout {
    std::string root_prefix;
    std::string objects_prefix;
    std::string history_prefix;
    std::string commits_prefix;
    std::string heads_prefix;
    std::string gc_prefix;
    std::string barriers_prefix;
    std::string writers_prefix;
    std::string probes_prefix;
    std::string activity_prefix;
};

RemoteLayout derive_remote_layout(
    std::span<const std::uint8_t, crypto::KEY_SIZE> master_key);

std::string content_object(const RemoteLayout& layout,
                           std::string_view content_hex);
std::optional<std::string> parse_content_object(const RemoteLayout& layout,
                                                std::string_view identifier);
bool is_content_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept;

std::string head_object(const RemoteLayout& layout,
                        const retention::PhysicalHeadReference& reference);
std::optional<retention::PhysicalHeadReference>
parse_head_object(const RemoteLayout& layout, std::string_view identifier);

std::string commit_object(const RemoteLayout& layout,
                          const HeadReference& reference);
std::optional<HeadReference> parse_commit_object(const RemoteLayout& layout,
                                                 std::string_view identifier);

bool is_control_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept;
bool is_history_object(const RemoteLayout& layout,
                       std::string_view identifier) noexcept;
bool is_activity_object(const RemoteLayout& layout,
                        std::string_view identifier) noexcept;
bool is_unknown_physical_object(const RemoteLayout& layout,
                                std::string_view identifier) noexcept;
bool valid_hex_hash(std::string_view value) noexcept;
bool valid_writer_identifier(std::string_view identifier) noexcept;
bool valid_writer_identifier(const RemoteLayout& layout,
                             std::string_view identifier) noexcept;
bool valid_barrier_identifier(std::string_view identifier) noexcept;
bool valid_barrier_identifier(const RemoteLayout& layout,
                              std::string_view identifier) noexcept;

} // namespace kasumi::application::history_storage

#endif
