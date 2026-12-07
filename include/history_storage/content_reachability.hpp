#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_CONTENT_REACHABILITY_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_CONTENT_REACHABILITY_HPP

#include "history_storage/reachability.hpp"

#include <compare>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kasumi::application::history_storage {

// Availability and integrity of a content object.
enum class ContentObjectState {
    Present,
    Missing,
    Corrupt,
};

// K2 envelope content kind under objects/<hash>.
enum class ContentObjectKind : std::uint8_t {
    Any = 0,
    LooseFile = 1,
    Chunk = 2,
    Anchor = 3,
    Pack = 4,
};

// Usage of a content item by a reachable commit.
struct ContentReference {
    std::string commit_id;
    std::string path;
    std::uint64_t size = 0;

    bool operator==(const ContentReference&) const noexcept = default;
    auto operator<=>(const ContentReference&) const noexcept = default;
};

// State and references of a content object.
struct ContentEntry {
    std::string content_id;
    ContentObjectState state = ContentObjectState::Missing;
    bool reachable = false;
    std::vector<ContentReference> references;
};

// Reachability and integrity of content in an observation.
struct ContentReachabilityInventory {
    std::vector<std::string> reachable_content_ids;
    std::vector<std::string> missing_content_ids;
    std::vector<std::string> corrupt_content_ids;
    // Physical objects without references in reachable commits.
    std::vector<std::string> orphan_content_ids;
    std::vector<ContentEntry> contents;
    std::vector<std::string> unknown_storage_objects;
};

// Result of content reachability inventory.
using ContentReachabilityResult =
    std::expected<ContentReachabilityInventory, Error>;

// Outcome of downloading, decrypting, and verifying a remote content object.
struct ContentAuditResult {
    ContentObjectState state = ContentObjectState::Missing;
    ContentObjectKind detected_kind = ContentObjectKind::Any;
    std::string plaintext_hash;
    std::uint64_t size = 0;
};

// Downloads and verifies a remote content object (`k2/<ns8>/<64hex>`). A caller
// may retain verified loose or chunk plaintext at a private workspace path for
// ordered file reconstruction.
std::expected<ContentAuditResult, Error> audit_content_object(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    std::string_view content_id,
    std::optional<std::string_view> expected_plaintext_hash,
    std::optional<std::uint64_t> expected_size,
    const std::filesystem::path& workspace,
    std::size_t sequence,
    ContentObjectKind expected_kind = ContentObjectKind::Any,
    const std::filesystem::path* retain_plaintext_at = nullptr);

// Audits referenced and orphan objects without removing them.
ContentReachabilityResult inventory_content_reachability(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const ReachabilityInventory& history_inventory,
    const std::filesystem::path& workspace_root,
    bool audit_payloads = false,
    bool include_references = true);

// Variant reusing an already captured physical listing.
ContentReachabilityResult inventory_content_reachability(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    std::span<const std::string> identifiers,
    const ReachabilityInventory& history_inventory,
    const std::filesystem::path& workspace_root,
    bool audit_payloads = false,
    bool include_references = true);

} // namespace kasumi::application::history_storage

#endif
