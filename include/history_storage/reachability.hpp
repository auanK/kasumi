#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_REACHABILITY_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_REACHABILITY_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/retention.hpp"

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace kasumi::application::history_storage {

struct CommitCache;

// Observed state of a physical K2 HEAD object.
enum class ReachabilityMarkerState {
    InvalidPath,
    Missing,
    InvalidMarker,
    MissingCommit,
    InvalidCiphertext,
    InvalidCommit,
    Valid,
};

// State of an encrypted commit variant.
struct ReachabilityVariant {
    HeadReference reference;
    // Physical identifier; empty when the variant is absent.
    std::string identifier;
    VariantState state = VariantState::Missing;
};

// Inventoried commit and its physical variants.
struct ReachabilityCommit {
    std::string commit_id;
    bool valid = false;
    bool reachable = false;
    std::vector<std::string> parents;
    // Decoded commit when a valid variant exists.
    std::optional<history::Commit> tree;
    std::vector<ReachabilityVariant> variants;
};

// Inventoried remote physical K2 HEAD object.
struct ReachabilityMarker {
    std::string identifier;
    // Physical HEAD name parts when the path matches heads/<head_id>-<ct16>.
    std::optional<retention::PhysicalHeadReference> physical_head;
    // Authenticated HEAD certificate and retention when opened cleanly.
    std::optional<retention::VerifiedHead> verified_head;
    // Referenced commit + ciphertext variant once the HEAD is authenticated.
    std::optional<HeadReference> reference;
    ReachabilityMarkerState state = ReachabilityMarkerState::InvalidPath;
};

// Reachability and integrity of history in an observation.
struct ReachabilityInventory {
    std::vector<std::string> logical_heads;
    std::vector<std::string> reachable_commits;
    // Valid commits with no path from any head.
    std::vector<std::string> orphan_commits;
    std::vector<std::string> missing_parent_ids;
    std::vector<std::string> invalid_parent_ids;
    std::vector<std::string> unknown_history_objects;
    std::vector<ReachabilityCommit> commits;
    std::vector<ReachabilityMarker> markers;
    std::vector<retention::VerifiedHead> verified_heads;
    std::optional<retention::VerifiedRetention> latest_retention;
    std::string history_root;
};

// Result of the history reachability inventory.
using ReachabilityResult = std::expected<ReachabilityInventory, Error>;

// Optional progress callback reporting commit variant authentication progress.
using ReachabilityProgressCallback = std::function<void(
    std::size_t commits_processed, std::size_t commits_total)>;

// Inventories HEAD objects, commits, and reachability without removing objects.
ReachabilityResult
inventory_reachability(transport::Transport& storage,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                       const std::filesystem::path& workspace_root,
                       ReachabilityProgressCallback on_progress = {});

// Variant reusing an already captured physical listing.
ReachabilityResult
inventory_reachability(transport::Transport& storage,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                       std::span<const std::string> identifiers,
                       const std::filesystem::path& workspace_root,
                       ReachabilityProgressCallback on_progress = {},
                       CommitCache* commit_cache = nullptr);

} // namespace kasumi::application::history_storage

#endif
