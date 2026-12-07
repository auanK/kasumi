#ifndef KASUMI_RECONCILIATION_TYPES_HPP
#define KASUMI_RECONCILIATION_TYPES_HPP

#include "core/diff.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/ignore.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace kasumi::reconciliation {

// Failure categories when reconciling local, base, and remote states.
enum class ErrorCode {
    InvalidLocalTree,
    InvalidExecutedTree,
    InvalidBaseTree,
    InvalidStorageTree,
    // Persisted base does not match the commit identifying it.
    InvalidLocalBaseState,
    StorageGenerationOverflow,
    // Local base is no longer reachable in remote history.
    StorageHistoryRegression,
    // Persisted local base exists, but no remote history found.
    MissingStorageHistory,
    // Plan or candidate tree violates safety invariants.
    UnsafePlan
};

// Reconciliation error, including involved paths when applicable.
struct Error {
    // Failure category.
    ErrorCode code = ErrorCode::InvalidLocalTree;

    // Human-readable failure description.
    std::string detail;

    // Paths associated with the failure.
    std::vector<std::filesystem::path> paths;
};

// Authenticated retention policy snapshot carried by remote HEADs.
struct RetentionPolicy {
    std::uint32_t min_history_depth = 0;
    std::uint32_t min_history_age_hours = 0;

    bool operator==(const RetentionPolicy&) const = default;
};

// Authenticated retention frontier anchor carried by remote HEADs.
struct RetentionAnchor {
    std::string commit_id;
    std::uint64_t height = 0;

    bool operator==(const RetentionAnchor&) const = default;
};

// Remote state observed and validated prior to reconciliation.
struct StorageState {
    // Tree resulting from remote history resolution.
    Snapshot tree;

    // IDs of physical objects observed in storage.
    std::unordered_set<std::string> object_identifiers;

    // Commits required to validate and resolve observed heads.
    std::vector<history::LoadedCommit> reachable_commits;
    // IDs of reachable commits.
    std::vector<std::string> reachable_commit_ids;
    // Commit IDs extracted from valid markers.
    std::vector<std::string> marked_heads;
    // Physical identifiers of valid markers.
    std::vector<std::string> marked_head_identifiers;
    // Marked heads that are not ancestors of another head.
    std::vector<std::string> logical_heads;
    // Ancestral marked heads eligible for pruning.
    std::vector<std::string> ancestral_marked_heads;
    // Physical packing/chunking layout aligned with tree.
    history::StorageManifest storage_manifest;

    // Authenticated history identity and retention state observed on remote HEADs.
    std::string history_root;
    std::string retention_id;
    std::uint64_t retention_sequence = 0;
    std::optional<RetentionPolicy> retention_policy;
    std::vector<RetentionAnchor> retention_anchors;

    // Maximum height among resolved logical heads.
    std::uint64_t generation = 0;

    // Indicates that valid remote history was observed.
    bool history_present = false;
    // Indicates conflicts preserved when resolving multiple heads.
    bool history_has_conflicts = false;
};

// Transient physical facts used to project ignored-only directories without
// adding ignored entries to the managed snapshot.
enum class PhysicalEntryKind : std::uint8_t {
    RegularFile,
    Directory,
    LinkLike,
    Unsupported
};

struct IgnoredEntryEvidence {
    std::string path;
    PhysicalEntryKind kind = PhysicalEntryKind::Unsupported;
    ignore::IgnoreDisposition disposition =
        ignore::IgnoreDisposition::IgnoredProtected;
    std::uint64_t size = 0;
    PhysicalFileIdentity identity{};

    bool operator==(const IgnoredEntryEvidence&) const = default;
};

struct LocalDirectoryEvidence {
    std::string path;
    bool ignored_entry = false;
    bool has_ignored_descendants = false;
    bool has_managed_descendants = false;
    bool has_unexpected_descendants = false;
    bool has_protected_descendants = false;
    bool has_disposable_descendants = false;
    bool physically_empty = false;

    bool operator==(const LocalDirectoryEvidence&) const = default;
};

struct LocalPhysicalEvidence {
    std::vector<LocalDirectoryEvidence> directories;
    std::vector<IgnoredEntryEvidence> ignored_entries;
    std::vector<std::string> skipped_paths;
    std::unordered_set<std::string> portable_collision_keys;

    bool blocks_portable_path(std::string_view path) const {
        if (portable_collision_keys.empty()) {
            return false;
        }
        auto key = portable_case_key(path);
        while (!key.empty()) {
            if (portable_collision_keys.contains(key)) {
                return true;
            }
            key = row_parent(key);
        }
        return false;
    }

    bool operator==(const LocalPhysicalEvidence&) const = default;
};

struct DisposableIgnoredContent {
    std::string path;
    std::string hash;
    std::uint64_t size = 0;
    PhysicalFileIdentity identity{};

    bool operator==(const DisposableIgnoredContent&) const = default;
};

// Immutable inputs used to compute a reconciliation.
struct Input {
    // Current snapshot of the local directory.
    Snapshot local_tree;

    // Physical ignore evidence from the same observation and effective rules.
    LocalPhysicalEvidence local_physical_evidence;

    // Candidate ignored file hashes computed only after reconciliation selects
    // a remotely authorized removal subtree.
    std::vector<DisposableIgnoredContent> disposable_ignored_content;

    // Accepted logical files that are not physically present locally.
    std::vector<NodeRow> pending_materializations;

    // Transient authority to resolve unrecoverable pending materializations as
    // logical deletions.
    std::vector<NodeRow> pending_deletion_authority;

    // Content known missing from demand-driven probes in this run.
    HashSet known_missing_content_objects{0, hash_key};
    // Unreferenced Content authenticated for reuse by explicit initial Sync.
    std::unordered_set<std::string> verified_remote_content_objects;

    // Last shared tree persisted locally.
    Snapshot base_tree;

    // Local base snapshot retained for conflict disambiguation when the
    // accepted base commit has aged past the confirmed remote retention horizon.
    // Never authorizes remote or local deletions on its own.
    std::optional<Snapshot> expired_base_tree;

    // ID of the persisted local base.
    std::string base_commit_id;
    // Ciphertext identifier corresponding to the base.
    std::string base_ciphertext_id;
    // Indicates that base_tree, base_commit_id, and local_generation are valid.
    bool base_state_present = false;

    // Remote state observed for this execution.
    StorageState storage;

    // Height of the persisted local base.
    std::uint64_t local_generation = 0;

    // Also audits physical presence of objects.
    bool audit_storage_objects = false;

    // Ignore rules observed for local synchronization.
    ignore::IgnoreList ignore_list;
};

// Computed plan and decisions required to execute it safely.
struct Result {
    // Ordered operations that reconcile observed states.
    SyncPlan plan;

    // Objects referenced by remote but physically missing.
    HashSet missing_objects{0, hash_key};

    // Disposable files selected by reconciliation, awaiting targeted hashing.
    std::vector<std::filesystem::path> disposable_paths_to_hash;

    // Remote rows whose physical objects are missing.
    std::vector<NodeRow> pending_storage_rows;

    // Target pending rows to persist with the accepted base.
    std::vector<NodeRow> pending_materializations;

    // Pending remote paths without a compatible local source.
    std::vector<std::filesystem::path>
        missing_content_paths_without_local_source;

    // Remote generation used in computation.
    std::uint64_t observed_storage_generation = 0;

    // Generation that execution must produce or preserve.
    std::uint64_t target_generation = 0;

    // Indicates bootstrap because no remote history was observed.
    bool recovering_missing_history = false;

    // Indicates conflicts in history or computed plan.
    bool has_conflicts = false;

    // Indicates that the plan mutates the local file system.
    bool requires_local_mutation = false;

    // Indicates that missing physical objects can be republished.
    bool requires_storage_repair = false;
    std::uint32_t repair_uploads = 0;

    // Predicted shared tree after applying logical plan.
    Snapshot candidate_shared_tree;

    // Indicates difference between candidate tree and observed remote tree.
    bool shared_tree_changed = false;

    // Indicates that execution must publish a new commit.
    bool requires_publication = false;

    // Indicates that persisted local base must be updated.
    bool requires_state_commit = false;
};

// Result of reconciliation computation.
using ReconcileResult = std::expected<Result, Error>;

} // namespace kasumi::reconciliation

#endif
