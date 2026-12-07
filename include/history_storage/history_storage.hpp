#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_HISTORY_STORAGE_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_HISTORY_STORAGE_HPP

#include "history_storage/retention.hpp"
#include "core/history.hpp"
#include "crypto/file_crypto.hpp"
#include "transport/transport.hpp"

#include <compare>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kasumi::application::history_storage {

struct RemoteLayout;
struct CommitCache;

// Binds a canonical commit to its published encrypted variant.
struct HeadReference {
    // BLAKE3 of the canonical commit bytes.
    std::string commit_id;
    // BLAKE3 of the encrypted object.
    std::string ciphertext_id;

    bool operator==(const HeadReference&) const noexcept = default;
    auto operator<=>(const HeadReference&) const noexcept = default;
};

// Validates both hexadecimal identifiers.
bool valid(const HeadReference& reference) noexcept;

// Validation state of an encrypted commit variant.
enum class VariantState {
    Missing,
    InvalidCiphertext,
    InvalidCommit,
    Valid,
};

// Possible failures in history storage.
enum class ErrorCode {
    InvalidInput,
    InvalidIdentifier,
    InvalidMarker,
    InvalidCommit,
    InvalidCiphertext,
    CryptoFailure,
    TransportFailure,
    MissingCommit,
    LimitExceeded,
    VerificationFailure,
    InconsistentInventory,
    WorkspaceFailure,
};

// Failure produced by history storage.
struct Error {
    ErrorCode code = ErrorCode::InvalidInput;
    std::string detail;
};

// Finds the first listed object incompatible with initial vault publication.
std::expected<std::optional<std::string>, Error>
find_bootstrap_conflict(transport::Transport& storage,
                        const RemoteLayout& layout,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        std::span<const std::string> identifiers,
                        const std::filesystem::path& workspace_root,
                        std::optional<std::string_view> registered_writer);

enum class FrontierComparison {
    Unchanged,
    HeadsChanged,
};

// Compares remote physical HEAD names against the locally accepted exact
// physical HEAD identifier via a single LIST heads/. Unchanged does not
// authenticate newly observed payloads or replace a full history verification.
std::expected<FrontierComparison, Error>
compare_remote_frontier(transport::Transport& storage,
                        const RemoteLayout& layout,
                        std::string_view accepted_head_object_id);

// Published commit and its encrypted/authenticated K2 HEAD object.
struct PublishedCommit {
    HeadReference head;
    std::string head_object_id;
    retention::PhysicalHeadReference physical_head;
    // Indicates reuse of an already valid commit ciphertext variant.
    bool reused_existing_ciphertext = false;
};

// Count of removed physical HEAD objects.
struct RemovedHeads {
    std::size_t removed = 0;
};

using RemoveHeadsResult = std::expected<RemovedHeads, Error>;

// Validated history loaded from storage.
struct LoadedHistory {
    std::vector<history::LoadedCommit> commits;
    // Physical variants authenticated during this load.
    std::vector<HeadReference> authenticated_commit_variants;
    std::vector<std::string> marked_heads;
    // Exact physical identifiers of authenticated remote HEAD objects.
    std::vector<std::string> marked_head_identifiers;
    // Authenticated HEAD certificates with their verified retention chains.
    std::vector<retention::VerifiedHead> verified_heads;
    // Authenticated frontier used to terminate traversal.
    std::vector<std::string> trusted_anchor_ids;
    // Authenticated consensus retention state accepted during load.
    std::optional<retention::VerifiedRetention> retention;
    // Permanent immutable vault history identity enforced across the DAG.
    std::string history_root;
};

enum class PhysicalCommitVariantState : std::uint8_t {
    InvalidCiphertext,
    InvalidCommit,
    Valid,
};

struct PhysicalCommitVariant {
    HeadReference reference;
    std::string identifier;
    PhysicalCommitVariantState state =
        PhysicalCommitVariantState::InvalidCiphertext;
};

using InspectCommitVariantsResult =
    std::expected<std::vector<PhysicalCommitVariant>, Error>;

// Lists and authenticates only the physical variants of the selected commit.
InspectCommitVariantsResult inspect_commit_variants(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    std::string_view commit_id,
    const std::filesystem::path& workspace_root,
    std::optional<HeadReference> authenticated_variant = std::nullopt);

// Validated local anchor to shorten history reading.
struct KnownHistoryAnchor {
    std::string commit_id;
    std::uint64_t height = 0;
    Snapshot tree;
    history::StorageManifest storage;
    std::int64_t created_at = 0;
};

// Local trust used to detect rollback/divergence and shorten traversal via an
// already validated base when permitted by consensus retention.
struct KnownHistoryFrontier {
    std::vector<KnownHistoryAnchor> anchors;
    std::string history_root;
    std::optional<retention::RetentionReference> accepted_retention;
    // Address hints only; all objects are read and authenticated again.
    std::vector<HeadReference> observed_variants;
    std::vector<std::string> observed_head_identifiers;
};

// Result of publishing a commit.
using PublishResult = std::expected<PublishedCommit, Error>;
// Result of loading history.
using LoadResult = std::expected<LoadedHistory, Error>;

// Publishes, verifies, and seals an immutable K2 HEAD object referencing commit
// with the given RetentionState.
PublishResult
publish_commit(transport::Transport& storage,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               const history::Commit& commit,
               const retention::RetentionState& retention_state,
               const std::filesystem::path& workspace_root);

// Loads and validates all remote history.
LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        CommitCache* commit_cache = nullptr);

// Loads from an already observed listing.
LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        std::span<const std::string> identifiers,
                        CommitCache* commit_cache = nullptr);

// Loads using a validated local frontier/checkpoint.
LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        const KnownHistoryFrontier& frontier,
                        CommitCache* commit_cache = nullptr);

// Loads heads and discovers ancestors on demand.
LoadResult load_history_scoped(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    const KnownHistoryFrontier* frontier = nullptr,
    std::span<const std::string> trusted_head_identifiers = {},
    CommitCache* commit_cache = nullptr);

// Combines the observed listing with a local frontier/checkpoint.
LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        std::span<const std::string> identifiers,
                        const KnownHistoryFrontier& frontier,
                        CommitCache* commit_cache = nullptr);

// Removes exact remote physical HEAD objects (k2/<ns8>/heads/<head_id>-<ct16>).
RemoveHeadsResult
remove_exact_head_objects(transport::Transport& storage,
                          const RemoteLayout& layout,
                          std::span<const std::string> head_object_identifiers);

} // namespace kasumi::application::history_storage

#endif
