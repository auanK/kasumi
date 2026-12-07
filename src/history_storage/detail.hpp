#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_DETAIL_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_DETAIL_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "platform/workspace.hpp"

#include <algorithm>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kasumi::application::history_storage::detail {

// Format and defensive limits for K2 remote history.
inline constexpr std::size_t maximum_history_object_count = 8192;
inline constexpr std::size_t maximum_ciphertext_variants_per_commit = 64;
inline constexpr std::uint64_t maximum_ciphertext_chunk_count =
    (history::maximum_commit_plaintext_size + crypto::CHUNK_SIZE - 1) /
    crypto::CHUNK_SIZE;
inline constexpr std::uintmax_t maximum_commit_ciphertext_size =
    static_cast<std::uintmax_t>(history::maximum_commit_plaintext_size) +
    crypto::FILE_HEADER_SIZE +
    maximum_ciphertext_chunk_count *
        (crypto::CHUNK_PREFIX_SIZE + crypto::MAC_SIZE);
inline constexpr std::size_t maximum_head_envelope_bytes =
    crypto::FILE_HEADER_SIZE + retention::maximum_head_encoded_size +
    ((retention::maximum_head_encoded_size + crypto::CHUNK_SIZE - 1) /
     crypto::CHUNK_SIZE) *
        (crypto::CHUNK_PREFIX_SIZE + crypto::MAC_SIZE) +
    1024U;

// Variants grouped by commit identifier.
using ObjectMap = std::map<std::string, std::vector<HeadReference>>;

struct HeadObjectEntry {
    std::string identifier;
    retention::PhysicalHeadReference reference;

    bool operator==(const HeadObjectEntry&) const noexcept = default;
    auto operator<=>(const HeadObjectEntry&) const noexcept = default;
};

// History objects classified by commit and physical K2 HEAD objects.
struct HistoryInventory {
    // Identifiers found in commits/ and heads/ (sorted and unique).
    std::vector<std::string> identifiers;
    ObjectMap commit_variants;
    std::vector<HeadObjectEntry> head_objects;
    bool all_commits_listed = false;
};

[[nodiscard]] inline bool
inventory_contains(const HistoryInventory& inventory,
                   std::string_view identifier) noexcept {
    return std::ranges::binary_search(inventory.identifiers, identifier);
}

// Objects added by a publication.
struct PublicationDelta {
    bool adds_commit_object = false;
};

// Creates a local failure.
Error error(ErrorCode code, std::string detail);
// Converts a transport failure.
Error transport_error(const transport::Error& source);
// Converts a history core failure.
Error history_error(const history::Error& source);
// Converts a retention failure.
Error retention_error(const retention::Error& source);

// Validates a canonical lowercase 64-hex identifier.
bool valid_hex_id(std::string_view id) noexcept;
// Validates a canonical lowercase 16-hex ciphertext tag.
bool valid_hex_tag(std::string_view tag) noexcept;
// Sorts and removes duplicate references or identifiers.
void sort_unique(std::vector<HeadReference>& references);
void sort_unique(std::vector<std::string>& values);

// Strips any single trailing slash from a prefix when building directory names.
inline std::string_view trim_trailing_slash(std::string_view value) noexcept {
    if (value.ends_with('/')) {
        value.remove_suffix(1);
    }
    return value;
}

// Translates allocation failures into uniform LimitExceeded results.
template <typename Fn> auto guard_alloc(Fn&& fn) -> decltype(fn()) {
    try {
        return std::forward<Fn>(fn)();
    } catch (const std::bad_alloc&) {
        return std::unexpected(
            error(ErrorCode::LimitExceeded, "allocation failed"));
    }
}

// Lists remote identifiers (or children under a prefix), returning empty on
// StorageNotFound.
transport::ListingResult
list_transport_identifiers(transport::Transport& storage,
                           std::string_view prefix);
std::expected<std::vector<std::string>, Error>
list_identifiers(transport::Transport& storage, std::string_view prefix = {});

// Enforces inventory budgets and canonicalizes variants.
std::expected<void, Error>
finalize_history_inventory(HistoryInventory& inventory);

// Builds an inventory of all remote history objects.
std::expected<HistoryInventory, Error>
build_history_inventory(transport::Transport& storage,
                        const RemoteLayout& layout);

// Classifies an already observed remote listing.
std::expected<HistoryInventory, Error>
build_history_inventory(std::span<const std::string> identifiers,
                        const RemoteLayout& layout);

// Prefetches all commit variants into workspace via batch transport when
// available and meeting the minimum object threshold.
std::expected<void, Error>
prefetch_commit_batch(transport::Transport& storage,
                      const RemoteLayout& layout,
                      const ObjectMap& commit_variants,
                      const std::filesystem::path& destination_root,
                      std::size_t min_objects = 1,
                      CommitCache* commit_cache = nullptr,
                      transport::TransportProgressCallback on_progress = {});

// Prefetches K2 HEAD objects into destination_root via get_batch.
std::expected<void, Error>
prefetch_head_batch(transport::Transport& storage,
                    const RemoteLayout& layout,
                    std::span<const HeadObjectEntry> head_objects,
                    const std::filesystem::path& destination_root,
                    std::size_t min_objects = 2,
                    CommitCache* commit_cache = nullptr);

// Verifies remote SHA-256 against local_hash; returns false when the backend
// does not support remote physical hashing.
std::expected<bool, Error>
verify_remote_physical_hash(transport::Transport& storage,
                            std::string_view identifier,
                            std::string_view local_hash,
                            std::string_view mismatch_detail);

// Computes new commit object additions required by the publication.
PublicationDelta publication_delta(const HistoryInventory& inventory,
                                   const HeadReference& reference,
                                   const RemoteLayout& layout);

// Rejects publications exceeding defensive limits.
std::expected<void, Error>
validate_publication_budget(const HistoryInventory& inventory,
                            const HeadReference& reference,
                            const PublicationDelta& delta,
                            bool check_global_count = true);

std::expected<void, Error>
validate_head_publication_budget(const HistoryInventory& inventory,
                                 std::string_view head_object_id,
                                 bool check_global_count = true);

// Reads a temporary file respecting the specified limit.
std::expected<std::vector<std::uint8_t>, Error>
read_file(const std::filesystem::path& path, std::size_t maximum_size);
// Writes bytes to a temporary file.
std::expected<void, Error> write_file(const std::filesystem::path& path,
                                      std::span<const std::uint8_t> bytes);
// Attempts to remove a temporary file.
void remove_file(const std::filesystem::path& path) noexcept;

// Isolated temporary workspace.
struct TemporaryWorkspaceData {
    platform::Workspace workspace;
};

// Temporary workspace cleaned up automatically.
using TemporaryWorkspace =
    std::unique_ptr<TemporaryWorkspaceData, void (*)(TemporaryWorkspaceData*)>;

// Cleans up and frees the temporary workspace.
void remove_workspace(TemporaryWorkspaceData* workspace) noexcept;

// Creates an exclusive temporary workspace under the root directory.
std::expected<TemporaryWorkspace, Error>
make_workspace(const std::filesystem::path& root);

// Downloads an object to the specified destination.
std::expected<void, Error> download(transport::Transport& storage,
                                    std::string_view identifier,
                                    const std::filesystem::path& destination);
// Downloads a commit variant and distinguishes absence.
std::expected<void, Error>
download_commit_candidate(transport::Transport& storage,
                          const RemoteLayout& layout,
                          const HeadReference& reference,
                          const std::filesystem::path& destination);

enum class HeadLoadState : std::uint8_t {
    Missing,
    Invalid,
    Valid,
};

struct HeadLoadResult {
    HeadLoadState state = HeadLoadState::Missing;
    std::optional<retention::VerifiedHead> head;
    std::string detail;
};

// Loads, decrypts, and cryptographically authenticates one K2 HEAD object.
std::expected<HeadLoadResult, Error>
try_load_head(transport::Transport& storage,
              const RemoteLayout& layout,
              std::span<const std::uint8_t, crypto::KEY_SIZE> key,
              const retention::PhysicalHeadReference& physical,
              const std::filesystem::path& workspace,
              std::size_t& sequence,
              CommitCache* commit_cache = nullptr,
              const std::filesystem::path* prefetched_path = nullptr,
              bool allow_cache_read = true);

// Verifies the BLAKE3 identifier of the ciphertext.
std::expected<bool, Error> ciphertext_matches(const std::filesystem::path& path,
                                              std::string_view ciphertext_id);
// Enforces the maximum size of an encrypted commit and returns its size.
std::expected<std::uintmax_t, Error>
validate_ciphertext_size(const std::filesystem::path& path);

using history_storage::VariantState;

// Classified variant and decoded commit, when valid.
struct LoadedVariant {
    VariantState state = VariantState::Missing;
    std::optional<history::LoadedCommit> commit;
};

using VariantResult = std::expected<LoadedVariant, Error>;

// Downloads, decrypts, and validates a variant.
VariantResult
try_load_variant(transport::Transport& storage,
                 const RemoteLayout& layout,
                 std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                 const HeadReference& reference,
                 const std::filesystem::path& workspace,
                 std::size_t sequence,
                 CommitCache* commit_cache = nullptr,
                 bool allow_cache_read = true);

// Returns the first valid variant of the commit.
std::expected<history::LoadedCommit, Error>
try_load_variants(transport::Transport& storage,
                  const RemoteLayout& layout,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  std::vector<HeadReference> references,
                  const std::filesystem::path& workspace,
                  std::size_t& sequence,
                  HeadReference* authenticated_reference = nullptr,
                  CommitCache* commit_cache = nullptr,
                  const ObjectMap* confirmed_physical_variants = nullptr);

// Confirms that the remote commit matches the published one.
std::expected<void, Error>
verify_published_commit(transport::Transport& storage,
                        const RemoteLayout& layout,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const history::Commit& expected,
                        const HeadReference& reference,
                        const std::filesystem::path& workspace,
                        std::size_t& sequence);

// Implements full publication of a commit and its K2 HEAD object.
PublishResult publish_impl(transport::Transport& storage,
                           std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                           const history::Commit& commit,
                           const retention::RetentionState& retention_state,
                           const std::filesystem::path& workspace_root,
                           bool scoped = false);

// Implements full or scoped history loading.
LoadResult load_impl(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    std::optional<std::span<const std::string>> identifiers = std::nullopt,
    const KnownHistoryFrontier* frontier = nullptr,
    bool scoped = false,
    std::span<const std::string> trusted_head_identifiers = {},
    CommitCache* commit_cache = nullptr);

} // namespace kasumi::application::history_storage::detail

#endif
