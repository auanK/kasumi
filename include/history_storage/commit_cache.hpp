#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_COMMIT_CACHE_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_COMMIT_CACHE_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/retention.hpp"
#include "core/history.hpp"

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace kasumi::application::history_storage {

// Key identifying an immutable, content-addressed remote commit object within a
// repository's keyed commits namespace.
struct CommitCacheKey {
    std::string commits_prefix;
    HeadReference reference;

    bool operator==(const CommitCacheKey&) const noexcept = default;
};

struct CommitCacheKeyHash {
    std::size_t operator()(const CommitCacheKey& key) const noexcept;
};

struct CommitCacheEntry {
    history::LoadedCommit commit;
    std::size_t estimated_bytes = 0;
    std::list<CommitCacheKey>::iterator lru_it;
};

// Key identifying an authenticated immutable remote HEAD object within a
// repository's keyed heads namespace.
struct HeadCacheKey {
    std::string heads_prefix;
    retention::PhysicalHeadReference reference;

    bool operator==(const HeadCacheKey&) const noexcept = default;
};

struct HeadCacheKeyHash {
    std::size_t operator()(const HeadCacheKey& key) const noexcept;
};

// Two-tier cache for immutable, authenticated commit and HEAD objects:
// 1) Bounded in-memory LRU of parsed LoadedCommits + verified HEADs
// 2) Bounded encrypted ciphertext / sealed HEAD disk cache under
//    disk_cache_root (cross-run)
// Cached disk files are always decrypted and authenticated before use, and
// corrupted entries self-evict.
struct CommitCache {
    std::mutex mutex;
    std::filesystem::path disk_cache_root;
    std::size_t max_memory_bytes = 128U * 1024U * 1024U;
    std::size_t max_memory_entries = 1024U;
    std::size_t max_disk_files = 512U;
    std::size_t max_disk_bytes = 256U * 1024U * 1024U;
    std::size_t max_head_entries = 512U;
    std::size_t current_memory_bytes = 0;
    std::chrono::steady_clock::time_point last_accessed{};
    std::list<CommitCacheKey> lru_order;
    std::unordered_map<CommitCacheKey, CommitCacheEntry, CommitCacheKeyHash>
        memory_entries;
    std::unordered_map<HeadCacheKey, retention::VerifiedHead, HeadCacheKeyHash>
        head_entries;
};

// Looks up an authenticated commit in memory, promoting it in LRU order and
// returning a copy so callers never mutate cached commits.
std::optional<history::LoadedCommit>
lookup_cached_commit(CommitCache& cache,
                     std::string_view commits_prefix,
                     const HeadReference& reference);

// Looks up any authenticated variant in memory matching commit_id within the
// keyed commits namespace, promoting it in LRU order and returning a copy.
std::optional<history::LoadedCommit>
lookup_cached_commit_by_id(CommitCache& cache,
                           std::string_view commits_prefix,
                           std::string_view commit_id);

// Returns true if the commit is cached in memory or exists as a bounded regular
// ciphertext file on disk, allowing prefetch_commit_batch to skip re-download.
bool has_cached_commit_or_ciphertext(CommitCache& cache,
                                     std::string_view commits_prefix,
                                     const HeadReference& reference);

// Returns the path to a cached encrypted ciphertext file if present and valid.
std::optional<std::filesystem::path>
lookup_cached_ciphertext_path(CommitCache& cache,
                              std::string_view commits_prefix,
                              const HeadReference& reference);

// Stores an authenticated LoadedCommit into the in-memory LRU and optionally
// copies its validated ciphertext into the disk cache (best-effort).
void store_cached_commit(
    CommitCache& cache,
    std::string_view commits_prefix,
    const HeadReference& reference,
    const history::LoadedCommit& commit,
    const std::filesystem::path* validated_ciphertext_path = nullptr);

// Evicts an entry from both memory and disk cache (used when cached ciphertext
// fails validation or self-heals from remote).
void evict_cached_ciphertext(CommitCache& cache,
                             std::string_view commits_prefix,
                             const HeadReference& reference) noexcept;

// Looks up an authenticated HEAD in memory, returning a copy.
std::optional<retention::VerifiedHead>
lookup_cached_head(CommitCache& cache,
                   std::string_view heads_prefix,
                   const retention::PhysicalHeadReference& reference);

// Reads sealed HEAD bytes from the disk cache if present and bounded;
// callers must still authenticate and open them via retention::open_head.
std::optional<std::vector<std::uint8_t>>
read_cached_sealed_head(CommitCache& cache,
                        std::string_view heads_prefix,
                        const retention::PhysicalHeadReference& reference);

// Returns true if the HEAD is cached in memory or as a sealed file on disk.
bool has_cached_head(CommitCache& cache,
                     std::string_view heads_prefix,
                     const retention::PhysicalHeadReference& reference);

// Stores an authenticated VerifiedHead in memory and optionally copies its
// sealed HEAD envelope into the disk cache (best-effort).
void store_cached_head(
    CommitCache& cache,
    std::string_view heads_prefix,
    const retention::VerifiedHead& verified,
    const std::filesystem::path* sealed_head_path = nullptr);

// Evicts a cached HEAD from both memory and disk cache.
void evict_cached_head(
    CommitCache& cache,
    std::string_view heads_prefix,
    const retention::PhysicalHeadReference& reference) noexcept;

// Removes cached commits for commits_prefix from memory when a complete
// commits/ listing shows they no longer exist on the remote.
void prune_unlisted_memory_commits(
    CommitCache& cache,
    std::string_view commits_prefix,
    const std::map<std::string, std::vector<HeadReference>>&
        live_commit_variants) noexcept;

// Clears all in-memory cached commits and HEADs (e.g. on profile lock or key
// change).
void clear_memory_cache(CommitCache& cache) noexcept;

// Clears in-memory cached commits and HEADs if untouched for idle_ttl, keeping
// the encrypted disk cache intact.
void evict_idle_memory_cache(CommitCache& cache,
                             std::chrono::steady_clock::time_point now,
                             std::chrono::milliseconds idle_ttl) noexcept;

} // namespace kasumi::application::history_storage

#endif
