#include "history_storage/commit_cache.hpp"

#include "history_storage/detail.hpp"
#include "platform/private_storage.hpp"
#include "platform/random.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <fstream>
#include <system_error>
#include <utility>
#include <vector>

namespace kasumi::application::history_storage {
namespace {

std::size_t combine_hash(std::size_t seed, std::size_t value) noexcept {
    return seed ^ (value + 0x9e3779b97f4a7c15ULL + (seed << 6U) + (seed >> 2U));
}

bool valid_cache_segment(std::string_view segment) noexcept {
    if (segment.empty() || segment == "." || segment == "..") {
        return false;
    }
    return std::ranges::all_of(segment, [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') ||
               ch == '-' || ch == '_';
    });
}

std::optional<std::vector<std::string>>
split_namespace_segments(std::string_view prefix) {
    auto trimmed = detail::trim_trailing_slash(prefix);
    if (trimmed.empty() || trimmed.front() == '/') {
        return std::nullopt;
    }
    std::vector<std::string> segments;
    std::size_t pos = 0;
    while (pos <= trimmed.size()) {
        const auto slash = trimmed.find('/', pos);
        const auto part = slash == std::string_view::npos
                              ? trimmed.substr(pos)
                              : trimmed.substr(pos, slash - pos);
        if (!valid_cache_segment(part)) {
            return std::nullopt;
        }
        segments.emplace_back(part);
        if (slash == std::string_view::npos) {
            break;
        }
        pos = slash + 1U;
    }
    return segments;
}

std::optional<std::filesystem::path>
derive_namespace_root(const CommitCache& cache, std::string_view prefix) {
    if (cache.disk_cache_root.empty()) {
        return std::nullopt;
    }
    const auto segments = split_namespace_segments(prefix);
    if (!segments) {
        return std::nullopt;
    }
    auto path = cache.disk_cache_root;
    for (const auto& segment : *segments) {
        path /= segment;
    }
    return path;
}

std::optional<std::filesystem::path>
derive_disk_cache_path(const CommitCache& cache,
                       std::string_view commits_prefix,
                       const HeadReference& reference) {
    if (!valid(reference)) {
        return std::nullopt;
    }
    auto ns_root = derive_namespace_root(cache, commits_prefix);
    if (!ns_root) {
        return std::nullopt;
    }
    return *ns_root / (reference.commit_id + "_" + reference.ciphertext_id);
}

std::string format_head_filename(const retention::PhysicalHeadReference& ref) {
    return ref.head_id + "-" + ref.ciphertext_tag;
}

std::optional<std::filesystem::path>
derive_head_disk_cache_path(const CommitCache& cache,
                            std::string_view heads_prefix,
                            const retention::PhysicalHeadReference& reference) {
    if (!retention::valid_physical_head_reference(reference)) {
        return std::nullopt;
    }
    auto ns_root = derive_namespace_root(cache, heads_prefix);
    if (!ns_root) {
        return std::nullopt;
    }
    return *ns_root / format_head_filename(reference);
}

bool is_cached_ciphertext_filename(std::string_view name) noexcept {
    if (name.size() != 129U || name[64] != '_') {
        return false;
    }
    return detail::valid_hex_id(name.substr(0, 64)) &&
           detail::valid_hex_id(name.substr(65));
}

bool is_cached_head_filename(std::string_view name) noexcept {
    constexpr std::size_t expected =
        64U + 1U + retention::ciphertext_tag_hex_size;
    if (name.size() != expected || name[64] != '-') {
        return false;
    }
    return detail::valid_hex_id(name.substr(0, 64)) &&
           detail::valid_hex_tag(name.substr(65));
}

bool is_valid_existing_directory(const std::filesystem::path& path) noexcept {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec || status.type() == std::filesystem::file_type::not_found) {
        return false;
    }
    return !platform::private_storage::is_reparse_or_symlink(path) &&
           std::filesystem::is_directory(status);
}

bool is_valid_cached_file(const std::filesystem::path& path,
                          std::size_t max_bytes) noexcept {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec || status.type() == std::filesystem::file_type::not_found ||
        platform::private_storage::is_reparse_or_symlink(path) ||
        !std::filesystem::is_regular_file(status)) {
        return false;
    }
    const auto size = std::filesystem::file_size(path, ec);
    return !ec && size > 0 && size <= max_bytes;
}

std::size_t
estimate_commit_bytes(const history::LoadedCommit& loaded) noexcept {
    constexpr std::size_t kHeapStringOverhead = 24U;
    constexpr std::size_t kSsoThreshold = 15U;
    const auto str_bytes = [](const std::string& s) noexcept {
        return s.capacity() > kSsoThreshold
                   ? (s.capacity() + 1U + kHeapStringOverhead)
                   : 0U;
    };
    std::size_t total =
        sizeof(history::LoadedCommit) + sizeof(CommitCacheEntry) + 128U +
        str_bytes(loaded.id);
    total += loaded.commit.parents.capacity() * sizeof(std::string);
    for (const auto& parent : loaded.commit.parents) {
        total += str_bytes(parent);
    }
    total += loaded.commit.tree.rows.capacity() * sizeof(NodeRow);
    for (const auto& row : loaded.commit.tree.rows) {
        total += str_bytes(row.path);
    }
    total += loaded.commit.storage.packed_blobs.capacity() *
             sizeof(history::PackedBlobEntry);
    total += loaded.commit.storage.chunked_files.capacity() *
             sizeof(history::ChunkedFileEntry);
    for (const auto& chunked : loaded.commit.storage.chunked_files) {
        total += chunked.chunks.capacity() * sizeof(history::ChunkSlice);
    }
    total += str_bytes(loaded.commit.authorship.machine_name);
    return total;
}

bool ensure_private_cache_directory(
    const std::filesystem::path& path) noexcept {
    try {
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(path, ec);
        if (!ec && status.type() != std::filesystem::file_type::not_found) {
            if (platform::private_storage::is_reparse_or_symlink(path) ||
                !std::filesystem::is_directory(status)) {
                return false;
            }
            return true;
        }
        if (ec && ec != std::errc::no_such_file_or_directory) {
            return false;
        }
        std::filesystem::create_directories(path, ec);
        if (ec || platform::private_storage::is_reparse_or_symlink(path)) {
            return false;
        }
        return static_cast<bool>(
            platform::private_storage::protect_directory(path));
    } catch (...) {
        return false;
    }
}

bool is_valid_namespace_chain(const std::filesystem::path& root,
                              std::string_view prefix) noexcept {
    const auto segments = split_namespace_segments(prefix);
    if (root.empty() || !segments || !is_valid_existing_directory(root)) {
        return false;
    }
    auto current = root;
    for (const auto& segment : *segments) {
        current /= segment;
        if (!is_valid_existing_directory(current)) {
            return false;
        }
    }
    return true;
}

bool ensure_private_namespace_chain(const std::filesystem::path& root,
                                    std::string_view prefix) noexcept {
    const auto segments = split_namespace_segments(prefix);
    if (root.empty() || !segments || !ensure_private_cache_directory(root)) {
        return false;
    }
    auto current = root;
    for (const auto& segment : *segments) {
        current /= segment;
        if (!ensure_private_cache_directory(current)) {
            return false;
        }
    }
    return true;
}

void prune_disk_cache_locked(const std::filesystem::path& ns_root,
                             bool (*is_cache_file)(std::string_view),
                             std::size_t max_files,
                             std::size_t max_bytes) noexcept {
    try {
        struct CachedFileMeta {
            std::filesystem::path path;
            std::uintmax_t size = 0;
            std::filesystem::file_time_type mtime{};
        };
        std::vector<CachedFileMeta> files;
        std::uintmax_t total_bytes = 0;
        std::error_code ec;
        for (std::filesystem::directory_iterator it(ns_root, ec), end;
             !ec && it != end;
             it.increment(ec)) {
            const auto& entry = *it;
            const auto filename = entry.path().filename().string();
            if (!is_cache_file(filename)) {
                continue;
            }
            if (platform::private_storage::is_reparse_or_symlink(
                    entry.path())) {
                continue;
            }
            std::error_code file_ec;
            const auto status = entry.symlink_status(file_ec);
            if (file_ec || !std::filesystem::is_regular_file(status)) {
                continue;
            }
            const auto size = entry.file_size(file_ec);
            if (file_ec) {
                continue;
            }
            const auto mtime = entry.last_write_time(file_ec);
            files.push_back(CachedFileMeta{
                .path = entry.path(),
                .size = size,
                .mtime =
                    file_ec ? std::filesystem::file_time_type::min() : mtime,
            });
            total_bytes += size;
        }
        if (files.size() <= max_files && total_bytes <= max_bytes) {
            return;
        }
        std::ranges::sort(files, [](const auto& left, const auto& right) {
            return left.mtime < right.mtime;
        });
        std::size_t remaining_files = files.size();
        for (const auto& file : files) {
            if (remaining_files <= max_files && total_bytes <= max_bytes) {
                break;
            }
            std::error_code rm_ec;
            if (std::filesystem::remove(file.path, rm_ec) && !rm_ec) {
                --remaining_files;
                total_bytes =
                    total_bytes >= file.size ? (total_bytes - file.size) : 0;
            }
        }
    } catch (...) {
    }
}

void write_protected_file_to_disk(const CommitCache& cache,
                                  std::string_view prefix,
                                  const std::filesystem::path& ns_root,
                                  const std::filesystem::path& target,
                                  const std::filesystem::path& source,
                                  bool (*is_cache_file)(std::string_view),
                                  std::size_t max_file_bytes,
                                  std::size_t max_files,
                                  std::size_t max_bytes) noexcept {
    try {
        if (is_valid_cached_file(target, max_file_bytes)) {
            return;
        }
        if (!ensure_private_namespace_chain(cache.disk_cache_root, prefix)) {
            return;
        }
        auto random_id = platform::random::hex_id();
        if (!random_id) {
            return;
        }
        const auto tmp = ns_root / (".tmp-" + *random_id);
        {
            auto created = platform::private_storage::create_file(tmp);
            if (!created) {
                return;
            }
            std::ifstream src(source, std::ios::binary);
            std::ofstream dst(tmp, std::ios::binary | std::ios::trunc);
            if (!src || !dst) {
                detail::remove_file(tmp);
                return;
            }
            dst << src.rdbuf();
            dst.flush();
            if (!dst) {
                dst.close();
                detail::remove_file(tmp);
                return;
            }
        }
        if (!platform::private_storage::protect_file(tmp)) {
            detail::remove_file(tmp);
            return;
        }
        std::error_code rename_ec;
        std::filesystem::rename(tmp, target, rename_ec);
        if (rename_ec) {
            detail::remove_file(tmp);
            return;
        }
        prune_disk_cache_locked(ns_root, is_cache_file, max_files, max_bytes);
    } catch (...) {
    }
}

} // namespace

std::size_t
CommitCacheKeyHash::operator()(const CommitCacheKey& key) const noexcept {
    std::size_t seed = std::hash<std::string>{}(key.commits_prefix);
    seed =
        combine_hash(seed, std::hash<std::string>{}(key.reference.commit_id));
    seed = combine_hash(seed,
                        std::hash<std::string>{}(key.reference.ciphertext_id));
    return seed;
}

std::size_t
HeadCacheKeyHash::operator()(const HeadCacheKey& key) const noexcept {
    std::size_t seed = std::hash<std::string>{}(key.heads_prefix);
    seed = combine_hash(seed, std::hash<std::string>{}(key.reference.head_id));
    seed = combine_hash(
        seed, std::hash<std::string>{}(key.reference.ciphertext_tag));
    return seed;
}

std::optional<history::LoadedCommit>
lookup_cached_commit(CommitCache& cache,
                     std::string_view commits_prefix,
                     const HeadReference& reference) {
    if (!valid(reference) || commits_prefix.empty()) {
        return std::nullopt;
    }
    std::lock_guard lock(cache.mutex);
    const CommitCacheKey key{
        .commits_prefix = std::string{commits_prefix},
        .reference = reference,
    };
    const auto it = cache.memory_entries.find(key);
    if (it == cache.memory_entries.end()) {
        return std::nullopt;
    }
    cache.last_accessed = std::chrono::steady_clock::now();
    cache.lru_order.splice(
        cache.lru_order.begin(), cache.lru_order, it->second.lru_it);
    return it->second.commit;
}

std::optional<history::LoadedCommit>
lookup_cached_commit_by_id(CommitCache& cache,
                           std::string_view commits_prefix,
                           std::string_view commit_id) {
    if (commits_prefix.empty() || !detail::valid_hex_id(commit_id)) {
        return std::nullopt;
    }
    std::lock_guard lock(cache.mutex);
    for (auto& [key, entry] : cache.memory_entries) {
        if (key.commits_prefix == commits_prefix &&
            key.reference.commit_id == commit_id) {
            cache.last_accessed = std::chrono::steady_clock::now();
            cache.lru_order.splice(
                cache.lru_order.begin(), cache.lru_order, entry.lru_it);
            return entry.commit;
        }
    }
    return std::nullopt;
}

bool has_cached_commit_or_ciphertext(CommitCache& cache,
                                     std::string_view commits_prefix,
                                     const HeadReference& reference) {
    if (!valid(reference) || commits_prefix.empty()) {
        return false;
    }
    {
        std::lock_guard lock(cache.mutex);
        const CommitCacheKey key{
            .commits_prefix = std::string{commits_prefix},
            .reference = reference,
        };
        if (cache.memory_entries.contains(key)) {
            return true;
        }
    }
    return lookup_cached_ciphertext_path(cache, commits_prefix, reference)
        .has_value();
}

std::optional<std::filesystem::path>
lookup_cached_ciphertext_path(CommitCache& cache,
                              std::string_view commits_prefix,
                              const HeadReference& reference) {
    const auto ns_root = derive_namespace_root(cache, commits_prefix);
    const auto target =
        derive_disk_cache_path(cache, commits_prefix, reference);
    if (!ns_root || !target) {
        return std::nullopt;
    }
    if (!is_valid_namespace_chain(cache.disk_cache_root, commits_prefix) ||
        !is_valid_cached_file(*target,
                              detail::maximum_commit_ciphertext_size)) {
        return std::nullopt;
    }
    return target;
}

void store_cached_commit(
    CommitCache& cache,
    std::string_view commits_prefix,
    const HeadReference& reference,
    const history::LoadedCommit& commit,
    const std::filesystem::path* validated_ciphertext_path) {
    if (!valid(reference) || commits_prefix.empty()) {
        return;
    }
    try {
        if (cache.max_memory_bytes > 0 && cache.max_memory_entries > 0) {
            const auto estimated = estimate_commit_bytes(commit);
            if (estimated <= cache.max_memory_bytes) {
                std::lock_guard lock(cache.mutex);
                const CommitCacheKey key{
                    .commits_prefix = std::string{commits_prefix},
                    .reference = reference,
                };
                if (const auto existing = cache.memory_entries.find(key);
                    existing != cache.memory_entries.end()) {
                    cache.current_memory_bytes -=
                        existing->second.estimated_bytes;
                    cache.lru_order.erase(existing->second.lru_it);
                    cache.memory_entries.erase(existing);
                }
                while (
                    !cache.lru_order.empty() &&
                    (cache.memory_entries.size() >= cache.max_memory_entries ||
                     cache.current_memory_bytes + estimated >
                         cache.max_memory_bytes)) {
                    const auto victim_key = cache.lru_order.back();
                    cache.lru_order.pop_back();
                    if (const auto victim =
                            cache.memory_entries.find(victim_key);
                        victim != cache.memory_entries.end()) {
                        cache.current_memory_bytes -=
                            victim->second.estimated_bytes;
                        cache.memory_entries.erase(victim);
                    }
                }
                cache.lru_order.push_front(key);
                CommitCacheEntry entry{
                    .commit = commit,
                    .estimated_bytes = estimated,
                    .lru_it = cache.lru_order.begin(),
                };
                cache.current_memory_bytes += estimated;
                cache.last_accessed = std::chrono::steady_clock::now();
                cache.memory_entries.emplace(key, std::move(entry));
            }
        }
    } catch (const std::exception&) {
    }

    if (validated_ciphertext_path != nullptr && cache.max_disk_files > 0 &&
        cache.max_disk_bytes > 0) {
        const auto ns_root = derive_namespace_root(cache, commits_prefix);
        const auto target =
            derive_disk_cache_path(cache, commits_prefix, reference);
        if (ns_root && target) {
            write_protected_file_to_disk(cache,
                                         commits_prefix,
                                         *ns_root,
                                         *target,
                                         *validated_ciphertext_path,
                                         is_cached_ciphertext_filename,
                                         detail::maximum_commit_ciphertext_size,
                                         cache.max_disk_files,
                                         cache.max_disk_bytes);
        }
    }
}

void evict_cached_ciphertext(CommitCache& cache,
                             std::string_view commits_prefix,
                             const HeadReference& reference) noexcept {
    try {
        {
            std::lock_guard lock(cache.mutex);
            const CommitCacheKey key{
                .commits_prefix = std::string{commits_prefix},
                .reference = reference,
            };
            if (const auto it = cache.memory_entries.find(key);
                it != cache.memory_entries.end()) {
                cache.current_memory_bytes -= it->second.estimated_bytes;
                cache.lru_order.erase(it->second.lru_it);
                cache.memory_entries.erase(it);
            }
        }
        if (const auto target =
                derive_disk_cache_path(cache, commits_prefix, reference)) {
            detail::remove_file(*target);
        }
    } catch (...) {
    }
}

std::optional<retention::VerifiedHead>
lookup_cached_head(CommitCache& cache,
                   std::string_view heads_prefix,
                   const retention::PhysicalHeadReference& reference) {
    if (heads_prefix.empty() ||
        !retention::valid_physical_head_reference(reference)) {
        return std::nullopt;
    }
    std::lock_guard lock(cache.mutex);
    const HeadCacheKey key{
        .heads_prefix = std::string{heads_prefix},
        .reference = reference,
    };
    const auto it = cache.head_entries.find(key);
    if (it == cache.head_entries.end()) {
        return std::nullopt;
    }
    cache.last_accessed = std::chrono::steady_clock::now();
    return it->second;
}

std::optional<std::vector<std::uint8_t>>
read_cached_sealed_head(CommitCache& cache,
                        std::string_view heads_prefix,
                        const retention::PhysicalHeadReference& reference) {
    if (heads_prefix.empty() ||
        !retention::valid_physical_head_reference(reference)) {
        return std::nullopt;
    }
    const auto ns_root = derive_namespace_root(cache, heads_prefix);
    const auto target =
        derive_head_disk_cache_path(cache, heads_prefix, reference);
    if (!ns_root || !target) {
        return std::nullopt;
    }
    if (!is_valid_namespace_chain(cache.disk_cache_root, heads_prefix) ||
        !is_valid_cached_file(*target, detail::maximum_head_envelope_bytes)) {
        return std::nullopt;
    }
    std::error_code ec;
    const auto size = std::filesystem::file_size(*target, ec);
    if (ec || size == 0 || size > detail::maximum_head_envelope_bytes) {
        return std::nullopt;
    }
    std::ifstream input(*target, std::ios::binary);
    if (!input) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    if (!input.read(reinterpret_cast<char*>(bytes.data()),
                    static_cast<std::streamsize>(bytes.size())) ||
        input.gcount() != static_cast<std::streamsize>(bytes.size())) {
        return std::nullopt;
    }
    return bytes;
}

bool has_cached_head(CommitCache& cache,
                     std::string_view heads_prefix,
                     const retention::PhysicalHeadReference& reference) {
    if (heads_prefix.empty() ||
        !retention::valid_physical_head_reference(reference)) {
        return false;
    }
    if (lookup_cached_head(cache, heads_prefix, reference).has_value()) {
        return true;
    }
    const auto ns_root = derive_namespace_root(cache, heads_prefix);
    const auto target =
        derive_head_disk_cache_path(cache, heads_prefix, reference);
    return ns_root && target &&
           is_valid_namespace_chain(cache.disk_cache_root, heads_prefix) &&
           is_valid_cached_file(*target, detail::maximum_head_envelope_bytes);
}

void store_cached_head(CommitCache& cache,
                       std::string_view heads_prefix,
                       const retention::VerifiedHead& verified,
                       const std::filesystem::path* sealed_head_path) {
    if (heads_prefix.empty() ||
        !retention::valid_physical_head_reference(verified.physical)) {
        return;
    }
    try {
        if (cache.max_head_entries > 0) {
            std::lock_guard lock(cache.mutex);
            const HeadCacheKey key{
                .heads_prefix = std::string{heads_prefix},
                .reference = verified.physical,
            };
            if (!cache.head_entries.contains(key)) {
                while (cache.head_entries.size() >= cache.max_head_entries &&
                       !cache.head_entries.empty()) {
                    cache.head_entries.erase(cache.head_entries.begin());
                }
            }
            cache.head_entries.insert_or_assign(key, verified);
            cache.last_accessed = std::chrono::steady_clock::now();
        }
    } catch (const std::exception&) {
    }

    if (sealed_head_path != nullptr && cache.max_disk_files > 0 &&
        cache.max_disk_bytes > 0 && cache.max_head_entries > 0) {
        const auto ns_root = derive_namespace_root(cache, heads_prefix);
        const auto target =
            derive_head_disk_cache_path(cache, heads_prefix, verified.physical);
        if (ns_root && target) {
            write_protected_file_to_disk(
                cache,
                heads_prefix,
                *ns_root,
                *target,
                *sealed_head_path,
                is_cached_head_filename,
                detail::maximum_head_envelope_bytes,
                std::min(cache.max_disk_files, cache.max_head_entries),
                cache.max_disk_bytes);
        }
    }
}

void evict_cached_head(
    CommitCache& cache,
    std::string_view heads_prefix,
    const retention::PhysicalHeadReference& reference) noexcept {
    try {
        {
            std::lock_guard lock(cache.mutex);
            const HeadCacheKey key{
                .heads_prefix = std::string{heads_prefix},
                .reference = reference,
            };
            cache.head_entries.erase(key);
        }
        if (const auto target =
                derive_head_disk_cache_path(cache, heads_prefix, reference)) {
            detail::remove_file(*target);
        }
    } catch (...) {
    }
}

void prune_unlisted_memory_commits(
    CommitCache& cache,
    std::string_view commits_prefix,
    const std::map<std::string, std::vector<HeadReference>>&
        live_commit_variants) noexcept {
    if (commits_prefix.empty()) {
        return;
    }
    try {
        std::lock_guard lock(cache.mutex);
        for (auto it = cache.memory_entries.begin();
             it != cache.memory_entries.end();) {
            if (it->first.commits_prefix != commits_prefix) {
                ++it;
                continue;
            }
            const auto found =
                live_commit_variants.find(it->first.reference.commit_id);
            const bool still_live =
                found != live_commit_variants.end() &&
                std::ranges::find(found->second, it->first.reference) !=
                    found->second.end();
            if (!still_live) {
                cache.current_memory_bytes -= it->second.estimated_bytes;
                cache.lru_order.erase(it->second.lru_it);
                it = cache.memory_entries.erase(it);
            } else {
                ++it;
            }
        }
    } catch (...) {
    }
}

void clear_memory_cache(CommitCache& cache) noexcept {
    std::lock_guard lock(cache.mutex);
    cache.memory_entries.clear();
    cache.lru_order.clear();
    cache.current_memory_bytes = 0;
    cache.head_entries.clear();
    cache.last_accessed = {};
}

void evict_idle_memory_cache(CommitCache& cache,
                             std::chrono::steady_clock::time_point now,
                             std::chrono::milliseconds idle_ttl) noexcept {
    std::lock_guard lock(cache.mutex);
    if (cache.memory_entries.empty() && cache.head_entries.empty()) {
        return;
    }
    if (cache.last_accessed != std::chrono::steady_clock::time_point{} &&
        now - cache.last_accessed < idle_ttl) {
        return;
    }
    cache.memory_entries.clear();
    cache.lru_order.clear();
    cache.current_memory_bytes = 0;
    cache.head_entries.clear();
    cache.memory_entries.rehash(0);
    cache.head_entries.rehash(0);
    cache.last_accessed = {};
}

} // namespace kasumi::application::history_storage
