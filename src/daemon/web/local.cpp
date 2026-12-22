#include "daemon/web/file.hpp"
#include "daemon/web/routes.hpp"
#include "daemon/web/thumbnails.hpp"
#include "application/local_roots.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/ignore.hpp"
#include "core/node.hpp"
#include "platform/folder_icon.hpp"
#include "platform/path.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <array>
#include <blake3.h>
#include <cctype>
#include <charconv>
#include <condition_variable>
#include <filesystem>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace kasumi::application::daemon_detail {
namespace {
using namespace platform::private_storage;

runtime::RuntimeData resolve_local_runtime(const WebContext& ctx,
                                           const httplib::Request& req) {
    const auto name = req.matches[1].str();
    if (!runtime::is_valid_profile_name(name))
        throw HttpError{400, "invalid profile name"};
    auto resolved = runtime::resolve(ctx.environment.app_data_dir,
                                     name,
                                     runtime::AccessMode::ReadOnly,
                                     false);
    if (!resolved) {
        using ErrorCode = runtime::ErrorCode;
        if (resolved.error().code == ErrorCode::ProfileNotFound ||
            resolved.error().code == ErrorCode::ConfigNotFound)
            throw HttpError{404, "profile unavailable"};
        throw HttpError{422, "cannot resolve local synchronization map"};
    }
    return std::move(*resolved);
}

Json local_tree(const WebContext& ctx, const httplib::Request& req) {
    const auto resolved = resolve_local_runtime(ctx, req);
    const auto snapshot =
        state_storage::load_local_tree_snapshot(resolved.database_path);
    if (!snapshot)
        throw HttpError{422,
                        "cannot read local synchronization map",
                        "local_map_unavailable"};
    Json rows = Json::array();
    if (!snapshot->has_state)
        return {{"entries", std::move(rows)}};

    for (const auto& row : snapshot->entries) {
        rows.push_back({{"path", row.path},
                        {"type", row.is_directory ? "directory" : "file"},
                        {"size", row.is_directory ? 0 : row.size}});
    }

    Json result{{"entries", std::move(rows)},
                {"commit_id", snapshot->commit_id},
                {"height", snapshot->height}};
    if (snapshot->activity && snapshot->activity->accepted_commit &&
        snapshot->activity->accepted_commit->commit_id == snapshot->commit_id)
        result["created_at"] = snapshot->activity->accepted_commit->created_at;
    return result;
}

void local_download(const WebContext& ctx,
                    const httplib::Request& req,
                    httplib::Response& res) {
    const auto path = req.get_param_value("path");
    if (!valid_logical_path(path))
        throw HttpError{400, "invalid local path", "invalid_path"};
    const auto resolved = resolve_local_runtime(ctx, req);
    const auto entry =
        state_storage::lookup_mapped_path(resolved.database_path, path);
    if (!entry)
        throw HttpError{422,
                        "cannot read local synchronization map",
                        "local_map_unavailable"};
    if (!*entry || (*entry)->is_directory)
        throw HttpError{404, "local file is not mapped", "file_not_found"};
    const auto relative = platform::path::from_utf8(path);
    auto file =
        open_browsed_file(resolved.local_dir.lexically_normal(), relative);
    if (!file)
        throw HttpError{404, "local file is unavailable", "file_not_found"};
    std::optional<FileSlice> slice;
    if (!prepare_file_range(req, res, file->size, slice))
        return;
    const auto size = file->size;
    const bool attachment =
        req.has_param("download") && req.get_param_value("download") != "0";
    set_file_stream(res,
                    path,
                    size,
                    std::make_shared<RegularFileInput>(std::move(*file)),
                    0,
                    attachment);
}

std::uint32_t parse_thumbnail_size(const httplib::Request& req) {
    if (!req.has_param("size"))
        return 160U;
    const auto raw = req.get_param_value("size");
    std::uint32_t parsed = 0;
    const auto [end, ec] =
        std::from_chars(raw.data(), raw.data() + raw.size(), parsed);
    if (ec != std::errc{} || end != raw.data() + raw.size())
        return 160U;
    return std::clamp<std::uint32_t>(parsed, 48U, 1400U);
}

struct CachedThumbEntry {
    std::int64_t mtime = 0;
    std::uint64_t file_size = 0;
    std::string mime;
    std::string bytes;
};

struct ThumbnailDecodeGate {
    std::mutex mutex;
    std::condition_variable cv;
    unsigned active = 0;
};

struct LocalThumbnailCacheState {
    std::mutex mutex;
    std::unordered_map<std::string, CachedThumbEntry> cache;
    std::list<std::string> cache_order;
    std::size_t cache_total_bytes = 0;
    std::chrono::steady_clock::time_point last_used{};
};

LocalThumbnailCacheState& local_thumbnail_cache_state() {
    static LocalThumbnailCacheState state;
    return state;
}

ThumbnailDecodeGate& thumbnail_decode_gate() {
    static ThumbnailDecodeGate gate;
    return gate;
}

struct ThumbnailDecodePermit {
    ThumbnailDecodeGate& gate;

    ThumbnailDecodePermit() : gate(thumbnail_decode_gate()) {
        std::unique_lock lock(gate.mutex);
        gate.cv.wait(lock, [&] {
            return gate.active < 4U;
        });
        ++gate.active;
    }

    ~ThumbnailDecodePermit() {
        {
            std::lock_guard lock(gate.mutex);
            if (gate.active > 0U)
                --gate.active;
        }
        gate.cv.notify_one();
    }

    ThumbnailDecodePermit(const ThumbnailDecodePermit&) = delete;
    ThumbnailDecodePermit& operator=(const ThumbnailDecodePermit&) = delete;
};

void write_thumbnail_response(httplib::Response& res,
                              std::string body,
                              std::string mime,
                              std::string_view cache_control) {
    res.headers.erase("Cache-Control");
    res.set_header("Cache-Control", std::string{cache_control});
    res.headers.erase("X-Content-Type-Options");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.headers.erase("Content-Security-Policy");
    res.set_header("Content-Security-Policy", "sandbox; default-src 'none'");
    res.set_content(std::move(body), std::move(mime));
}

bool local_thumbnail_matches(const RegularFileInput& file,
                             std::string_view expected_hash) {
    blake3_hasher digest;
    blake3_hasher_init(&digest);
    std::array<std::uint8_t, 64 * 1024> buffer{};
    std::uint64_t remaining = file.size;
    while (remaining != 0) {
        const auto length = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, buffer.size()));
        const auto read =
            read_regular_file(file, std::span(buffer).first(length));
        if (!read || *read == 0) {
            return false;
        }
        blake3_hasher_update(&digest, buffer.data(), *read);
        remaining -= *read;
    }
    Hash hash{};
    blake3_hasher_finalize(
        &digest, reinterpret_cast<std::uint8_t*>(hash.data()), hash.size());
    return hash_hex(hash) == expected_hash && seek_regular_file(file, 0);
}

bool serve_mapped_thumbnail(const WebContext& ctx,
                            const httplib::Request& req,
                            httplib::Response& res,
                            std::optional<std::string_view> expected_hash,
                            RemoteThumbnailCache* remote_cache) {
    const auto path = req.get_param_value("path");
    if (!valid_logical_path(path))
        throw HttpError{400, "invalid local path"};
    if (expected_hash && !is_lowercase_hex(*expected_hash)) {
        res.status = 204;
        return true;
    }
    const auto meta = classify_thumbnail_ext(path);
    if (!meta.supported) {
        res.status = 204;
        return true;
    }
    runtime::RuntimeData resolved;
    try {
        resolved = resolve_local_runtime(ctx, req);
    } catch (...) {
        if (expected_hash) {
            return false;
        }
        throw;
    }
    const auto entry =
        state_storage::lookup_mapped_path(resolved.database_path, path);
    if (!entry) {
        if (expected_hash) {
            return false;
        }
        throw HttpError{422, "cannot read local synchronization map"};
    }
    if (!*entry || (*entry)->is_directory) {
        if (expected_hash) {
            return false;
        }
        throw HttpError{404, "local file is not mapped"};
    }
    if (expected_hash && (*entry)->hash_hex != *expected_hash) {
        return false;
    }

    const auto relative = platform::path::from_utf8(path);
    const auto root = resolved.local_dir.lexically_normal();
    auto file = open_browsed_file(root, relative);
    if (!file) {
        if (expected_hash) {
            return false;
        }
        throw HttpError{404, "local file is unavailable"};
    }
    const auto full_path = root / relative;
    if (file->size == 0) {
        if (expected_hash) {
            return false;
        }
        res.status = 204;
        return true;
    }
    if (is_reparse_or_symlink(full_path)) {
        if (expected_hash) {
            return false;
        }
        throw HttpError{404, "local file is unavailable"};
    }
    const auto target_size = parse_thumbnail_size(req);
    std::error_code ec;
    const auto lwt = std::filesystem::last_write_time(full_path, ec);
    const auto observed_identity = query_file_identity(full_path);
    if (expected_hash && (ec || !observed_identity.valid ||
                          !local_thumbnail_matches(*file, *expected_hash))) {
        return false;
    }
    const std::int64_t mtime =
        ec ? 0 : static_cast<std::int64_t>(lwt.time_since_epoch().count());

    auto& tcache = local_thumbnail_cache_state();
    constexpr std::size_t kMaxCacheEntries = 128U;
    constexpr std::size_t kMaxCacheBytes = 12ULL * 1024ULL * 1024ULL;

    const std::string key = platform::path::to_utf8(full_path) + "|" +
                            std::to_string(target_size) + "|" +
                            std::string(expected_hash.value_or(""));
    {
        std::lock_guard lock(tcache.mutex);
        if (const auto it = tcache.cache.find(key);
            !ec && it != tcache.cache.end() && it->second.mtime == mtime &&
            it->second.file_size == file->size) {
            tcache.last_used = std::chrono::steady_clock::now();
            write_thumbnail_response(
                res, it->second.bytes, it->second.mime, "private, max-age=300");
            return true;
        }
    }

    std::optional<platform::ThumbnailResult> scaled;
    {
        ThumbnailDecodePermit permit;
#if defined(__linux__)
        scaled = platform::decode_media_thumbnail(*file, target_size);
#else
        constexpr std::uint64_t kMaxRasterSourceBytes =
            32ULL * 1024ULL * 1024ULL;
        const bool use_shell_directly =
            meta.is_video || file->size > kMaxRasterSourceBytes;
        if (use_shell_directly) {
            scaled = platform::extract_shell_thumbnail(full_path, target_size);
        } else {
            std::vector<std::uint8_t> raw(static_cast<std::size_t>(file->size));
            if (!read_regular_file_exact(*file, raw)) {
                res.status = 204;
                return true;
            }
            scaled = platform::scale_image_thumbnail(
                raw, target_size, meta.prefer_jpeg);
            if (!scaled) {
                scaled =
                    platform::extract_shell_thumbnail(full_path, target_size);
            }
        }
#endif
    }
    if (!scaled) {
        res.status = 204;
        return true;
    }
    if (expected_hash &&
        (std::filesystem::last_write_time(full_path, ec) != lwt || ec ||
         query_file_identity(full_path) != observed_identity)) {
        return false;
    }
    std::string body(reinterpret_cast<const char*>(scaled->bytes.data()),
                     scaled->bytes.size());
    std::string mime(scaled->mime);

    if (remote_cache && expected_hash) {
        store_remote_thumbnail(
            *remote_cache, *expected_hash, target_size, mime, body);
    }

    {
        std::lock_guard lock(tcache.mutex);
        if (const auto old = tcache.cache.find(key); old != tcache.cache.end()) {
            tcache.cache_total_bytes -= old->second.bytes.size();
            tcache.cache_order.remove(key);
            tcache.cache.erase(old);
        }
        tcache.cache_total_bytes += body.size();
        tcache.last_used = std::chrono::steady_clock::now();
        tcache.cache.insert_or_assign(key,
                                      CachedThumbEntry{
                                          .mtime = mtime,
                                          .file_size = file->size,
                                          .mime = mime,
                                          .bytes = body,
                                      });
        tcache.cache_order.push_back(key);
        while ((tcache.cache.size() > kMaxCacheEntries ||
                tcache.cache_total_bytes > kMaxCacheBytes) &&
               !tcache.cache_order.empty()) {
            const auto oldest_key = std::move(tcache.cache_order.front());
            tcache.cache_order.pop_front();
            if (const auto doomed = tcache.cache.find(oldest_key);
                doomed != tcache.cache.end()) {
                tcache.cache_total_bytes -= doomed->second.bytes.size();
                tcache.cache.erase(doomed);
            }
        }
    }

    write_thumbnail_response(
        res, std::move(body), std::move(mime), "private, max-age=300");
    return true;
}

void serve_remote_thumbnail(const WebContext& ctx,
                            const httplib::Request& req,
                            httplib::Response& res) {
    const auto profile = req.matches[1].str();
    if (!runtime::is_valid_profile_name(profile))
        throw HttpError{400, "invalid profile name"};
    const auto path = req.get_param_value("path");
    if (!valid_logical_path(path))
        throw HttpError{400, "invalid local path"};
    if (!req.has_param("hash")) {
        res.status = 204;
        return;
    }
    const auto hash = req.get_param_value("hash");
    if (!is_lowercase_hex(hash)) {
        res.status = 204;
        return;
    }
    const auto meta = classify_thumbnail_ext(path);
    if (!meta.supported) {
        res.status = 204;
        return;
    }

    const auto target_size = parse_thumbnail_size(req);
    auto remote_cache =
        ctx.thumbnail_cache ? ctx.thumbnail_cache(profile) : nullptr;
    if (remote_cache) {
        if (auto cached =
                lookup_remote_thumbnail(*remote_cache, hash, target_size)) {
            write_thumbnail_response(res,
                                     std::move(cached->bytes),
                                     std::move(cached->mime),
                                     "private, max-age=3600");
            return;
        }
    }

    if (serve_mapped_thumbnail(ctx, req, res, hash, remote_cache.get())) {
        return;
    }

    if (!req.has_param("commit") || !ctx.fetch_remote_thumbnail_source) {
        res.status = 204;
        return;
    }
#if defined(__linux__)
    if (!platform::media_thumbnail_decoder_available()) {
        res.status = 204;
        return;
    }
#endif

    const auto commit = req.get_param_value("commit");
    if (!history::valid_commit_id(commit)) {
        res.status = 204;
        return;
    }

    const std::uint64_t max_bytes = meta.is_video || target_size > 256U
                                        ? kMaxRemotePreviewThumbSourceBytes
                                        : kMaxRemoteGridThumbSourceBytes;
    auto fetched = ctx.fetch_remote_thumbnail_source({
        .profile_name = profile,
        .logical_path = path,
        .commit_id = commit,
        .expected_logical_hash = hash,
        .max_bytes = max_bytes,
    });
    if (!fetched || !fetched->has_value()) {
        res.status = 204;
        return;
    }

    std::optional<platform::ThumbnailResult> scaled;
    {
        ThumbnailDecodePermit permit;
        scaled =
            decode_thumbnail_bytes(path, meta, (*fetched)->bytes, target_size);
    }
    if (!scaled || scaled->bytes.empty()) {
        res.status = 204;
        return;
    }

    std::string body(reinterpret_cast<const char*>(scaled->bytes.data()),
                     scaled->bytes.size());
    std::string mime(scaled->mime);
    if (remote_cache) {
        store_remote_thumbnail(*remote_cache, hash, target_size, mime, body);
        if (target_size != kGridThumbnailSize) {
            try_cache_grid_thumbnail_from_bytes(
                *remote_cache, path, hash, (*fetched)->bytes);
        }
    }

    write_thumbnail_response(
        res, std::move(body), std::move(mime), "private, max-age=3600");
}
} // namespace

void evict_idle_local_thumbnail_cache(
    std::chrono::steady_clock::time_point now,
    std::chrono::milliseconds idle_ttl) noexcept {
    auto& tcache = local_thumbnail_cache_state();
    std::lock_guard lock(tcache.mutex);
    if (tcache.cache.empty()) {
        return;
    }
    if (tcache.last_used != std::chrono::steady_clock::time_point{} &&
        now - tcache.last_used < idle_ttl) {
        return;
    }
    tcache.cache.clear();
    tcache.cache_order.clear();
    tcache.cache_total_bytes = 0;
    tcache.cache.rehash(0);
    tcache.last_used = {};
}

void register_local_routes(httplib::Server& server, const WebContext& ctx) {
    server.Get("/v1/local/([^/]+)/tree", json_route([ctx](const auto& req) {
                   return local_tree(ctx, req);
               }));
    server.Get("/v1/local/([^/]+)/download", [ctx](const auto& req, auto& res) {
        local_download(ctx, req, res);
    });
    server.Get("/v1/local/([^/]+)/thumbnail",
               [ctx](const auto& req, auto& res) {
                   serve_mapped_thumbnail(ctx, req, res, std::nullopt, nullptr);
               });
    server.Get("/v1/remote/([^/]+)/thumbnail",
               [ctx](const auto& req, auto& res) {
                   serve_remote_thumbnail(ctx, req, res);
               });
}
} // namespace kasumi::application::daemon_detail
