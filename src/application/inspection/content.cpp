#include "application/inspection/content.hpp"

#include "history_storage/remote_layout.hpp"
#include "application/concurrency.hpp"
#include "application/inspection/destination.hpp"
#include "application/inspection/error.hpp"
#include "application/inspection/inspect.hpp"
#include "application/progress.hpp"
#include "core/hasher.hpp"
#include "core/node.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/pack.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "platform/random.hpp"

#include <algorithm>
#include <array>
#include <deque>
#include <mutex>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace kasumi::application {

using inspection::dest_fail;
using inspection::error;
using inspection::fail;
using inspection::finish_inspection;
using inspection::inspection_access_error;
using inspection::InspectionContext;
using inspection::install_remote_file;
using inspection::make_observation_hints;
using inspection::missing_export_path;
using inspection::obs_fail;
using inspection::prepare_inspection_storage;
using inspection::resolve_active_commit_cache;
using inspection::resolve_commit_target;
using inspection::valid_commit_snapshot;

namespace {

template <typename Writer>
std::expected<void, InspectionError>
write_and_publish_private_file(const std::filesystem::path& destination,
                               InspectionOperation operation,
                               Writer&& writer,
                               platform::private_storage::PublishMode mode) {
    auto token = platform::random::hex_id();
    if (!token) {
        return dest_fail(operation, "failed to prepare destination");
    }
    const auto temporary =
        destination.parent_path() / (".kasumi-download-" + *token + ".tmp");
    auto private_tmp =
        platform::private_storage::create_private_file(temporary);
    if (!private_tmp) {
        return dest_fail(operation, "failed to prepare destination file");
    }
    const auto cleanup = [&] {
        static_cast<void>(
            platform::private_storage::remove_private_file_if_owned(
                *private_tmp));
    };
    if (auto wrote = writer(*private_tmp); !wrote) {
        cleanup();
        return wrote;
    }
    if (auto installed = platform::private_storage::publish_private_file(
            *private_tmp, destination, mode);
        !installed) {
        cleanup();
        return dest_fail(operation,
                         "failed to install download: " + installed.error());
    }
    return {};
}

} // namespace

std::expected<void, InspectionError> inspection::install_remote_file(
    const std::filesystem::path& plaintext,
    const std::filesystem::path& destination,
    InspectionOperation operation,
    std::optional<platform::private_storage::FileSlice> slice) {
    return write_and_publish_private_file(
        destination,
        operation,
        [&](platform::private_storage::PrivateOutputFile& private_tmp)
            -> std::expected<void, InspectionError> {
            std::array<std::uint8_t, 65536> buffer{};
            std::expected<void, InspectionError> write_error;
            const auto streamed =
                platform::private_storage::stream_regular_file(
                    plaintext,
                    buffer,
                    [&](std::span<const std::uint8_t> chunk) {
                        if (!platform::private_storage::write_private_file(
                                private_tmp, chunk.data(), chunk.size())) {
                            write_error =
                                dest_fail(operation,
                                          "failed to prepare destination file");
                            return false;
                        }
                        return true;
                    },
                    std::nullopt,
                    slice);
            if (!write_error) {
                return write_error;
            }
            if (!streamed) {
                return dest_fail(operation, "failed to read downloaded file");
            }
            return {};
        },
        platform::private_storage::PublishMode::CreateOnly);
}

namespace {

using inspection::CommitInspectionTarget;

std::expected<void, InspectionError> install_remote_bytes(
    std::span<const std::uint8_t> bytes,
    const std::filesystem::path& destination,
    InspectionOperation operation,
    std::optional<platform::private_storage::FileSlice> slice = std::nullopt,
    platform::private_storage::PublishMode mode =
        platform::private_storage::PublishMode::CreateOnly) {
    if (slice) {
        if (slice->offset > bytes.size() ||
            slice->size > bytes.size() - slice->offset) {
            return fail(operation,
                        InspectionErrorCode::InvalidRequest,
                        "invalid byte range");
        }
        bytes = bytes.subspan(slice->offset, slice->size);
    }
    return write_and_publish_private_file(
        destination,
        operation,
        [&](platform::private_storage::PrivateOutputFile& private_tmp)
            -> std::expected<void, InspectionError> {
            if (!bytes.empty() &&
                !platform::private_storage::write_private_file(
                    private_tmp, bytes.data(), bytes.size())) {
                return dest_fail(operation,
                                 "failed to prepare destination file");
            }
            return {};
        },
        mode);
}

struct RemoteDownloadTarget {
    Hash file_hash{};
    std::uint64_t file_size = 0;
    std::string logical_hash;
    std::string content_id;
    std::string path;
    std::optional<std::string> commit_id;
    std::optional<Hash> pack_hash;
    std::vector<history::ChunkSlice> chunks;
    std::optional<std::filesystem::path> cached_plaintext;
};

RemoteDownloadTarget
make_download_target(const NodeRow& row,
                     const history::StorageManifest& manifest,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     std::optional<std::string> commit_id) {
    const auto layout = history_storage::derive_remote_layout(key);
    RemoteDownloadTarget target{
        .file_hash = row.hash,
        .file_size = row.size,
        .logical_hash = hash_hex(row.hash),
        .path = row.path,
        .commit_id = std::move(commit_id),
    };
    if (const auto* packed = history::find_packed_blob(manifest, row.hash)) {
        target.pack_hash = packed->pack_hash;
        target.content_id = history_storage::content_object(
            layout, crypto::pack_identifier(key, packed->pack_hash));
    } else if (const auto* chunked =
                   history::find_chunked_file(manifest, row.hash)) {
        target.content_id = history_storage::content_object(
            layout, crypto::anchor_identifier(key, row.hash));
        target.chunks = chunked->chunks;
    } else {
        target.content_id = history_storage::content_object(
            layout, crypto::content_identifier(key, row.hash));
    }
    return target;
}

std::expected<RemoteFileReport, InspectionError> download_target_to_destination(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    ProgressMeter* progress,
    InspectionOperation operation,
    RemoteDownloadTarget& target,
    const std::filesystem::path& destination,
    const std::optional<DownloadSlice>& requested_slice,
    std::unordered_map<std::string, std::filesystem::path>* verified_chunks =
        nullptr,
    std::deque<std::string>* verified_chunk_order = nullptr,
    bool allow_cache_plaintext = false) {
    using platform::private_storage::FileSlice;
    std::optional<FileSlice> slice;
    if (requested_slice) {
        const auto [offset, length] = *requested_slice;
        if (!length || offset >= target.file_size ||
            length > target.file_size - offset)
            return fail(operation,
                        InspectionErrorCode::InvalidRequest,
                        "invalid byte range");
        slice = FileSlice{offset, length};
    }

    if (target.cached_plaintext) {
        std::error_code ec;
        const auto st =
            std::filesystem::symlink_status(*target.cached_plaintext, ec);
        if (!ec && std::filesystem::is_regular_file(st) &&
            !std::filesystem::is_symlink(st) &&
            !platform::private_storage::is_reparse_or_symlink(
                *target.cached_plaintext)) {
            if (progress) {
                begin_progress_phase(*progress, Activity::Installing, 1);
            }
            if (auto installed = install_remote_file(
                    *target.cached_plaintext, destination, operation, slice);
                !installed) {
                return std::unexpected(installed.error());
            }
            if (progress) {
                progress_add(progress->work);
            }
            return RemoteFileReport{.commit_id = target.commit_id,
                                    .path = target.path,
                                    .destination_path =
                                        platform::path::to_utf8(destination),
                                    .logical_hash = target.logical_hash,
                                    .content_id = target.content_id,
                                    .size = target.file_size};
        }
        target.cached_plaintext.reset();
    }

    if (progress) {
        begin_progress_phase(*progress,
                             Activity::Downloading,
                             target.chunks.empty() ? 1 : target.chunks.size());
    }
    const auto plaintext = workspace_root / "remote-content.plain";

    if (target.pack_hash) {
        const auto encrypted = workspace_root / "remote-pack.enc";
        auto downloaded = transport::get(storage, target.content_id, encrypted);
        if (!downloaded) {
            const bool not_found =
                downloaded.error().code == transport::ErrorCode::ObjectNotFound;
            return fail(operation,
                        not_found
                            ? InspectionErrorCode::RemoteContentNotFound
                            : InspectionErrorCode::RemoteObservationFailure,
                        not_found ? "remote file content not found"
                                  : "failed to download remote content");
        }
        if (progress) {
            begin_progress_phase(*progress, Activity::Verifying, 1);
        }
        auto verified =
            crypto::pack::load_verified_pack(encrypted, key, *target.pack_hash);
        std::error_code rm_ec;
        std::filesystem::remove(encrypted, rm_ec);
        if (!verified) {
            return fail(operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "remote pack failed cryptographic authentication");
        }
        const auto member = crypto::pack::find_verified_pack_member(
            *verified, target.file_hash);
        if (!member || member->size() != target.file_size) {
            return fail(operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "extracted member failed cryptographic authentication");
        }
        if (progress) {
            progress_add(progress->work);
            begin_progress_phase(*progress, Activity::Installing, 1);
        }
        if (allow_cache_plaintext) {
            const auto cached = workspace_root / "remote-member.plain";
            if (auto cached_ok = install_remote_bytes(
                    *member,
                    cached,
                    operation,
                    std::nullopt,
                    platform::private_storage::PublishMode::Replace);
                !cached_ok) {
                return std::unexpected(cached_ok.error());
            }
            target.cached_plaintext = cached;
        }
        if (auto installed =
                install_remote_bytes(*member, destination, operation, slice);
            !installed) {
            return std::unexpected(installed.error());
        }
        if (progress) {
            progress_add(progress->work);
        }
        return RemoteFileReport{.commit_id = target.commit_id,
                                .path = target.path,
                                .destination_path =
                                    platform::path::to_utf8(destination),
                                .logical_hash = target.logical_hash,
                                .content_id = target.content_id,
                                .size = target.file_size};
    } else if (!target.chunks.empty()) {
        const auto layout = history_storage::derive_remote_layout(key);
        std::vector<crypto::pack::AnchorChunkDescriptor> descriptors;
        descriptors.reserve(target.chunks.size());
        for (const auto& c : target.chunks) {
            descriptors.push_back({.hash = c.hash, .size = c.size});
        }
        const auto anchor_idx =
            crypto::pack::select_anchor_chunk_index(descriptors);
        if (!anchor_idx || *anchor_idx >= target.chunks.size()) {
            return fail(operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "cannot select anchor chunk for remote download");
        }

        const auto enc = workspace_root / "remote-chunk.enc";
        std::error_code rm_ec;
        std::filesystem::remove(plaintext, rm_ec);
        auto private_out =
            platform::private_storage::create_private_file(plaintext);
        if (!private_out) {
            return dest_fail(operation,
                             "failed to open temporary download file");
        }
        std::vector<std::uint8_t> copy_buf(256U * 1024U);
        crypto::secure_memory::WipeGuard copy_buf_guard{copy_buf};
        std::uint64_t position = 0;
        for (std::size_t chunk_index = 0; chunk_index < target.chunks.size();
             ++chunk_index) {
            const auto& chunk = target.chunks[chunk_index];
            if (platform::cancellation::requested()) {
                static_cast<void>(
                    platform::private_storage::remove_private_file_if_owned(
                        *private_out));
                return obs_fail(operation, "download cancelled by user");
            }
            const auto begin = position;
            position += chunk.size;
            std::optional<FileSlice> part;
            if (slice) {
                const auto from = std::max(begin, slice->offset);
                const auto until =
                    std::min(position, slice->offset + slice->size);
                if (from >= until)
                    continue;
                part = FileSlice{from - begin, until - from};
            }
            const auto chex = hash_hex(chunk.hash);
            std::filesystem::path chunk_plain;
            bool cached_hit = false;
            if (verified_chunks != nullptr) {
                if (const auto it = verified_chunks->find(chex);
                    it != verified_chunks->end()) {
                    std::error_code st_ec;
                    const auto st =
                        std::filesystem::symlink_status(it->second, st_ec);
                    if (!st_ec && std::filesystem::is_regular_file(st) &&
                        !std::filesystem::is_symlink(st) &&
                        !platform::private_storage::is_reparse_or_symlink(
                            it->second)) {
                        chunk_plain = it->second;
                        cached_hit = true;
                    } else {
                        verified_chunks->erase(it);
                        if (verified_chunk_order != nullptr) {
                            std::erase(*verified_chunk_order, chex);
                        }
                    }
                }
            }
            if (!cached_hit) {
                const bool is_anchor = chunk_index == *anchor_idx;
                const auto cid = history_storage::content_object(
                    layout,
                    is_anchor ? crypto::anchor_identifier(key, target.file_hash)
                              : crypto::content_identifier(key, chunk.hash));
                chunk_plain =
                    verified_chunks != nullptr
                        ? (workspace_root / ("chunk-" + chex + ".plain"))
                        : (workspace_root / "remote-chunk.plain");
                auto downloaded = transport::get(storage, cid, enc);
                if (!downloaded) {
                    std::filesystem::remove(enc, rm_ec);
                    static_cast<void>(
                        platform::private_storage::remove_private_file_if_owned(
                            *private_out));
                    const bool not_found = downloaded.error().code ==
                                           transport::ErrorCode::ObjectNotFound;
                    return fail(
                        operation,
                        not_found
                            ? InspectionErrorCode::RemoteContentNotFound
                            : InspectionErrorCode::RemoteObservationFailure,
                        not_found ? (is_anchor ? "remote file anchor not found"
                                               : "remote file chunk not found")
                                  : (is_anchor ? "failed to download remote "
                                                 "anchor"
                                               : "failed to download remote "
                                                 "chunk"));
                }
                bool decrypted = false;
                if (is_anchor) {
                    auto anchor = crypto::pack::load_verified_anchor(
                        enc, key, target.file_hash);
                    std::filesystem::remove(enc, rm_ec);
                    if (anchor &&
                        anchor->metadata.anchor_index == *anchor_idx &&
                        anchor->metadata.file_size == target.file_size) {
                        const auto payload =
                            crypto::pack::anchor_payload(*anchor);
                        if (payload && payload->size() == chunk.size) {
                            const std::string_view bytes{
                                reinterpret_cast<const char*>(payload->data()),
                                payload->size()};
                            if (platform::private_storage::write_atomically(
                                    chunk_plain, bytes)) {
                                decrypted =
                                    crypto::content::verify_file(
                                        chunk_plain, chex, chunk.size)
                                        .has_value();
                            }
                        }
                        crypto::pack::wipe_verified_anchor(*anchor);
                    }
                } else {
                    decrypted =
                        crypto::decrypt_file(
                            enc, chunk_plain, key, crypto::FilePurpose::Chunk) &&
                        crypto::content::verify_file(
                            chunk_plain, chex, chunk.size)
                            .has_value();
                    std::filesystem::remove(enc, rm_ec);
                }
                if (!decrypted) {
                    std::filesystem::remove(chunk_plain, rm_ec);
                    static_cast<void>(
                        platform::private_storage::remove_private_file_if_owned(
                            *private_out));
                    return fail(
                        operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        is_anchor
                            ? "remote anchor failed cryptographic authentication"
                            : "remote chunk failed cryptographic authentication");
                }
                if (verified_chunks != nullptr) {
                    constexpr std::size_t kMaxCachedChunks = 2U;
                    if (verified_chunk_order != nullptr) {
                        while (verified_chunks->size() >= kMaxCachedChunks &&
                               !verified_chunk_order->empty()) {
                            const auto victim_hex =
                                std::move(verified_chunk_order->front());
                            verified_chunk_order->pop_front();
                            if (const auto vit =
                                    verified_chunks->find(victim_hex);
                                vit != verified_chunks->end()) {
                                std::filesystem::remove(vit->second, rm_ec);
                                verified_chunks->erase(vit);
                            }
                        }
                        verified_chunk_order->push_back(chex);
                    }
                    verified_chunks->insert_or_assign(chex, chunk_plain);
                }
            }
            bool write_failed = false;
            auto streamed = platform::private_storage::stream_regular_file(
                chunk_plain,
                copy_buf,
                [&](std::span<const std::uint8_t> slab) {
                    if (!slab.empty() &&
                        !platform::private_storage::write_private_file(
                            *private_out, slab.data(), slab.size())) {
                        write_failed = true;
                        return false;
                    }
                    return true;
                },
                chunk.size,
                part);
            if (!streamed || write_failed) {
                static_cast<void>(
                    platform::private_storage::remove_private_file_if_owned(
                        *private_out));
                return dest_fail(operation, "failed to assemble remote chunks");
            }
        }
        platform::private_storage::close_private_file(*private_out);
        if (progress) {
            begin_progress_phase(*progress, Activity::Verifying, 1);
        }
        if (!slice && !crypto::content::verify_file(
                          plaintext, target.logical_hash, target.file_size)) {
            return fail(operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "assembled remote content failed verification");
        }
        // The assembly already contains only the authenticated chunk slices.
        slice.reset();
    } else {
        const auto encrypted = workspace_root / "remote-content.enc";
        std::error_code rm_ec;
        auto downloaded = transport::get(storage, target.content_id, encrypted);
        if (!downloaded) {
            std::filesystem::remove(encrypted, rm_ec);
            const bool not_found =
                downloaded.error().code == transport::ErrorCode::ObjectNotFound;
            return fail(operation,
                        not_found
                            ? InspectionErrorCode::RemoteContentNotFound
                            : InspectionErrorCode::RemoteObservationFailure,
                        not_found ? "remote file content not found"
                                  : "failed to download remote content");
        }
        if (progress) {
            begin_progress_phase(*progress, Activity::Verifying, 1);
        }
        const bool verified =
            crypto::decrypt_file(
                encrypted, plaintext, key, crypto::FilePurpose::LooseFile) &&
            crypto::content::verify_file(
                plaintext, target.logical_hash, target.file_size);
        std::filesystem::remove(encrypted, rm_ec);
        if (!verified) {
            std::filesystem::remove(plaintext, rm_ec);
            return fail(operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "remote content failed cryptographic authentication");
        }
        if (allow_cache_plaintext) {
            target.cached_plaintext = plaintext;
        }
    }
    if (progress) {
        progress_add(progress->work);
        begin_progress_phase(*progress, Activity::Installing, 1);
    }
    if (auto installed =
            install_remote_file(plaintext, destination, operation, slice);
        !installed) {
        return std::unexpected(installed.error());
    }
    if (progress) {
        progress_add(progress->work);
    }
    return RemoteFileReport{.commit_id = target.commit_id,
                            .path = target.path,
                            .destination_path =
                                platform::path::to_utf8(destination),
                            .logical_hash = target.logical_hash,
                            .content_id = target.content_id,
                            .size = target.file_size};
}

struct ResolvedRemoteFile {
    CommitInspectionTarget commit;
    const NodeRow* row = nullptr;
};

std::expected<ResolvedRemoteFile, InspectionError>
resolve_remote_file_target(const InspectionRequest& request,
                           const observation::history::StorageView& observed,
                           InspectionOperation operation,
                           std::string_view logical_path) {
    auto target = resolve_commit_target(request, observed, operation);
    if (!target) {
        return std::unexpected(target.error());
    }
    const bool tree_available = observed.history_present &&
                                target->tree != nullptr &&
                                target->manifest != nullptr;
    const auto* row =
        tree_available ? find_row(*target->tree, logical_path) : nullptr;
    if (row == nullptr) {
        return fail(operation,
                    InspectionErrorCode::RemotePathNotFound,
                    missing_export_path(target->commit_id.has_value()));
    }
    if (row->is_directory) {
        return fail(operation,
                    InspectionErrorCode::RemotePathIsDirectory,
                    "remote path is a directory");
    }
    return ResolvedRemoteFile{std::move(*target), row};
}

} // namespace

std::expected<RemoteFileReport, InspectionError>
inspection::download_remote_file(
    const InspectionRequest& request,
    const observation::history::StorageView& observed,
    InspectionContext& context,
    InspectionOperation operation) {
    auto resolved = resolve_remote_file_target(
        request, observed, operation, request.logical_path.value_or(""));
    if (!resolved) {
        return std::unexpected(resolved.error());
    }
    auto destination = inspection::resolve_download_destination(
        request, context.runtime.local_dir, operation);
    if (!destination) {
        return std::unexpected(destination.error());
    }
    auto dl_target = make_download_target(*resolved->row,
                                          *resolved->commit.manifest,
                                          context.key,
                                          resolved->commit.commit_id);
    auto downloaded = download_target_to_destination(context.storage,
                                                     context.key,
                                                     context.workspace->root,
                                                     context.progress,
                                                     operation,
                                                     dl_target,
                                                     *destination,
                                                     request.download_slice);
    return downloaded;
}

struct RemoteDownloadSessionState {
    std::mutex mutex;
    std::array<std::uint8_t, crypto::KEY_SIZE> key{};
    transport::Transport storage{};
    std::optional<platform::Workspace> workspace;
    RemoteStatReport stat;
    RemoteDownloadTarget target;
    std::size_t content_concurrency = 1;
    std::unordered_map<std::string, std::filesystem::path> verified_chunks;
    std::deque<std::string> verified_chunk_order;
};

void destroy_remote_download_session(
    RemoteDownloadSessionState* state) noexcept {
    if (!state) {
        return;
    }
    if (state->workspace) {
        platform::cleanup_workspace(*state->workspace);
        state->workspace.reset();
    }
    state->storage = {};
    crypto::secure_memory::wipe(state->key.data(), state->key.size());
    delete state;
}

std::expected<RemoteDownloadSession, InspectionError>
open_remote_download(InspectionInput input) {
    const auto operation = InspectionOperation::RemoteGet;
    try {
        struct CredentialWiper {
            Credentials& creds;
            ~CredentialWiper() {
                wipe_credentials(creds);
            }
        } wiper{input.credentials};

        const platform::cancellation::ScopedStopToken stop_scope{
            input.stop_token};
        const auto& req = input.request;
        const auto invalid = [&](std::string msg) {
            return fail(
                operation, InspectionErrorCode::InvalidRequest, std::move(msg));
        };
        if (!req.logical_path ||
            !kasumi::valid_logical_path(*req.logical_path)) {
            return invalid("remote path is invalid");
        }
        if (req.head_commit_id || req.content_id || req.dry_run) {
            return invalid(
                "selector does not belong to requested download session");
        }
        if (req.commit_id && !history::valid_commit_id(*req.commit_id)) {
            return invalid("requested commit ID is invalid");
        }
        if (req.transfer_concurrency &&
            (*req.transfer_concurrency < 1U ||
             *req.transfer_concurrency >
                 maximum_experimental_content_concurrency)) {
            return invalid("--concurrency must be between 1 and 16");
        }
        if (req.bandwidth_limit) {
            if (const auto valid_bw =
                    transport::validate_bandwidth_limit(*req.bandwidth_limit);
                !valid_bw) {
                return invalid(valid_bw.error().message);
            }
        }

        auto runtime_data =
            remote_access::resolve_runtime(input.environment, req.profile_name);
        if (!runtime_data) {
            return std::unexpected(inspection_access_error(
                operation, std::move(runtime_data.error())));
        }

        RemoteDownloadSession session{
            .state = {new RemoteDownloadSessionState(),
                      &destroy_remote_download_session}};
        session.state->content_concurrency = resolve_content_concurrency(
            req.transfer_concurrency, runtime_data->transfer_concurrency);
        const ScopedContentConcurrency concurrency_scope{
            session.state->content_concurrency};

        auto layout = remote_access::resolve_layout(
            input.credentials, *runtime_data, session.state->key);
        if (!layout) {
            return std::unexpected(
                inspection_access_error(operation, std::move(layout.error())));
        }
        const auto hints =
            make_observation_hints(*runtime_data, operation, *layout);

        const bool borrowed_transport =
            input.transport_cache && transport::valid(*input.transport_cache);
        if (borrowed_transport) {
            session.state->storage = std::move(*input.transport_cache);
        } else {
            auto opened = remote_access::open_transport(*runtime_data,
                                                        req.bandwidth_limit);
            if (!opened) {
                return std::unexpected(inspection_access_error(
                    operation, std::move(opened.error())));
            }
            session.state->storage = std::move(*opened);
        }

        auto workspace = platform::create_workspace("remote-download");
        if (!workspace) {
            if (borrowed_transport &&
                transport::valid(session.state->storage)) {
                *input.transport_cache = std::move(session.state->storage);
                session.state->storage = {};
            }
            return obs_fail(operation, "failed to prepare remote observation");
        }
        session.state->workspace = std::move(*workspace);

        const bool need_complete_history = req.commit_id.has_value();
        const auto active_commit_cache = resolve_active_commit_cache(
            input.commit_cache, input.environment.app_data_dir);
        auto observed = observation::history::observe(
            session.state->storage,
            session.state->key,
            session.state->workspace->root,
            false,
            need_complete_history
                ? nullptr
                : (hints.frontier ? &*hints.frontier : nullptr),
            hints.trusted_head_identifiers,
            need_complete_history,
            false,
            active_commit_cache.ptr);
        if (!observed) {
            return obs_fail(operation, "failed to observe remote history");
        }

        auto resolved = resolve_remote_file_target(
            req, *observed, operation, *req.logical_path);
        if (!resolved) {
            if (borrowed_transport &&
                transport::valid(session.state->storage)) {
                *input.transport_cache = std::move(session.state->storage);
                session.state->storage = {};
            }
            return std::unexpected(resolved.error());
        }

        const auto* row = resolved->row;
        RemoteStatReport stat{
            .observed_height = resolved->commit.observed_height,
            .has_conflicts = resolved->commit.has_conflicts,
            .commit_id = resolved->commit.commit_id,
            .path = row->path.empty() ? "/" : row->path,
            .type = RemoteTreeEntryType::File,
            .logical_hash = hash_hex(row->hash),
            .size = row->size,
            .modified_at_unix_nanoseconds = row->mtime,
        };
        if (resolved->commit.manifest) {
            if (const auto* packed = history::find_packed_blob(
                    *resolved->commit.manifest, row->hash))
                stat.pack_hash = hash_hex(packed->pack_hash);
            if (const auto* chunk_layout = history::find_chunked_file(
                    *resolved->commit.manifest, row->hash)) {
                for (const auto& chunk : chunk_layout->chunks)
                    stat.chunks.push_back({hash_hex(chunk.hash), chunk.size});
            }
        }
        session.state->stat = std::move(stat);
        session.state->target =
            make_download_target(*row,
                                 *resolved->commit.manifest,
                                 session.state->key,
                                 resolved->commit.commit_id);
        return session;
    } catch (...) {
        return fail(operation,
                    InspectionErrorCode::RuntimeFailure,
                    "exception while opening remote download");
    }
}

const RemoteStatReport&
remote_download_stat(const RemoteDownloadSession& session) noexcept {
    static const RemoteStatReport kEmpty{};
    return session.state ? session.state->stat : kEmpty;
}

std::expected<RemoteFileReport, InspectionError>
read_remote_download_slice(RemoteDownloadSession& session,
                           const std::filesystem::path& destination_path,
                           std::optional<DownloadSlice> slice,
                           std::stop_token stop) {
    const auto operation = InspectionOperation::RemoteGet;
    try {
        if (!session.state) {
            return fail(operation,
                        InspectionErrorCode::RuntimeFailure,
                        "remote download session is closed");
        }
        std::lock_guard lock(session.state->mutex);
        if (!session.state->workspace ||
            !transport::valid(session.state->storage)) {
            return fail(operation,
                        InspectionErrorCode::RuntimeFailure,
                        "remote download session is closed");
        }
        const platform::cancellation::ScopedStopToken stop_scope{stop};
        const ScopedContentConcurrency concurrency_scope{
            session.state->content_concurrency};

        auto destination =
            inspection::resolve_destination_path(destination_path, operation);
        if (!destination) {
            return std::unexpected(destination.error());
        }
        return download_target_to_destination(
            session.state->storage,
            session.state->key,
            session.state->workspace->root,
            nullptr,
            operation,
            session.state->target,
            *destination,
            slice,
            &session.state->verified_chunks,
            &session.state->verified_chunk_order,
            /*allow_cache_plaintext=*/true);
    } catch (...) {
        return fail(operation,
                    InspectionErrorCode::RuntimeFailure,
                    "exception during remote download");
    }
}

std::optional<transport::Transport>
take_remote_download_transport(RemoteDownloadSession& session) noexcept {
    if (!session.state) {
        return std::nullopt;
    }
    std::lock_guard lock(session.state->mutex);
    if (!transport::valid(session.state->storage)) {
        return std::nullopt;
    }
    transport::Transport taken = std::move(session.state->storage);
    session.state->storage = {};
    return taken;
}

std::expected<std::optional<RemoteThumbnailSource>, InspectionError>
fetch_remote_thumbnail_source(InspectionInput input,
                              const RemoteThumbnailSourceRequest& req) {
    const auto operation = InspectionOperation::RemoteGet;
    const platform::cancellation::ScopedStopToken stop_scope{input.stop_token};
    InspectionContext context;
    std::expected<std::optional<RemoteThumbnailSource>, InspectionError>
        result = std::optional<RemoteThumbnailSource>{std::nullopt};

    try {
        if (!kasumi::valid_logical_path(req.logical_path) ||
            !history::valid_commit_id(req.commit_id) ||
            !is_lowercase_hex(req.expected_logical_hash) ||
            req.max_bytes == 0) {
            finish_inspection(input, context);
            return result;
        }

        auto runtime_data =
            remote_access::resolve_runtime(input.environment, req.profile_name);
        if (!runtime_data) {
            finish_inspection(input, context);
            return std::unexpected(inspection_access_error(
                operation, std::move(runtime_data.error())));
        }
        context.runtime = *runtime_data;

        const ScopedContentConcurrency concurrency_scope{
            resolve_content_concurrency(input.request.transfer_concurrency,
                                        context.runtime.transfer_concurrency)};

        auto layout = remote_access::resolve_layout(
            input.credentials, context.runtime, context.key);
        if (!layout) {
            finish_inspection(input, context);
            return std::unexpected(
                inspection_access_error(operation, std::move(layout.error())));
        }
        context.layout = std::move(*layout);
        if (auto prepared =
                prepare_inspection_storage(context,
                                           input.transport_cache,
                                           input.request.bandwidth_limit,
                                           operation,
                                           input.shared_rclone_pool);
            !prepared) {
            finish_inspection(input, context);
            return std::unexpected(std::move(prepared.error()));
        }

        auto workspace = platform::create_workspace("remote-thumb");
        if (!workspace) {
            finish_inspection(input, context);
            return obs_fail(operation, "failed to prepare remote thumbnail");
        }
        context.workspace = std::move(*workspace);

        const auto active_commit_cache = resolve_active_commit_cache(
            input.commit_cache, input.environment.app_data_dir);
        std::optional<history::LoadedCommit> target_commit;
        if (active_commit_cache.ptr != nullptr) {
            target_commit = history_storage::lookup_cached_commit_by_id(
                *active_commit_cache.ptr,
                context.layout.commit_cache_prefix,
                req.commit_id);
        }
        if (!target_commit) {
            auto observed = observation::history::observe(
                context.storage,
                context.key,
                context.workspace->root,
                false,
                nullptr,
                context.hints.trusted_head_identifiers,
                true,
                false,
                active_commit_cache.ptr);
            if (!observed) {
                finish_inspection(input, context);
                return obs_fail(operation, "failed to observe remote history");
            }
            const auto found = std::ranges::find(observed->reachable_commits,
                                                 req.commit_id,
                                                 &history::LoadedCommit::id);
            if (found != observed->reachable_commits.end()) {
                target_commit = *found;
            }
        }

        if (!target_commit || !valid_commit_snapshot(*target_commit)) {
            finish_inspection(input, context);
            return std::optional<RemoteThumbnailSource>{std::nullopt};
        }

        const auto* row =
            find_row(target_commit->commit.tree, req.logical_path);
        if (row == nullptr || row->is_directory || row->size == 0 ||
            row->size > req.max_bytes ||
            hash_hex(row->hash) != req.expected_logical_hash) {
            finish_inspection(input, context);
            return std::optional<RemoteThumbnailSource>{std::nullopt};
        }

        auto dl_target = make_download_target(
            *row, target_commit->commit.storage, context.key, req.commit_id);
        const auto dest = context.workspace->root / "thumb-source";
        auto fetched = download_target_to_destination(context.storage,
                                                      context.key,
                                                      context.workspace->root,
                                                      nullptr,
                                                      operation,
                                                      dl_target,
                                                      dest,
                                                      std::nullopt);
        if (!fetched) {
            finish_inspection(input, context);
            return std::unexpected(fetched.error());
        }

        auto file = platform::private_storage::open_regular_file(dest);
        if (!file || file->size != row->size) {
            finish_inspection(input, context);
            return fail(operation,
                        InspectionErrorCode::RuntimeFailure,
                        "downloaded thumbnail source size mismatch");
        }
        RemoteThumbnailSource source{
            .bytes =
                std::vector<std::uint8_t>(static_cast<std::size_t>(file->size)),
            .logical_hash = hash_hex(row->hash),
            .size = file->size,
        };
        if (!platform::private_storage::read_regular_file_exact(*file,
                                                                source.bytes)) {
            finish_inspection(input, context);
            return fail(operation,
                        InspectionErrorCode::RuntimeFailure,
                        "failed to read downloaded thumbnail source");
        }
        result = std::move(source);
    } catch (...) {
        result = fail(operation,
                      InspectionErrorCode::RuntimeFailure,
                      "exception while fetching remote thumbnail");
    }

    finish_inspection(input, context);
    return result;
}

} // namespace kasumi::application
