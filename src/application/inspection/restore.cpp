#include "application/inspection/restore.hpp"

#include "application/concurrency.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/inspection/content.hpp"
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
#include "platform/metadata.hpp"
#include "platform/path.hpp"

#include <algorithm>
#include <atomic>
#include <format>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace kasumi::application {

std::expected<RemoteRestoreReport, InspectionError>
inspection::restore_remote_tree(
    const InspectionRequest& request,
    const observation::history::StorageView& observed,
    InspectionContext& context,
    InspectionOperation operation) {
    auto target = resolve_commit_target(request, observed, operation);
    if (!target) {
        return std::unexpected(target.error());
    }

    const auto requested = request.logical_path.value_or("");
    const std::string canonical_prefix =
        (requested.empty() || requested == "/") ? std::string{} : requested;
    const bool tree_available = observed.history_present &&
                                target->tree != nullptr &&
                                target->manifest != nullptr;
    const auto* root_row =
        tree_available ? find_row(*target->tree, canonical_prefix) : nullptr;
    if (root_row == nullptr) {
        return fail(operation,
                    InspectionErrorCode::RemotePathNotFound,
                    missing_export_path(target->commit_id.has_value()));
    }

    auto destination = inspection::resolve_restore_destination(
        request, context.runtime.local_dir, operation);
    if (!destination) {
        return std::unexpected(destination.error());
    }

    struct RestoreFileTarget {
        const NodeRow* row = nullptr;
        std::string rel_path;
    };
    std::vector<std::string> rel_dirs;
    std::vector<RestoreFileTarget> files;
    std::uint64_t total_bytes = 0;

    if (canonical_prefix.empty()) {
        for (std::size_t i = 1; i < target->tree->rows.size(); ++i) {
            const auto& row = target->tree->rows[i];
            if (row.is_directory) {
                rel_dirs.push_back(row.path);
            } else {
                total_bytes += row.size;
                files.push_back(
                    RestoreFileTarget{.row = &row, .rel_path = row.path});
            }
        }
    } else if (!root_row->is_directory) {
        const auto slash = root_row->path.rfind('/');
        const auto base_name = slash == std::string::npos
                                   ? root_row->path
                                   : root_row->path.substr(slash + 1U);
        total_bytes = root_row->size;
        files.push_back(
            RestoreFileTarget{.row = root_row, .rel_path = base_name});
    } else {
        const std::string prefix_slash = canonical_prefix + "/";
        for (std::size_t i = 1; i < target->tree->rows.size(); ++i) {
            const auto& row = target->tree->rows[i];
            if (!row.path.starts_with(prefix_slash)) {
                continue;
            }
            const auto rel = row.path.substr(prefix_slash.size());
            if (row.is_directory) {
                rel_dirs.push_back(rel);
            } else {
                total_bytes += row.size;
                files.push_back(
                    RestoreFileTarget{.row = &row, .rel_path = rel});
            }
        }
    }

    RemoteRestoreReport report{
        .dry_run = request.dry_run,
        .commit_id = target->commit_id,
        .observed_height = target->observed_height,
        .source_prefix = canonical_prefix.empty() ? "/" : canonical_prefix,
        .destination_path = platform::path::to_utf8(*destination),
        .file_count = static_cast<std::uint64_t>(files.size()),
        .directory_count = static_cast<std::uint64_t>(rel_dirs.size()),
        .total_bytes = total_bytes,
    };
    if (request.dry_run) {
        return report;
    }

    {
        std::error_code dir_ec;
        if (!std::filesystem::exists(*destination, dir_ec) &&
            !std::filesystem::create_directory(*destination, dir_ec)) {
            return dest_fail(operation,
                             "failed to create restore destination directory");
        }
        const auto st = std::filesystem::symlink_status(*destination, dir_ec);
        if (dir_ec || std::filesystem::is_symlink(st) ||
            platform::private_storage::is_reparse_or_symlink(*destination) ||
            !std::filesystem::is_directory(st)) {
            return dest_fail(operation,
                             "restore destination is not a safe directory");
        }
    }

    for (const auto& rel_dir : rel_dirs) {
        const auto target_dir =
            *destination / platform::path::from_utf8(rel_dir);
        std::error_code dir_ec;
        std::filesystem::create_directories(target_dir, dir_ec);
        const auto st = std::filesystem::symlink_status(target_dir, dir_ec);
        if (dir_ec || std::filesystem::is_symlink(st) ||
            platform::private_storage::is_reparse_or_symlink(target_dir) ||
            !std::filesystem::is_directory(st)) {
            return dest_fail(operation, "failed to prepare restored directory");
        }
    }

    const auto& manifest = *target->manifest;
    struct RestoreObject {
        Hash hash;
        std::uint64_t size;
        enum class Kind {
            Loose,
            Chunk,
            Anchor,
            Pack
        } kind;
        std::uint32_t anchor_chunk_size = 0;
    };
    using Kind = RestoreObject::Kind;
    std::vector<RestoreObject> objects;
    std::unordered_map<Hash, std::vector<const NodeRow*>, decltype(&hash_key)>
        requested_pack_members{0, hash_key};
    {
        HashSet file_hashes{0, hash_key};
        HashSet chunk_hashes{0, hash_key};
        for (const auto& item : files) {
            if (!file_hashes.insert(item.row->hash).second) {
                continue;
            }
            if (const auto* packed =
                    history::find_packed_blob(manifest, item.row->hash)) {
                auto [entry, inserted] =
                    requested_pack_members.try_emplace(packed->pack_hash);
                if (inserted) {
                    objects.push_back({packed->pack_hash, 0, Kind::Pack});
                }
                entry->second.push_back(item.row);
            } else if (const auto* chunked = history::find_chunked_file(
                           manifest, item.row->hash)) {
                std::vector<crypto::pack::AnchorChunkDescriptor> descriptors;
                descriptors.reserve(chunked->chunks.size());
                for (const auto& chunk : chunked->chunks) {
                    descriptors.push_back(
                        {.hash = chunk.hash, .size = chunk.size});
                }
                const auto anchor_idx =
                    crypto::pack::select_anchor_chunk_index(descriptors);
                if (!anchor_idx || *anchor_idx >= chunked->chunks.size()) {
                    return fail(operation,
                                InspectionErrorCode::RemoteContentInvalid,
                                "cannot select K2 anchor chunk for restore");
                }
                objects.push_back(RestoreObject{
                    .hash = item.row->hash,
                    .size = item.row->size,
                    .kind = Kind::Anchor,
                    .anchor_chunk_size = chunked->chunks[*anchor_idx].size,
                });
                for (std::size_t ci = 0; ci < chunked->chunks.size(); ++ci) {
                    if (ci == *anchor_idx) {
                        continue;
                    }
                    const auto& chunk = chunked->chunks[ci];
                    if (chunk_hashes.insert(chunk.hash).second) {
                        objects.push_back(
                            {chunk.hash, chunk.size, Kind::Chunk});
                    }
                }
            } else {
                objects.push_back(
                    {item.row->hash, item.row->size, Kind::Loose});
            }
        }
    }

    const auto& workspace = context.workspace->root;
    for (auto& [hash, members] : requested_pack_members) {
        std::ranges::sort(members, {}, &NodeRow::hash);
    }
    const auto& pack_members = requested_pack_members;
    begin_progress_phase(
        *context.progress, Activity::Downloading, objects.size());
    context.progress->restore_files_done.store(0, std::memory_order_relaxed);
    context.progress->restore_files_total.store(files.size(),
                                                std::memory_order_relaxed);
    context.progress->restore_bytes_done.store(0, std::memory_order_relaxed);
    context.progress->restore_bytes_total.store(report.total_bytes,
                                                std::memory_order_relaxed);

    const auto download_object =
        [&](std::size_t index) -> std::expected<void, InspectionError> {
        if (platform::cancellation::requested()) {
            return obs_fail(operation, "restore cancelled by user");
        }

        const auto& object = objects[index];
        const auto hex = hash_hex(object.hash);
        const bool is_pack = object.kind == Kind::Pack;
        const bool is_chunk = object.kind == Kind::Chunk;
        const bool is_anchor = object.kind == Kind::Anchor;
        const auto content_id = history_storage::content_object(
            context.layout,
            is_pack     ? crypto::pack_identifier(context.key, object.hash)
            : is_anchor ? crypto::anchor_identifier(context.key, object.hash)
                        : crypto::content_identifier(context.key, object.hash));
        const auto encrypted =
            workspace / ("restore-" + std::to_string(index) + ".enc");
        if (auto downloaded =
                transport::get(context.storage, content_id, encrypted);
            !downloaded) {
            const bool not_found =
                downloaded.error().code == transport::ErrorCode::ObjectNotFound;
            return fail(
                operation,
                not_found ? InspectionErrorCode::RemoteContentNotFound
                          : InspectionErrorCode::RemoteObservationFailure,
                not_found
                    ? (is_anchor ? "remote file anchor not found"
                       : is_chunk ? "remote file chunk not found"
                                  : "remote file content not found")
                    : (is_anchor ? "failed to download remote anchor"
                       : is_chunk ? "failed to download remote chunk"
                                  : "failed to download remote content"));
        }
        if (is_pack) {
            const auto extract_dir = workspace / ("pack-" + hex);
            auto verified = crypto::pack::load_verified_pack(
                encrypted, context.key, object.hash);
            if (!verified) {
                return fail(operation,
                            InspectionErrorCode::RemoteContentInvalid,
                            "remote pack failed cryptographic authentication");
            }

            if (auto ready =
                    platform::private_storage::ensure_directory(extract_dir);
                !ready) {
                return dest_fail(operation,
                                 "failed to prepare pack directory: " +
                                     ready.error());
            }
            for (const auto* selected : pack_members.at(object.hash)) {
                if (platform::cancellation::requested()) {
                    return obs_fail(operation, "restore cancelled by user");
                }
                const auto bytes = crypto::pack::find_verified_pack_member(
                    *verified, selected->hash);
                if (!bytes || bytes->size() != selected->size) {
                    return fail(operation,
                                InspectionErrorCode::RemoteContentInvalid,
                                "extracted member failed cryptographic "
                                "authentication");
                }
                const auto member_hex = hash_hex(selected->hash);
                const auto staged = extract_dir / (member_hex + ".plain");
                const std::string_view plaintext{
                    reinterpret_cast<const char*>(bytes->data()),
                    bytes->size()};
                if (auto written = platform::private_storage::write_atomically(
                        staged, plaintext);
                    !written) {
                    return dest_fail(operation,
                                     "failed to stage pack member: " +
                                         written.error());
                }
                if (!crypto::content::verify_file(
                        staged, member_hex, selected->size)) {
                    return fail(
                        operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "extracted member failed cryptographic authentication");
                }
            }
        } else if (is_anchor) {
            auto verified = crypto::pack::load_verified_anchor(
                encrypted, context.key, object.hash);
            if (!verified || verified->metadata.file_size != object.size) {
                return fail(operation,
                            InspectionErrorCode::RemoteContentInvalid,
                            "remote anchor failed cryptographic authentication");
            }
            struct AnchorWipeGuard {
                crypto::pack::VerifiedAnchor& value;
                ~AnchorWipeGuard() noexcept {
                    crypto::pack::wipe_verified_anchor(value);
                }
            } wipe_anchor{*verified};
            const auto payload = crypto::pack::anchor_payload(*verified);
            if (!payload || payload->size() != object.anchor_chunk_size) {
                return fail(operation,
                            InspectionErrorCode::RemoteContentInvalid,
                            "remote anchor payload size mismatch");
            }
            const auto anchor_plain =
                workspace / ("anchor-" + hex + ".plain");
            const std::string_view bytes{
                reinterpret_cast<const char*>(payload->data()),
                payload->size()};
            if (auto written = platform::private_storage::write_atomically(
                    anchor_plain, bytes);
                !written) {
                return dest_fail(operation,
                                 "failed to stage anchor payload: " +
                                     written.error());
            }
        } else {
            const auto plaintext = is_chunk
                                       ? workspace / ("chunk-" + hex + ".plain")
                                       : workspace / ("plain-" + hex);
            const auto purpose = is_chunk ? crypto::FilePurpose::Chunk
                                          : crypto::FilePurpose::LooseFile;
            if (!crypto::decrypt_file(
                    encrypted, plaintext, context.key, purpose) ||
                !crypto::content::verify_file(plaintext, hex, object.size)) {
                return fail(
                    operation,
                    InspectionErrorCode::RemoteContentInvalid,
                    is_chunk
                        ? "remote chunk failed cryptographic authentication"
                        : "remote content failed cryptographic authentication");
            }
        }
        std::error_code ignored;
        std::filesystem::remove(encrypted, ignored);
        progress_add(context.progress->work);
        return {};
    };

    std::atomic<bool> download_failed{false};
    std::vector<std::optional<InspectionError>> errors(objects.size());
    try {
        parallel_for_indexed(
            objects.size(), content_concurrency(), [&](std::size_t index) {
                if (download_failed.load(std::memory_order_relaxed)) {
                    return;
                }
                try {
                    if (auto downloaded = download_object(index); !downloaded) {
                        errors[index] = std::move(downloaded.error());
                    }
                } catch (...) {
                    errors[index] = InspectionError{
                        .operation = operation,
                        .code = InspectionErrorCode::RemoteObservationFailure,
                        .detail = "exception while staging restore content"};
                }
                if (errors[index]) {
                    download_failed.store(true, std::memory_order_relaxed);
                }
            });
    } catch (...) {
        return obs_fail(operation, "failed to start restore download workers");
    }
    for (auto& error : errors) {
        if (error) {
            return std::unexpected(std::move(*error));
        }
    }

    std::vector<std::uint8_t> copy_buf(256U * 1024U);
    crypto::secure_memory::WipeGuard copy_buf_guard{copy_buf};
    HashSet assembled_files{0, hash_key};
    const auto materialize_plain = [&](const NodeRow& row)
        -> std::expected<std::filesystem::path, InspectionError> {
        if (platform::cancellation::requested()) {
            return obs_fail(operation, "restore cancelled by user");
        }

        const auto lhex = hash_hex(row.hash);
        if (const auto* packed =
                history::find_packed_blob(manifest, row.hash)) {
            return workspace / ("pack-" + hash_hex(packed->pack_hash)) /
                   (lhex + ".plain");
        }

        const auto plaintext = workspace / ("plain-" + lhex);
        if (const auto* chunked =
                history::find_chunked_file(manifest, row.hash)) {
            if (assembled_files.contains(row.hash)) {
                return plaintext;
            }
            auto private_out =
                platform::private_storage::create_private_file(plaintext);
            if (!private_out) {
                return dest_fail(operation,
                                 "failed to open temporary download file");
            }
            std::vector<crypto::pack::AnchorChunkDescriptor> descriptors;
            descriptors.reserve(chunked->chunks.size());
            for (const auto& chunk : chunked->chunks) {
                descriptors.push_back({.hash = chunk.hash, .size = chunk.size});
            }
            const auto anchor_idx =
                crypto::pack::select_anchor_chunk_index(descriptors);
            if (!anchor_idx || *anchor_idx >= chunked->chunks.size()) {
                return fail(operation,
                            InspectionErrorCode::RemoteContentInvalid,
                            "cannot select K2 anchor chunk during restore");
            }
            for (std::size_t ci = 0; ci < chunked->chunks.size(); ++ci) {
                const auto& chunk = chunked->chunks[ci];
                if (platform::cancellation::requested()) {
                    static_cast<void>(
                        platform::private_storage::remove_private_file_if_owned(
                            *private_out));
                    return obs_fail(operation, "restore cancelled by user");
                }
                const auto chunk_plain =
                    (ci == *anchor_idx)
                        ? (workspace / ("anchor-" + lhex + ".plain"))
                        : (workspace /
                           ("chunk-" + hash_hex(chunk.hash) + ".plain"));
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
                    chunk.size);
                if (!streamed || write_failed) {
                    static_cast<void>(
                        platform::private_storage::remove_private_file_if_owned(
                            *private_out));
                    return dest_fail(operation,
                                     "failed to assemble remote chunks");
                }
            }
            platform::private_storage::close_private_file(*private_out);
            if (!crypto::content::verify_file(plaintext, lhex, row.size)) {
                return fail(operation,
                            InspectionErrorCode::RemoteContentInvalid,
                            "assembled remote content failed verification");
            }
            assembled_files.insert(row.hash);
        }
        return plaintext;
    };

    std::vector<std::pair<const RestoreFileTarget*, std::filesystem::path>>
        materialized;
    materialized.reserve(files.size());
    for (const auto& item : files) {
        auto plain = materialize_plain(*item.row);
        if (!plain) {
            return std::unexpected(plain.error());
        }
        materialized.emplace_back(&item, std::move(*plain));
        progress_add(context.progress->restore_files_done);
        progress_add(context.progress->restore_bytes_done, item.row->size);
    }

    context.progress->restore_files_done.store(0, std::memory_order_relaxed);
    context.progress->restore_bytes_done.store(0, std::memory_order_relaxed);
    begin_progress_phase(*context.progress, Activity::Installing, files.size());
    std::size_t installed_count = 0;
    for (const auto& [item_ptr, src_plain] : materialized) {
        if (platform::cancellation::requested()) {
            return obs_fail(operation, "restore cancelled by user");
        }
        const auto dst_file =
            *destination / platform::path::from_utf8(item_ptr->rel_path);
        std::error_code parent_ec;
        const auto parent_dir = dst_file.parent_path();
        const auto parent_st =
            std::filesystem::symlink_status(parent_dir, parent_ec);
        if (parent_ec || std::filesystem::is_symlink(parent_st) ||
            platform::private_storage::is_reparse_or_symlink(parent_dir) ||
            !std::filesystem::is_directory(parent_st)) {
            return dest_fail(
                operation, "restore destination parent directory is not safe");
        }
        if (auto installed =
                install_remote_file(src_plain, dst_file, operation);
            !installed) {
            return dest_fail(
                operation,
                std::format(
                    "restore stopped at '{}'; {} prior files installed: {}",
                    item_ptr->rel_path,
                    installed_count,
                    installed.error().detail));
        }
        ++installed_count;
        if (item_ptr->row->mtime != 0) {
            if (const auto ft =
                    platform::metadata::file_time_from_unix_nanoseconds(
                        item_ptr->row->mtime)) {
                static_cast<void>(
                    platform::metadata::set_last_write_time(dst_file, *ft));
            }
        }
        progress_add(context.progress->restore_files_done);
        progress_add(context.progress->restore_bytes_done, item_ptr->row->size);
        progress_add(context.progress->raw_bytes, item_ptr->row->size);
        progress_add(context.progress->work);
    }

    return report;
}

std::expected<void, InspectionError>
validate_restore_destination(const ExecutionEnvironment& environment,
                             std::string_view profile_name,
                             std::string_view destination_path) {
    if (!runtime::is_valid_profile_name(profile_name)) {
        return inspection::fail(InspectionOperation::RemoteRestore,
                                InspectionErrorCode::InvalidProfile,
                                "invalid profile name");
    }
    const auto operation = InspectionOperation::RemoteRestore;
    auto runtime_data =
        remote_access::resolve_runtime(environment, profile_name);
    if (!runtime_data) {
        return std::unexpected(inspection::inspection_access_error(
            operation, std::move(runtime_data.error())));
    }
    InspectionRequest req{.operation = InspectionOperation::RemoteRestore,
                          .profile_name = std::string(profile_name),
                          .destination_path = std::string(destination_path)};
    auto resolved = inspection::resolve_restore_destination(
        req, runtime_data->local_dir, InspectionOperation::RemoteRestore);
    if (!resolved) {
        return std::unexpected(resolved.error());
    }
    return {};
}

} // namespace kasumi::application
