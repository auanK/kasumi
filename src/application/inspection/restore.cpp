#include "application/inspection/restore.hpp"

#include "application/inspection/content.hpp"
#include "application/inspection/destination.hpp"
#include "application/inspection/error.hpp"
#include "application/inspection/inspect.hpp"
#include "application/progress.hpp"
#include "core/node.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/pack.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/cancellation.hpp"
#include "platform/metadata.hpp"
#include "platform/path.hpp"

#include <algorithm>
#include <format>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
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
    std::unordered_map<std::string, std::filesystem::path> extracted_packs;
    std::unordered_map<std::string, std::filesystem::path> verified_chunks;
    std::unordered_map<std::string, std::filesystem::path> verified_files;

    std::size_t download_units = 0;
    {
        std::unordered_set<std::string> counted_hashes;
        for (const auto& item : files) {
            const auto lhex = hash_hex(item.row->hash);
            if (!counted_hashes.insert(lhex).second) {
                continue;
            }
            if (const auto* chunked =
                    history::find_chunked_file(manifest, item.row->hash)) {
                download_units += chunked->chunks.size();
            } else {
                ++download_units;
            }
        }
    }
    begin_progress_phase(
        *context.progress, Activity::Downloading, download_units);
    context.progress->restore_files_done.store(0, std::memory_order_relaxed);
    context.progress->restore_files_total.store(files.size(),
                                                std::memory_order_relaxed);
    context.progress->restore_bytes_done.store(0, std::memory_order_relaxed);
    context.progress->restore_bytes_total.store(report.total_bytes,
                                                std::memory_order_relaxed);

    std::vector<std::uint8_t> copy_buf(256U * 1024U);
    crypto::secure_memory::WipeGuard copy_buf_guard{copy_buf};

    const auto materialize_plain = [&](const NodeRow& row)
        -> std::expected<std::filesystem::path, InspectionError> {
        const auto lhex = hash_hex(row.hash);
        if (const auto cached = verified_files.find(lhex);
            cached != verified_files.end()) {
            return cached->second;
        }
        if (platform::cancellation::requested()) {
            return obs_fail(operation, "restore cancelled by user");
        }

        if (const auto* packed =
                history::find_packed_blob(manifest, row.hash)) {
            const auto pack_hex = hash_hex(packed->pack_hash);
            std::filesystem::path extract_dir;
            if (const auto pack_it = extracted_packs.find(pack_hex);
                pack_it != extracted_packs.end()) {
                extract_dir = pack_it->second;
            } else {
                const auto content_id =
                    crypto::pack_identifier(context.key, packed->pack_hash);
                const auto encrypted =
                    context.workspace->root / "restore-pack.enc";
                extract_dir = context.workspace->root / ("pack-" + pack_hex);
                auto downloaded =
                    transport::get(context.storage, content_id, encrypted);
                if (!downloaded) {
                    const bool not_found = downloaded.error().code ==
                                           transport::ErrorCode::ObjectNotFound;
                    return fail(
                        operation,
                        not_found
                            ? InspectionErrorCode::RemoteContentNotFound
                            : InspectionErrorCode::RemoteObservationFailure,
                        not_found ? "remote file content not found"
                                  : "failed to download remote content");
                }
                auto verified = crypto::pack::decrypt_and_verify_pack(
                    encrypted, context.key, packed->pack_hash, &extract_dir);
                if (!verified) {
                    return fail(
                        operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "remote pack failed cryptographic authentication");
                }
                extracted_packs.emplace(pack_hex, extract_dir);
            }
            const auto extracted = extract_dir / (lhex + ".plain");
            if (!crypto::content::verify_file(extracted, lhex, row.size)) {
                return fail(
                    operation,
                    InspectionErrorCode::RemoteContentInvalid,
                    "extracted member failed cryptographic authentication");
            }
            progress_add(context.progress->work);
            verified_files.emplace(lhex, extracted);
            return extracted;
        }

        const auto plaintext = context.workspace->root / ("plain-" + lhex);
        if (const auto* chunked =
                history::find_chunked_file(manifest, row.hash)) {
            const auto enc = context.workspace->root / "restore-chunk.enc";
            std::error_code rm_ec;
            std::filesystem::remove(plaintext, rm_ec);
            auto private_out =
                platform::private_storage::create_private_file(plaintext);
            if (!private_out) {
                return dest_fail(operation,
                                 "failed to open temporary download file");
            }
            for (const auto& chunk : chunked->chunks) {
                if (platform::cancellation::requested()) {
                    static_cast<void>(
                        platform::private_storage::remove_private_file_if_owned(
                            *private_out));
                    return obs_fail(operation, "restore cancelled by user");
                }
                const auto chex = hash_hex(chunk.hash);
                std::filesystem::path chunk_plain;
                if (const auto chunk_it = verified_chunks.find(chex);
                    chunk_it != verified_chunks.end()) {
                    chunk_plain = chunk_it->second;
                } else {
                    const auto cid =
                        crypto::content_identifier(context.key, chunk.hash);
                    chunk_plain =
                        context.workspace->root / ("chunk-" + chex + ".plain");
                    auto downloaded = transport::get(context.storage, cid, enc);
                    if (!downloaded) {
                        static_cast<void>(
                            platform::private_storage::
                                remove_private_file_if_owned(*private_out));
                        const bool not_found =
                            downloaded.error().code ==
                            transport::ErrorCode::ObjectNotFound;
                        return fail(
                            operation,
                            not_found
                                ? InspectionErrorCode::RemoteContentNotFound
                                : InspectionErrorCode::RemoteObservationFailure,
                            not_found ? "remote file chunk not found"
                                      : "failed to download remote chunk");
                    }
                    if (!crypto::decrypt_file(enc, chunk_plain, context.key) ||
                        !crypto::content::verify_file(
                            chunk_plain, chex, chunk.size)) {
                        static_cast<void>(
                            platform::private_storage::
                                remove_private_file_if_owned(*private_out));
                        return fail(
                            operation,
                            InspectionErrorCode::RemoteContentInvalid,
                            "remote chunk failed cryptographic authentication");
                    }
                    verified_chunks.emplace(chex, chunk_plain);
                }
                progress_add(context.progress->work);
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
            verified_files.emplace(lhex, plaintext);
            return plaintext;
        }

        const auto content_id =
            crypto::content_identifier(context.key, row.hash);
        const auto encrypted = context.workspace->root / "restore-content.enc";
        auto downloaded =
            transport::get(context.storage, content_id, encrypted);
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
        if (!crypto::decrypt_file(encrypted, plaintext, context.key) ||
            !crypto::content::verify_file(plaintext, lhex, row.size)) {
            return fail(operation,
                        InspectionErrorCode::RemoteContentInvalid,
                        "remote content failed cryptographic authentication");
        }
        progress_add(context.progress->work);
        verified_files.emplace(lhex, plaintext);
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
