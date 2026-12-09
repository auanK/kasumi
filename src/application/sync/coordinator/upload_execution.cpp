#include "upload_execution.hpp"

#include "application/sync/mutation/batch.hpp"
#include "core/hasher.hpp"

#include <algorithm>
#include <string_view>
#include <unordered_set>

namespace kasumi::application::sync::coordinator::detail {

std::expected<void, Error>
apply_upload_run(std::span<const std::size_t> indices,
                 const UploadRunInputs& inputs,
                 const journal::Paths& paths,
                 transaction::Record& record,
                 journal::Session& journal_session,
                 const LocalRoots& local_roots,
                 transport::Transport& storage,
                 std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                 const platform::Workspace& workspace,
                 std::size_t parallelism,
                 const UploadFailureCallback& fail_operation,
                 const AppliedOpsCallback& report_applied,
                 ProgressMeter* meter) {
    std::vector<const PlannedPack*> planned_packs_pending;
    std::unordered_set<std::size_t> pack_seen;
    std::vector<const PlannedChunkUpload*> planned_chunks_pending;
    std::unordered_set<std::size_t> chunk_seen;
    std::vector<std::size_t> loose_pending_uploads;
    loose_pending_uploads.reserve(indices.size());

    for (const auto op_index : indices) {
        if (record.progress[op_index].state ==
                transaction::OperationState::Applied &&
            !inputs.replay_uploads[op_index]) {
            continue;
        }
        const auto h = hash_from_hex(record.plan.operations[op_index].hash);
        if (h) {
            if (const auto it = inputs.layout.pack_by_hash.find(*h);
                it != inputs.layout.pack_by_hash.end()) {
                if (pack_seen.insert(it->second).second) {
                    planned_packs_pending.push_back(
                        &inputs.layout.packs[it->second]);
                }
                continue;
            }
            if (const auto it = inputs.layout.chunked_by_hash.find(*h);
                it != inputs.layout.chunked_by_hash.end()) {
                if (chunk_seen.insert(it->second).second) {
                    planned_chunks_pending.push_back(
                        &inputs.layout.chunked_uploads[it->second]);
                }
                continue;
            }
        }
        loose_pending_uploads.push_back(op_index);
    }

    for (std::span<const PlannedPack* const> remaining{planned_packs_pending};
         !remaining.empty();) {
        const auto window = remaining.first(
            std::min(remaining.size(), pack_upload_window_size));
        if (auto pack_ok = execute_packed_upload_batch(window,
                                                       record,
                                                       local_roots,
                                                       storage,
                                                       key,
                                                       workspace,
                                                       parallelism,
                                                       meter);
            !pack_ok) {
            if (pack_ok.error().transport_after_unknown_transfer) {
                return std::unexpected(
                    mutation_error(pack_ok.error().mutation));
            }
            return fail_operation(pack_ok.error().mutation.operation_index,
                                  pack_ok.error().mutation);
        }
        for (const auto* pack : window) {
            for (const auto op_idx : pack->operation_indices) {
                record.progress[op_idx].state =
                    transaction::OperationState::Applied;
            }
        }
        if (auto saved_pack = save_record(paths,
                                          record,
                                          key,
                                          journal::SaveMode::Advance,
                                          &journal_session);
            !saved_pack) {
            return std::unexpected(saved_pack.error());
        }
        for (const auto* pack : window) {
            report_applied(pack->operation_indices);
        }
        remaining = remaining.subspan(window.size());
    }

    if (!planned_chunks_pending.empty()) {
        if (auto chunk_ok = execute_chunked_upload_batch(planned_chunks_pending,
                                                         record,
                                                         inputs.live_manifest,
                                                         inputs.missing_objects,
                                                         inputs.invalid_chunks,
                                                         local_roots,
                                                         storage,
                                                         key,
                                                         workspace,
                                                         parallelism,
                                                         meter);
            !chunk_ok) {
            if (chunk_ok.error().transport_after_unknown_transfer) {
                return std::unexpected(
                    mutation_error(chunk_ok.error().mutation));
            }
            return fail_operation(chunk_ok.error().mutation.operation_index,
                                  chunk_ok.error().mutation);
        }
        for (const auto* cu : planned_chunks_pending) {
            for (const auto op_idx : cu->operation_indices) {
                record.progress[op_idx].state =
                    transaction::OperationState::Applied;
            }
        }
        if (auto saved_chunk = save_record(paths,
                                           record,
                                           key,
                                           journal::SaveMode::Advance,
                                           &journal_session);
            !saved_chunk) {
            return std::unexpected(saved_chunk.error());
        }
        for (const auto* upload : planned_chunks_pending) {
            report_applied(upload->operation_indices);
        }
    }

    for (std::size_t chunk_start = 0;
         chunk_start < loose_pending_uploads.size();) {
        const auto chunk = next_upload_batch_chunk(
            loose_pending_uploads, chunk_start, record.plan.operations);

        auto staged_batch = mutation::stage_upload_batch(
            chunk, record, local_roots, key, workspace, meter);

        if (!staged_batch) {
            return fail_operation(staged_batch.error().operation_index,
                                  staged_batch.error());
        }

        ScopedUploadBatchCleanup batch_cleanup{*staged_batch};

        const auto& first_object = staged_batch->objects.front();
        const auto* item =
            first_object.operation_indices.size() == 1
                ? &record.plan
                       .operations[first_object.operation_indices.front()]
                       .path
                : nullptr;
        const std::string_view progress_id = item && chunk.size() > 1
                                                 ? first_object.identifier
                                                 : std::string_view{};
        if (auto batch_ok = transfer_and_verify_upload_batch(*staged_batch,
                                                             storage,
                                                             key,
                                                             workspace,
                                                             parallelism,
                                                             meter,
                                                             item,
                                                             progress_id);
            !batch_ok) {
            if (batch_ok.error().transport_after_unknown_transfer) {
                return std::unexpected(
                    mutation_error(batch_ok.error().mutation));
            }
            return fail_operation(batch_ok.error().mutation.operation_index,
                                  batch_ok.error().mutation);
        }

        auto checkpointed = checkpoint_upload_batch(
            paths, record, *staged_batch, key, &journal_session);

        if (!checkpointed) {
            return std::unexpected(checkpointed.error());
        }
        report_applied(chunk);

        batch_cleanup.dismissed = true;
        auto cleaned = mutation::cleanup_upload_batch(*staged_batch);

        if (!cleaned) {
            return std::unexpected(mutation_error(cleaned.error()));
        }
    }

    report_applied(indices);
    return {};
}

} // namespace kasumi::application::sync::coordinator::detail
