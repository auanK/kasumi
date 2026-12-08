#include "application/use_cases/maintenance.hpp"

#include "application/concurrency.hpp"
#include "application/detail.hpp"
#include "history_storage/activity.hpp"
#include "history_storage/commit_cache.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/integrity/maintenance/maintenance.hpp"
#include "application/integrity/repack/repack.hpp"
#include "application/profile.hpp"
#include "application/progress.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/use_cases/context.hpp"
#include "core/history.hpp"
#include "platform/cancellation.hpp"

#include <optional>
#include <string>
#include <utility>

namespace kasumi::application::detail {
namespace {

history_storage::activity::ActivityOperation
to_activity_op(Operation operation) noexcept {
    using AO = history_storage::activity::ActivityOperation;
    switch (operation) {
        case Operation::Fsck:
            return AO::Fsck;
        case Operation::GarbageCollect:
            return AO::GarbageCollect;
        case Operation::RemoveWriter:
            return AO::RemoveWriter;
        case Operation::RemoveBarrier:
            return AO::RemoveBarrier;
        default:
            return AO::Fsck;
    }
}

state_storage::LocalExecutionStatus outcome_to_local_status(
    history_storage::activity::ActivityOutcome outcome) noexcept {
    using AO = history_storage::activity::ActivityOutcome;
    using LS = state_storage::LocalExecutionStatus;
    switch (outcome) {
        case AO::Succeeded:
            return LS::Succeeded;
        case AO::IssuesFound:
            return LS::IssuesFound;
        case AO::Blocked:
            return LS::Blocked;
        case AO::Cancelled:
            return LS::Cancelled;
        case AO::Failed:
            return LS::Failed;
        case AO::Uncertain:
            return LS::Uncertain;
    }
    return LS::Failed;
}

template <typename Callback, typename Progress, typename Stage>
Callback make_progress_callback(const OperationContext& context,
                                Stage initial_stage,
                                std::optional<Progress>& last_progress) {
    Callback callback{};
    if (context.on_progress) {
        callback = [&context,
                    &last_progress](const Progress& progress) noexcept {
            last_progress = progress;
            try {
                context.on_progress(progress);
            } catch (...) {
                // Progress is observational and must not alter the operation.
            }
        };
        callback(Progress{.stage = initial_stage});
    }
    return callback;
}

Error make_maintenance_error(const OperationContext& context,
                             ErrorCode failure_code,
                             const integrity::Error& failure) {
    auto error =
        make_error(context, failure_code, integrity::describe(failure));
    const auto& gc = failure.garbage_collection;
    error.garbage_collection = gc;
    error.remote_busy =
        failure_code == ErrorCode::GarbageCollectionFailure &&
        failure.code == integrity::ErrorCode::ConcurrentChange &&
        (!gc || (gc->mutation_state != GarbageCollectMutationState::Uncertain &&
                 !gc->barrier_cleanup_error));
    return error;
}

MaintenanceResult maintenance_failure(Error error,
                                      MaintenanceActivity activity = {}) {
    activity.detail = error.detail;
    return {.response = std::unexpected(std::move(error)),
            .activity = std::move(activity)};
}

MaintenanceResult
writer_removal_completed(const OperationContext& context,
                         ManualWriterRemovalCompleted completed) {
    std::string label = completed.identifier;
    if (label.empty() && !completed.removed_identifiers.empty()) {
        label = completed.removed_identifiers.size() == 1U
                    ? completed.removed_identifiers.front()
                    : "batch:" +
                          std::to_string(completed.removed_identifiers.size());
    }
    const auto removed = completed.removed_identifiers.size();
    const auto absent = completed.already_absent_identifiers.size();
    return {
        .response = make_response(context, std::move(completed)),
        .activity = {.publish_remote = true,
                     .outcome =
                         history_storage::activity::ActivityOutcome::Succeeded,
                     .detail = std::move(label),
                     .metric_primary = removed,
                     .metric_secondary = absent}};
}
template <typename Callback, typename Progress, typename Stage, typename RunFn>
MaintenanceResult run_with_recovery(OperationContext& context,
                                    Stage initial_stage,
                                    std::optional<Progress>& last_progress,
                                    RunFn&& fn) {
    const auto failure_code = context.operation == Operation::Fsck
                                  ? ErrorCode::FsckFailure
                                  : ErrorCode::GarbageCollectionFailure;
    auto callback = make_progress_callback<Callback, Progress>(
        context, initial_stage, last_progress);
    const auto recovery = sync::coordinator::recover_if_needed(
        context.runtime, context.storage, context.key);
    if (!recovery) {
        return maintenance_failure(
            make_error(context,
                       failure_code,
                       sync::coordinator::describe(recovery.error())));
    }
    if (context.operation == Operation::GarbageCollect &&
        *recovery == sync::coordinator::RecoveryResult::ResumableTransaction) {
        return maintenance_failure(
            make_error(
                context,
                failure_code,
                "complete the interrupted upload with sync before garbage "
                "collection"),
            {.outcome = history_storage::activity::ActivityOutcome::Blocked,
             .stage = "preparing"});
    }
    auto res = fn(std::move(callback));
    if (!res) {
        const auto& err = res.error();
        MaintenanceActivity activity;
        if (context.operation == Operation::Fsck) {
            using IE = integrity::ErrorCode;
            using AO = history_storage::activity::ActivityOutcome;
            switch (err.code) {
                case IE::IntegrityFailure:
                case IE::Unrecoverable:
                    activity.publish_remote = true;
                    activity.outcome = AO::IssuesFound;
                    activity.stage = "auditing";
                    break;
                case IE::ConcurrentChange:
                    activity.publish_remote = true;
                    activity.outcome = AO::Blocked;
                    activity.stage = "auditing";
                    break;
                case IE::TransportFailure:
                case IE::CryptoFailure:
                    activity.publish_remote = true;
                    activity.outcome = AO::Failed;
                    activity.stage = "auditing";
                    break;
                case IE::StateFailure:
                    if (platform::cancellation::requested()) {
                        activity.publish_remote = true;
                        activity.outcome = AO::Cancelled;
                    } else {
                        activity.outcome = AO::Failed;
                    }
                    activity.stage = "auditing";
                    break;
                case IE::InvalidInput:
                case IE::WorkspaceFailure:
                    activity.outcome = AO::Failed;
                    activity.stage = "preparing";
                    break;
            }
        } else {
            using IE = integrity::ErrorCode;
            using AO = history_storage::activity::ActivityOutcome;
            const auto& gc = err.garbage_collection;
            activity.publish_remote = gc.has_value() ||
                                      err.code == IE::ConcurrentChange ||
                                      err.code == IE::IntegrityFailure;
            if (gc.has_value()) {
                activity.metric_primary = gc->candidate_objects;
                activity.metric_secondary = gc->confirmed_removed;
                if (gc->barrier_cleanup_error.has_value()) {
                    activity.flags |=
                        history_storage::activity::flag_barrier_release_failed;
                }
                if (gc->mutation_state ==
                    GarbageCollectMutationState::Uncertain) {
                    activity.flags |=
                        history_storage::activity::flag_mutation_uncertain;
                }
                switch (gc->stage) {
                    case GarbageCollectStage::Preparing:
                        activity.stage = "preparing";
                        break;
                    case GarbageCollectStage::Analyzing:
                        activity.stage = "analyzing";
                        break;
                    case GarbageCollectStage::Applying:
                        activity.stage = "applying";
                        break;
                    case GarbageCollectStage::Finalizing:
                        activity.stage = "finalizing";
                        break;
                }
            } else {
                activity.stage = "preparing";
            }
            if (gc.has_value() &&
                gc->mutation_state == GarbageCollectMutationState::Uncertain) {
                activity.outcome = AO::Uncertain;
            } else if (platform::cancellation::requested()) {
                activity.outcome = AO::Cancelled;
            } else if (err.code == IE::ConcurrentChange) {
                activity.outcome = AO::Blocked;
            } else if (err.code == IE::IntegrityFailure) {
                activity.outcome = AO::IssuesFound;
            } else {
                activity.outcome = AO::Failed;
            }
        }
        return maintenance_failure(
            make_maintenance_error(context, failure_code, err),
            std::move(activity));
    }
    return std::move(*res);
}

GarbageCollectCompleted
to_gc_completed(const integrity::GarbageCollectResult& collected) {
    return GarbageCollectCompleted{
        .candidate_objects = collected.candidate_objects,
        .analysis_only = collected.analysis_only,
        .dry_run = collected.dry_run,
        .candidate_content_objects = collected.candidate_content_objects,
        .candidate_commit_variants = collected.candidate_commit_variants,
        .candidate_expired_commits = collected.candidate_expired_commits,
        .candidate_activities = collected.candidate_activities,
        .deferred_recent_objects = collected.deferred_recent_objects,
        .candidate_bytes = collected.candidate_bytes,
        .removed_objects = collected.removed_objects,
        .removed_bytes = collected.removed_bytes,
        .min_age_hours = collected.effective_min_age_hours,
        .removal_elapsed = collected.removal_elapsed,
        .retention_advanced = collected.retention_advanced,
        .retention_advancement_planned = collected.retention_advancement_planned,
        .target_retention_sequence = collected.target_retention_sequence,
        .target_retention_id = collected.target_retention_id,
        .planned_pruned_commits = collected.planned_pruned_commits,
    };
}

} // namespace

MaintenanceResult run_fsck(OperationContext& context) {
    std::optional<FsckProgress> last_progress;
    return run_with_recovery<integrity::FsckProgressCallback>(
        context,
        FsckStage::Preparing,
        last_progress,
        [&](integrity::FsckProgressCallback cb)
            -> std::expected<MaintenanceResult, integrity::Error> {
            auto checked = integrity::fsck(context.runtime,
                                           context.storage,
                                           context.key,
                                           content_concurrency(),
                                           std::move(cb));
            if (!checked) {
                return std::unexpected(std::move(checked.error()));
            }
            return MaintenanceResult{
                .response = make_response(
                    context,
                    FsckCompleted{
                        .checked_objects = checked->checked_objects,
                        .checked_plaintext_bytes =
                            last_progress
                                ? last_progress->completed_plaintext_bytes
                                : std::nullopt,
                        .wire_download_bytes =
                            last_progress ? last_progress->wire_download_bytes
                                          : 0,
                        .physical_objects_downloaded =
                            last_progress
                                ? last_progress->physical_objects_downloaded
                                : 0,
                        .files_reassembled =
                            last_progress ? last_progress->files_reassembled
                                          : 0,
                    }),
                .activity = {
                    .publish_remote = true,
                    .outcome =
                        history_storage::activity::ActivityOutcome::Succeeded,
                    .metric_primary = checked->checked_objects,
                    .metric_bytes = last_progress
                                        ? last_progress->wire_download_bytes
                                        : 0}};
        });
}

MaintenanceResult run_garbage_collect(OperationContext& context,
                                      const GarbageCollectOptions& request) {
    std::optional<GarbageCollectProgress> last_progress;
    std::optional<history_storage::CommitCache> cli_commit_cache;
    auto* effective_commit_cache = context.commit_cache;
    if (effective_commit_cache == nullptr && !context.app_data_dir.empty()) {
        cli_commit_cache.emplace();
        cli_commit_cache->disk_cache_root =
            context.app_data_dir / "cache" / "commits";
        effective_commit_cache = &*cli_commit_cache;
    }
    const integrity::GarbageCollectOptions options{
        .dry_run = request.dry_run,
        .min_orphan_age =
            request.min_age_hours.has_value()
                ? std::optional<std::chrono::seconds>{std::chrono::hours{
                      *request.min_age_hours}}
                : std::nullopt,
        .barrier_settle_delay = std::chrono::milliseconds{2000},
        .machine_name =
            context.machine_identity.has_value()
                ? std::optional<std::string>{context.machine_identity->name}
                : std::nullopt,
        .commit_cache = effective_commit_cache,
    };
    if (request.dry_run) {
        const auto journal_paths = sync::journal::make_paths(
            context.runtime.database_path.parent_path());
        if (!journal_paths) {
            return {.response =
                        fail_app(context,
                                 ErrorCode::GarbageCollectionFailure,
                                 "cannot inspect local transaction journal: " +
                                     journal_paths.error())};
        }
        const auto journal_state =
            sync::journal::inspect(*journal_paths, context.key);
        if (journal_state != sync::journal::InspectionResult::Absent) {
            return {
                .response = fail_app(
                    context,
                    ErrorCode::GarbageCollectionFailure,
                    "pending or invalid local transaction journal exists; "
                    "complete recovery with sync before garbage collection")};
        }
        auto callback =
            make_progress_callback<integrity::GarbageCollectProgressCallback>(
                context, GarbageCollectStage::Preparing, last_progress);
        auto collected = integrity::garbage_collect(context.runtime,
                                                    context.storage,
                                                    context.key,
                                                    options,
                                                    std::move(callback));
        if (!collected) {
            return {.response = std::unexpected(make_maintenance_error(
                        context,
                        ErrorCode::GarbageCollectionFailure,
                        collected.error()))};
        }
        return {.response =
                    make_response(context, to_gc_completed(*collected))};
    }
    return run_with_recovery<integrity::GarbageCollectProgressCallback>(
        context,
        GarbageCollectStage::Preparing,
        last_progress,
        [&](integrity::GarbageCollectProgressCallback cb)
            -> std::expected<MaintenanceResult, integrity::Error> {
            auto collected = integrity::garbage_collect(context.runtime,
                                                        context.storage,
                                                        context.key,
                                                        options,
                                                        std::move(cb));
            if (!collected) {
                return std::unexpected(std::move(collected.error()));
            }
            return MaintenanceResult{
                .response = make_response(context, to_gc_completed(*collected)),
                .activity =
                    {.publish_remote = true,
                     .outcome =
                         history_storage::activity::ActivityOutcome::Succeeded,
                     .metric_primary = collected->candidate_objects,
                     .metric_secondary = collected->removed_objects,
                     .flags =
                         collected->analysis_only
                             ? history_storage::activity::flag_analysis_only
                             : 0U},
                .retained_activity_cache =
                    std::move(collected->kept_activities),
            };
        });
}

MaintenanceResult
run_remove_barrier(OperationContext& context,
                   const std::optional<std::string>& barrier_identifier) {
    const auto layout = history_storage::derive_remote_layout(context.key);
    const std::optional<std::string_view> target_barrier =
        barrier_identifier.has_value()
            ? std::optional<std::string_view>{*barrier_identifier}
            : std::nullopt;
    auto removed = history_storage::maintenance_protocol::remove_barrier(
        context.storage,
        layout,
        maintenance_workspace_root(context.runtime),
        target_barrier);
    if (!removed) {
        const auto& err = removed.error();
        const auto stage = err.stage.has_value()
                               ? static_cast<BarrierRemovalStage>(*err.stage)
                               : BarrierRemovalStage::CheckingPresence;
        const auto mutation_state =
            err.mutation_state.has_value()
                ? static_cast<BarrierRemovalMutationState>(*err.mutation_state)
                : BarrierRemovalMutationState::NotAttempted;

        using P = history_storage::maintenance_protocol::ErrorCode;
        using AO = history_storage::activity::ActivityOutcome;
        MaintenanceActivity activity;
        activity.publish_remote =
            err.code != P::InvalidInput &&
            stage != BarrierRemovalStage::CheckingPresence;
        switch (stage) {
            case BarrierRemovalStage::CheckingPresence:
                activity.stage = "checking-presence";
                break;
            case BarrierRemovalStage::DownloadingPayload:
                activity.stage = "downloading-payload";
                break;
            case BarrierRemovalStage::ValidatingPayload:
                activity.stage = "validating-payload";
                break;
            case BarrierRemovalStage::CheckingWriters:
                activity.stage = "checking-writers";
                break;
            case BarrierRemovalStage::VerifyingPhysicalIdentity:
                activity.stage = "verifying-identity";
                break;
            case BarrierRemovalStage::Removing:
                activity.stage = "removing";
                break;
            case BarrierRemovalStage::ConfirmingAbsence:
                activity.stage = "confirming-absence";
                break;
        }
        if (mutation_state == BarrierRemovalMutationState::Uncertain) {
            activity.flags |=
                history_storage::activity::flag_mutation_uncertain;
            activity.outcome = AO::Uncertain;
        } else if (platform::cancellation::requested()) {
            activity.outcome = AO::Cancelled;
        } else if (err.code == P::Blocked) {
            activity.outcome = AO::Blocked;
        } else {
            activity.outcome = AO::Failed;
        }

        return maintenance_failure(
            Error{
                .operation = context.operation,
                .code = ErrorCode::BarrierRemovalFailure,
                .detail = err.detail,
                .runtime = context.summary,
                .barrier_removal =
                    BarrierRemovalFailure{
                        .barrier_identifier = err.identifier.value_or(
                            barrier_identifier.value_or("")),
                        .stage = stage,
                        .mutation_state = mutation_state,
                        .transport_error = err.transport_failure,
                    },
            },
            std::move(activity));
    }
    const auto outcome =
        (removed->outcome ==
         history_storage::maintenance_protocol::BarrierRemovalOutcome::Removed)
            ? BarrierRemovalOutcome::Removed
            : BarrierRemovalOutcome::AlreadyAbsent;
    return {
        .response = make_response(
            context,
            ManualBarrierRemovalCompleted{
                .identifier = removed->barrier_identifier.value_or(
                    barrier_identifier.value_or("")),
                .outcome = outcome,
                .active_writers_count = removed->active_writers_count,
                .remaining_barriers_count = removed->remaining_barriers_count,
            }),
        .activity = {
            .publish_remote = true,
            .outcome = history_storage::activity::ActivityOutcome::Succeeded,
            .metric_primary = removed->active_writers_count,
            .flags =
                outcome == BarrierRemovalOutcome::AlreadyAbsent
                    ? history_storage::activity::flag_barrier_already_absent
                    : 0U}};
}

MaintenanceResult
run_remove_writer(OperationContext& context,
                  const std::string& writer_identifier,
                  std::span<const std::string> writer_identifiers) {
    const auto layout = history_storage::derive_remote_layout(context.key);
    auto handle_failure =
        [&](const history_storage::maintenance_protocol::Error& err,
            bool invalid_id) {
            using P = history_storage::maintenance_protocol::ErrorCode;
            using AO = history_storage::activity::ActivityOutcome;
            MaintenanceActivity activity;
            activity.publish_remote =
                err.code != P::WorkspaceFailure &&
                !(err.code == P::InvalidInput && invalid_id);
            activity.stage = "removing-writer";
            activity.outcome = platform::cancellation::requested()
                                   ? AO::Cancelled
                               : err.code == P::Blocked ? AO::Blocked
                                                        : AO::Failed;
            return maintenance_failure(
                make_error(
                    context, ErrorCode::WriterRemovalFailure, err.detail),
                std::move(activity));
        };

    if (!writer_identifiers.empty()) {
        ProgressMeter meter(context.on_progress, context.storage);
        auto removed = history_storage::maintenance_protocol::remove_writers(
            context.storage,
            layout,
            writer_identifiers,
            [&](std::size_t done, std::size_t total, std::string_view current) {
                notify_progress(meter,
                                ActivityProgress{
                                    .activity = Activity::Removing,
                                    .objects = done,
                                    .total_objects = total,
                                    .item_path = std::string{current},
                                });
            });
        if (!removed) {
            const bool any_invalid = std::ranges::any_of(
                writer_identifiers, [&](const std::string& id) {
                    return !history_storage::valid_writer_identifier(layout,
                                                                     id);
                });
            return handle_failure(removed.error(), any_invalid);
        }
        std::string single_id;
        if (removed->removed.size() == 1U) {
            single_id = removed->removed.front();
        }
        return writer_removal_completed(
            context,
            ManualWriterRemovalCompleted{
                .identifier = std::move(single_id),
                .removed_identifiers = std::move(removed->removed),
                .already_absent_identifiers = std::move(removed->already_absent),
            });
    }

    auto removed = history_storage::maintenance_protocol::remove_writer(
        context.storage, layout, writer_identifier);
    if (!removed) {
        return handle_failure(removed.error(),
                              !history_storage::valid_writer_identifier(
                                  layout, writer_identifier));
    }
    return writer_removal_completed(
        context,
        ManualWriterRemovalCompleted{
            .identifier = writer_identifier,
            .removed_identifiers = {writer_identifier},
        });
}

static std::expected<Response, Error>
repack_operation(OperationContext& context, const RepackOptions& request) {
    ProgressMeter meter(context.on_progress, context.storage);
    integrity::repack::Options options{};
    options.policy.reclaim_large_dirty_packs = request.reclaim_dirty;
    options.dry_run = request.dry_run;
    options.max_parallelism = content_concurrency();
    if (!request.dry_run && context.machine_identity) {
        options.authorship = make_commit_authorship(
            history::CommitOriginOperation::Repack, *context.machine_identity);
    }

    auto res = integrity::repack::execute(
        context.runtime, context.storage, context.key, options, &meter);
    if (!res) {
        return fail_app(context,
                        ErrorCode::RepackFailure,
                        integrity::describe(res.error()));
    }
    return make_response(
        context,
        RepackCompleted{
            .dry_run = res->dry_run,
            .actionable = res->plan.actionable,
            .published = res->published,
            .live_small_blobs = res->plan.live_small_blobs,
            .existing_packs = res->plan.existing_packs,
            .healthy_packs_kept = res->plan.healthy_packs_kept,
            .dirty_packs_detected = res->plan.dirty_packs_detected,
            .loose_small_blobs_detected = res->plan.loose_small_blobs_detected,
            .source_loose_blobs = res->plan.source_loose_blobs,
            .source_clean_packs = res->plan.source_clean_packs,
            .source_dirty_packs = res->plan.source_dirty_packs,
            .new_packs = res->plan.new_packs.size(),
            .repacked_blobs = res->plan.repacked_blobs,
            .repacked_plaintext_bytes = res->plan.repacked_plaintext_bytes,
            .published_commit_id = std::move(res->published_commit_id),
            .published_height = res->published_height,
            .pruned_markers = res->pruned_markers,
            .wire_upload_bytes = res->wire_upload_bytes,
            .physical_objects_uploaded = res->physical_objects_uploaded,
            .duration = res->duration,
        });
}

ExecutionResult track_maintenance(Operation operation,
                                  MaintenanceResult result) {
    auto& activity = result.activity;
    return {.response = std::move(result.response),
            .tracking = {.status = outcome_to_local_status(activity.outcome),
                         .stage = std::move(activity.stage),
                         .detail = std::move(activity.detail),
                         .summary_a = activity.metric_primary,
                         .summary_b = activity.metric_secondary,
                         .summary_bytes = activity.metric_bytes,
                         .flags = activity.flags},
            .remote_activity = RemoteExecutionActivity{
                .operation = to_activity_op(operation),
                .outcome = activity.outcome,
                .publish = activity.publish_remote,
                .retained_cache = std::move(result.retained_activity_cache)}};
}

ExecutionResult run_repack(OperationContext& context,
                           const RepackOptions& request) {
    auto result = track_execution(repack_operation(context, request));
    if (result.response) {
        const auto& completed =
            std::get<RepackCompleted>(result.response->data);
        auto& tracking = result.tracking;
        using Status = state_storage::LocalExecutionStatus;
        tracking.status = completed.published ? Status::Succeeded
                                              : Status::SucceededNoChanges;
        tracking.summary_a = completed.repacked_blobs;
        tracking.summary_b = completed.new_packs;
        tracking.summary_bytes = completed.repacked_plaintext_bytes;
        tracking.commit_id = completed.published_commit_id;
        if (completed.published) {
            tracking.flags |= profile_execution_flag_published;
        }
    }
    return result;
}

} // namespace kasumi::application::detail
