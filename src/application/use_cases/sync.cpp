#include "application/use_cases/sync.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/inspection/inspect.hpp"
#include "application/observation/state.hpp"
#include "application/profile.hpp"
#include "application/progress.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/reobservation.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/plan_support.hpp"
#include "core/hasher.hpp"
#include "core/ignore.hpp"
#include "core/reconciliation/plan.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <filesystem>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace kasumi::application::detail {

namespace {

struct SynchronizationOutcome {
    std::string accepted_commit_id;
    std::optional<sync::coordinator::RecoveryResult> recovery;
};

std::expected<void, Error>
check_bootstrap_destination(OperationContext& context,
                            const history_storage::RemoteLayout& layout,
                            std::optional<std::string_view> writer) {
    const auto code =
        writer ? ErrorCode::SynchronizationFailure : ErrorCode::PlanFailure;
    const auto stage = writer ? SyncStage::Applying : SyncStage::Observing;
    const auto identifiers = transport::list(context.storage);
    if (!identifiers) {
        if (!writer &&
            identifiers.error().code == transport::ErrorCode::StorageNotFound) {
            return {};
        }
        return fail_app(context, code, transport::describe(identifiers.error()), stage);
    }
    auto conflict = history_storage::find_bootstrap_conflict(
        context.storage,
        layout,
        context.key,
        *identifiers,
        context.runtime.database_path.parent_path(),
        writer);
    if (!conflict) {
        return fail_app(
            context, code, std::move(conflict.error().detail), stage);
    }
    if (!*conflict) {
        return {};
    }

    const auto& identifier = **conflict;
    auto error = make_error(
        context,
        code,
        std::format(
            "cannot initialize a vault in a non-empty remote without "
            "authenticated history; verify the destination and profile key "
            "(unexpected object: {})",
            identifier),
        stage);
    // Active controls can be released before a retry.
    if (!history_storage::valid_writer_identifier(identifier) &&
        !history_storage::valid_barrier_identifier(identifier)) {
        error.cause = ErrorCause::BootstrapDestinationConflict;
    }
    return std::unexpected(std::move(error));
}

SyncCompleted compute_sync_summary(const reconciliation::Result& result) {
    SyncCompleted summary;
    summary.total = static_cast<std::uint32_t>(sync_plan_size(result.plan));
    summary.repaired = result.repair_uploads;
    summary.published = result.requires_publication;
    summary.pending =
        static_cast<std::uint32_t>(result.pending_materializations.size());
    summary.partial = !result.pending_materializations.empty();
    for (const auto& row : result.pending_materializations) {
        summary.pending_paths.push_back(platform::path::from_utf8(row.path));
    }

    for (const auto& op : sync_plan_operations(result.plan)) {
        switch (op.action) {
            case Action::Upload:
                ++summary.uploaded;
                summary.upload_bytes += op.size;
                break;
            case Action::Download:
                ++summary.downloaded;
                summary.download_bytes += op.size;
                break;
            case Action::DeleteLocal:
            case Action::DeleteIgnoredLocalFile:
            case Action::DeleteRemote:
                ++summary.removed;
                break;
            case Action::RenameLocal:
            case Action::MoveLocal:
                ++summary.renamed;
                break;
            case Action::CopyLocal:
                ++summary.copied;
                break;
            case Action::CreateLocalDirectory:
            case Action::CreateRemoteDirectory:
                ++summary.created_dirs;
                break;
            case Action::DeleteLocalDirectory:
            case Action::DeleteRemoteDirectory:
                ++summary.removed_dirs;
                break;
            case Action::Count:
                break;
        }
    }
    return summary;
}

} // namespace

namespace {

std::expected<Response, Error>
sync_operation(OperationContext& context,
               const SyncOptions& options,
               const std::function<void()>& on_mutation_start,
               SynchronizationOutcome& execution) {
    bool mutation_started = false;
    ProgressMeter meter(context.on_progress, context.storage);
    const auto sync_start = std::chrono::steady_clock::now();

    auto recovery = sync::coordinator::recover_if_needed(
        context.runtime, context.storage, context.key);
    if (!recovery) {
        return fail_app(context,
                        ErrorCode::SynchronizationFailure,
                        sync::coordinator::describe(recovery.error()),
                        SyncStage::Observing);
    }
    execution.recovery = *recovery;

    observation::LocalObservationSession local_session;
    observation::LocalObservationSession* active_session = &local_session;
    if (context.warm_observation != nullptr) {
        active_session = context.warm_observation;
        if (!observation::warm_session_db_matches(
                *active_session, context.runtime.database_path)) {
            *active_session = observation::LocalObservationSession{};
            active_session->database_path = context.runtime.database_path;
        }
    } else {
        local_session.database_path = context.runtime.database_path;
    }
    struct WarmSessionProgressGuard {
        observation::LocalObservationSession* session;
        ~WarmSessionProgressGuard() noexcept {
            if (session != nullptr) {
                session->progress = nullptr;
            }
        }
    } session_progress_guard{active_session};
    active_session->progress = &meter;
    std::optional<history_storage::maintenance_protocol::RegistrationResult>
        eager_writer;
    history_storage::maintenance_protocol::RegistrationState writer;
    SyncStage current_stage = SyncStage::Observing;
    const auto notify_stage = [&](SyncStage stage,
                                  std::optional<SyncCompleted> summary_arg =
                                      std::nullopt,
                                  std::uint32_t total_items = 0) {
        current_stage = stage;
        notify_progress(meter,
                        SyncProgress{
                            .stage = stage,
                            .summary = std::move(summary_arg),
                            .total_items = total_items,
                        });
        if (stage == SyncStage::Observing) {
            begin_progress_phase(meter, Activity::Scanning);
        }
    };
    auto outcome = [&]() -> std::expected<Response, Error> {
        try {
            const auto layout =
                history_storage::derive_remote_layout(context.key);
            SyncCompleted summary;
            std::optional<sync::coordinator::reobservation::StableExecution>
                stable;
            struct StagedHandoffGuard {
                std::optional<
                    sync::coordinator::reobservation::StableExecution>& stable;
                std::span<const std::uint8_t, crypto::KEY_SIZE> key;
                ~StagedHandoffGuard() noexcept {
                    if (stable) {
                        static_cast<void>(
                            sync::coordinator::discard_staged_handoff(
                                stable->staged, key));
                    }
                }
            } staged_guard{stable, context.key};
            bool allow_unreferenced_content_reuse = false;

            const auto finish_summary = [&] {
                if (active_session->cache_dirty) {
                    if (state_storage::save_file_cache_delta(
                            context.runtime.database_path,
                            active_session->cache)) {
                        active_session->cache_dirty = false;
                    }
                }
                summary.wire_upload_bytes = meter.wire.upload.bytes.load();
                summary.wire_download_bytes = meter.wire.download.bytes.load();
                summary.physical_objects_uploaded =
                    meter.wire.upload.objects.load();
                summary.physical_objects_downloaded =
                    meter.wire.download.objects.load();
                summary.upload_verified_remote_checksum =
                    meter.wire.upload_verification.remote_checksum_objects
                        .load();
                summary.upload_verified_filesystem =
                    meter.wire.upload_verification.filesystem_read_objects
                        .load();
                summary.upload_verified_readback =
                    meter.wire.upload_verification.readback_objects.load();
                summary.upload_verification_readback_bytes =
                    meter.wire.upload_verification.readback_bytes.load();
                summary.local_delta_reused_bytes = meter.bytes_reused.load();
                summary.duration =
                    std::chrono::steady_clock::now() - sync_start;
                return make_response(context, summary);
            };

            const auto update_progress_after_stabilize = [&]() {
                summary = compute_sync_summary(stable->result);
                summary.skipped_local_paths =
                    stable->input.local_physical_evidence.skipped_paths;
                notify_stage(SyncStage::Calculating, summary, summary.total);
                return !stable->result.requires_publication &&
                       !stable->result.requires_local_mutation &&
                       !stable->result.requires_storage_repair &&
                       !stable->result.requires_state_commit;
            };

            const bool enforce_empty_local_guard = !options.allow_empty_local;

            const auto prepare_pass =
                [&](bool initial_pass,
                    std::span<const std::string> marked_heads,
                    std::span<const Hash> confirmed_missing)
                -> std::expected<void, Error> {
                if (initial_pass) {
                    notify_stage(SyncStage::Observing);
                }
                auto collected = observation::collect_reconciliation_input(
                    context.runtime,
                    context.storage,
                    context.key,
                    options.repair,
                    marked_heads,
                    active_session,
                    initial_pass ? std::function<void()>{[&] {
                        eager_writer.emplace(
                            history_storage::maintenance_protocol::
                                register_writer(context.storage,
                                                layout,
                                                context.runtime.database_path
                                                    .parent_path()));
                    }}
                                 : std::function<void()>{},
                    context.commit_cache);
                if (!collected) {
                    if (initial_pass && !options.initial &&
                        collected.error().code ==
                            reconciliation::ErrorCode::InvalidStorageTree) {
                        const auto persisted = state_storage::load_state(
                            context.runtime.database_path);
                        if (persisted && !persisted->has_value()) {
                            if (auto checked = check_bootstrap_destination(
                                    context, layout, std::nullopt);
                                !checked) {
                                return std::unexpected(
                                    std::move(checked.error()));
                            }
                        }
                    }
                    return fail_app(context,
                                    ErrorCode::PlanFailure,
                                    collected.error().detail,
                                    SyncStage::Observing);
                }
                if (initial_pass) {
                    if (options.initial && context.has_remote_history_objects &&
                        !collected->storage.history_present) {
                        return fail_app(
                            context,
                            ErrorCode::PlanFailure,
                            "remote history contains head markers but no "
                            "valid authenticated history could be observed",
                            SyncStage::Observing);
                    }
                    if (!collected->storage.history_present) {
                        if (auto checked = check_bootstrap_destination(
                                context, layout, std::nullopt);
                            !checked) {
                            return std::unexpected(std::move(checked.error()));
                        }
                    }
                    notify_stage(SyncStage::Calculating);
                } else {
                    collected->known_missing_content_objects.insert(
                        confirmed_missing.begin(), confirmed_missing.end());
                }

                begin_progress_phase(meter, Activity::ComparingSnapshots);
                auto reconciled = reconciliation::reconcile(*collected);
                if (!reconciled) {
                    return fail_app(
                        context,
                        ErrorCode::PlanFailure,
                        describe_reconciliation_error(reconciled.error()),
                        SyncStage::Calculating);
                }

                const auto check_guard = [&](const reconciliation::Result& rec)
                    -> std::expected<void, Error> {
                    if (!enforce_empty_local_guard) {
                        return {};
                    }
                    if (auto guarded =
                            sync::coordinator::check_empty_local_deletion_guard(
                                context.runtime.local_dir, *collected, rec);
                        !guarded) {
                        auto err = make_error(context,
                                              ErrorCode::SynchronizationFailure,
                                              guarded.error().detail,
                                              SyncStage::Calculating);
                        err.empty_local_blocked =
                            guarded.error().empty_local_blocked;
                        return std::unexpected(std::move(err));
                    }
                    return {};
                };
                if (auto guard_res = check_guard(*reconciled); !guard_res) {
                    return std::unexpected(std::move(guard_res.error()));
                }

                if (initial_pass) {
                    allow_unreferenced_content_reuse =
                        options.initial && !collected->storage.history_present;
                    auto available = sync::coordinator::reobservation::
                        refresh_content_availability(
                            *collected,
                            *reconciled,
                            context.storage,
                            context.key,
                            {},
                            allow_unreferenced_content_reuse,
                            &meter,
                            options.repair);
                    if (!available) {
                        return fail_app(
                            context,
                            ErrorCode::SynchronizationFailure,
                            sync::coordinator::describe(available.error()),
                            SyncStage::Calculating);
                    }
                    reconciled = std::move(*available);

                    const bool remote_write_required =
                        reconciled->requires_publication ||
                        reconciled->requires_storage_repair;
                    const bool active_sync =
                        remote_write_required ||
                        reconciled->requires_local_mutation ||
                        reconciled->requires_state_commit;
                    if (eager_writer) {
                        if (!*eager_writer) {
                            return fail_app(context,
                                            ErrorCode::SynchronizationFailure,
                                            eager_writer->error().detail,
                                            SyncStage::Calculating);
                        }
                        writer = std::move(**eager_writer);
                        (**eager_writer).storage = nullptr;
                    }
                    const bool initialize_storage =
                        remote_write_required &&
                        !collected->storage.history_present;
                    const bool register_writer =
                        active_sync && !history_storage::maintenance_protocol::
                                           registration_active(writer);
                    if (initialize_storage || register_writer) {
                        begin_progress_phase(meter, Activity::PreparingRemote);
                    }
                    if (initialize_storage) {
                        if (auto initialized =
                                transport::initialize(context.storage);
                            !initialized) {
                            return fail_app(
                                context,
                                ErrorCode::SynchronizationFailure,
                                transport::describe(initialized.error()),
                                SyncStage::Calculating);
                        }
                    }
                    if (register_writer) {
                        auto registered = history_storage::
                            maintenance_protocol::register_writer(
                                context.storage,
                                layout,
                                context.runtime.database_path.parent_path());
                        if (!registered) {
                            return fail_app(context,
                                            ErrorCode::SynchronizationFailure,
                                            registered.error().detail,
                                            SyncStage::Calculating);
                        }
                        writer = std::move(*registered);
                    }
                }

                if (stable) {
                    if (auto discarded =
                            sync::coordinator::discard_staged_handoff(
                                stable->staged, context.key);
                        !discarded) {
                        return fail_app(context,
                                        ErrorCode::SynchronizationFailure,
                                        discarded.error().detail,
                                        SyncStage::Calculating);
                    }
                }
                auto stabilized = sync::coordinator::reobservation::stabilize(
                    context.runtime,
                    context.storage,
                    context.key,
                    std::move(*collected),
                    std::move(*reconciled),
                    active_session,
                    confirmed_missing,
                    initial_pass,
                    allow_unreferenced_content_reuse,
                    true,
                    options.repair,
                    enforce_empty_local_guard,
                    context.commit_cache);
                if (!stabilized) {
                    if (stabilized.error().empty_local_blocked) {
                        auto err = make_error(context,
                                              ErrorCode::SynchronizationFailure,
                                              stabilized.error().detail,
                                              SyncStage::Calculating);
                        err.empty_local_blocked = true;
                        return std::unexpected(std::move(err));
                    }
                    return fail_app(
                        context,
                        ErrorCode::SynchronizationFailure,
                        sync::coordinator::describe(stabilized.error()),
                        SyncStage::Calculating);
                }
                stable = std::move(*stabilized);
                return {};
            };

            if (auto first = prepare_pass(true, {}, {}); !first) {
                return std::unexpected(first.error());
            }
            if (update_progress_after_stabilize()) {
                execution.accepted_commit_id = stable->input.base_commit_id;
                return finish_summary();
            }
            if (auto space = check_sync_disk_space(
                    context.runtime.local_dir,
                    context.runtime.database_path.parent_path(),
                    stable->result.plan);
                !space) {
                auto err = make_error(context,
                                      ErrorCode::SynchronizationFailure,
                                      space.error(),
                                      SyncStage::Calculating);
                err.insufficient_disk_space = true;
                return std::unexpected(std::move(err));
            }

            notify_stage(SyncStage::Applying, {}, summary.total);

            std::vector<Hash> confirmed_missing;
            std::expected<void, sync::coordinator::Error> synchronized;
            for (std::size_t attempt = 0; attempt < 3; ++attempt) {
                begin_progress_phase(meter, Activity::PreparingRemote);
                const bool bootstrap = stable->result.requires_publication &&
                                       !stable->input.storage.history_present;
                auto admission = history_storage::maintenance_protocol::
                    verify_writer_admission(
                        writer,
                        layout,
                        bootstrap ? std::optional{history_storage::
                                                      maintenance_protocol::
                                                          GenesisAdmission{}}
                                  : std::nullopt);
                if (!admission) {
                    synchronized = std::unexpected(sync::coordinator::Error{
                        .code = admission.error().code ==
                                        history_storage::maintenance_protocol::
                                            ErrorCode::Blocked
                                    ? sync::coordinator::ErrorCode::
                                          ConcurrentModification
                                    : sync::coordinator::ErrorCode::
                                          ObservationFailure,
                        .detail = admission.error().detail,
                    });
                    break;
                }
                if (bootstrap) {
                    if (auto checked = check_bootstrap_destination(
                            context, layout, writer.identifier);
                        !checked) {
                        return std::unexpected(std::move(checked.error()));
                    }
                }
                if (!mutation_started) {
                    mutation_started = true;
                    if (on_mutation_start) {
                        on_mutation_start();
                    }
                }
                history::CommitAuthorship authorship;
                if (context.machine_identity) {
                    authorship = make_commit_authorship(
                        history::CommitOriginOperation::Sync,
                        *context.machine_identity);
                }
                synchronized = sync::coordinator::execute(
                    context.runtime,
                    context.storage,
                    context.key,
                    stable->input,
                    stable->result,
                    active_session,
                    stable->staged ? &*stable->staged : nullptr,
                    true,
                    std::move(authorship),
                    &execution.accepted_commit_id,
                    enforce_empty_local_guard);
                if (synchronized)
                    break;
                const auto error = synchronized.error().code;
                if (error !=
                    sync::coordinator::ErrorCode::RemoteContentMissing) {
                    break;
                }
                if (attempt + 1 == 3) {
                    synchronized = std::unexpected(sync::coordinator::Error{
                        .code = sync::coordinator::ErrorCode::
                            ConcurrentModification,
                        .detail = "content availability changed repeatedly"});
                    break;
                }

                if (error ==
                    sync::coordinator::ErrorCode::RemoteContentMissing) {
                    const auto operations =
                        sync_plan_operations(stable->result.plan);
                    const auto index = synchronized.error().operation_index;
                    if (!index || *index >= operations.size())
                        break;
                    const auto missing_hash =
                        hash_from_hex(operations[*index].hash);
                    if (!missing_hash)
                        break;
                    confirmed_missing.push_back(*missing_hash);
                }
                notify_stage(SyncStage::Calculating);
                begin_progress_phase(meter,
                                     Activity::Reobserving,
                                     std::nullopt,
                                     static_cast<unsigned>(attempt + 2));

                if (auto retry = prepare_pass(
                        false,
                        stable->input.storage.marked_head_identifiers,
                        confirmed_missing);
                    !retry) {
                    return std::unexpected(retry.error());
                }
                if (update_progress_after_stabilize()) {
                    synchronized = {};
                    break;
                }
                if (auto space = check_sync_disk_space(
                        context.runtime.local_dir,
                        context.runtime.database_path.parent_path(),
                        stable->result.plan);
                    !space) {
                    auto err = make_error(context,
                                          ErrorCode::SynchronizationFailure,
                                          space.error(),
                                          SyncStage::Calculating);
                    err.insufficient_disk_space = true;
                    return std::unexpected(std::move(err));
                }
                notify_stage(SyncStage::Applying, {}, summary.total);
            }
            if (!synchronized) {
                if (synchronized.error().empty_local_blocked) {
                    auto err = make_error(context,
                                          ErrorCode::SynchronizationFailure,
                                          synchronized.error().detail,
                                          SyncStage::Calculating);
                    err.empty_local_blocked = true;
                    return std::unexpected(std::move(err));
                }
                const auto fail_stage =
                    synchronized.error().code ==
                            sync::coordinator::ErrorCode::PublicationFailure
                        ? SyncStage::Publishing
                        : SyncStage::Applying;
                return fail_app(
                    context,
                    ErrorCode::SynchronizationFailure,
                    sync::coordinator::describe(synchronized.error()),
                    fail_stage);
            }

            return finish_summary();
        } catch (const std::exception& exception) {
            return fail_app(context,
                            ErrorCode::SynchronizationFailure,
                            exception.what(),
                            current_stage);
        }
    }();
    auto* pending =
        history_storage::maintenance_protocol::registration_active(writer)
            ? &writer
        : eager_writer && *eager_writer &&
                history_storage::maintenance_protocol::registration_active(
                    **eager_writer)
            ? &**eager_writer
            : nullptr;
    if (pending != nullptr) {
        auto released =
            history_storage::maintenance_protocol::release_registration(
                *pending);
        if (outcome && !released) {
            return fail_app(context,
                            ErrorCode::SynchronizationFailure,
                            released.error().detail,
                            SyncStage::Finalizing);
        }
    }
    if (outcome && options.audit_inventory) {
        const auto* summary = std::get_if<SyncCompleted>(&outcome->data);
        if (summary == nullptr) {
            return fail_app(context,
                            ErrorCode::InventoryAuditFailure,
                            "sync completed without a synchronization summary");
        }
        begin_progress_phase(meter, Activity::Auditing);
        const auto audit = audit_remote_inventory(context.storage, context.key);
        if (!audit) {
            return std::unexpected(Error{
                .operation = context.operation,
                .code = ErrorCode::InventoryAuditFailure,
                .detail = audit.error(),
                .runtime = context.summary,
                .sync_completed = *summary,
            });
        }
        outcome->inventory_audit = *audit;
    }
    return outcome;
}

} // namespace

ExecutionResult run_sync(OperationContext& context,
                         const SyncOptions& options,
                         const std::function<void()>& on_mutation_start) {
    SynchronizationOutcome execution;
    auto result = track_execution(
        sync_operation(context, options, on_mutation_start, execution));
    auto& tracking = result.tracking;
    tracking.recovered =
        execution.recovery &&
        *execution.recovery != sync::coordinator::RecoveryResult::NoJournal;

    const SyncCompleted* completed = nullptr;
    using Status = state_storage::LocalExecutionStatus;
    if (result.response) {
        completed = std::get_if<SyncCompleted>(&result.response->data);
        if (completed) {
            const bool had_changes =
                completed->published || completed->uploaded > 0 ||
                completed->downloaded > 0 || completed->removed > 0 ||
                completed->renamed > 0 || completed->copied > 0 ||
                completed->created_dirs > 0 || completed->removed_dirs > 0;
            if (completed->partial) {
                tracking.status = Status::Partial;
            } else if (!had_changes) {
                tracking.status = Status::SucceededNoChanges;
            } else if (!completed->published) {
                tracking.status = Status::SucceededDownloadedOnly;
            } else {
                tracking.status = Status::Succeeded;
            }
        }
    } else {
        const auto& error = result.response.error();
        if (error.code == ErrorCode::InventoryAuditFailure &&
            error.sync_completed) {
            completed = &*error.sync_completed;
            tracking.status = Status::Failed;
            tracking.stage = "audit";
            tracking.flags |= profile_execution_flag_audit_failed_after_sync;
        }
    }
    if (completed) {
        tracking.commit_id = std::move(execution.accepted_commit_id);
        tracking.summary_a = completed->uploaded;
        tracking.summary_b = completed->downloaded;
        tracking.summary_c = completed->removed + completed->renamed;
        tracking.summary_bytes =
            completed->upload_bytes + completed->download_bytes;
        if (completed->published) {
            tracking.flags |= profile_execution_flag_published;
        }
    }
    return result;
}

} // namespace kasumi::application::detail
