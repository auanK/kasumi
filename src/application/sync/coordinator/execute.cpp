#include "application/sync/coordinator/coordinator.hpp"

#include "application/concurrency.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/scanner.hpp"
#include "application/progress.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "application/sync/mutation/detail.hpp"
#include "application/sync/mutation/fault_test.hpp"
#include "application/sync/publication.hpp"
#include "detail.hpp"
#include "download_execution.hpp"
#include "materialization.hpp"
#include "preparation.hpp"
#include "retention.hpp"
#include "finalization.hpp"
#include "publication.hpp"
#include "state.hpp"
#include "upload_execution.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "crypto/pack.hpp"
#include "platform/path.hpp"
#include "platform/perf_trace.hpp"
#include "platform/workspace.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <optional>
#include <ranges>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator {
namespace {

using detail::mutation_error;

bool is_storage_repair_operation(const reconciliation::Input& input,
                                 const reconciliation::Result& result,
                                 const kasumi::Operation& operation) noexcept {
    if (!result.requires_storage_repair || operation.action != Action::Upload ||
        !input.storage.history_present) {
        return false;
    }
    const auto expected_hash = hash_from_hex(operation.hash);
    const auto row = find_row(input.storage.tree,
                              platform::path::to_logical_utf8(operation.path));
    return expected_hash.has_value() && row != nullptr && !row->is_directory &&
           row->hash == *expected_hash && row->size == operation.size;
}

using detail::build_upload_layout_plan;

} // namespace

namespace {

std::expected<std::vector<bool>, Error>
uploads_to_replay(const transaction::Record& record,
                  const history::StorageManifest& target_manifest,
                  const std::vector<bool>& content_upload_required,
                  transport::Transport& storage,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  const platform::Workspace& workspace,
                  HashSet& invalid_chunks) {
    const auto layout = history_storage::derive_remote_layout(key);
    std::vector<bool> replay(record.progress.size());
    struct CheckedObject {
        bool verified;
        std::optional<std::uint64_t> size;
    };
    std::unordered_map<std::string, CheckedObject> checked_objects;
    for (std::size_t i = 0; i < record.progress.size(); ++i) {
        const auto& op = record.plan.operations[i];
        if (op.action != Action::Upload || !content_upload_required[i] ||
            record.progress[i].state != transaction::OperationState::Applied) {
            continue;
        }
        const auto hash = hash_from_hex(op.hash);
        if (!hash) {
            return std::unexpected(
                detail::make_error(ErrorCode::RecoveryConflict,
                                   "invalid checkpointed upload hash",
                                   i));
        }
        const auto verify = [&](const Hash& object_hash,
                                std::optional<std::uint64_t> size,
                                history_storage::ContentObjectKind kind)
            -> std::expected<bool, Error> {
            const auto raw_id =
                kind == history_storage::ContentObjectKind::Pack
                    ? crypto::pack_identifier(key, object_hash)
                : kind == history_storage::ContentObjectKind::Anchor
                    ? crypto::anchor_identifier(key, object_hash)
                    : crypto::content_identifier(key, object_hash);
            const auto identifier =
                history_storage::content_object(layout, raw_id);
            if (const auto prior = checked_objects.find(identifier);
                prior != checked_objects.end()) {
                return prior->second.verified && prior->second.size == size;
            }
            auto verified =
                detail::verify_existing_content(storage,
                                                key,
                                                identifier,
                                                hash_hex(object_hash),
                                                size,
                                                workspace,
                                                i,
                                                kind);
            if (verified) {
                checked_objects.emplace(identifier,
                                        CheckedObject{*verified, size});
            }
            return verified;
        };
        if (const auto* chunked =
                history::find_chunked_file(target_manifest, *hash)) {
            std::vector<crypto::pack::AnchorChunkDescriptor> descriptors;
            descriptors.reserve(chunked->chunks.size());
            for (const auto& c : chunked->chunks) {
                descriptors.push_back({.hash = c.hash, .size = c.size});
            }
            const auto anchor_idx =
                crypto::pack::select_anchor_chunk_index(descriptors);
            if (!anchor_idx || *anchor_idx >= chunked->chunks.size()) {
                return std::unexpected(detail::make_error(
                    ErrorCode::RecoveryConflict,
                    "invalid FastCDC manifest entry during upload replay",
                    i));
            }
            auto anchor_verified =
                verify(*hash,
                       op.size,
                       history_storage::ContentObjectKind::Anchor);
            if (!anchor_verified) {
                return std::unexpected(anchor_verified.error());
            }
            if (!*anchor_verified) {
                replay[i] = true;
            }
            for (std::size_t ci = 0; ci < chunked->chunks.size(); ++ci) {
                if (ci == *anchor_idx) {
                    continue;
                }
                const auto& chunk = chunked->chunks[ci];
                auto verified =
                    verify(chunk.hash,
                           chunk.size,
                           history_storage::ContentObjectKind::Chunk);
                if (!verified) {
                    return std::unexpected(verified.error());
                }
                if (!*verified) {
                    invalid_chunks.insert(chunk.hash);
                    replay[i] = true;
                }
            }
        } else {
            const auto* pack =
                history::find_packed_blob(target_manifest, *hash);
            auto verified =
                pack ? verify(pack->pack_hash,
                              std::nullopt,
                              history_storage::ContentObjectKind::Pack)
                     : verify(*hash,
                              op.size,
                              history_storage::ContentObjectKind::LooseFile);
            if (!verified) {
                return std::unexpected(verified.error());
            }
            replay[i] = !*verified;
        }
    }
    return replay;
}

} // namespace

std::string describe(const Error& error) {
    static constexpr std::array<std::pair<ErrorCode, std::string_view>, 14>
        names{{
            {ErrorCode::InvalidInput, "invalid_input"},
            {ErrorCode::JournalFailure, "journal_failure"},
            {ErrorCode::WorkspaceFailure, "workspace_failure"},
            {ErrorCode::MutationFailure, "mutation_failure"},
            {ErrorCode::RemoteContentMissing, "remote_content_missing"},
            {ErrorCode::PublicationFailure, "publication_failure"},
            {ErrorCode::DatabaseFailure, "database_failure"},
            {ErrorCode::CompositionMismatch, "composition_mismatch"},
            {ErrorCode::ObservationFailure, "observation_failure"},
            {ErrorCode::ConcurrentModification, "concurrent_modification"},
            {ErrorCode::RecoveryIndeterminate, "recovery_indeterminate"},
            {ErrorCode::RecoveryConflict, "recovery_conflict"},
            {ErrorCode::RecoveryRequired, "recovery_required"},
        }};
    const auto it = std::ranges::find(
        names, error.code, &std::pair<ErrorCode, std::string_view>::first);
    std::string result{it != names.end() ? it->second : "coordinator_error"};
    if (error.operation_index) {
        result += " operation " + std::to_string(*error.operation_index);
    }
    if (!error.detail.empty()) {
        result += ": " + error.detail;
    }
    return result;
}

std::expected<void, Error>
discard_staged_handoff(std::optional<StagedExecutionHandoff>& staged,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    if (!staged) {
        return {};
    }
    auto workspace = std::move(staged->workspace);
    staged.reset();
    return detail::remove_transaction_workspace(workspace, key);
}

std::expected<void, Error>
execute(const runtime::RuntimeData& runtime_data,
        transport::Transport& storage,
        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
        const reconciliation::Input& observed_input,
        const reconciliation::Result& reconciliation_result,
        observation::LocalObservationSession* session,
        StagedExecutionHandoff* staged_handoff,
        bool enable_micro_packs,
        history::CommitAuthorship authorship,
        std::string* accepted_commit_id,
        bool enforce_empty_local_guard,
        RetentionAdvancementPolicy retention_advancement) {
    auto* meter = session ? session->progress : nullptr;
    struct StagedHandoffGuard {
        StagedExecutionHandoff* handoff = nullptr;
        std::span<const std::uint8_t, crypto::KEY_SIZE> key;
        ~StagedHandoffGuard() noexcept {
            if (handoff != nullptr && handoff->workspace.has_value()) {
                static_cast<void>(detail::remove_transaction_workspace(
                    handoff->workspace, key));
                handoff->workspace.reset();
            }
        }
    } handoff_guard{staged_handoff, key};

    journal::Session journal_session;
    auto prepared_execution = detail::prepare_execution(runtime_data,
                                                        storage,
                                                        key,
                                                        observed_input,
                                                        reconciliation_result,
                                                        journal_session,
                                                        staged_handoff,
                                                        enforce_empty_local_guard,
                                                        meter);
    if (!prepared_execution) {
        return std::unexpected(prepared_execution.error());
    }
    const auto* paths = &prepared_execution->paths;
    auto* record = &prepared_execution->record;
    auto& transaction_workspace = prepared_execution->workspace;
    const auto& workspace = *transaction_workspace;
    const auto& local_roots = prepared_execution->local_roots;
    const auto& content_upload_required =
        prepared_execution->required_content_uploads;
    const auto& type_changes = prepared_execution->type_changes;
    const auto save_active_record = [&](journal::SaveMode mode =
                                            journal::SaveMode::Advance) {
        return detail::save_record(
            *paths, *record, key, mode, &journal_session);
    };
    const auto advance_phase =
        [&](transaction::Phase phase) -> std::expected<void, Error> {
        record->phase = phase;
        return save_active_record();
    };
    const auto rollback_local = [&]() {
        return detail::rollback_transaction(
            *paths, *record, transaction_workspace, local_roots, key);
    };
    const auto rollback_terminal = [&]() {
        return detail::rollback_transaction(*paths,
                                            *record,
                                            transaction_workspace,
                                            local_roots,
                                            key,
                                            &journal_session);
    };
    const auto fail_terminal = [&](Error original) {
        return detail::fail_after_rollback(rollback_terminal(),
                                           std::move(original));
    };

    if (meter &&
        std::ranges::any_of(record->plan.operations, [](const auto& operation) {
            return operation.action == Action::Upload;
        })) {
        begin_progress_phase(*meter, Activity::Staging);
    }
    auto layout_plan = build_upload_layout_plan(runtime_data,
                                                storage,
                                                key,
                                                observed_input,
                                                reconciliation_result,
                                                *record,
                                                content_upload_required,
                                                enable_micro_packs);
    if (!layout_plan) {
        return fail_terminal(layout_plan.error());
    }
    HashSet invalid_chunks{0, hash_key};
    std::vector<bool> replay_uploads(record->progress.size());
    if (prepared_execution->resumed && record->publication_required) {
        auto replay = uploads_to_replay(*record,
                                        layout_plan->target_manifest,
                                        content_upload_required,
                                        storage,
                                        key,
                                        workspace,
                                        invalid_chunks);
        if (!replay) {
            return std::unexpected(replay.error());
        }
        replay_uploads = std::move(*replay);
    }

    const auto publication_workspace = runtime_data.database_path.parent_path();
    std::optional<detail::PendingCommitPublication> pending_publication;
    if (record->publication_required) {
        auto started = detail::start_commit_publication(
            storage,
            key,
            publication_workspace,
            observed_input.storage,
            reconciliation_result.candidate_shared_tree,
            layout_plan->target_manifest,
            std::move(authorship));
        if (!started) {
            return fail_terminal(std::move(started.error()));
        }
        pending_publication.emplace(std::move(*started));
    }

    std::vector<std::size_t> apply_order;
    apply_order.reserve(record->plan.operations.size());
    std::vector<bool> in_apply_order(record->plan.operations.size(), false);
    if (!record->publication_required &&
        reconciliation_result.requires_storage_repair) {
        for (std::size_t index = 0; index < record->plan.operations.size();
             ++index) {
            if (content_upload_required[index] &&
                is_storage_repair_operation(observed_input,
                                            reconciliation_result,
                                            record->plan.operations[index])) {
                apply_order.push_back(index);
                in_apply_order[index] = true;
            }
        }
    }
    std::vector<std::size_t> remaining_operations;
    remaining_operations.reserve(record->plan.operations.size());
    for (std::size_t index = 0; index < record->plan.operations.size();
         ++index) {
        if (!content_upload_required[index] ||
            (record->progress[index].state ==
                 transaction::OperationState::Applied &&
             !replay_uploads[index])) {
            record->progress[index].state =
                transaction::OperationState::Applied;
            continue;
        }
        if (!in_apply_order[index]) {
            remaining_operations.push_back(index);
        }
    }
    detail::order_local_copies(record->plan.operations, remaining_operations);
    std::stable_partition(remaining_operations.begin(),
                          remaining_operations.end(),
                          [&](std::size_t index) {
                              return record->plan.operations[index].action !=
                                     Action::DeleteLocalDirectory;
                          });
    detail::order_local_type_changes(type_changes, remaining_operations);
    for (const auto index : remaining_operations) {
        apply_order.push_back(index);
    }

    std::vector<bool> awaiting_apply_progress;
    if (meter) {
        awaiting_apply_progress.resize(record->plan.operations.size());
        for (const auto index : apply_order) {
            awaiting_apply_progress[index] = true;
        }
        record_progress_applied(
            *meter, record->plan.operations.size() - apply_order.size());
    }
    const auto report_applied = [&](std::span<const std::size_t> indices) {
        if (meter) {
            std::size_t completed = 0;
            for (const auto index : indices) {
                if (awaiting_apply_progress[index]) {
                    awaiting_apply_progress[index] = false;
                    ++completed;
                }
            }
            record_progress_applied(*meter, completed);
        }
    };

    const auto mark_applied =
        [&](std::size_t index) -> std::expected<void, Error> {
        record->progress[index].state = transaction::OperationState::Applied;
        if (record->plan.operations[index].action == Action::MoveLocal ||
            record->plan.operations[index].action == Action::CopyLocal ||
            is_logical_mutation(record->plan.operations[index].action)) {
            return {};
        }
        return save_active_record();
    };

    const auto has_applied_uploads = [&]() noexcept {
        for (std::size_t current = 0; current < record->plan.operations.size();
             ++current) {
            if (record->plan.operations[current].action == Action::Upload &&
                record->progress[current].state ==
                    transaction::OperationState::Applied) {
                return true;
            }
        }
        return false;
    };

    const auto fail_mutation = [&](std::size_t index,
                                   const mutation::MutationError& failure)
        -> std::expected<void, Error> {
        for (std::size_t current = index;
             current < record->plan.operations.size();
             ++current) {
            if (record->plan.operations[current].action == Action::MoveLocal &&
                record->progress[current].state ==
                    transaction::OperationState::BackupCreated) {
                record->progress[current].state =
                    transaction::OperationState::Prepared;
            }
        }
        if (failure.code == mutation::MutationErrorCode::DestinationConflict) {
            // Keep completed peers; the next Sync reobserves the tree.
            for (std::size_t current = 0;
                 current < record->plan.operations.size();
                 ++current) {
                if (is_local_mutation(
                        record->plan.operations[current].action) &&
                    !(record->plan.operations[current].action ==
                          Action::MoveLocal &&
                      current < index &&
                      record->progress[current].state ==
                          transaction::OperationState::Applied)) {
                    record->progress[current].state =
                        transaction::OperationState::Prepared;
                }
            }
            return detail::fail_after_rollback(
                rollback_local(),
                detail::make_error(
                    ErrorCode::ConcurrentModification,
                    "local destination changed before mutation; completed "
                    "local "
                    "effects were retained and the transaction was cleared; "
                    "reobserve and retry: " +
                        mutation::describe(failure),
                    index));
        }
        if (failure.code == mutation::MutationErrorCode::RemoteContentMissing) {
            return detail::fail_after_rollback(rollback_local(),
                                               mutation_error(failure));
        }
        if (!record->publication_required &&
            is_storage_repair_operation(observed_input,
                                        reconciliation_result,
                                        record->plan.operations[index])) {
            return std::unexpected(mutation_error(failure));
        }
        if (record->publication_required &&
            record->phase <= transaction::Phase::CommitPrepared &&
            has_applied_uploads()) {
            if (transaction_workspace) {
                std::error_code ec;
                std::filesystem::remove_all(
                    transaction_workspace->root / "upload-batches", ec);
            }
            return std::unexpected(mutation_error(failure));
        }
        return detail::fail_after_rollback(rollback_local(),
                                           mutation_error(failure));
    };

    const auto parallelism = application::content_concurrency();
    const auto dependencies =
        mutation::detail::destination_dependencies(record->plan.operations);
    std::vector<std::optional<mutation::DestinationPrecondition>> destinations(
        record->plan.operations.size());
    const auto prepare_destination =
        [&](std::size_t index) -> std::expected<void, Error> {
        if (type_changes[index] == detail::TypeChangeStep::Install &&
            record->progress[index].state ==
                transaction::OperationState::Pending) {
            auto prepared = detail::prepare_type_change_install(
                *record, index, local_roots, workspace);
            if (!prepared) {
                return fail_terminal(prepared.error());
            }
            if (auto checkpoint = save_active_record(); !checkpoint) {
                return checkpoint;
            }
        }
        auto condition = mutation::detail::effective_destination(
            *record, index, dependencies);
        if (!condition)
            return std::unexpected(
                detail::make_error(ErrorCode::RecoveryConflict,
                                   mutation::describe(condition.error()),
                                   index));
        destinations[index] = std::move(*condition);
        return {};
    };
    detail::DownloadExecutionState downloads{record->plan.operations,
                                             apply_order};
    for (std::size_t position = 0; position < apply_order.size();) {
        const auto first = apply_order[position];
        const auto& first_operation = record->plan.operations[first];
        const bool is_content_install =
            first_operation.action == Action::CopyLocal;
        if (auto prepared = prepare_destination(first); !prepared)
            return std::unexpected(prepared.error());
        if (first_operation.action == Action::Download) {
            std::size_t end = position + 1;
            while (end < apply_order.size() &&
                   record->plan.operations[apply_order[end]].action ==
                       Action::Download) {
                ++end;
            }
            for (std::size_t i = position + 1; i < end; ++i) {
                if (auto prepared = prepare_destination(apply_order[i]);
                    !prepared) {
                    return std::unexpected(prepared.error());
                }
            }

            auto downloaded = detail::apply_download_run(
                std::span<const std::size_t>{apply_order}.subspan(
                    position, end - position),
                observed_input.storage.storage_manifest,
                *record,
                local_roots,
                storage,
                key,
                workspace,
                destinations,
                parallelism,
                downloads,
                [&] { return save_active_record(); },
                report_applied,
                meter);
            if (!downloaded) {
                return std::unexpected(downloaded.error());
            }
            if (*downloaded) {
                return fail_mutation((*downloaded)->index, (*downloaded)->error);
            }
            position = end;
            continue;
        }
        if (record->plan.operations[first].action != Action::Upload) {
            const auto& operation = first_operation;
            if (meter && is_content_install) {
                begin_progress_phase(
                    *meter, Activity::Installing, 1, 0, &operation.path);
            }
            auto applied = mutation::apply_operation(
                record->plan.operations[first],
                first,
                local_roots,
                storage,
                key,
                workspace,
                record->progress[first],
                mutation::DownloadCacheMode::None,
                destinations[first] ? &*destinations[first] : nullptr);
            if (!applied) {
                return fail_mutation(first, applied.error());
            }
            auto marked = mark_applied(first);
            if (!marked) {
                return std::unexpected(marked.error());
            }
            if (meter && is_content_install)
                progress_add(meter->work);
            report_applied({&first, 1});
            ++position;
            continue;
        }

        std::size_t end = position;
        while (end < apply_order.size() &&
               record->plan.operations[apply_order[end]].action ==
                   Action::Upload) {
            ++end;
        }
        auto uploaded = detail::apply_upload_run(
            std::span<const std::size_t>{apply_order}.subspan(
                position, end - position),
            {.layout = *layout_plan,
             .live_manifest = observed_input.storage.storage_manifest,
             .missing_objects = reconciliation_result.missing_objects,
             .invalid_chunks = invalid_chunks,
             .replay_uploads = replay_uploads},
            *paths,
            *record,
            journal_session,
            local_roots,
            storage,
            key,
            workspace,
            parallelism,
            fail_mutation,
            report_applied,
            meter);
        if (!uploaded) {
            return std::unexpected(uploaded.error());
        }
        position = end;
    }
    if (record->phase < transaction::Phase::LocalChangesApplied) {
        record->phase = transaction::Phase::LocalChangesApplied;
    }
    auto saved = save_active_record();
    if (!saved)
        return std::unexpected(saved.error());

    mutation_fault_test::hit("after-MoveLocal-consolidated-checkpoint");

    if (meter) {
        begin_progress_phase(*meter, Activity::Verifying);
    }
    auto verified = detail::verify_local_materialization(
        *record, observed_input, reconciliation_result, local_roots, session);
    if (!verified) {
        return fail_terminal(verified.error());
    }

    if (const auto* found = *verified) {
        return detail::finalize_local_only(
            *prepared_execution,
            journal_session,
            runtime_data.database_path,
            key,
            observed_input,
            session,
            *found,
            reconciliation_result.pending_materializations,
            accepted_commit_id,
            meter);
    }

    if (!pending_publication) {
        return fail_terminal(detail::make_error(
            ErrorCode::PublicationFailure,
            "speculative commit publication was not initialized"));
    }
    if (meter) {
        notify_progress(*meter, SyncProgress{.stage = SyncStage::Publishing});
    }
    const auto layout = history_storage::derive_remote_layout(key);
    auto published_head = detail::finish_commit_publication(
        *pending_publication,
        storage,
        layout,
        key,
        publication_workspace,
        *paths,
        *record,
        journal_session,
        observed_input.storage,
        session ? session->observed_retention : std::nullopt,
        {.min_history_depth = runtime_data.min_history_depth,
         .min_history_age_hours = runtime_data.min_history_age_hours},
        retention_advancement == RetentionAdvancementPolicy::ExclusivePublisher &&
            pending_publication->pruning_time_safe);
    if (!published_head) {
        auto failure = std::move(published_head.error());
        if (failure.action == detail::CommitPublicationFailureAction::Rollback) {
            return fail_terminal(std::move(failure.error));
        }
        return std::unexpected(std::move(failure.error));
    }
    const auto& prepared_commit = *pending_publication->prepared;

    if (meter) {
        notify_progress(*meter, SyncProgress{.stage = SyncStage::Finalizing});
    }
    const auto accepted_meta = publication::make_accepted_commit_meta(
        prepared_commit.commit_id, prepared_commit.commit);
    if (auto saved_state = detail::save_state_checked(
            runtime_data.database_path,
            state_storage::StoredState{
                .tree = prepared_commit.commit.tree,
                .height = prepared_commit.commit.height,
                .commit_id = prepared_commit.commit_id,
                .ciphertext_id = record->ciphertext_id,
                .history_root = record->history_root,
                .head_object_id = record->head_object_id,
                .retention_id = record->retention_id,
                .retention_sequence = record->retention_sequence,
                .pending_materializations =
                    reconciliation_result.pending_materializations,
                .storage_manifest = prepared_commit.commit.storage},
            accepted_meta);
        !saved_state) {
        return std::unexpected(saved_state.error());
    }
    if (accepted_commit_id != nullptr) {
        *accepted_commit_id = prepared_commit.commit_id;
    }
    if (session != nullptr) {
        session->observed_retention = published_head->retention;
    }
    if (auto saved_phase = advance_phase(transaction::Phase::DatabaseCommitted);
        !saved_phase) {
        return std::unexpected(saved_phase.error());
    }

    std::vector<history_storage::retention::VerifiedHead> all_heads;
    std::vector<history::LoadedCommit> all_commits =
        observed_input.storage.reachable_commits;
    all_commits.push_back(history::LoadedCommit{
        .id = prepared_commit.commit_id,
        .commit = prepared_commit.commit,
    });
    if (observed_input.storage.history_present) {
        if (session != nullptr && !session->observed_heads.empty()) {
            all_heads = session->observed_heads;
        } else {
            auto loaded = history_storage::load_history_scoped(
                storage, key, publication_workspace);
            if (!loaded) {
                return std::unexpected(detail::indeterminate_publication(
                    loaded.error(), "HEAD cleanup"));
            }
            all_heads = std::move(loaded->verified_heads);
            for (auto& commit : loaded->commits) {
                const auto existing = std::ranges::find(
                    all_commits, commit.id, &history::LoadedCommit::id);
                if (existing == all_commits.end()) {
                    all_commits.push_back(std::move(commit));
                } else if (existing->commit.parents.empty() &&
                           !commit.commit.parents.empty()) {
                    *existing = std::move(commit);
                }
            }
        }
    }
    if (std::ranges::find(all_heads,
                          published_head->object_identifier,
                          &history_storage::retention::VerifiedHead::object_identifier) ==
        all_heads.end()) {
        all_heads.push_back(*published_head);
    }
    const std::array<std::string, 1> surviving_active{
        prepared_commit.commit_id};
    auto post_prune = publication::prune_obsolete_heads(
        storage,
        layout,
        all_heads,
        published_head->retention,
        surviving_active,
        all_commits);
    if (!post_prune) {
        return std::unexpected(detail::indeterminate_publication(
            post_prune.error(), "HEAD cleanup"));
    }
    if (auto saved_phase = advance_phase(transaction::Phase::CleanupCompleted);
        !saved_phase) {
        return std::unexpected(saved_phase.error());
    }
    return detail::finish_transaction_cleanup(
        *paths, transaction_workspace, key, &journal_session);
}

} // namespace kasumi::application::sync::coordinator
