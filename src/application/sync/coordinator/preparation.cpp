#include "preparation.hpp"

#include "application/progress.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "core/hasher.hpp"
#include "core/reconciliation/plan.hpp"
#include "platform/path.hpp"
#include "retention.hpp"

#include <algorithm>
#include <cstddef>
#include <format>
#include <string>
#include <unordered_set>
#include <utility>

namespace kasumi::application::sync::coordinator {

bool has_local_sync_entries(const reconciliation::Input& input) noexcept {
    return std::ranges::any_of(input.local_tree.rows, [](const NodeRow& row) {
        return !row.path.empty();
    });
}

std::expected<void, Error>
check_empty_local_deletion_guard(const std::filesystem::path& local_dir,
                                 const reconciliation::Input& input,
                                 const reconciliation::Result& result) {
    if (has_local_sync_entries(input)) {
        return {};
    }
    const auto deletions = std::ranges::count_if(
        sync_plan_operations(result.plan), [](const auto& op) {
            return op.action == Action::DeleteRemote ||
                   op.action == Action::DeleteRemoteDirectory;
        });
    if (deletions > 0) {
        const bool has_physical_entries =
            !input.local_physical_evidence.directories.empty() &&
            !input.local_physical_evidence.directories.front().physically_empty;
        const auto detail =
            has_physical_entries
                ? std::format(
                      "refusing to delete {} remote entries because all local "
                      "entries in '{}' are excluded by .kasumiignore or "
                      "skipped "
                      "(review your ignore rules before syncing, or pass "
                      "--allow-empty-local to propagate deletions)",
                      deletions,
                      platform::path::to_utf8(local_dir))
                : std::format(
                      "refusing to delete {} remote entries because local "
                      "directory '{}' has no synchronized entries (verify "
                      "mounted "
                      "storage or pass --allow-empty-local to propagate "
                      "deletions)",
                      deletions,
                      platform::path::to_utf8(local_dir));
        return std::unexpected(Error{
            .code = ErrorCode::ObservationFailure,
            .detail = detail,
            .empty_local_blocked = true,
        });
    }
    return {};
}

namespace detail {
namespace {

bool same_operation(const kasumi::Operation& left,
                    const kasumi::Operation& right) noexcept {
    return left.action == right.action && left.path == right.path &&
           left.hash == right.hash && left.alt_path == right.alt_path &&
           left.size == right.size &&
           left.exclusive_destination == right.exclusive_destination &&
           left.expected_source_identity == right.expected_source_identity;
}

bool same_plan(const SyncPlan& left, const SyncPlan& right) noexcept {
    if (left.target_generation != right.target_generation ||
        left.offsets != right.offsets ||
        left.operations.size() != right.operations.size()) {
        return false;
    }
    return std::ranges::equal(
        left.operations, right.operations, same_operation);
}

std::vector<bool> required_content_uploads(const reconciliation::Input& input,
                                           const reconciliation::Result& result,
                                           const SyncPlan& plan) {
    std::unordered_set<std::string> available;
    if (input.storage.history_present) {
        for (const auto& row : input.storage.tree.rows) {
            if (!row.is_directory &&
                !result.missing_objects.contains(row.hash)) {
                available.insert(hash_hex(row.hash) + ':' +
                                 std::to_string(row.size));
            }
        }
    }

    std::vector<bool> required(plan.operations.size(), true);
    for (std::size_t index = 0; index < plan.operations.size(); ++index) {
        const auto& operation = plan.operations[index];
        if (operation.action != Action::Upload) {
            continue;
        }
        auto content_identity =
            operation.hash + ':' + std::to_string(operation.size);
        if (input.verified_remote_content_objects.contains(content_identity)) {
            available.insert(std::move(content_identity));
            required[index] = false;
            continue;
        }
        required[index] = available.insert(std::move(content_identity)).second;
    }
    return required;
}

bool same_result(const reconciliation::Result& left,
                 const reconciliation::Result& right) noexcept {
    return same_plan(left.plan, right.plan) &&
           left.missing_objects == right.missing_objects &&
           std::ranges::equal(left.pending_storage_rows,
                              right.pending_storage_rows) &&
           std::ranges::equal(left.pending_materializations,
                              right.pending_materializations) &&
           left.missing_content_paths_without_local_source ==
               right.missing_content_paths_without_local_source &&
           left.observed_storage_generation ==
               right.observed_storage_generation &&
           left.target_generation == right.target_generation &&
           left.recovering_missing_history ==
               right.recovering_missing_history &&
           left.has_conflicts == right.has_conflicts &&
           left.requires_local_mutation == right.requires_local_mutation &&
           left.requires_storage_repair == right.requires_storage_repair &&
           left.candidate_shared_tree == right.candidate_shared_tree &&
           left.shared_tree_changed == right.shared_tree_changed &&
           left.requires_publication == right.requires_publication &&
           left.requires_state_commit == right.requires_state_commit;
}

std::expected<void, Error>
validate_execution_composition(const reconciliation::Input& input,
                               const reconciliation::Result& result) {
    auto expected = reconciliation::reconcile(input);
    if (!expected) {
        return std::unexpected(make_error(ErrorCode::CompositionMismatch,
                                          "input cannot reproduce result: " +
                                              expected.error().detail));
    }
    if (!same_result(*expected, result)) {
        return std::unexpected(
            make_error(ErrorCode::CompositionMismatch,
                       "reconciliation input and result do not match"));
    }
    return {};
}

} // namespace

std::expected<PreparedExecution, Error>
prepare_execution(const runtime::RuntimeData& runtime_data,
                  const transport::Transport& storage,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  const reconciliation::Input& observed_input,
                  const reconciliation::Result& reconciliation_result,
                  journal::Session& journal_session,
                  StagedExecutionHandoff* staged_handoff,
                  bool enforce_empty_local_guard,
                  ProgressMeter* meter) {
    if (runtime_data.local_dir.empty() || runtime_data.database_path.empty() ||
        !transport::valid(storage) ||
        !reconciliation::has_safe_paths(reconciliation_result.plan)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, "invalid transaction input"));
    }

    if (enforce_empty_local_guard) {
        if (auto guarded = check_empty_local_deletion_guard(
                runtime_data.local_dir, observed_input, reconciliation_result);
            !guarded) {
            return std::unexpected(guarded.error());
        }
    }

    auto composition =
        validate_execution_composition(observed_input, reconciliation_result);
    if (!composition) {
        return std::unexpected(composition.error());
    }
    auto retention_policy_presence =
        validate_retention_policy_presence(observed_input.storage);
    if (!retention_policy_presence) {
        return std::unexpected(retention_policy_presence.error());
    }

    auto paths = make_journal_paths(runtime_data);
    if (!paths) {
        return std::unexpected(paths.error());
    }
    auto existing = journal::load(*paths, key, &journal_session);
    if (!existing) {
        return std::unexpected(journal_error(existing.error()));
    }
    auto profile = profile_directory(runtime_data);
    if (!profile) {
        return std::unexpected(profile.error());
    }
    std::string observed_head_id;
    if (reconciliation_result.requires_publication) {
        if (observed_input.base_state_present) {
            observed_head_id = observed_input.base_commit_id;
        }
    } else {
        if (observed_input.storage.logical_heads.size() != 1) {
            return std::unexpected(make_error(
                ErrorCode::InvalidInput,
                "local-only execution requires exactly one logical head"));
        }
        observed_head_id = observed_input.storage.logical_heads.front();
    }
    std::vector<std::string> observed_pending_paths;
    observed_pending_paths.reserve(
        observed_input.pending_materializations.size());
    for (const auto& row : observed_input.pending_materializations) {
        observed_pending_paths.push_back(row.path);
    }
    std::vector<std::string> pending_paths;
    pending_paths.reserve(
        reconciliation_result.pending_materializations.size());
    for (const auto& row : reconciliation_result.pending_materializations) {
        pending_paths.push_back(row.path);
    }
    const auto observed_base_id = observed_input.base_state_present
                                      ? observed_input.base_commit_id
                                      : std::string{};

    std::optional<transaction::Record> record_storage;
    std::optional<platform::Workspace> handoff_workspace;
    std::vector<transaction::OperationProgress> handoff_progress;
    if (*existing) {
        if ((*existing)->publication_required ==
                reconciliation_result.requires_publication &&
            (*existing)->local_generation == observed_input.local_generation &&
            (*existing)->storage_generation ==
                observed_input.storage.generation &&
            (*existing)->observed_base_id == observed_base_id &&
            (*existing)->observed_pending_paths == observed_pending_paths &&
            (*existing)->pending_paths == pending_paths &&
            std::ranges::equal((*existing)->plan.operations,
                               reconciliation_result.plan.operations,
                               same_operation)) {
            record_storage = std::move(**existing);
        } else {
            auto& stale = **existing;
            if (!stale.publication_required ||
                stale.phase >= transaction::Phase::CommitPrepared ||
                has_local_rollback_work(stale)) {
                return std::unexpected(make_error(
                    ErrorCode::RecoveryRequired, "pending transaction exists"));
            }
            auto stale_workspace =
                open_transaction_workspace(*profile, stale.operation_id, key);
            if (!stale_workspace) {
                return std::unexpected(stale_workspace.error());
            }
            // The new plan was observed before any mutation from this record.
            if (auto discarded =
                    rollback_transaction(*paths,
                                         stale,
                                         *stale_workspace,
                                         LocalRoots::from_runtime(runtime_data),
                                         key);
                !discarded) {
                return std::unexpected(discarded.error());
            }
            journal::invalidate_session(journal_session);
            existing->reset();
        }
    }
    if (!record_storage) {
        auto record =
            journal::create_record(observed_input.local_generation,
                                   observed_input.storage.generation,
                                   reconciliation_result.plan,
                                   reconciliation_result.requires_publication,
                                   std::move(observed_head_id));
        if (!record) {
            return std::unexpected(journal_error(record.error()));
        }
        record_storage = std::move(*record);
        record_storage->observed_base_id = observed_base_id;
        record_storage->observed_pending_paths =
            std::move(observed_pending_paths);
        record_storage->pending_paths = std::move(pending_paths);
        if (staged_handoff != nullptr &&
            staged_handoff->workspace.has_value() &&
            staged_handoff->progress.size() ==
                record_storage->plan.operations.size()) {
            record_storage->operation_id =
                std::move(staged_handoff->operation_id);
            handoff_workspace = std::move(staged_handoff->workspace);
            staged_handoff->workspace.reset();
            handoff_progress = std::move(staged_handoff->progress);
        }
    }
    auto& record = record_storage;
    auto content_upload_required = required_content_uploads(
        observed_input, reconciliation_result, record->plan);
    if (meter) {
        for (std::size_t i = 0; i < record->plan.operations.size(); ++i) {
            const auto& op = record->plan.operations[i];
            if (op.action == Action::Upload && !content_upload_required[i]) {
                progress_add(meter->bytes_reused, op.size);
            }
        }
    }

    auto saved = save_record(
        *paths, *record, key, journal::SaveMode::Advance, &journal_session);
    if (!saved) {
        if (handoff_workspace.has_value()) {
            static_cast<void>(
                remove_transaction_workspace(handoff_workspace, key));
        }
        return std::unexpected(saved.error());
    }
    std::expected<platform::Workspace, Error> workspace =
        handoff_workspace.has_value()
            ? std::expected<platform::Workspace, Error>{std::move(
                  *handoff_workspace)}
            : create_transaction_workspace(*profile, record->operation_id, key);
    if (!workspace) {
        return std::unexpected(workspace.error());
    }
    auto local_roots = LocalRoots::from_runtime(runtime_data);
    std::optional<platform::Workspace> transaction_workspace{
        std::move(*workspace)};

    const bool use_handoff_progress =
        handoff_progress.size() == record->plan.operations.size();
    auto type_changes = local_type_changes(record->plan.operations);
    for (std::size_t index = 0; index < record->plan.operations.size();
         ++index) {
        const auto& current_progress = use_handoff_progress
                                           ? handoff_progress[index]
                                           : record->progress[index];
        if (type_changes[index] == TypeChangeStep::Install &&
            current_progress.state == transaction::OperationState::Pending) {
            continue;
        }
        auto prepared =
            mutation::prepare_operation(record->plan.operations[index],
                                        index,
                                        local_roots,
                                        *transaction_workspace,
                                        current_progress,
                                        record->plan.operations);
        if (!prepared) {
            return fail_after_rollback(
                rollback_transaction(
                    *paths, *record, transaction_workspace, local_roots, key),
                mutation_error(prepared.error()));
        }
        record->progress[index] = *prepared;
    }
    // A resumed CommitPrepared record must keep its publication identity valid.
    if (record->phase < transaction::Phase::FilesStaged) {
        record->phase = transaction::Phase::FilesStaged;
    }
    saved = save_record(
        *paths, *record, key, journal::SaveMode::Advance, &journal_session);
    if (!saved)
        return std::unexpected(saved.error());

    return PreparedExecution{.paths = std::move(*paths),
                             .record = std::move(*record),
                             .workspace = std::move(transaction_workspace),
                             .local_roots = std::move(local_roots),
                             .required_content_uploads =
                                 std::move(content_upload_required),
                             .type_changes = std::move(type_changes),
                             .resumed = existing->has_value()};
}

} // namespace detail
} // namespace kasumi::application::sync::coordinator
