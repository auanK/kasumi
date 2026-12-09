#include "core/transaction/types.hpp"

#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <utility>

namespace kasumi::transaction {

namespace {

bool valid_pending_paths(const std::vector<std::string>& paths) noexcept {
    constexpr std::size_t maximum_pending_count = 1'000'000;
    constexpr std::size_t maximum_path_size = 4096;
    if (paths.size() > maximum_pending_count) {
        return false;
    }
    std::string_view previous;
    for (const auto& path : paths) {
        if (path.size() > maximum_path_size || !valid_logical_path(path) ||
            (!previous.empty() && !path_less(previous, path))) {
            return false;
        }
        previous = path;
    }
    return true;
}

bool valid_local_only_phase(Phase phase) noexcept {
    switch (phase) {
        case Phase::Started:
        case Phase::FilesStaged:
        case Phase::LocalChangesApplied:
        case Phase::DatabaseCommitted:
        case Phase::CleanupCompleted:
            return true;
        default:
            return false;
    }
}

} // namespace

bool valid(Phase phase) noexcept {
    return phase >= Phase::Started && phase <= Phase::CleanupCompleted;
}

bool valid(OperationState state) noexcept {
    return state >= OperationState::Pending && state <= OperationState::Applied;
}

bool valid_transaction_id(std::string_view value) noexcept {
    return value.size() == transaction_id_hex_size && is_lowercase_hex(value);
}

bool valid(const Record& record) noexcept {
    const bool commit_required =
        record.publication_required && record.phase >= Phase::CommitPrepared;
    const bool object_required =
        record.publication_required && record.phase >= Phase::CommitUploaded;
    const bool head_required =
        record.publication_required && record.phase >= Phase::HeadPublished;
    const bool head_allowed =
        record.publication_required && record.phase >= Phase::CommitVerified;
    if (!valid_transaction_id(record.operation_id) || !valid(record.phase) ||
        !valid_sync_plan(record.plan) ||
        record.local_generation > record.storage_generation ||
        record.storage_generation ==
            std::numeric_limits<std::uint64_t>::max() ||
        (record.publication_required && !record.observed_head_id.empty() &&
         !kasumi::history::valid_commit_id(record.observed_head_id)) ||
        (!record.observed_base_id.empty() &&
         !kasumi::history::valid_commit_id(record.observed_base_id)) ||
        !valid_pending_paths(record.observed_pending_paths) ||
        !valid_pending_paths(record.pending_paths) ||
        (!record.publication_required &&
         (!kasumi::history::valid_commit_id(record.observed_head_id) ||
          !valid_local_only_phase(record.phase))) ||
        (!commit_required &&
         (!record.commit_id.empty() || !record.ciphertext_id.empty() ||
          !record.head_object_id.empty() || !record.parent_ids.empty() ||
          !record.history_root.empty() || !record.retention_id.empty() ||
          record.retention_sequence != 0 ||
          record.retention_min_history_depth != 0 ||
          record.retention_min_history_age_hours != 0)) ||
        (commit_required &&
         (!kasumi::history::valid_commit_id(record.commit_id) ||
          !kasumi::history::valid_commit_id(record.history_root) ||
          !kasumi::history::valid_commit_id(record.retention_id) ||
          record.retention_min_history_depth == 0 ||
          record.retention_min_history_depth > history::maximum_graph_depth ||
          record.retention_min_history_age_hours == 0)) ||
        (object_required &&
         !kasumi::history::valid_commit_id(record.ciphertext_id)) ||
        (!object_required && !record.ciphertext_id.empty()) ||
        (head_required && record.head_object_id.empty()) ||
        (!head_allowed && !record.head_object_id.empty()) ||
        (record.publication_required &&
         ((record.storage_generation != 0 ||
           record.plan.target_generation != 0) &&
          record.plan.target_generation != record.storage_generation + 1)) ||
        (!record.publication_required &&
         record.plan.target_generation != record.storage_generation) ||
        record.progress.size() != sync_plan_size(record.plan)) {
        return false;
    }
    if (commit_required) {
        if (record.parent_ids.size() > history::maximum_parent_count ||
            !std::ranges::is_sorted(record.parent_ids) ||
            std::ranges::adjacent_find(record.parent_ids) !=
                record.parent_ids.end() ||
            std::ranges::any_of(record.parent_ids, [](std::string_view id) {
                return !history::valid_commit_id(id);
            })) {
            return false;
        }
    }
    for (const auto& operation : record.plan.operations) {
        if (!has_safe_paths(operation)) {
            return false;
        }
    }

    std::uint32_t next_backup = 0;
    const auto no_backup = std::numeric_limits<std::uint32_t>::max();
    for (std::size_t index = 0; index < sync_plan_size(record.plan); ++index) {
        if (!valid(record.progress[index].state))
            return false;
        const auto expected =
            is_local_mutation(record.plan.operations[index].action)
                ? next_backup++
                : no_backup;
        if (record.progress[index].backup_slot != expected)
            return false;
    }
    return true;
}

std::expected<Record, std::string> make_record(std::string transaction_id,
                                               std::uint64_t local_generation,
                                               std::uint64_t storage_generation,
                                               SyncPlan plan,
                                               bool publication_required,
                                               std::string observed_head_id) {
    if (!valid_sync_plan(plan)) {
        return std::unexpected("invalid transaction plan");
    }
    Record record{
        .operation_id = std::move(transaction_id),
        .phase = Phase::Started,
        .publication_required = publication_required,
        .observed_head_id = std::move(observed_head_id),
        .local_generation = local_generation,
        .storage_generation = storage_generation,
        .plan = std::move(plan),
    };
    record.progress.resize(sync_plan_size(record.plan));

    std::uint32_t backup_slot = 0;
    const auto no_backup = std::numeric_limits<std::uint32_t>::max();
    for (std::size_t index = 0; index < sync_plan_size(record.plan); ++index) {
        record.progress[index].backup_slot =
            is_local_mutation(record.plan.operations[index].action)
                ? backup_slot++
                : no_backup;
    }

    if (!valid(record)) {
        return std::unexpected("invalid transaction record");
    }
    return record;
}

} // namespace kasumi::transaction
