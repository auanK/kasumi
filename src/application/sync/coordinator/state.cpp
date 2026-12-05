#include "state.hpp"

#include "application/sync/publication.hpp"
#include "detail.hpp"

#include <cstddef>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {
namespace {

bool same_pending_paths(std::span<const NodeRow> rows,
                        std::span<const std::string> paths) noexcept {
    if (rows.size() != paths.size()) {
        return false;
    }
    for (std::size_t index = 0; index < rows.size(); ++index) {
        if (rows[index].path != paths[index]) {
            return false;
        }
    }
    return true;
}

std::expected<std::vector<NodeRow>, Error>
resolve_pending_paths(const Snapshot& tree,
                      std::span<const std::string> paths) {
    std::vector<NodeRow> rows;
    rows.reserve(paths.size());
    for (const auto& path : paths) {
        const auto* row = find_row(tree, path);
        if (row == nullptr || row->is_directory) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "journal pending path is absent from authenticated commit"));
        }
        rows.push_back(*row);
    }
    return rows;
}

bool matches_observed_base_state(
    const std::optional<state_storage::StoredState>& current,
    const transaction::Record& record) noexcept {
    return current ? !record.observed_base_id.empty() &&
                         current->commit_id == record.observed_base_id &&
                         current->height == record.local_generation &&
                         same_pending_paths(current->pending_materializations,
                                            record.observed_pending_paths)
                   : record.observed_base_id.empty() &&
                         record.observed_pending_paths.empty();
}

bool matches_local_recovery_target(
    const std::optional<state_storage::StoredState>& current,
    const transaction::Record& record) noexcept {
    return current && current->commit_id == record.observed_head_id &&
           current->height == record.storage_generation &&
           same_pending_paths(current->pending_materializations,
                              record.pending_paths);
}

Error committed_state_mismatch() {
    return make_error(ErrorCode::RecoveryConflict,
                      "committed state does not match journal pending intent");
}

} // namespace

std::expected<void, Error> save_state_checked(
    const std::filesystem::path& database_path,
    const state_storage::StoredState& state,
    const std::optional<state_storage::AcceptedCommitMeta>& accepted_meta) {
    if (!state_storage::initialize(database_path)) {
        return std::unexpected(
            make_error(ErrorCode::DatabaseFailure, "failed to save state.db"));
    }
    const bool saved =
        accepted_meta.has_value()
            ? state_storage::save_state(database_path, state, *accepted_meta)
            : state_storage::save_state(database_path, state);
    if (!saved) {
        return std::unexpected(
            make_error(ErrorCode::DatabaseFailure, "failed to save state.db"));
    }
    return {};
}

std::expected<LocalRecoveryState, Error>
inspect_local_recovery_state(const std::filesystem::path& database_path,
                             const transaction::Record& record) {
    auto current = state_storage::load_state(database_path);
    if (!current) {
        return std::unexpected(
            make_error(ErrorCode::DatabaseFailure, current.error()));
    }
    if (matches_local_recovery_target(*current, record)) {
        return LocalRecoveryState::TargetCommitted;
    }
    if (matches_observed_base_state(*current, record)) {
        return LocalRecoveryState::ObservedBase;
    }
    return std::unexpected(
        make_error(ErrorCode::RecoveryConflict,
                   "state.db matches neither old nor target pending state"));
}

std::expected<void, Error>
verify_local_recovery_state(const std::filesystem::path& database_path,
                            const transaction::Record& record) {
    auto current = state_storage::load_state(database_path);
    if (!current || !matches_local_recovery_target(*current, record)) {
        return std::unexpected(committed_state_mismatch());
    }
    return {};
}

std::expected<void, Error> persist_recovered_publication(
    const std::filesystem::path& database_path,
    const transaction::Record& record,
    const history::LoadedCommit& commit,
    const std::optional<history_storage::epoch::Reference>& accepted_epoch) {
    const auto epoch_id =
        accepted_epoch ? accepted_epoch->epoch_id : std::string{};
    const auto epoch_sequence = accepted_epoch ? accepted_epoch->sequence : 0;
    if (!state_storage::initialize(database_path)) {
        return std::unexpected(make_error(ErrorCode::DatabaseFailure,
                                          "failed to initialize state.db"));
    }
    auto current = state_storage::load_state(database_path);
    if (!current) {
        return std::unexpected(
            make_error(ErrorCode::DatabaseFailure, current.error()));
    }
    if (*current && !(*current)->epoch_id.empty() &&
        (epoch_id.empty() || epoch_sequence < (*current)->epoch_sequence ||
         (epoch_sequence == (*current)->epoch_sequence &&
          epoch_id != (*current)->epoch_id))) {
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            "remote Epoch regressed relative to locally accepted Epoch"));
    }
    auto target_pending =
        resolve_pending_paths(commit.commit.tree, record.pending_paths);
    if (!target_pending) {
        return std::unexpected(target_pending.error());
    }
    if (*current && (*current)->commit_id == commit.id &&
        (*current)->height == commit.commit.height &&
        (*current)->tree == commit.commit.tree &&
        same_pending_paths((*current)->pending_materializations,
                           record.pending_paths) &&
        (epoch_id.empty() || (*current)->epoch_id == epoch_id)) {
        return {};
    }
    if (!matches_observed_base_state(*current, record)) {
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            "state.db does not match the pending publication transition"));
    }
    return save_state_checked(
        database_path,
        state_storage::StoredState{.tree = commit.commit.tree,
                                   .height = commit.commit.height,
                                   .commit_id = commit.id,
                                   .ciphertext_id = record.ciphertext_id,
                                   .epoch_id = epoch_id,
                                   .epoch_sequence = epoch_sequence,
                                   .pending_materializations =
                                       std::move(*target_pending),
                                   .storage_manifest = commit.commit.storage},
        publication::make_accepted_commit_meta(commit.id, commit.commit));
}

std::expected<void, Error>
verify_recovered_publication(const std::filesystem::path& database_path,
                             const transaction::Record& record,
                             const history::LoadedCommit& commit) {
    auto expected_pending =
        resolve_pending_paths(commit.commit.tree, record.pending_paths);
    if (!expected_pending) {
        return std::unexpected(expected_pending.error());
    }
    auto current = state_storage::load_state(database_path);
    if (!current || !*current || (*current)->commit_id != commit.id ||
        (*current)->height != commit.commit.height ||
        (*current)->tree != commit.commit.tree ||
        !same_pending_paths((*current)->pending_materializations,
                            record.pending_paths) ||
        (*current)->pending_materializations != *expected_pending ||
        (!record.epoch_id.empty() && !(*current)->epoch_id.empty() &&
         (*current)->epoch_id != record.epoch_id)) {
        return std::unexpected(committed_state_mismatch());
    }
    return {};
}

} // namespace kasumi::application::sync::coordinator::detail
