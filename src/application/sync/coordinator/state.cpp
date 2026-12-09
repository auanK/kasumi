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
    const std::optional<history_storage::retention::RetentionReference>&
        accepted_retention,
    std::string_view head_object_id) {
    const auto retention_id =
        accepted_retention ? accepted_retention->retention_id : std::string{};
    const auto retention_sequence =
        accepted_retention ? accepted_retention->sequence : 0;
    const auto& resolved_head_object =
        head_object_id.empty() ? std::string_view{record.head_object_id}
                               : head_object_id;
    if (!state_storage::initialize(database_path)) {
        return std::unexpected(make_error(ErrorCode::DatabaseFailure,
                                          "failed to initialize state.db"));
    }
    auto current = state_storage::load_state(database_path);
    if (!current) {
        return std::unexpected(
            make_error(ErrorCode::DatabaseFailure, current.error()));
    }
    if (*current && !(*current)->history_root.empty() &&
        (*current)->history_root != commit.commit.history_root) {
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            "remote history_root regressed relative to locally accepted state"));
    }
    if (*current && !(*current)->retention_id.empty() &&
        (retention_id.empty() ||
         retention_sequence < (*current)->retention_sequence ||
         (retention_sequence == (*current)->retention_sequence &&
          retention_id != (*current)->retention_id))) {
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            "remote retention regressed relative to locally accepted state"));
    }
    auto target_pending =
        resolve_pending_paths(commit.commit.tree, record.pending_paths);
    if (!target_pending) {
        return std::unexpected(target_pending.error());
    }
    if (*current && (*current)->commit_id == commit.id &&
        (*current)->height == commit.commit.height &&
        (*current)->tree == commit.commit.tree &&
        (*current)->history_root == commit.commit.history_root &&
        same_pending_paths((*current)->pending_materializations,
                           record.pending_paths) &&
        (retention_id.empty() || (*current)->retention_id == retention_id)) {
        return {};
    }
    if (!matches_observed_base_state(*current, record)) {
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            "state.db does not match the pending publication transition"));
    }
    return save_state_checked(
        database_path,
        state_storage::StoredState{
            .tree = commit.commit.tree,
            .height = commit.commit.height,
            .commit_id = commit.id,
            .ciphertext_id = record.ciphertext_id,
            .history_root = commit.commit.history_root,
            .head_object_id = std::string{resolved_head_object},
            .retention_id = retention_id,
            .retention_sequence = retention_sequence,
            .pending_materializations = std::move(*target_pending),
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
        (*current)->history_root != commit.commit.history_root ||
        !same_pending_paths((*current)->pending_materializations,
                            record.pending_paths) ||
        (*current)->pending_materializations != *expected_pending ||
        (!record.retention_id.empty() && !(*current)->retention_id.empty() &&
         (*current)->retention_id != record.retention_id)) {
        return std::unexpected(committed_state_mismatch());
    }
    return {};
}

} // namespace kasumi::application::sync::coordinator::detail
