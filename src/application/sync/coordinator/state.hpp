#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_STATE_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_STATE_HPP

#include "history_storage/retention.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "core/history.hpp"
#include "core/transaction/types.hpp"
#include "state_storage/database.hpp"

#include <expected>
#include <filesystem>
#include <optional>
#include <string_view>

namespace kasumi::application::sync::coordinator::detail {

// Initializes state.db (if needed) and persists the committed StoredState,
// optionally updating accepted_commit_meta in the same SQLite transaction.
std::expected<void, Error> save_state_checked(
    const std::filesystem::path& database_path,
    const state_storage::StoredState& state,
    const std::optional<state_storage::AcceptedCommitMeta>& accepted_meta =
        std::nullopt);

enum class LocalRecoveryState {
    ObservedBase,
    TargetCommitted
};

// Classifies the database before its commit checkpoint. The journal may lag
// behind an already committed database.
std::expected<LocalRecoveryState, Error>
inspect_local_recovery_state(const std::filesystem::path& database_path,
                             const transaction::Record& record);

std::expected<void, Error>
verify_local_recovery_state(const std::filesystem::path& database_path,
                            const transaction::Record& record);

// Advances an observed base to an authenticated publication, or recognizes
// the already committed target when recovery interrupted after the write.
std::expected<void, Error> persist_recovered_publication(
    const std::filesystem::path& database_path,
    const transaction::Record& record,
    const history::LoadedCommit& commit,
    const std::optional<history_storage::retention::RetentionReference>&
        accepted_retention,
    std::string_view head_object_id = {});

std::expected<void, Error>
verify_recovered_publication(const std::filesystem::path& database_path,
                             const transaction::Record& record,
                             const history::LoadedCommit& commit);

} // namespace kasumi::application::sync::coordinator::detail

#endif
