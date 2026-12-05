#include "finalization.hpp"

#include "history_storage/remote_layout.hpp"
#include "application/progress.hpp"
#include "application/sync/publication.hpp"
#include "preparation.hpp"
#include "state.hpp"

#include <algorithm>
#include <initializer_list>
#include <optional>

namespace kasumi::application::sync::coordinator::detail {

std::expected<void, Error>
finalize_local_only(PreparedExecution& execution,
                    journal::Session& journal_session,
                    const std::filesystem::path& database_path,
                    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                    const reconciliation::Input& observed_input,
                    const history::LoadedCommit& head,
                    const std::vector<NodeRow>& pending_materializations,
                    std::string* accepted_commit_id,
                    ProgressMeter* meter) {
    auto& record = execution.record;
    std::string ciphertext_id = record.ciphertext_id;
    if (ciphertext_id.empty()) {
        auto it =
            std::ranges::find(observed_input.storage.marked_heads, head.id);
        if (it != observed_input.storage.marked_heads.end()) {
            const auto layout = history_storage::derive_remote_layout(key);
            for (const auto& identifier :
                 observed_input.storage.marked_head_identifiers) {
                const auto parsed =
                    history_storage::parse_marker_object(layout, identifier);
                if (parsed && parsed->commit_id == head.id) {
                    ciphertext_id = parsed->ciphertext_id;
                    break;
                }
            }
        }
    }
    if (meter) {
        notify_progress(*meter, SyncProgress{.stage = SyncStage::Finalizing});
    }
    std::optional<state_storage::AcceptedCommitMeta> accepted_meta;
    if (head.commit.created_at > 0 ||
        history::has_commit_authorship(head.commit.authorship) ||
        !observed_input.base_state_present ||
        head.id != observed_input.base_commit_id) {
        accepted_meta =
            publication::make_accepted_commit_meta(head.id, head.commit);
    }
    if (auto saved_state = save_state_checked(
            database_path,
            state_storage::StoredState{
                .tree = head.commit.tree,
                .height = head.commit.height,
                .commit_id = head.id,
                .ciphertext_id = ciphertext_id,
                .epoch_id = observed_input.storage.epoch_id,
                .epoch_sequence = observed_input.storage.epoch_sequence,
                .pending_materializations = pending_materializations,
                .storage_manifest = head.commit.storage},
            accepted_meta);
        !saved_state) {
        auto rolled = rollback_transaction(execution.paths,
                                           record,
                                           execution.workspace,
                                           execution.local_roots,
                                           key,
                                           &journal_session);
        if (!rolled) {
            return std::unexpected(
                make_error(ErrorCode::RecoveryConflict,
                           saved_state.error().detail +
                               "; rollback failed: " + rolled.error().detail));
        }
        return std::unexpected(saved_state.error());
    }
    if (accepted_commit_id != nullptr) {
        *accepted_commit_id = head.id;
    }
    for (const auto phase : {transaction::Phase::DatabaseCommitted,
                             transaction::Phase::CleanupCompleted}) {
        record.phase = phase;
        if (auto saved = save_record(execution.paths,
                                     record,
                                     key,
                                     journal::SaveMode::Advance,
                                     &journal_session);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    return finish_transaction_cleanup(
        execution.paths, execution.workspace, key, &journal_session);
}

} // namespace kasumi::application::sync::coordinator::detail
