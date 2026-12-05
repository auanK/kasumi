#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_EPOCHS_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_EPOCHS_HPP

#include "history_storage/epoch.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"

#include <expected>
#include <filesystem>
#include <optional>
#include <span>

namespace kasumi::application::sync::coordinator::detail {

std::expected<void, Error>
validate_epoch_policy_presence(const reconciliation::StorageState& observed);

std::expected<history_storage::epoch::SealedEpoch, Error>
prepare_pruning_epoch(transaction::Record& record,
                      history_storage::epoch::RetentionPolicy policy,
                      const history_storage::epoch::EpochPlan& plan,
                      const std::string& previous_vault_id,
                      std::uint64_t previous_sequence,
                      const std::string& previous_epoch_id,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key);

// Publishes any Epoch required by this commit and returns the authenticated
// reference to persist with the database state.
std::expected<std::optional<history_storage::epoch::Reference>, Error>
publish_transaction_epoch(
    const journal::Paths& paths,
    transaction::Record& record,
    journal::Session& journal_session,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    const reconciliation::StorageState& observed,
    const publication::PreparedCommit& prepared_commit,
    history_storage::epoch::RetentionPolicy genesis_policy,
    bool allow_pruning);

// Validate the journal's exact pruning Epoch before authenticating the HEAD.
std::expected<std::optional<history_storage::epoch::Reference>, Error>
authenticate_uploaded_pruning_epoch(
    const transaction::Record& record,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root);

// Continue Epoch checkpoints after authenticating the HEAD and resolve the
// reference to use if the database still needs to be committed.
std::expected<std::optional<history_storage::epoch::Reference>, Error>
resume_transaction_epoch(
    const journal::Paths& paths,
    transaction::Record& record,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    history_storage::epoch::RetentionPolicy genesis_policy,
    std::optional<history_storage::epoch::Reference> pruning_epoch);

} // namespace kasumi::application::sync::coordinator::detail

#endif
