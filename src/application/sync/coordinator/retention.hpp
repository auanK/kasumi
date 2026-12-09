#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_RETENTION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_RETENTION_HPP

#include "history_storage/retention.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/publication.hpp"

#include <expected>
#include <filesystem>
#include <optional>
#include <span>

namespace kasumi::application::sync::coordinator::detail {

std::expected<void, Error>
validate_retention_policy_presence(const reconciliation::StorageState& observed);

std::expected<history_storage::retention::VerifiedRetention, Error>
prepare_commit_retention(
    const reconciliation::StorageState& observed,
    const std::optional<history_storage::retention::VerifiedRetention>&
        observed_retention,
    const publication::PreparedCommit& prepared_commit,
    history_storage::retention::RetentionPolicy genesis_policy,
    bool allow_pruning,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root);

} // namespace kasumi::application::sync::coordinator::detail

#endif
