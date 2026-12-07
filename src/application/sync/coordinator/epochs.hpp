#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_EPOCHS_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_EPOCHS_HPP

#include "history_storage/retention.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"

#include <expected>
#include <filesystem>
#include <optional>
#include <span>

namespace kasumi::application::sync::coordinator::detail {

std::expected<void, Error>
validate_retention_policy_presence(const reconciliation::StorageState& observed);

std::expected<history_storage::retention::RetentionState, Error>
prepare_genesis_retention_state(
    const transaction::Record& record,
    history_storage::retention::RetentionPolicy policy,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key);

} // namespace kasumi::application::sync::coordinator::detail

#endif
