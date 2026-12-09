#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_CONTENT_RECOVERY_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_CONTENT_RECOVERY_HPP

#include "application/local_roots.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "core/history.hpp"
#include "platform/workspace.hpp"

#include <expected>
#include <filesystem>
#include <optional>
#include <span>

namespace kasumi::application::sync::coordinator::detail {

// Uses the journal's pinned history to verify or repair its content, then
// returns the manifest needed to replay dependent local mutations.
std::expected<history::StorageManifest, Error> resume_pending_storage_repairs(
    const journal::Paths& paths,
    transaction::Record& record,
    const std::optional<platform::Workspace>& workspace,
    const std::filesystem::path& database_path,
    const LocalRoots& local_roots,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key);

// Replays outstanding local operations and checkpoints their applied state.
std::expected<void, Error> resume_pending_local_mutations(
    const journal::Paths& paths,
    transaction::Record& record,
    const std::optional<platform::Workspace>& workspace,
    const history::StorageManifest& manifest,
    const LocalRoots& local_roots,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key);

} // namespace kasumi::application::sync::coordinator::detail

#endif
