#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_PUBLICATION_RECOVERY_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_PUBLICATION_RECOVERY_HPP

#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "core/history.hpp"

#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>

namespace kasumi::application::sync::coordinator::detail {

enum class RecoveryPublication {
    VisibleHead,
    RequireAncestryProof
};

struct RecoveredPublication {
    history::LoadedCommit commit;
    std::optional<history_storage::retention::VerifiedRetention> retention;
    std::string head_object_id;
};

// An empty result permits rollback before a durable HEAD checkpoint. A
// database-committed record can proceed without a HEAD if ancestry is proven.
std::expected<std::optional<RecoveryPublication>, Error>
inspect_interrupted_publication(
    const transaction::Record& record,
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root);

// Authenticates the exact commit referenced by the journal and advances any
// missing publication checkpoints through HeadVerified.
std::expected<RecoveredPublication, Error> authenticate_recovered_publication(
    const journal::Paths& paths,
    transaction::Record& record,
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    RecoveryPublication publication_evidence);

} // namespace kasumi::application::sync::coordinator::detail

#endif
