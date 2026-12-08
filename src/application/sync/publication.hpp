#ifndef KASUMI_APPLICATION_SYNC_PUBLICATION_HPP
#define KASUMI_APPLICATION_SYNC_PUBLICATION_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/publication.hpp"
#include "core/history.hpp"
#include "crypto/file_crypto.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace kasumi::application::sync::publication {

// Types used by publication stages (aliased to history_storage errors).
using ErrorCode = history_storage::ErrorCode;
using Error = history_storage::Error;

// Commit and identifier used in publication.
struct PreparedCommit {
    history::Commit commit;
    std::string commit_id;
};

// Count of removed obsolete HEAD objects.
struct PruneHeadsResult {
    std::size_t removed_heads = 0;
};

// Types used by publication stages.
using PrepareResult = std::expected<PreparedCommit, Error>;
using PublishResult = std::expected<history_storage::PublishedCommit, Error>;
using history_storage::HeadObjectInspection;
using history_storage::HeadObjectState;
using history_storage::PublishHeadResult;
using history_storage::PublishObjectResult;
using ReachableResult =
    std::expected<std::optional<history::LoadedCommit>, Error>;
using PruneHeadsExpected = std::expected<PruneHeadsResult, Error>;

// Assembles and validates the next history commit.
PrepareResult
prepare_commit(Snapshot tree,
               bool history_present,
               std::string history_root,
               std::uint64_t observed_height,
               std::span<const std::string> logical_heads,
               std::int64_t created_at,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               history::StorageManifest storage = {},
               history::CommitAuthorship authorship = {});

// Builds an AcceptedCommitMeta record from a validated commit (unauthored
// commits yield CommitOriginOperation::Unknown and empty machine identity).
state_storage::AcceptedCommitMeta
make_accepted_commit_meta(std::string_view commit_id,
                          const history::Commit& commit);

// Publishes only the encrypted commit object.
PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      const history_storage::RemoteLayout& layout,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const PreparedCommit& prepared,
                      const std::filesystem::path& workspace_root);
PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const PreparedCommit& prepared,
                      const std::filesystem::path& workspace_root);

// Confirms integrity of the published object.
std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     const history_storage::RemoteLayout& layout,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const PreparedCommit& prepared,
                     const history_storage::HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash = {});
std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const PreparedCommit& prepared,
                     const history_storage::HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash = {});

// Publishes the sealed K2 HEAD object that makes the commit visible.
inline PublishHeadResult
publish_head(transport::Transport& storage,
             const history_storage::RemoteLayout& layout,
             std::span<const std::uint8_t, crypto::KEY_SIZE> key,
             const history_storage::retention::SealedHead& sealed,
             const std::filesystem::path& workspace_root) {
    return history_storage::publish_head_scoped(
        storage, layout, key, sealed, workspace_root);
}

using history_storage::inspect_head;
using history_storage::list_remote_head_identifiers;
using history_storage::verify_head;

// Publishes the commit object and its sealed K2 HEAD object.
PublishResult
publish_commit(transport::Transport& storage,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               const PreparedCommit& prepared,
               const history_storage::retention::RetentionState& retention,
               const std::filesystem::path& workspace_root);

// Finds and validates a reachable commit by identifier.
ReachableResult
find_reachable_commit(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      std::string_view commit_id);

// Safely removes obsolete ancestral HEAD objects governed by retention policy.
PruneHeadsExpected prune_obsolete_heads(
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const history_storage::retention::VerifiedHead> all_heads,
    const history_storage::retention::VerifiedRetention& consensus_retention,
    std::span<const std::string> surviving_active_commit_ids,
    std::span<const history::LoadedCommit> commits);

} // namespace kasumi::application::sync::publication

#endif
