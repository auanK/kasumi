#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_PUBLICATION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_PUBLICATION_HPP

#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"

#include <expected>
#include <filesystem>
#include <future>
#include <memory>
#include <span>

namespace kasumi::application::sync::coordinator::detail {

struct PendingCommitPublication {
    std::shared_ptr<const publication::PreparedCommit> prepared;
    bool pruning_time_safe;
    std::future<publication::PublishObjectResult> verified_object;
};

enum class CommitPublicationFailureAction {
    Rollback,
    KeepJournal
};

struct CommitPublicationFailure {
    Error error;
    CommitPublicationFailureAction action;
};

// The asynchronous object transfer can overlap content work. The task owns
// its prepared commit and borrows storage until the future is joined.
std::expected<PendingCommitPublication, Error>
start_commit_publication(transport::Transport& storage,
                         std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                         const std::filesystem::path& workspace,
                         const reconciliation::StorageState& observed,
                         const Snapshot& candidate_shared_tree,
                         const history::StorageManifest& manifest,
                         history::CommitAuthorship authorship);

// Called after content verification. Checkpoints the commit and marker before
// the caller can publish an epoch or advance the database.
std::expected<void, CommitPublicationFailure>
finish_commit_publication(PendingCommitPublication& pending,
                          transport::Transport& storage,
                          const history_storage::RemoteLayout& layout,
                          std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                          const std::filesystem::path& workspace,
                          const journal::Paths& paths,
                          transaction::Record& record,
                          journal::Session& journal_session);

} // namespace kasumi::application::sync::coordinator::detail

#endif
