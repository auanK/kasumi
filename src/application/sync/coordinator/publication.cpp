#include "publication.hpp"

#include "history_storage/remote_layout.hpp"
#include "detail.hpp"
#include "platform/cancellation.hpp"
#include "platform/clock.hpp"

#include <algorithm>
#include <exception>
#include <string>
#include <string_view>
#include <utility>

namespace kasumi::application::sync::coordinator::detail {
namespace {

struct CommitTimeDecision {
    std::int64_t created_at = 0;
    bool pruning_time_safe = true;
};

std::expected<CommitTimeDecision, Error>
choose_commit_time(const reconciliation::StorageState& storage,
                   std::int64_t local_now) {
    if (local_now <= 0) {
        return std::unexpected(make_error(ErrorCode::PublicationFailure,
                                          "invalid local commit timestamp"));
    }
    if (!storage.history_present) {
        return CommitTimeDecision{.created_at = local_now,
                                  .pruning_time_safe = true};
    }
    if (storage.logical_heads.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidInput,
                                          "history has no logical heads"));
    }

    std::int64_t newest_parent = 0;
    for (const auto& head : storage.logical_heads) {
        const auto found = std::ranges::find(
            storage.reachable_commits, head, &history::LoadedCommit::id);
        if (found == storage.reachable_commits.end()) {
            return std::unexpected(
                make_error(ErrorCode::InvalidInput,
                           "logical head is missing from reachable commits"));
        }
        newest_parent = std::max(newest_parent, found->commit.created_at);
    }

    return CommitTimeDecision{.created_at = std::max(local_now, newest_parent),
                              .pruning_time_safe = newest_parent <= local_now};
}

std::unexpected<CommitPublicationFailure> rollback_publication(Error error) {
    return std::unexpected(CommitPublicationFailure{
        std::move(error), CommitPublicationFailureAction::Rollback});
}

std::unexpected<CommitPublicationFailure>
keep_publication_journal(Error error) {
    return std::unexpected(CommitPublicationFailure{
        std::move(error), CommitPublicationFailureAction::KeepJournal});
}

} // namespace

std::expected<PendingCommitPublication, Error>
start_commit_publication(transport::Transport& storage,
                         std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                         const std::filesystem::path& workspace,
                         const reconciliation::StorageState& observed,
                         const Snapshot& candidate_shared_tree,
                         const history::StorageManifest& manifest,
                         history::CommitAuthorship authorship) {
    const auto local_now = platform::clock::unix_seconds();
    if (!local_now) {
        return std::unexpected(make_error(
            ErrorCode::PublicationFailure,
            "failed to read local commit timestamp: " + local_now.error()));
    }
    const auto commit_time = choose_commit_time(observed, *local_now);
    if (!commit_time) {
        return std::unexpected(commit_time.error());
    }

    auto prepared = publication::prepare_commit(candidate_shared_tree,
                                                observed.history_present,
                                                observed.generation,
                                                observed.logical_heads,
                                                commit_time->created_at,
                                                key,
                                                manifest,
                                                std::move(authorship));
    if (!prepared) {
        return std::unexpected(publication_error(prepared.error()));
    }

    auto commit = std::make_shared<const publication::PreparedCommit>(
        std::move(*prepared));
    try {
        const auto op_stop = platform::cancellation::current_stop_token();
        auto verified_object = std::async(
            std::launch::async,
            [&storage,
             key,
             layout = history_storage::derive_remote_layout(key),
             workspace,
             op_stop,
             commit]() -> publication::PublishObjectResult {
                const platform::cancellation::ScopedStopToken stop_scope{
                    op_stop};
                auto published = publication::publish_commit_object(
                    storage, layout, key, *commit, workspace);
                if (!published) {
                    return published;
                }
                auto verified =
                    publication::verify_commit_object(storage,
                                                      layout,
                                                      key,
                                                      *commit,
                                                      published->head,
                                                      workspace,
                                                      published->physical_hash);
                if (!verified) {
                    return std::unexpected(verified.error());
                }
                return published;
            });
        return PendingCommitPublication{
            .prepared = std::move(commit),
            .pruning_time_safe = commit_time->pruning_time_safe,
            .verified_object = std::move(verified_object)};
    } catch (const std::exception& exception) {
        return std::unexpected(make_error(
            ErrorCode::PublicationFailure,
            std::string{"failed to start commit upload: "} + exception.what()));
    }
}

std::expected<void, CommitPublicationFailure>
finish_commit_publication(PendingCommitPublication& pending,
                          transport::Transport& storage,
                          const history_storage::RemoteLayout& layout,
                          std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                          const std::filesystem::path& workspace,
                          const journal::Paths& paths,
                          transaction::Record& record,
                          journal::Session& journal_session) {
    if (!pending.verified_object.valid()) {
        return rollback_publication(
            make_error(ErrorCode::PublicationFailure,
                       "speculative commit publication was not initialized"));
    }

    const auto checkpoint = [&](transaction::Phase phase)
        -> std::expected<void, CommitPublicationFailure> {
        record.phase = phase;
        if (auto saved = save_record(paths,
                                     record,
                                     key,
                                     journal::SaveMode::Advance,
                                     &journal_session);
            !saved) {
            return keep_publication_journal(std::move(saved.error()));
        }
        return {};
    };

    record.commit_id = pending.prepared->commit_id;
    record.parent_ids = pending.prepared->commit.parents;
    if (auto saved = checkpoint(transaction::Phase::CommitPrepared); !saved) {
        return saved;
    }

    publication::PublishObjectResult published;
    try {
        published = pending.verified_object.get();
    } catch (const std::exception& exception) {
        return rollback_publication(
            make_error(ErrorCode::PublicationFailure,
                       std::string{"commit publication task failed: "} +
                           exception.what()));
    }
    if (!published) {
        return rollback_publication(publication_error(published.error()));
    }

    record.ciphertext_id = published->head.ciphertext_id;
    record.marker_id = published->marker_id;
    if (auto saved = checkpoint(transaction::Phase::CommitUploaded); !saved) {
        return saved;
    }
    if (auto saved = checkpoint(transaction::Phase::CommitVerified); !saved) {
        return saved;
    }

    const auto confirm_head_marker = [&](const publication::Error& failed,
                                         std::string_view stage)
        -> std::expected<void, CommitPublicationFailure> {
        auto inspected = publication::inspect_head_marker(
            storage, layout, published->head, workspace);
        if (!inspected) {
            return keep_publication_journal(
                indeterminate_publication(inspected.error(), stage));
        }
        if (*inspected != publication::HeadMarkerState::Valid) {
            return rollback_publication(publication_error(failed));
        }
        return {};
    };

    auto marker_published = publication::publish_head_marker(
        storage, layout, published->head, workspace);
    if (!marker_published) {
        if (auto confirmed = confirm_head_marker(marker_published.error(),
                                                 "head marker publication");
            !confirmed) {
            return confirmed;
        }
    }
    if (auto saved = checkpoint(transaction::Phase::HeadPublished); !saved) {
        return saved;
    }

    auto head_verified = publication::verify_head_marker(
        storage,
        layout,
        published->head,
        workspace,
        marker_published ? marker_published->physical_hash
                         : std::string_view{});
    if (!head_verified) {
        if (head_verified.error().code ==
            publication::ErrorCode::VerificationFailure) {
            return rollback_publication(
                publication_error(head_verified.error()));
        }
        if (auto confirmed = confirm_head_marker(head_verified.error(),
                                                 "head marker verification");
            !confirmed) {
            return confirmed;
        }
    }
    return checkpoint(transaction::Phase::HeadVerified);
}

} // namespace kasumi::application::sync::coordinator::detail
