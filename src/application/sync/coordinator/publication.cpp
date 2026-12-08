#include "publication.hpp"

#include "history_storage/remote_layout.hpp"
#include "detail.hpp"
#include "platform/cancellation.hpp"
#include "platform/clock.hpp"
#include "retention.hpp"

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
                                                observed.history_root,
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

std::expected<history_storage::retention::VerifiedHead, CommitPublicationFailure>
finish_commit_publication(
    PendingCommitPublication& pending,
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace,
    const journal::Paths& paths,
    transaction::Record& record,
    journal::Session& journal_session,
    const reconciliation::StorageState& observed,
    const std::optional<history_storage::retention::VerifiedRetention>&
        observed_retention,
    history_storage::retention::RetentionPolicy genesis_policy,
    bool allow_pruning) {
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

    auto prepared_retention =
        prepare_commit_retention(observed,
                                 observed_retention,
                                 *pending.prepared,
                                 genesis_policy,
                                 allow_pruning,
                                 storage,
                                 key,
                                 workspace);
    if (!prepared_retention) {
        return rollback_publication(std::move(prepared_retention.error()));
    }

    const auto ref = prepared_retention->reference();
    record.commit_id = pending.prepared->commit_id;
    record.parent_ids = pending.prepared->commit.parents;
    record.history_root = prepared_retention->state.history_root;
    record.retention_id = ref.retention_id;
    record.retention_sequence = ref.sequence;
    record.retention_min_history_depth =
        prepared_retention->state.policy.min_history_depth;
    record.retention_min_history_age_hours =
        prepared_retention->state.policy.min_history_age_hours;
    if (auto saved = checkpoint(transaction::Phase::CommitPrepared); !saved) {
        return std::unexpected(std::move(saved.error()));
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
    if (auto saved = checkpoint(transaction::Phase::CommitUploaded); !saved) {
        return std::unexpected(std::move(saved.error()));
    }

    history_storage::retention::HeadCertificate cert{
        .commit_id = record.commit_id,
        .ciphertext_id = record.ciphertext_id,
        .retention = prepared_retention->state,
    };
    auto sealed = history_storage::retention::seal_head(cert, key);
    if (!sealed) {
        return rollback_publication(
            make_error(ErrorCode::PublicationFailure, sealed.error().detail));
    }

    record.head_object_id =
        history_storage::head_object(layout, sealed->reference);

    if (auto saved = checkpoint(transaction::Phase::CommitVerified); !saved) {
        return std::unexpected(std::move(saved.error()));
    }

    const auto confirm_head_object = [&](const publication::Error& failed,
                                         std::string_view stage)
        -> std::expected<void, CommitPublicationFailure> {
        auto inspected = publication::inspect_head(
            storage, layout, key, sealed->reference, workspace);
        if (!inspected) {
            return keep_publication_journal(
                indeterminate_publication(inspected.error(), stage));
        }
        if (*inspected != publication::HeadObjectState::Valid) {
            return rollback_publication(publication_error(failed));
        }
        return {};
    };

    auto head_published =
        publication::publish_head(storage, layout, key, *sealed, workspace);
    if (!head_published) {
        if (auto confirmed = confirm_head_object(
                head_published.error(), "head publication");
            !confirmed) {
            return std::unexpected(std::move(confirmed.error()));
        }
    }
    if (auto saved = checkpoint(transaction::Phase::HeadPublished); !saved) {
        return std::unexpected(std::move(saved.error()));
    }

    auto head_verified = publication::verify_head(
        storage,
        layout,
        key,
        cert,
        sealed->reference,
        workspace,
        head_published ? head_published->physical_hash : std::string_view{});
    if (!head_verified) {
        if (head_verified.error().code ==
            publication::ErrorCode::VerificationFailure) {
            return rollback_publication(
                publication_error(head_verified.error()));
        }
        if (auto confirmed = confirm_head_object(
                head_verified.error(), "head verification");
            !confirmed) {
            return std::unexpected(std::move(confirmed.error()));
        }
    }
    if (auto saved = checkpoint(transaction::Phase::HeadVerified); !saved) {
        return std::unexpected(std::move(saved.error()));
    }

    return history_storage::retention::VerifiedHead{
        .object_identifier = record.head_object_id,
        .physical = sealed->reference,
        .certificate = std::move(cert),
        .retention = std::move(*prepared_retention),
    };
}

} // namespace kasumi::application::sync::coordinator::detail
