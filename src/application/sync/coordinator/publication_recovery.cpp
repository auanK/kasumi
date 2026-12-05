#include "publication_recovery.hpp"

#include "history_storage/history_storage.hpp"
#include "application/sync/publication.hpp"
#include "detail.hpp"

#include <algorithm>
#include <utility>

namespace kasumi::application::sync::coordinator::detail {
namespace {

std::expected<history::LoadedCommit, Error>
load_published_commit(const transaction::Record& record,
                      const history_storage::HeadReference& reference,
                      transport::Transport& storage,
                      const history_storage::RemoteLayout& layout,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      bool require_ancestral) {
    std::optional<history::LoadedCommit> reachable;
    if (require_ancestral) {
        auto loaded =
            history_storage::load_history(storage, key, workspace_root);
        if (!loaded) {
            if (loaded.error().code ==
                    history_storage::ErrorCode::TransportFailure ||
                loaded.error().code ==
                    history_storage::ErrorCode::WorkspaceFailure) {
                return std::unexpected(indeterminate_publication(
                    loaded.error(), "pruned ancestral commit"));
            }
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "cannot authenticate pruned head commit against invalid "
                "remote history: " +
                    loaded.error().detail));
        }
        const auto found = std::ranges::find(
            loaded->commits, record.commit_id, &history::LoadedCommit::id);
        if (found == loaded->commits.end()) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "published commit is not reachable as an authenticated "
                "ancestor"));
        }
        const bool has_authenticated_descendant = std::ranges::any_of(
            loaded->commits, [&](const history::LoadedCommit& candidate) {
                return std::ranges::contains(candidate.commit.parents,
                                             record.commit_id);
            });
        if (!has_authenticated_descendant) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "published commit marker is absent without an authenticated "
                "descendant"));
        }
        reachable = *found;
    } else {
        auto found = publication::find_reachable_commit(
            storage, key, workspace_root, record.commit_id);
        if (!found) {
            return std::unexpected(
                indeterminate_publication(found.error(), "published commit"));
        }
        if (!*found) {
            return std::unexpected(
                make_error(ErrorCode::RecoveryConflict,
                           "published commit is not reachable"));
        }
        reachable = std::move(*found);
    }
    if (reachable->commit.parents != record.parent_ids) {
        return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                          "published commit parents mismatch"));
    }
    const publication::PreparedCommit prepared{.commit = reachable->commit,
                                               .commit_id = record.commit_id};
    auto verified = publication::verify_commit_object(
        storage, layout, key, prepared, reference, workspace_root);
    if (!verified) {
        if (require_ancestral &&
            verified.error().code != publication::ErrorCode::TransportFailure &&
            verified.error().code != publication::ErrorCode::WorkspaceFailure) {
            return std::unexpected(
                make_error(ErrorCode::RecoveryConflict,
                           "pruned ancestral commit verification failed: " +
                               verified.error().detail));
        }
        return std::unexpected(indeterminate_publication(
            verified.error(), "published commit verification"));
    }
    return *reachable;
}

} // namespace

std::expected<std::optional<RecoveryPublication>, Error>
inspect_interrupted_publication(const transaction::Record& record,
                                transport::Transport& storage,
                                const history_storage::RemoteLayout& layout,
                                const std::filesystem::path& workspace_root) {
    const history_storage::HeadReference reference{
        .commit_id = record.commit_id, .ciphertext_id = record.ciphertext_id};
    auto marker = publication::inspect_head_marker(
        storage, layout, reference, workspace_root);
    if (!marker) {
        return std::unexpected(indeterminate_publication(
            marker.error(), "head marker visibility"));
    }
    if (*marker == publication::HeadMarkerState::Valid) {
        return RecoveryPublication::VisibleHead;
    }
    if (record.phase < transaction::Phase::HeadPublished) {
        return std::nullopt;
    }
    if (*marker == publication::HeadMarkerState::Absent &&
        record.phase == transaction::Phase::DatabaseCommitted) {
        return RecoveryPublication::RequireAncestryProof;
    }
    return std::unexpected(
        make_error(ErrorCode::RecoveryConflict,
                   "journal says head was published but marker is not valid"));
}

std::expected<history::LoadedCommit, Error> authenticate_recovered_publication(
    const journal::Paths& paths,
    transaction::Record& record,
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    RecoveryPublication publication_evidence) {
    const history_storage::HeadReference reference{
        .commit_id = record.commit_id, .ciphertext_id = record.ciphertext_id};
    auto commit = load_published_commit(
        record,
        reference,
        storage,
        layout,
        key,
        workspace_root,
        publication_evidence == RecoveryPublication::RequireAncestryProof);
    if (!commit) {
        return std::unexpected(commit.error());
    }

    if (record.phase < transaction::Phase::CommitVerified) {
        if (auto saved = save_recovery_phase(
                paths, record, transaction::Phase::CommitVerified, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    if (record.phase < transaction::Phase::HeadPublished) {
        if (auto saved = save_recovery_phase(
                paths, record, transaction::Phase::HeadPublished, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    if (record.phase < transaction::Phase::HeadVerified) {
        auto marker_verified = publication::verify_head_marker(
            storage, layout, reference, workspace_root);
        if (!marker_verified) {
            return std::unexpected(indeterminate_publication(
                marker_verified.error(), "published head marker"));
        }
        if (auto saved = save_recovery_phase(
                paths, record, transaction::Phase::HeadVerified, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    return commit;
}

} // namespace kasumi::application::sync::coordinator::detail
