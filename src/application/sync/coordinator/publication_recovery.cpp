#include "publication_recovery.hpp"

#include "history_storage/history_storage.hpp"
#include "application/sync/publication.hpp"
#include "detail.hpp"

#include <algorithm>
#include <utility>

namespace kasumi::application::sync::coordinator::detail {
namespace {

struct LoadedPublishedCommit {
    history::LoadedCommit commit;
    std::optional<history_storage::retention::VerifiedRetention> retention;
    std::vector<history_storage::retention::VerifiedHead> verified_heads;
};

std::expected<LoadedPublishedCommit, Error>
load_published_commit(const transaction::Record& record,
                      const history_storage::HeadReference& reference,
                      transport::Transport& storage,
                      const history_storage::RemoteLayout& layout,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      bool require_ancestral) {
    auto loaded = history_storage::load_history_scoped(storage, key, workspace_root);
    if (!loaded) {
        if (loaded.error().code ==
                history_storage::ErrorCode::TransportFailure ||
            loaded.error().code ==
                history_storage::ErrorCode::WorkspaceFailure) {
            return std::unexpected(
                indeterminate_publication(loaded.error(), "published commit"));
        }
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            "cannot authenticate published commit against invalid remote "
            "history: " +
                loaded.error().detail));
    }

    const auto found = std::ranges::find(
        loaded->commits, record.commit_id, &history::LoadedCommit::id);
    if (found == loaded->commits.end()) {
        return std::unexpected(make_error(
            ErrorCode::RecoveryConflict,
            require_ancestral
                ? "published commit is not reachable as an authenticated ancestor"
                : "published commit is not reachable"));
    }

    if (require_ancestral) {
        const bool has_authenticated_descendant = std::ranges::any_of(
            loaded->commits, [&](const history::LoadedCommit& candidate) {
                return std::ranges::contains(candidate.commit.parents,
                                             record.commit_id);
            });
        if (!has_authenticated_descendant) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "published commit HEAD is absent without an authenticated "
                "descendant"));
        }
    }

    if (found->commit.parents != record.parent_ids) {
        return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                          "published commit parents mismatch"));
    }
    if (!record.history_root.empty() &&
        found->commit.history_root != record.history_root) {
        return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                          "published commit history_root mismatch"));
    }

    const publication::PreparedCommit prepared{.commit = found->commit,
                                               .commit_id = record.commit_id};
    auto verified = publication::verify_commit_object(
        storage, layout, key, prepared, reference, workspace_root);
    if (!verified) {
        if (require_ancestral &&
            verified.error().code != publication::ErrorCode::TransportFailure &&
            verified.error().code != publication::ErrorCode::WorkspaceFailure) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "pruned ancestral commit verification failed: " +
                    verified.error().detail));
        }
        return std::unexpected(indeterminate_publication(
            verified.error(), "published commit verification"));
    }

    return LoadedPublishedCommit{
        .commit = *found,
        .retention = std::move(loaded->retention),
        .verified_heads = std::move(loaded->verified_heads),
    };
}

} // namespace

std::expected<std::optional<RecoveryPublication>, Error>
inspect_interrupted_publication(
    const transaction::Record& record,
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root) {
    if (record.head_object_id.empty()) {
        if (record.phase >= transaction::Phase::HeadPublished) {
            return std::unexpected(
                make_error(ErrorCode::RecoveryConflict,
                           "journal says head was published without a head "
                           "object identifier"));
        }
        return std::nullopt;
    }

    const auto physical =
        history_storage::parse_head_object(layout, record.head_object_id);
    if (!physical) {
        return std::unexpected(
            make_error(ErrorCode::RecoveryConflict,
                       "journal head object identifier is invalid"));
    }

    auto inspected = publication::inspect_head(
        storage, layout, key, *physical, workspace_root);
    if (!inspected) {
        return std::unexpected(indeterminate_publication(
            inspected.error(), "head object visibility"));
    }
    if (*inspected == publication::HeadObjectState::Valid) {
        return RecoveryPublication::VisibleHead;
    }
    if (record.phase < transaction::Phase::HeadPublished) {
        return std::nullopt;
    }
    if (*inspected == publication::HeadObjectState::Absent &&
        record.phase == transaction::Phase::DatabaseCommitted) {
        return RecoveryPublication::RequireAncestryProof;
    }
    return std::unexpected(make_error(
        ErrorCode::RecoveryConflict,
        "journal says head was published but HEAD object is not valid"));
}

std::expected<RecoveredPublication, Error> authenticate_recovered_publication(
    const journal::Paths& paths,
    transaction::Record& record,
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    RecoveryPublication publication_evidence) {
    const history_storage::HeadReference reference{
        .commit_id = record.commit_id, .ciphertext_id = record.ciphertext_id};
    auto loaded = load_published_commit(
        record,
        reference,
        storage,
        layout,
        key,
        workspace_root,
        publication_evidence == RecoveryPublication::RequireAncestryProof);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }

    std::optional<history_storage::retention::VerifiedRetention> retention =
        loaded->retention;
    if (publication_evidence == RecoveryPublication::VisibleHead) {
        const auto head_it = std::ranges::find(
            loaded->verified_heads,
            record.head_object_id,
            &history_storage::retention::VerifiedHead::object_identifier);
        if (head_it == loaded->verified_heads.end()) {
            return std::unexpected(
                make_error(ErrorCode::RecoveryConflict,
                           "published HEAD object was not found in remote "
                           "history"));
        }
        if (head_it->certificate.commit_id != record.commit_id ||
            head_it->certificate.ciphertext_id != record.ciphertext_id) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "published HEAD commit reference diverges from journal"));
        }
        if (!record.history_root.empty() &&
            head_it->retention.state.history_root != record.history_root) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "published HEAD history_root diverges from journal"));
        }
        const auto head_ret_ref = head_it->retention.reference();
        if (!record.retention_id.empty() &&
            (head_ret_ref.retention_id != record.retention_id ||
             head_ret_ref.sequence != record.retention_sequence)) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "published HEAD retention identity diverges from journal"));
        }
        auto verified = publication::verify_head(storage,
                                                 layout,
                                                 key,
                                                 head_it->certificate,
                                                 head_it->physical,
                                                 workspace_root);
        if (!verified) {
            return std::unexpected(indeterminate_publication(
                verified.error(), "published head verification"));
        }
        retention = head_it->retention;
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
        if (auto saved = save_recovery_phase(
                paths, record, transaction::Phase::HeadVerified, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    return RecoveredPublication{
        .commit = std::move(loaded->commit),
        .retention = std::move(retention),
        .head_object_id = record.head_object_id,
    };
}

} // namespace kasumi::application::sync::coordinator::detail
