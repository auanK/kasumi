#include "history_storage/reachability.hpp"

#include "history_storage/commit_cache.hpp"
#include "history_storage/detail.hpp"
#include "history_storage/remote_layout.hpp"

#include <algorithm>
#include <map>
#include <new>
#include <set>
#include <utility>

namespace kasumi::application::history_storage {
namespace {

using CommitList = std::vector<ReachabilityCommit>;

enum class ParentAvailability {
    Valid,
    Missing,
    Invalid,
};

ReachabilityVariant* find_variant(ReachabilityCommit& commit,
                                  const HeadReference& reference) {
    const auto found = std::ranges::find(
        commit.variants, reference, &ReachabilityVariant::reference);
    return found == commit.variants.end() ? nullptr : &*found;
}

ReachabilityCommit* find_commit(CommitList& commits,
                                std::string_view commit_id) {
    const auto it = std::ranges::lower_bound(
        commits, commit_id, {}, &ReachabilityCommit::commit_id);
    if (it != commits.end() && it->commit_id == commit_id) {
        return &*it;
    }
    return nullptr;
}

void add_missing_variant(CommitList& commits, const HeadReference& reference) {
    auto* commit = find_commit(commits, reference.commit_id);
    if (commit == nullptr) {
        const auto it = std::ranges::lower_bound(
            commits, reference.commit_id, {}, &ReachabilityCommit::commit_id);
        commit = &*commits.insert(
            it, ReachabilityCommit{.commit_id = reference.commit_id});
    }
    if (find_variant(*commit, reference) == nullptr) {
        commit->variants.push_back(
            ReachabilityVariant{.reference = reference, .identifier = {}});
    }
}

ParentAvailability classify_parent(const ReachabilityCommit* commit) {
    if (commit == nullptr) {
        return ParentAvailability::Missing;
    }

    for (const auto& variant : commit->variants) {
        if (variant.state == detail::VariantState::Valid) {
            return ParentAvailability::Valid;
        }
    }
    for (const auto& variant : commit->variants) {
        if (variant.state == detail::VariantState::InvalidCiphertext ||
            variant.state == detail::VariantState::InvalidCommit) {
            return ParentAvailability::Invalid;
        }
    }
    return ParentAvailability::Missing;
}

ReachabilityMarkerState marker_state(detail::VariantState state) {
    switch (state) {
        case detail::VariantState::Missing:
            return ReachabilityMarkerState::MissingCommit;
        case detail::VariantState::InvalidCiphertext:
            return ReachabilityMarkerState::InvalidCiphertext;
        case detail::VariantState::InvalidCommit:
            return ReachabilityMarkerState::InvalidCommit;
        case detail::VariantState::Valid:
            return ReachabilityMarkerState::Valid;
    }
    return ReachabilityMarkerState::InvalidCommit;
}

ReachabilityResult inventory_impl(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root,
    std::optional<std::span<const std::string>> identifiers = std::nullopt,
    ReachabilityProgressCallback on_progress = {},
    CommitCache* commit_cache = nullptr) {
    if (!transport::valid(storage)) {
        return std::unexpected(
            detail::error(ErrorCode::InvalidInput, "invalid transport"));
    }
    auto temporary = detail::make_workspace(workspace_root);
    if (!temporary) {
        return std::unexpected(temporary.error());
    }
    const auto layout = derive_remote_layout(key);
    auto listed = identifiers
                      ? detail::build_history_inventory(*identifiers, layout)
                      : detail::build_history_inventory(storage, layout);
    if (!listed) {
        return std::unexpected(listed.error());
    }

    std::size_t total_commit_variants = 0;
    for (const auto& [unused, references] : listed->commit_variants) {
        static_cast<void>(unused);
        total_commit_variants += references.size();
    }
    std::size_t reported_commit_progress = 0;
    const auto notify_commit_progress = [&](std::size_t done) noexcept {
        reported_commit_progress = std::max(reported_commit_progress, done);
        if (!on_progress) {
            return;
        }
        try {
            on_progress(reported_commit_progress, total_commit_variants);
        } catch (...) {
        }
    };
    notify_commit_progress(0);

    transport::TransportProgressCallback prefetch_progress;
    if (on_progress && total_commit_variants > 0) {
        prefetch_progress = [&](const transport::TransferProgress& tp) {
            notify_commit_progress(
                std::min(tp.objects_completed, total_commit_variants));
        };
    }
    if (auto prefetched =
            detail::prefetch_commit_batch(storage,
                                          layout,
                                          listed->commit_variants,
                                          (*temporary)->workspace.root,
                                          2U,
                                          commit_cache,
                                          std::move(prefetch_progress));
        !prefetched) {
        return std::unexpected(prefetched.error());
    }

    std::size_t processed_commit_variants = 0;
    CommitList commits;
    commits.reserve(listed->commit_variants.size() + listed->head_objects.size());
    std::size_t sequence = 0;
    for (const auto& [commit_id, references] : listed->commit_variants) {
        commits.push_back(ReachabilityCommit{.commit_id = commit_id});
        auto& commit = commits.back();
        commit.variants.reserve(references.size());
        for (const auto& reference : references) {
            auto loaded = detail::try_load_variant(storage,
                                                   layout,
                                                   key,
                                                   reference,
                                                   (*temporary)->workspace.root,
                                                   sequence++,
                                                   commit_cache,
                                                   true);
            if (!loaded) {
                return std::unexpected(loaded.error());
            }
            ++processed_commit_variants;
            notify_commit_progress(processed_commit_variants);
            commit.variants.push_back(ReachabilityVariant{
                .reference = reference,
                .identifier = commit_object(layout, reference),
                .state = loaded->state});
            if (loaded->state == detail::VariantState::Valid &&
                loaded->commit.has_value() && !commit.valid) {
                commit.valid = true;
                commit.parents = loaded->commit->commit.parents;
                commit.tree = loaded->commit->commit;
            }
        }
    }

    ReachabilityInventory result;
    std::vector<detail::HeadObjectEntry> valid_path_heads;
    for (const auto& identifier : listed->identifiers) {
        if (identifier.starts_with(layout.heads_prefix)) {
            auto parsed = parse_head_object(layout, identifier);
            if (!parsed) {
                result.unknown_history_objects.push_back(identifier);
                result.markers.push_back(ReachabilityMarker{
                    .identifier = identifier,
                    .state = ReachabilityMarkerState::InvalidPath,
                });
                continue;
            }
            valid_path_heads.push_back(detail::HeadObjectEntry{
                .identifier = identifier,
                .reference = *parsed,
            });
            result.markers.push_back(ReachabilityMarker{
                .identifier = identifier,
                .physical_head = std::move(*parsed),
                .state = ReachabilityMarkerState::Missing,
            });
        } else if (!parse_commit_object(layout, identifier)) {
            result.unknown_history_objects.push_back(identifier);
        }
    }

    const auto heads_dir = (*temporary)->workspace.root / "prefetched-heads";
    if (auto prefetched_heads = detail::prefetch_head_batch(
            storage, layout, valid_path_heads, heads_dir, 2U, commit_cache);
        !prefetched_heads) {
        return std::unexpected(prefetched_heads.error());
    }

    for (auto& marker : result.markers) {
        if (!marker.physical_head.has_value()) {
            continue;
        }
        const auto prefetched_file =
            heads_dir / (marker.physical_head->head_id + "-" +
                         marker.physical_head->ciphertext_tag);
        auto loaded = detail::try_load_head(storage,
                                            layout,
                                            key,
                                            *marker.physical_head,
                                            (*temporary)->workspace.root,
                                            sequence,
                                            commit_cache,
                                            &prefetched_file,
                                            true);
        if (!loaded) {
            return std::unexpected(loaded.error());
        }
        if (loaded->state == detail::HeadLoadState::Missing) {
            marker.state = ReachabilityMarkerState::Missing;
            continue;
        }
        if (loaded->state == detail::HeadLoadState::Invalid ||
            !loaded->head.has_value()) {
            marker.state = ReachabilityMarkerState::InvalidMarker;
            continue;
        }

        const HeadReference commit_ref{
            .commit_id = loaded->head->certificate.commit_id,
            .ciphertext_id = loaded->head->certificate.ciphertext_id,
        };
        marker.verified_head = *loaded->head;
        marker.reference = commit_ref;
        result.verified_heads.push_back(*loaded->head);
        add_missing_variant(commits, commit_ref);
    }

    // Commit sorting after potential add_missing_variant insertions.
    if (commits.size() > history::maximum_loaded_commit_count) {
        return std::unexpected(detail::error(
            ErrorCode::LimitExceeded, "history contains too many commits"));
    }

    std::map<std::string, std::uint64_t> retention_anchors;
    if (!result.verified_heads.empty()) {
        auto consensus =
            retention::select_retention_consensus(result.verified_heads);
        if (!consensus) {
            return std::unexpected(detail::retention_error(consensus.error()));
        }
        result.latest_retention = *consensus;
        result.history_root = consensus->state.history_root;
        for (const auto& anchor : consensus->state.current_frontier) {
            retention_anchors.emplace(anchor.commit_id, anchor.height);
        }
    }

    for (auto& marker : result.markers) {
        if (!marker.verified_head.has_value() || !marker.reference.has_value()) {
            continue;
        }
        auto* commit = find_commit(commits, marker.reference->commit_id);
        const auto* variant = commit == nullptr
                                  ? nullptr
                                  : find_variant(*commit, *marker.reference);
        if (variant == nullptr) {
            marker.state = ReachabilityMarkerState::MissingCommit;
            continue;
        }
        marker.state = marker_state(variant->state);
        if (marker.state == ReachabilityMarkerState::Valid &&
            commit->tree.has_value() && !result.history_root.empty() &&
            commit->tree->history_root != result.history_root) {
            marker.state = ReachabilityMarkerState::InvalidCommit;
            continue;
        }
        if (marker.state == ReachabilityMarkerState::Valid) {
            result.logical_heads.push_back(marker.reference->commit_id);
        }
    }

    std::vector<std::pair<std::string, std::size_t>> pending;
    for (const auto& root : result.logical_heads) {
        pending.emplace_back(root, 0);
    }
    while (!pending.empty()) {
        auto [commit_id, depth] = std::move(pending.back());
        pending.pop_back();
        if (depth > history::maximum_graph_depth) {
            return std::unexpected(detail::error(ErrorCode::LimitExceeded,
                                                 "history graph is too deep"));
        }
        auto* found = find_commit(commits, commit_id);
        if (found == nullptr || !found->valid || found->reachable) {
            continue;
        }
        if (!result.history_root.empty() && found->tree.has_value() &&
            found->tree->history_root != result.history_root) {
            return std::unexpected(detail::error(
                ErrorCode::InvalidCommit,
                "reachable commit history_root diverges from HEAD consensus"));
        }
        found->reachable = true;
        if (retention_anchors.contains(commit_id)) {
            continue;
        }
        for (const auto& parent : found->parents) {
            if (!history::valid_commit_id(parent)) {
                result.invalid_parent_ids.push_back(parent);
                continue;
            }
            switch (classify_parent(find_commit(commits, parent))) {
                case ParentAvailability::Valid:
                    pending.emplace_back(parent, depth + 1);
                    break;
                case ParentAvailability::Missing:
                    result.missing_parent_ids.push_back(parent);
                    break;
                case ParentAvailability::Invalid:
                    result.invalid_parent_ids.push_back(parent);
                    break;
            }
        }
    }

    for (const auto& [anchor_id, height] : retention_anchors) {
        const auto* anchor = find_commit(commits, anchor_id);
        if (anchor == nullptr || !anchor->valid || !anchor->reachable ||
            !anchor->tree || anchor->tree->height != height) {
            return std::unexpected(
                detail::error(ErrorCode::InvalidCommit,
                              "retention anchor is missing, invalid, "
                              "unreachable, or has a mismatched height"));
        }
    }

    detail::sort_unique(result.logical_heads);
    detail::sort_unique(result.missing_parent_ids);
    detail::sort_unique(result.invalid_parent_ids);
    detail::sort_unique(result.unknown_history_objects);
    for (auto& commit : commits) {
        std::ranges::sort(commit.variants, {}, &ReachabilityVariant::reference);
        if (commit.reachable) {
            result.reachable_commits.push_back(commit.commit_id);
        } else if (commit.valid) {
            result.orphan_commits.push_back(commit.commit_id);
        }
    }
    result.commits = std::move(commits);
    return result;
}

} // namespace

ReachabilityResult
inventory_reachability(transport::Transport& storage,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                       const std::filesystem::path& workspace_root,
                       ReachabilityProgressCallback on_progress) {
    return detail::guard_alloc([&] {
        return inventory_impl(
            storage, key, workspace_root, std::nullopt, std::move(on_progress));
    });
}

ReachabilityResult
inventory_reachability(transport::Transport& storage,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                       std::span<const std::string> identifiers,
                       const std::filesystem::path& workspace_root,
                       ReachabilityProgressCallback on_progress,
                       CommitCache* commit_cache) {
    return detail::guard_alloc([&] {
        return inventory_impl(storage,
                              key,
                              workspace_root,
                              identifiers,
                              std::move(on_progress),
                              commit_cache);
    });
}

} // namespace kasumi::application::history_storage
