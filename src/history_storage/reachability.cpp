#include "history_storage/reachability.hpp"

#include "history_storage/commit_cache.hpp"
#include "history_storage/detail.hpp"
#include "history_storage/epoch.hpp"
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
    std::optional<std::span<const epoch::VerifiedEpoch>> verified_epochs =
        std::nullopt,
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
    // The listing freezes the observation; new markers are deferred to the next
    // run.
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
            // Progress reporting cannot alter reachability analysis.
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
                                          2,
                                          commit_cache,
                                          std::move(prefetch_progress));
        !prefetched) {
        return std::unexpected(prefetched.error());
    }

    std::size_t processed_commit_variants = 0;

    CommitList commits;
    commits.reserve(listed->commit_variants.size() +
                    listed->marker_variants.size());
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

    const auto epochs_dir = (*temporary)->workspace.root / "prefetched-epochs";
    if (!verified_epochs && storage.storage.get_batch != nullptr) {
        transport::GetBatch epoch_batch{
            .source_prefix =
                std::string{detail::trim_trailing_slash(layout.epochs_prefix)},
            .destination_root = epochs_dir,
        };
        for (const auto& identifier : listed->identifiers) {
            if (!identifier.starts_with(layout.heads_prefix) &&
                !parse_commit_object(layout, identifier)) {
                auto ep_ref =
                    epoch::parse_object_identifier(layout, identifier);
                if (ep_ref && identifier.starts_with(layout.epochs_prefix)) {
                    if (commit_cache != nullptr &&
                        (lookup_cached_epoch(
                             *commit_cache, layout.epochs_prefix, *ep_ref)
                             .has_value() ||
                         read_cached_sealed_epoch(
                             *commit_cache, layout.epochs_prefix, *ep_ref)
                             .has_value())) {
                        continue;
                    }
                    epoch_batch.identifiers.push_back(
                        identifier.substr(layout.epochs_prefix.size()));
                }
            }
        }
        if (epoch_batch.identifiers.size() >= 2) {
            std::error_code dir_ec;
            std::filesystem::create_directories(epochs_dir, dir_ec);
            if (dir_ec) {
                return std::unexpected(detail::error(
                    ErrorCode::WorkspaceFailure,
                    "failed to prepare epoch prefetch workspace: " +
                        dir_ec.message()));
            }
            auto prefetched = transport::get_batch(storage, epoch_batch);
            if (!prefetched &&
                prefetched.error().code != transport::ErrorCode::Unsupported &&
                prefetched.error().code !=
                    transport::ErrorCode::ObjectNotFound) {
                return std::unexpected(
                    detail::transport_error(prefetched.error()));
            }
        }
    }

    ReachabilityInventory result;
    std::vector<std::pair<std::string, epoch::VerifiedEpoch>> loaded_epochs;
    if (verified_epochs) {
        loaded_epochs.reserve(verified_epochs->size());
        for (const auto& value : *verified_epochs) {
            auto identifier = epoch::object_identifier(layout, value.reference);
            if (!identifier) {
                return std::unexpected(detail::error(
                    ErrorCode::InvalidInput, identifier.error().detail));
            }
            loaded_epochs.emplace_back(std::move(*identifier), value);
        }
    }
    for (const auto& identifier : listed->identifiers) {
        if (identifier.starts_with(layout.heads_prefix)) {
            const auto parsed = parse_marker_object(layout, identifier);
            if (!parsed) {
                result.unknown_history_objects.push_back(identifier);
                continue;
            }
            add_missing_variant(commits, *parsed);
            result.markers.push_back(
                ReachabilityMarker{.identifier = identifier,
                                   .reference = *parsed,
                                   .state = ReachabilityMarkerState::Missing});
        } else if (!parse_commit_object(layout, identifier)) {
            auto epoch_reference =
                epoch::parse_object_identifier(layout, identifier);
            if (!epoch_reference) {
                result.unknown_history_objects.push_back(identifier);
                continue;
            }
            if (verified_epochs) {
                const auto known =
                    std::ranges::find_if(loaded_epochs, [&](const auto& value) {
                        return value.first == identifier;
                    });
                if (known == loaded_epochs.end()) {
                    result.unknown_history_objects.push_back(identifier);
                }
                continue;
            }
            if (commit_cache != nullptr) {
                if (auto cached_epoch =
                        lookup_cached_epoch(*commit_cache,
                                            layout.epochs_prefix,
                                            *epoch_reference)) {
                    loaded_epochs.emplace_back(identifier,
                                               std::move(*cached_epoch));
                    continue;
                }
            }
            std::filesystem::path path;
            std::error_code fs_err;
            const auto prefetched_epoch =
                identifier.starts_with(layout.epochs_prefix)
                    ? epochs_dir /
                          identifier.substr(layout.epochs_prefix.size())
                    : std::filesystem::path{};
            const bool has_prefetched =
                !prefetched_epoch.empty() &&
                std::filesystem::is_regular_file(prefetched_epoch, fs_err) &&
                !std::filesystem::is_symlink(prefetched_epoch, fs_err);
            if (has_prefetched) {
                path = prefetched_epoch;
            } else {
                if (commit_cache != nullptr) {
                    if (auto cached_sealed =
                            read_cached_sealed_epoch(*commit_cache,
                                                     layout.epochs_prefix,
                                                     *epoch_reference)) {
                        auto opened_cached =
                            epoch::open(*cached_sealed, *epoch_reference, key);
                        if (opened_cached) {
                            store_cached_epoch(*commit_cache,
                                               layout.epochs_prefix,
                                               *opened_cached,
                                               nullptr);
                            loaded_epochs.emplace_back(
                                identifier, std::move(*opened_cached));
                            continue;
                        }
                        evict_cached_epoch(*commit_cache,
                                           layout.epochs_prefix,
                                           *epoch_reference);
                    }
                }
                path = (*temporary)->workspace.root /
                       ("epoch-" + std::to_string(sequence++));
                auto downloaded = detail::download(storage, identifier, path);
                if (!downloaded) {
                    return std::unexpected(downloaded.error());
                }
            }
            auto bytes =
                detail::read_file(path, epoch::maximum_encoded_size + 64U);
            if (bytes) {
                auto opened = epoch::open(*bytes, *epoch_reference, key);
                if (opened) {
                    if (commit_cache != nullptr) {
                        store_cached_epoch(*commit_cache,
                                           layout.epochs_prefix,
                                           *opened,
                                           &path);
                    }
                    loaded_epochs.push_back(
                        std::make_pair(identifier, std::move(*opened)));
                } else {
                    result.unknown_history_objects.push_back(identifier);
                }
            } else {
                result.unknown_history_objects.push_back(identifier);
            }
            if (has_prefetched) {
                detail::remove_file(path);
            }
        }
    }

    std::map<std::string, std::uint64_t> epoch_anchors;
    if (!loaded_epochs.empty()) {
        std::vector<epoch::VerifiedEpoch> epoch_values;
        for (const auto& [_, ep] : loaded_epochs) {
            epoch_values.push_back(ep);
        }
        auto latest_epoch = epoch::select_latest(epoch_values);
        if (!latest_epoch) {
            return std::unexpected(detail::error(ErrorCode::InvalidInput,
                                                 latest_epoch.error().detail));
        }
        result.latest_epoch = *latest_epoch;
        for (const auto& anchor : latest_epoch->value.anchors) {
            epoch_anchors.emplace(anchor.commit_id, anchor.height);
        }
        for (const auto& [id, ep] : loaded_epochs) {
            if (ep.reference == latest_epoch->reference) {
                result.valid_epochs.push_back(id);
            } else {
                result.orphan_epochs.push_back(id);
            }
        }
    }

    if (commits.size() > history::maximum_loaded_commit_count) {
        return std::unexpected(detail::error(
            ErrorCode::LimitExceeded, "history contains too many commits"));
    }

    const auto markers_dir =
        (*temporary)->workspace.root / "prefetched-markers";
    if (storage.storage.get_batch != nullptr) {
        transport::GetBatch marker_batch{
            .source_prefix =
                std::string{detail::trim_trailing_slash(layout.heads_prefix)},
            .destination_root = markers_dir,
        };
        for (const auto& marker : result.markers) {
            if (!marker.reference.has_value()) {
                continue;
            }
            const auto marker_id = marker_object(layout, *marker.reference);
            if (marker_id.starts_with(layout.heads_prefix)) {
                marker_batch.identifiers.push_back(
                    marker_id.substr(layout.heads_prefix.size()));
            }
        }
        detail::sort_unique(marker_batch.identifiers);
        if (marker_batch.identifiers.size() >= 2) {
            std::error_code dir_ec;
            std::filesystem::create_directories(markers_dir, dir_ec);
            if (dir_ec) {
                return std::unexpected(detail::error(
                    ErrorCode::WorkspaceFailure,
                    "failed to prepare marker prefetch workspace: " +
                        dir_ec.message()));
            }
            auto prefetched = transport::get_batch(storage, marker_batch);
            if (!prefetched &&
                prefetched.error().code != transport::ErrorCode::Unsupported &&
                prefetched.error().code !=
                    transport::ErrorCode::ObjectNotFound) {
                return std::unexpected(
                    detail::transport_error(prefetched.error()));
            }
        }
    }

    for (auto& marker : result.markers) {
        if (!marker.reference.has_value()) {
            continue;
        }
        std::expected<detail::MarkerState, Error> inspected;
        const auto marker_id = marker_object(layout, *marker.reference);
        const auto prefetched_marker =
            marker_id.starts_with(layout.heads_prefix)
                ? markers_dir / marker_id.substr(layout.heads_prefix.size())
                : std::filesystem::path{};
        std::error_code fs_err;
        const bool has_prefetched_marker =
            !prefetched_marker.empty() &&
            std::filesystem::is_regular_file(prefetched_marker, fs_err) &&
            !std::filesystem::is_symlink(prefetched_marker, fs_err);
        if (has_prefetched_marker) {
            auto bytes =
                detail::read_file(prefetched_marker, detail::marker_size);
            detail::remove_file(prefetched_marker);
            if (!bytes) {
                if (bytes.error().code == ErrorCode::LimitExceeded) {
                    inspected = detail::MarkerState::Invalid;
                } else {
                    inspected = std::unexpected(bytes.error());
                }
            } else if (bytes->size() != detail::marker_size) {
                inspected = detail::MarkerState::Invalid;
            } else {
                const auto decoded = decode_marker(*bytes);
                inspected = (decoded && *decoded == *marker.reference)
                                ? detail::MarkerState::Valid
                                : detail::MarkerState::Invalid;
            }
        } else {
            inspected = detail::inspect_marker(storage,
                                               layout,
                                               *marker.reference,
                                               (*temporary)->workspace.root,
                                               sequence);
        }
        if (!inspected) {
            return std::unexpected(inspected.error());
        }
        if (*inspected == detail::MarkerState::Absent) {
            marker.state = ReachabilityMarkerState::Missing;
            continue;
        }
        if (*inspected == detail::MarkerState::Invalid) {
            marker.state = ReachabilityMarkerState::InvalidMarker;
            continue;
        }
        auto* commit = find_commit(commits, marker.reference->commit_id);
        const auto* variant = commit == nullptr
                                  ? nullptr
                                  : find_variant(*commit, *marker.reference);
        marker.state = variant == nullptr
                           ? ReachabilityMarkerState::MissingCommit
                           : marker_state(variant->state);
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
        found->reachable = true;
        if (epoch_anchors.contains(commit_id)) {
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

    for (const auto& [anchor_id, height] : epoch_anchors) {
        const auto* anchor = find_commit(commits, anchor_id);
        if (anchor == nullptr || !anchor->valid || !anchor->reachable ||
            !anchor->tree || anchor->tree->height != height) {
            return std::unexpected(
                detail::error(ErrorCode::InvalidCommit,
                              "Epoch anchor is missing, invalid, unreachable, "
                              "or has a mismatched height"));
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
        return inventory_impl(storage,
                              key,
                              workspace_root,
                              std::nullopt,
                              std::nullopt,
                              std::move(on_progress));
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
                              std::nullopt,
                              std::move(on_progress),
                              commit_cache);
    });
}

ReachabilityResult
inventory_reachability(transport::Transport& storage,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                       std::span<const std::string> identifiers,
                       std::span<const epoch::VerifiedEpoch> verified_epochs,
                       const std::filesystem::path& workspace_root,
                       ReachabilityProgressCallback on_progress) {
    return detail::guard_alloc([&] {
        return inventory_impl(storage,
                              key,
                              workspace_root,
                              identifiers,
                              verified_epochs,
                              std::move(on_progress));
    });
}

} // namespace kasumi::application::history_storage
