#include "application/observation/history.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/pack.hpp"
#include "history_detail.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <array>
#include <exception>
#include <iterator>
#include <limits>
#include <new>
#include <optional>
#include <string_view>
#include <system_error>
#include <utility>

namespace kasumi::application::observation::history {
ObservationHints
make_observation_hints(state_storage::StoredState state,
                       const history_storage::RemoteLayout& layout,
                       bool use_frontier,
                       std::int64_t anchor_created_at) {
    ObservationHints hints;
    if (use_frontier) {
        hints.frontier.emplace();
        hints.frontier->anchors.push_back(history_storage::KnownHistoryAnchor{
            .commit_id = state.commit_id,
            .height = state.height,
            .tree = std::move(state.tree),
            .storage = std::move(state.storage_manifest),
            .created_at = anchor_created_at});
        hints.frontier->history_root = std::move(state.history_root);
        if (!state.retention_id.empty()) {
            hints.frontier->accepted_retention =
                history_storage::retention::RetentionReference{
                    .sequence = state.retention_sequence,
                    .retention_id = std::move(state.retention_id)};
        }
    }
    if (!state.head_object_id.empty() &&
        history_storage::parse_head_object(layout, state.head_object_id)
            .has_value()) {
        hints.trusted_head_identifiers.push_back(
            std::move(state.head_object_id));
    }
    return hints;
}

namespace {

constexpr std::size_t maximum_audited_content_object_count = 1'000'000;

Error storage_error(const kasumi::application::history_storage::Error& source) {
    const auto code = [&] {
        switch (source.code) {
            case kasumi::application::history_storage::ErrorCode::LimitExceeded:
                return ErrorCode::LimitExceeded;
            case kasumi::application::history_storage::ErrorCode::
                TransportFailure:
                return ErrorCode::TransportFailure;
            case kasumi::application::history_storage::ErrorCode::
                WorkspaceFailure:
                return ErrorCode::WorkspaceFailure;
            default:
                return ErrorCode::HistoryStorageFailure;
        }
    }();
    return Error{.code = code, .detail = source.detail};
}

Error resolution_error(const kasumi::history::Error& source) {
    return Error{
        .code = source.code == kasumi::history::ErrorCode::LimitExceeded
                    ? ErrorCode::LimitExceeded
                    : ErrorCode::ResolutionFailure,
        .detail = source.detail,
    };
}

Error invalid_input(std::string detail) {
    return Error{.code = ErrorCode::InvalidInput, .detail = std::move(detail)};
}

bool collect_content_identifiers_into(
    const history_storage::RemoteLayout& layout,
    std::span<const std::string> identifiers,
    std::size_t maximum_count,
    std::unordered_set<std::string>& result) {
    result.reserve(std::min(identifiers.size(), maximum_count));
    for (const auto& identifier : identifiers) {
        if (!history_storage::is_content_object(layout, identifier)) {
            continue;
        }
        if (result.size() >= maximum_count && !result.contains(identifier)) {
            return false;
        }
        result.insert(identifier);
    }
    return true;
}

std::expected<void, Error>
validate_workspace_root(const std::filesystem::path& root) {
    if (root.empty()) {
        return std::unexpected(Error{.code = ErrorCode::InvalidInput,
                                     .detail = "workspace root is empty"});
    }
    const auto fail = [](std::string detail) {
        return std::unexpected(Error{.code = ErrorCode::WorkspaceFailure,
                                     .detail = std::move(detail)});
    };
    std::error_code filesystem_error;
    const auto status = std::filesystem::symlink_status(root, filesystem_error);
    if (filesystem_error) {
        return fail(filesystem_error == std::errc::no_such_file_or_directory
                        ? "workspace root does not exist"
                        : "could not inspect workspace root: " +
                              filesystem_error.message());
    }
    if (std::filesystem::is_symlink(status)) {
        return fail("workspace root is a symbolic link");
    }
    if (!std::filesystem::exists(status)) {
        return fail("workspace root does not exist");
    }
    if (!std::filesystem::is_directory(status)) {
        return fail("workspace root is not a directory");
    }
    return {};
}

bool sorted_unique_ids(const std::vector<std::string>& ids) noexcept {
    if (!std::ranges::is_sorted(ids) ||
        std::ranges::adjacent_find(ids) != ids.end()) {
        return false;
    }
    return std::ranges::all_of(ids, kasumi::history::valid_commit_id);
}

std::expected<std::vector<std::string>, Error>
ancestral_heads(const std::vector<std::string>& marked,
                const std::vector<std::string>& logical) {
    if (!sorted_unique_ids(marked) || !sorted_unique_ids(logical) ||
        logical.empty() ||
        logical.size() > kasumi::history::maximum_parent_count ||
        !std::ranges::includes(marked, logical)) {
        return std::unexpected(Error{
            .code = ErrorCode::ResolutionFailure,
            .detail = "resolution has invalid heads",
        });
    }

    std::vector<std::string> result;
    std::ranges::set_difference(marked, logical, std::back_inserter(result));
    return result;
}

std::expected<std::vector<std::string>, Error>
validate_resolution(const kasumi::history::Resolution& resolution,
                    const std::vector<std::string>& marked) {
    if (!kasumi::valid_snapshot(resolution.tree, false) ||
        resolution.height == std::numeric_limits<std::uint64_t>::max()) {
        return std::unexpected(
            Error{.code = resolution.height ==
                                  std::numeric_limits<std::uint64_t>::max()
                              ? ErrorCode::LimitExceeded
                              : ErrorCode::ResolutionFailure,
                  .detail = "resolution produces an invalid tree or height"});
    }
    return ancestral_heads(marked, resolution.heads);
}

std::string_view trim_trailing_slash(std::string_view prefix) noexcept {
    while (!prefix.empty() && prefix.back() == '/') {
        prefix.remove_suffix(1);
    }
    return prefix;
}

void append_prefixed_identifiers(std::vector<std::string>& out,
                                 std::string_view prefix,
                                 std::span<const std::string> entries) {
    out.reserve(out.size() + entries.size());
    for (const auto& name : entries) {
        if (name.starts_with(prefix)) {
            out.push_back(name);
        } else {
            out.push_back(std::string{prefix} + name);
        }
    }
}

std::expected<std::vector<std::string>, Error>
list_history_prefixes(transport::Transport& storage,
                      const history_storage::RemoteLayout& layout) {
    const std::array<std::string_view, 2> prefixes{
        layout.heads_prefix, layout.commits_prefix};
    transport::ControlReadBatchRequest batch_req;
    batch_req.list_prefixes.reserve(prefixes.size());
    for (const auto prefix : prefixes) {
        batch_req.list_prefixes.emplace_back(trim_trailing_slash(prefix));
    }

    auto batch = transport::control_read_batch(storage, batch_req);
    if (batch) {
        if (batch->listings.size() == prefixes.size()) {
            std::vector<std::string> combined;
            for (std::size_t i = 0; i < prefixes.size(); ++i) {
                append_prefixed_identifiers(
                    combined, prefixes[i], batch->listings[i]);
            }
            return combined;
        }
    } else if (batch.error().code != transport::ErrorCode::Unsupported) {
        return std::unexpected(Error{
            .code = ErrorCode::TransportFailure,
            .detail = transport::describe(batch.error()),
        });
    }

    if (storage.storage.list_prefix != nullptr) {
        std::vector<std::string> combined;
        for (const auto prefix : prefixes) {
            auto listed = transport::list(storage, trim_trailing_slash(prefix));
            if (!listed) {
                if (listed.error().code ==
                    transport::ErrorCode::StorageNotFound) {
                    continue;
                }
                return std::unexpected(Error{
                    .code = ErrorCode::TransportFailure,
                    .detail = transport::describe(listed.error()),
                });
            }
            append_prefixed_identifiers(combined, prefix, *listed);
        }
        return combined;
    }

    auto listing = transport::list(storage);
    if (!listing) {
        if (listing.error().code == transport::ErrorCode::StorageNotFound) {
            return std::vector<std::string>{};
        }
        return std::unexpected(Error{
            .code = ErrorCode::TransportFailure,
            .detail = transport::describe(listing.error()),
        });
    }
    return std::move(*listing);
}

} // namespace

namespace detail {

std::expected<std::unordered_set<std::string>, Error>
collect_content_identifiers(const history_storage::RemoteLayout& layout,
                            std::span<const std::string> identifiers,
                            std::size_t maximum_count) {
    std::unordered_set<std::string> result;
    if (!collect_content_identifiers_into(
            layout, identifiers, maximum_count, result)) {
        return std::unexpected(Error{
            .code = ErrorCode::LimitExceeded,
            .detail = "too many content identifiers",
        });
    }
    return result;
}

} // namespace detail

ObserveResult observe(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      bool audit_content_objects_requested,
                      const history_storage::KnownHistoryFrontier* frontier,
                      std::span<const std::string> trusted_head_identifiers,
                      bool complete_history,
                      bool full_physical_inventory,
                      history_storage::CommitCache* commit_cache) {
    try {
        if (!transport::valid(storage)) {
            return std::unexpected(invalid_input("invalid transport"));
        }

        if (auto workspace = validate_workspace_root(workspace_root);
            !workspace) {
            return std::unexpected(workspace.error());
        }

        const auto layout = history_storage::derive_remote_layout(key);

        std::optional<std::vector<std::string>> remote_inventory;
        if (audit_content_objects_requested ||
            (complete_history && full_physical_inventory)) {
            auto listing = transport::list(storage);
            if (!listing) {
                if (listing.error().code ==
                    transport::ErrorCode::StorageNotFound) {
                    remote_inventory.emplace();
                } else {
                    return std::unexpected(Error{
                        .code = ErrorCode::TransportFailure,
                        .detail = transport::describe(listing.error()),
                    });
                }
            } else {
                remote_inventory = std::move(*listing);
            }
        } else if (complete_history) {
            auto listing = list_history_prefixes(storage, layout);
            if (!listing) {
                return std::unexpected(listing.error());
            }
            remote_inventory = std::move(*listing);
        }

        StorageView result;
        auto loaded = remote_inventory && frontier
                          ? history_storage::load_history(storage,
                                                          key,
                                                          workspace_root,
                                                          *remote_inventory,
                                                          *frontier,
                                                          commit_cache)
                      : remote_inventory
                          ? history_storage::load_history(storage,
                                                          key,
                                                          workspace_root,
                                                          *remote_inventory,
                                                          commit_cache)
                          : history_storage::load_history_scoped(
                                storage,
                                key,
                                workspace_root,
                                frontier,
                                trusted_head_identifiers,
                                commit_cache);
        if (!loaded) {
            return std::unexpected(storage_error(loaded.error()));
        }
        std::unordered_set<std::string> remote_content_identifiers;
        std::unordered_set<std::string> referenced_content_identifiers;
        if (audit_content_objects_requested) {
            if (!collect_content_identifiers_into(
                    layout,
                    *remote_inventory,
                    maximum_audited_content_object_count,
                    remote_content_identifiers)) {
                return std::unexpected(Error{
                    .code = ErrorCode::LimitExceeded,
                    .detail = "too many content identifiers",
                });
            }
            result.content_object_identifiers.assign(
                remote_content_identifiers.begin(),
                remote_content_identifiers.end());
            std::ranges::sort(result.content_object_identifiers);
        }
        if (remote_inventory) {
            result.physical_identifiers = std::move(*remote_inventory);
        }
        if (loaded->marked_heads.empty()) {
            result.orphan_content_count = remote_content_identifiers.size();
            return result;
        }
        if (audit_content_objects_requested) {
            std::vector<std::string> phys_ids;
            std::vector<crypto::pack::AnchorChunkDescriptor> anchor_descriptors;
            for (const auto& loaded_commit : loaded->commits) {
                for (const auto& row : loaded_commit.commit.tree.rows) {
                    if (row.is_directory) {
                        continue;
                    }
                    phys_ids.clear();
                    if (const auto* packed = kasumi::history::find_packed_blob(
                            loaded_commit.commit.storage, row.hash)) {
                        phys_ids.push_back(history_storage::content_object(
                            layout,
                            crypto::pack_identifier(key, packed->pack_hash)));
                    } else if (const auto* chunked =
                                   kasumi::history::find_chunked_file(
                                       loaded_commit.commit.storage,
                                       row.hash)) {
                        anchor_descriptors.clear();
                        anchor_descriptors.reserve(chunked->chunks.size());
                        for (const auto& chunk : chunked->chunks) {
                            anchor_descriptors.push_back(
                                crypto::pack::AnchorChunkDescriptor{
                                    .hash = chunk.hash, .size = chunk.size});
                        }
                        const auto anchor_idx =
                            crypto::pack::select_anchor_chunk_index(
                                anchor_descriptors);
                        if (!anchor_idx ||
                            *anchor_idx >= chunked->chunks.size()) {
                            return std::unexpected(Error{
                                .code = ErrorCode::HistoryStorageFailure,
                                .detail = "chunked file entry cannot select a "
                                          "valid K2 anchor chunk",
                            });
                        }
                        phys_ids.reserve(chunked->chunks.size());
                        phys_ids.push_back(history_storage::content_object(
                            layout, crypto::anchor_identifier(key, row.hash)));
                        for (std::size_t idx = 0; idx < chunked->chunks.size();
                             ++idx) {
                            if (idx == *anchor_idx) {
                                continue;
                            }
                            phys_ids.push_back(history_storage::content_object(
                                layout,
                                crypto::content_identifier(
                                    key, chunked->chunks[idx].hash)));
                        }
                    } else {
                        phys_ids.push_back(history_storage::content_object(
                            layout, crypto::content_identifier(key, row.hash)));
                    }
                    bool all_present = true;
                    for (const auto& identifier : phys_ids) {
                        if (referenced_content_identifiers.size() >=
                                maximum_audited_content_object_count &&
                            !referenced_content_identifiers.contains(
                                identifier)) {
                            return std::unexpected(Error{
                                .code = ErrorCode::LimitExceeded,
                                .detail =
                                    "too many referenced content identifiers",
                            });
                        }
                        referenced_content_identifiers.insert(identifier);
                        if (!remote_content_identifiers.contains(identifier)) {
                            all_present = false;
                        }
                    }
                    if (all_present) {
                        result.content_identifiers.insert(hash_hex(row.hash));
                    }
                }
            }
            result.missing_content_count =
                static_cast<std::size_t>(std::ranges::count_if(
                    referenced_content_identifiers,
                    [&](const auto& identifier) {
                        return !remote_content_identifiers.contains(identifier);
                    }));
            result.orphan_content_count =
                static_cast<std::size_t>(std::ranges::count_if(
                    remote_content_identifiers, [&](const auto& identifier) {
                        return !referenced_content_identifiers.contains(
                            identifier);
                    }));
        }
        auto resolved =
            loaded->trusted_anchor_ids.empty()
                ? kasumi::history::resolve_authenticated(loaded->commits,
                                                         loaded->marked_heads)
                : kasumi::history::resolve_from_frontier_authenticated(
                      loaded->commits,
                      loaded->marked_heads,
                      loaded->trusted_anchor_ids);
        if (!resolved) {
            return std::unexpected(resolution_error(resolved.error()));
        }
        auto ancestors = validate_resolution(*resolved, loaded->marked_heads);
        if (!ancestors) {
            return std::unexpected(ancestors.error());
        }

        result.reachable_commits = std::move(loaded->commits);
        result.authenticated_commit_variants =
            std::move(loaded->authenticated_commit_variants);
        result.reachable_commit_ids.reserve(result.reachable_commits.size());
        for (const auto& commit : result.reachable_commits) {
            result.reachable_commit_ids.push_back(commit.id);
        }
        result.effective_tree = std::move(resolved->tree);
        result.storage_manifest = std::move(resolved->storage);
        result.observed_height = resolved->height;
        result.marked_heads = std::move(loaded->marked_heads);
        result.marked_head_identifiers =
            std::move(loaded->marked_head_identifiers);
        result.logical_heads = std::move(resolved->heads);
        result.ancestral_marked_heads = std::move(*ancestors);
        result.history_present = true;
        result.has_conflicts = resolved->has_conflicts;
        result.retention = std::move(loaded->retention);
        result.verified_heads = std::move(loaded->verified_heads);
        result.history_root = std::move(loaded->history_root);
        return result;
    } catch (const std::bad_alloc&) {
        return std::unexpected(Error{.code = ErrorCode::LimitExceeded,
                                     .detail = "memory allocation failure"});
    } catch (const std::exception& exception) {
        return std::unexpected(Error{.code = ErrorCode::HistoryStorageFailure,
                                     .detail = exception.what()});
    }
}

} // namespace kasumi::application::observation::history
