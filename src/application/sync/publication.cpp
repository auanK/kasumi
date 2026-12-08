#include "application/sync/publication.hpp"

#include "history_storage/detail.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/history.hpp"
#include "platform/clock.hpp"
#include "platform/random.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace kasumi::application::sync::publication {
namespace {

std::string encode_hex_bytes(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (const auto byte : bytes) {
        out.push_back(kHex[(byte >> 4U) & 0x0FU]);
        out.push_back(kHex[byte & 0x0FU]);
    }
    return out;
}

std::optional<std::string>
commit_identifier(std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  const history::Commit& commit) {
    auto canonical = history::serialize(commit);
    return canonical ? std::optional{crypto::commit_identifier(key, *canonical)}
                     : std::nullopt;
}

} // namespace

PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      const history_storage::RemoteLayout& layout,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const PreparedCommit& prepared,
                      const std::filesystem::path& workspace_root) {
    auto computed = commit_identifier(key, prepared.commit);
    if (!computed || !history::valid_commit_id(prepared.commit_id) ||
        *computed != prepared.commit_id) {
        return std::unexpected(
            Error{ErrorCode::InvalidCommit, "invalid commit"});
    }
    auto published = history_storage::publish_commit_object_scoped(
        storage, layout, key, prepared.commit, workspace_root);
    if (!published) {
        return published;
    }
    if (published->head.commit_id != prepared.commit_id) {
        return std::unexpected(
            Error{ErrorCode::InvalidCommit, "published commit ID mismatch"});
    }
    return published;
}

PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const PreparedCommit& prepared,
                      const std::filesystem::path& workspace_root) {
    return publish_commit_object(storage,
                                 history_storage::derive_remote_layout(key),
                                 key,
                                 prepared,
                                 workspace_root);
}

PrepareResult
prepare_commit(Snapshot tree,
               bool history_present,
               std::string history_root,
               std::uint64_t observed_height,
               std::span<const std::string> logical_heads,
               std::int64_t created_at,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               history::StorageManifest storage,
               history::CommitAuthorship authorship) {
    if (created_at <= 0) {
        return std::unexpected(
            Error{ErrorCode::InvalidInput, "invalid commit timestamp"});
    }
    if (!valid_snapshot(tree, false)) {
        return std::unexpected(Error{ErrorCode::InvalidInput, "invalid tree"});
    }
    history::CommitResult commit;
    if (!history_present) {
        if (!logical_heads.empty() || observed_height != 0) {
            return std::unexpected(Error{ErrorCode::InvalidInput,
                                         "invalid bootstrap history state"});
        }
        if (history_root.empty()) {
            auto generated = platform::random::hex_id(HASH_SIZE);
            if (!generated) {
                return std::unexpected(
                    Error{ErrorCode::WorkspaceFailure, generated.error()});
            }
            history_root = std::move(*generated);
        } else if (!history::valid_commit_id(history_root)) {
            return std::unexpected(
                Error{ErrorCode::InvalidInput, "invalid genesis history_root"});
        }
        commit = history::make_bootstrap(std::move(history_root),
                                         std::move(tree),
                                         0,
                                         created_at,
                                         std::move(storage),
                                         std::move(authorship));
    } else {
        if (!history::valid_commit_id(history_root)) {
            return std::unexpected(
                Error{ErrorCode::InvalidInput, "invalid commit history_root"});
        }
        if (logical_heads.empty() || !std::ranges::is_sorted(logical_heads) ||
            std::ranges::adjacent_find(logical_heads) != logical_heads.end() ||
            logical_heads.size() > history::maximum_parent_count ||
            std::ranges::any_of(logical_heads,
                                [](std::string_view id) {
                                    return !history::valid_commit_id(id);
                                }) ||
            observed_height == std::numeric_limits<std::uint64_t>::max()) {
            return std::unexpected(Error{ErrorCode::InvalidInput,
                                         "invalid history heads or height"});
        }
        commit =
            history::make_commit(std::move(history_root),
                                 observed_height + 1,
                                 std::vector<std::string>{logical_heads.begin(),
                                                          logical_heads.end()},
                                 std::move(tree),
                                 created_at,
                                 std::move(storage),
                                 std::move(authorship));
    }
    if (!commit) {
        return std::unexpected(
            Error{commit.error().code == history::ErrorCode::LimitExceeded
                      ? ErrorCode::LimitExceeded
                      : ErrorCode::InvalidCommit,
                  commit.error().detail});
    }
    auto id = commit_identifier(key, *commit);
    if (!id) {
        return std::unexpected(
            Error{ErrorCode::InvalidCommit, "could not encode commit"});
    }
    return PreparedCommit{.commit = std::move(*commit),
                          .commit_id = std::move(*id)};
}

state_storage::AcceptedCommitMeta
make_accepted_commit_meta(std::string_view commit_id,
                          const history::Commit& commit) {
    state_storage::AcceptedCommitMeta meta;
    meta.commit_id = std::string{commit_id};
    meta.height = commit.height;
    meta.created_at = commit.created_at;
    if (history::has_commit_authorship(commit.authorship)) {
        meta.origin_operation = commit.authorship.operation;
        meta.machine_id_hex = encode_hex_bytes(commit.authorship.machine_id);
        meta.machine_name = commit.authorship.machine_name;
    } else {
        meta.origin_operation = history::CommitOriginOperation::Unknown;
    }
    meta.accepted_at = platform::clock::unix_seconds().value_or(0);
    return meta;
}

std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     const history_storage::RemoteLayout& layout,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const PreparedCommit& prepared,
                     const history_storage::HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash) {
    return history_storage::verify_commit_object(storage,
                                                 layout,
                                                 key,
                                                 prepared.commit,
                                                 reference,
                                                 workspace_root,
                                                 local_physical_hash);
}

std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const PreparedCommit& prepared,
                     const history_storage::HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash) {
    return history_storage::verify_commit_object(storage,
                                                 key,
                                                 prepared.commit,
                                                 reference,
                                                 workspace_root,
                                                 local_physical_hash);
}

PublishResult
publish_commit(transport::Transport& storage,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               const PreparedCommit& prepared,
               const history_storage::retention::RetentionState& retention,
               const std::filesystem::path& workspace_root) {
    auto computed = commit_identifier(key, prepared.commit);
    if (!computed || !history::valid_commit_id(prepared.commit_id) ||
        *computed != prepared.commit_id) {
        return std::unexpected(
            Error{ErrorCode::InvalidCommit, "invalid commit"});
    }
    return history_storage::detail::guard_alloc([&] {
        return history_storage::detail::publish_impl(
            storage, key, prepared.commit, retention, workspace_root, true);
    });
}

ReachableResult
find_reachable_commit(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      std::string_view commit_id) {
    if (!history::valid_commit_id(commit_id)) {
        return std::unexpected(
            Error{ErrorCode::InvalidInput, "invalid commit ID"});
    }
    auto loaded = history_storage::load_history(storage, key, workspace_root);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }
    const auto found = std::ranges::find(
        loaded->commits, commit_id, &history::LoadedCommit::id);
    return found == loaded->commits.end()
               ? std::optional<history::LoadedCommit>{}
               : std::optional<history::LoadedCommit>{std::move(*found)};
}

PruneHeadsExpected prune_obsolete_heads(
    transport::Transport& storage,
    const history_storage::RemoteLayout& layout,
    std::span<const history_storage::retention::VerifiedHead> all_heads,
    const history_storage::retention::VerifiedRetention& consensus_retention,
    std::span<const std::string> surviving_active_commit_ids,
    std::span<const history::LoadedCommit> commits) {
    std::unordered_map<std::string_view, const history::Commit*> commit_by_id;
    commit_by_id.reserve(commits.size());
    for (const auto& loaded : commits) {
        commit_by_id.emplace(loaded.id, &loaded.commit);
    }

    const auto is_strict_ancestor = [&](std::string_view ancestor,
                                        std::string_view descendant) -> bool {
        if (ancestor == descendant || !commit_by_id.contains(descendant)) {
            return false;
        }
        std::vector<std::string_view> stack{descendant};
        std::unordered_set<std::string_view> visited;
        while (!stack.empty()) {
            const auto current = stack.back();
            stack.pop_back();
            const auto it = commit_by_id.find(current);
            if (it == commit_by_id.end()) {
                continue;
            }
            for (const auto& parent : it->second->parents) {
                if (parent == ancestor) {
                    return true;
                }
                if (visited.insert(parent).second) {
                    stack.push_back(parent);
                }
            }
        }
        return false;
    };

    auto to_remove = history_storage::retention::plan_safe_head_cleanup(
        all_heads,
        consensus_retention,
        surviving_active_commit_ids,
        is_strict_ancestor);
    if (!to_remove) {
        return std::unexpected(Error{ErrorCode::InvalidCommit,
                                     to_remove.error().detail});
    }
    if (to_remove->empty()) {
        return PruneHeadsResult{};
    }
    auto removed =
        history_storage::remove_exact_head_objects(storage, layout, *to_remove);
    if (!removed) {
        return std::unexpected(removed.error());
    }
    return PruneHeadsResult{.removed_heads = removed->removed};
}

} // namespace kasumi::application::sync::publication
