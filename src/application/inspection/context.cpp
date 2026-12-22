#include "application/inspection/context.hpp"

#include "application/inspection/error.hpp"
#include "core/node.hpp"
#include "crypto/secure_memory.hpp"
#include "runtime/paths.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <utility>

namespace kasumi::application::inspection {

ActiveCommitCache
resolve_active_commit_cache(history_storage::CommitCache* caller_cache,
                            const std::filesystem::path& app_data_dir) {
    if (caller_cache != nullptr) {
        return ActiveCommitCache{.ptr = caller_cache};
    }
    if (app_data_dir.empty()) {
        return {};
    }
    auto disk_cache = std::make_unique<history_storage::CommitCache>();
    disk_cache->disk_cache_root = runtime::commit_cache_root(app_data_dir);
    disk_cache->max_memory_bytes = 0;
    disk_cache->max_memory_entries = 0;
    auto* ptr = disk_cache.get();
    return ActiveCommitCache{
        .owned_disk_cache = std::move(disk_cache),
        .ptr = ptr,
    };
}

InspectionError inspection_access_error(InspectionOperation operation,
                                        remote_access::Error source) {
    using E = remote_access::ErrorCode;
    using I = InspectionErrorCode;
    switch (source.code) {
        case E::InvalidRequest:
            return error(
                operation, I::InvalidRequest, std::move(source.detail));
        case E::InvalidProfile:
            return error(
                operation, I::InvalidProfile, std::move(source.detail));
        case E::ProfileNotFound:
            return error(
                operation, I::ProfileNotFound, std::move(source.detail));
        case E::CredentialsRequired:
            return error(
                operation, I::CredentialsRequired, std::move(source.detail));
        case E::CredentialFailure:
            return error(
                operation, I::CredentialFailure, std::move(source.detail));
        case E::ObservationFailure:
            return error(operation,
                         I::RemoteObservationFailure,
                         std::move(source.detail));
        case E::RuntimeFailure:
            return error(
                operation, I::RuntimeFailure, std::move(source.detail));
    }
    return error(operation, I::RuntimeFailure, std::move(source.detail));
}

observation::history::ObservationHints
make_observation_hints(const runtime::RuntimeData& runtime_data,
                       InspectionOperation operation,
                       const history_storage::RemoteLayout& layout) {
    observation::history::ObservationHints hints;
    auto persisted = state_storage::load_state(runtime_data.database_path);
    if (!persisted || !*persisted) {
        return hints;
    }

    const bool use_frontier = operation == InspectionOperation::RemoteTree ||
                              operation == InspectionOperation::RemoteStat ||
                              operation == InspectionOperation::RemoteGet ||
                              operation == InspectionOperation::RemoteRestore;
    std::int64_t anchor_created_at = 0;
    if (use_frontier) {
        if (auto activity =
                state_storage::load_local_activity(runtime_data.database_path);
            activity && activity->accepted_commit &&
            activity->accepted_commit->commit_id == (*persisted)->commit_id) {
            anchor_created_at = activity->accepted_commit->created_at;
        }
    }
    return observation::history::make_observation_hints(
        std::move(**persisted), layout, use_frontier, anchor_created_at);
}

std::expected<void, InspectionError>
prepare_inspection_storage(InspectionContext& context,
                           transport::Transport* cache,
                           const std::optional<std::string>& bandwidth_limit,
                           InspectionOperation operation,
                           transport::SharedRclonePool* shared_rclone_pool) {
    context.hints =
        make_observation_hints(context.runtime, operation, context.layout);
    auto storage = remote_access::borrow_or_open_transport(
        cache, context.runtime, bandwidth_limit, shared_rclone_pool);
    if (!storage) {
        return std::unexpected(
            inspection_access_error(operation, std::move(storage.error())));
    }
    context.storage = std::move(*storage);
    return {};
}

void finish_inspection(InspectionInput& input, InspectionContext& context) {
    if (context.workspace) {
        platform::cleanup_workspace(*context.workspace);
        context.workspace.reset();
    }
    context.storage = {};
    crypto::secure_memory::wipe(context.key.data(), context.key.size());
    wipe_credentials(input.credentials);
}

bool valid_commit_snapshot(const kasumi::history::LoadedCommit& loaded) {
    return !loaded.commit.tree.rows.empty() &&
           kasumi::valid_snapshot(loaded.commit.tree, false);
}

std::expected<CommitInspectionTarget, InspectionError>
resolve_commit_target(const InspectionRequest& request,
                      const observation::history::StorageView& observed,
                      InspectionOperation operation) {
    if (!request.commit_id) {
        return CommitInspectionTarget{
            .tree = &observed.effective_tree,
            .manifest = &observed.storage_manifest,
            .observed_height = observed.observed_height,
            .has_conflicts = observed.has_conflicts,
            .commit_id = std::nullopt,
        };
    }
    const auto selected = std::ranges::find(observed.reachable_commits,
                                            *request.commit_id,
                                            &kasumi::history::LoadedCommit::id);
    if (selected == observed.reachable_commits.end()) {
        return fail(operation,
                    InspectionErrorCode::RemoteCommitNotFound,
                    "commit is not reachable in current remote history");
    }
    if (!valid_commit_snapshot(*selected)) {
        return obs_fail(operation, "remote commit does not have a valid tree");
    }
    return CommitInspectionTarget{
        .tree = &selected->commit.tree,
        .manifest = &selected->commit.storage,
        .observed_height = selected->commit.height,
        .has_conflicts = false,
        .commit_id = selected->id,
    };
}

std::string missing_export_path(bool historical) {
    return historical ? "path does not exist in requested remote commit"
                      : "path does not exist in remote logical tree";
}

} // namespace kasumi::application::inspection
