#pragma once

#include "history_storage/commit_cache.hpp"
#include "application/inspection/result.hpp"
#include "application/observation/history.hpp"
#include "application/remote_access.hpp"
#include "platform/workspace.hpp"

#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace kasumi::application {
struct ProgressMeter;
}

namespace kasumi::application::inspection {

struct InspectionContext {
    runtime::RuntimeData runtime;
    runtime::vault::KeyBytes key{};
    history_storage::RemoteLayout layout{};
    transport::Transport storage{};
    std::optional<platform::Workspace> workspace;
    observation::history::ObservationHints hints;
    ProgressMeter* progress = nullptr;
};

struct ActiveCommitCache {
    std::unique_ptr<history_storage::CommitCache> owned_disk_cache;
    history_storage::CommitCache* ptr = nullptr;
};

struct CommitInspectionTarget {
    const Snapshot* tree = nullptr;
    const kasumi::history::StorageManifest* manifest = nullptr;
    std::uint64_t observed_height = 0;
    bool has_conflicts = false;
    std::optional<std::string> commit_id;
};

ActiveCommitCache
resolve_active_commit_cache(history_storage::CommitCache* caller_cache,
                            const std::filesystem::path& app_data_dir);

InspectionError inspection_access_error(InspectionOperation operation,
                                        remote_access::Error source);

observation::history::ObservationHints
make_observation_hints(const runtime::RuntimeData& runtime_data,
                       InspectionOperation operation,
                       const history_storage::RemoteLayout& layout);

std::expected<void, InspectionError>
prepare_inspection_storage(InspectionContext& context,
                           transport::Transport* cache,
                           const std::optional<std::string>& bandwidth_limit,
                           InspectionOperation operation);

void finish_inspection(InspectionInput& input, InspectionContext& context);

bool valid_commit_snapshot(const history::LoadedCommit& loaded);

std::expected<CommitInspectionTarget, InspectionError>
resolve_commit_target(const InspectionRequest& request,
                      const observation::history::StorageView& observed,
                      InspectionOperation operation);

std::string missing_export_path(bool historical);

} // namespace kasumi::application::inspection
