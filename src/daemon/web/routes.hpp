#pragma once

#include "application/daemon.hpp"
#include "daemon/web/thumbnails.hpp"
#include "application/inspection/inspect.hpp"
#include "application/integrity/maintenance/unknown_objects.hpp"

#include <chrono>
#include <functional>
#include <httplib.h>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace kasumi::transport {
struct SharedRclonePool;
}

namespace kasumi::application::history_storage {
struct CommitCache;
}

namespace kasumi::application::daemon_detail {

struct WebContext {
    ExecutionEnvironment environment;
    std::stop_token stop;
    std::function<Credentials(std::string_view)> credentials;
    std::function<DaemonStatusReport()> status;
    std::function<void()> reload;
    std::function<void(std::string_view, bool)> track_internal_lock;
    std::function<std::shared_ptr<history_storage::CommitCache>(
        std::string_view)>
        commit_cache;
    transport::SharedRclonePool* shared_rclone_pool = nullptr;
    std::function<std::expected<InspectionResponse, InspectionError>(
        InspectionRequest)>
        inspect;
    std::function<std::expected<InspectionResponse, InspectionError>(
        InspectionRequest, ProgressCallback, std::stop_token)>
        inspect_with_progress;
    std::function<std::expected<integrity::UnknownObjectsRemovalReport,
                                remote_access::Error>(
        integrity::RemoveUnknownObjectsRequest)>
        remove_unknown_objects;
    std::function<nlohmann::json(InspectionRequest)> start_restore_job;
    std::function<nlohmann::json(OfflineRecoveryInput)> start_recovery_job;
    std::function<std::expected<RemoteTreePair, InspectionError>(
        std::string_view, std::string, std::string, bool)>
        inspect_commit_pair;
    std::function<std::expected<std::shared_ptr<RemoteDownloadSession>,
                                InspectionError>(InspectionRequest)>
        open_download;
    std::function<std::shared_ptr<RemoteThumbnailCache>(std::string_view)>
        thumbnail_cache;
    std::function<std::expected<std::optional<RemoteThumbnailSource>,
                                InspectionError>(RemoteThumbnailSourceRequest)>
        fetch_remote_thumbnail_source;
};

void register_profile_routes(httplib::Server& server,
                             const WebContext& context);
void register_remote_routes(httplib::Server& server, const WebContext& context);
void register_local_routes(httplib::Server& server, const WebContext& context);

void evict_idle_local_thumbnail_cache(
    std::chrono::steady_clock::time_point now,
    std::chrono::milliseconds idle_ttl) noexcept;

} // namespace kasumi::application::daemon_detail
