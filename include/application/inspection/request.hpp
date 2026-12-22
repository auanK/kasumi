#ifndef KASUMI_APPLICATION_INSPECTION_REQUEST_HPP
#define KASUMI_APPLICATION_INSPECTION_REQUEST_HPP

#include "application/credentials.hpp"
#include "application/environment.hpp"
#include "application/execute.hpp"

#include <filesystem>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace kasumi::transport {
struct SharedRclonePool;
struct Transport;
}

namespace kasumi::application::history_storage {
struct CommitCache;
}

namespace kasumi::application {

// Remote inspection and explicitly authorized recovery operations.
enum class InspectionOperation {
    RemoteHeads,
    RemoteTree,
    RemoteCommits,
    RemoteSummary,
    RemoteStat,
    RemoteCommit,
    RemoteGet,
    RemoteRetention,
    RemoteContents,
    RemoteContentsAudit,
    RemoteContent,
    RemoteMarkers,
    RemoteObjects,
    RemoteOrphans,
    RemoteWriters,
    RemoteHealth,
    RemoteLog,
    RemoteRestore,
    RemoteUnknownObjects,
    RemoteUnknownObjectGet,
};

struct DownloadSlice {
    std::uint64_t offset;
    std::uint64_t length;
};

struct InspectionRequest {
    InspectionOperation operation = InspectionOperation::RemoteHeads;
    std::string profile_name;
    std::optional<std::string> head_commit_id;
    std::optional<std::string> logical_path;
    std::optional<std::string> commit_id;
    std::optional<std::string> destination_path;
    std::optional<std::string> content_id;
    bool dry_run = false;
    std::optional<std::string> bandwidth_limit = std::nullopt;
    std::optional<std::uint32_t> transfer_concurrency = std::nullopt;
    std::optional<DownloadSlice> download_slice = std::nullopt;
    bool include_space_usage = false;
    bool bypass_commit_cache = false;
    std::optional<std::string> object_identifier = std::nullopt;
};

struct InspectionInput {
    InspectionRequest request;
    Credentials credentials;
    ExecutionEnvironment environment;
    ProgressCallback on_progress{};
    std::stop_token stop_token{};
    // Optional transport owned exclusively by the caller for this profile.
    transport::Transport* transport_cache = nullptr;
    // Optional shared rclone rcd pool for opening new transports.
    transport::SharedRclonePool* shared_rclone_pool = nullptr;
    // Optional thread-safe commit cache shared across inspections.
    history_storage::CommitCache* commit_cache = nullptr;
    // When true, historical tree/pair inspections may be served directly from
    // an already authenticated commit in commit_cache.
    bool allow_cached_commit = false;
};

struct OfflineRecoveryRequest {
    std::string source_location;
    std::string destination_path;
    std::optional<std::filesystem::path> rclone_config = std::nullopt;
    std::optional<std::string> bandwidth_limit = std::nullopt;
    bool dry_run = false;
};

struct OfflineRecoveryInput {
    OfflineRecoveryRequest request;
    Credentials credentials;
    ProgressCallback on_progress{};
    std::stop_token stop_token{};
};

} // namespace kasumi::application

#endif
