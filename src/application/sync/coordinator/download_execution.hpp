#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_DOWNLOAD_EXECUTION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_DOWNLOAD_EXECUTION_HPP

#include "application/sync/coordinator/detail.hpp"

#include <cstddef>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace kasumi::application::sync::coordinator::detail {

// The cache spans all download runs so intervening non-download operations
// do not discard eligible reuse.
struct DownloadExecutionState {
    DownloadExecutionState(std::span<const transaction::Operation> operations,
                           std::span<const std::size_t> apply_order);

    std::unordered_map<std::string, std::size_t> download_counts;
    std::unordered_set<std::string> populated_downloads;
    ChunkDownloadSession chunk_session;
};

struct DownloadOperationFailure {
    std::size_t index;
    mutation::MutationError error;
};

using DownloadRunResult =
    std::expected<std::optional<DownloadOperationFailure>, Error>;

// All destinations have already been prepared by the coordinator. Operation
// failures retain their original index for its rollback decision.
DownloadRunResult apply_download_run(
    std::span<const std::size_t> indices,
    const history::StorageManifest& manifest,
    transaction::Record& record,
    const LocalRoots& local_roots,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const platform::Workspace& workspace,
    std::span<const std::optional<mutation::DestinationPrecondition>>
        destinations,
    std::size_t parallelism,
    DownloadExecutionState& state,
    const CheckpointCallback& checkpoint,
    const AppliedOpsCallback& report_applied,
    ProgressMeter* meter);

} // namespace kasumi::application::sync::coordinator::detail

#endif
