#pragma once

#include "application/use_cases/execution_result.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>

namespace kasumi::application::detail {

struct OperationContext;

struct MaintenanceActivity {
    state_storage::LocalExecutionStatus status =
        state_storage::LocalExecutionStatus::Failed;
    std::string stage;
    std::string detail;
    std::uint64_t metric_primary = 0;
    std::uint64_t metric_secondary = 0;
    std::uint64_t metric_bytes = 0;
    std::uint32_t flags = 0;
};

struct MaintenanceResult {
    std::expected<Response, Error> response;
    MaintenanceActivity activity;
};

ExecutionResult track_maintenance(MaintenanceResult result);

struct GarbageCollectOptions {
    bool dry_run = false;
    std::optional<std::uint32_t> min_age_hours;
};

struct RepackOptions {
    bool dry_run = false;
    bool reclaim_dirty = false;
};

MaintenanceResult run_fsck(OperationContext& context);
MaintenanceResult run_garbage_collect(OperationContext& context,
                                      const GarbageCollectOptions& request);
MaintenanceResult
run_remove_barrier(OperationContext& context,
                   const std::optional<std::string>& barrier_identifier);
MaintenanceResult
run_remove_writer(OperationContext& context,
                  const std::string& writer_identifier,
                  std::span<const std::string> writer_identifiers);
ExecutionResult run_repack(OperationContext& context,
                           const RepackOptions& request);

} // namespace kasumi::application::detail
