#include "application/use_cases/execution_result.hpp"

#include "platform/cancellation.hpp"

#include <utility>

namespace kasumi::application::detail {
namespace {

std::string sync_stage_label(std::optional<SyncStage> stage) {
    if (!stage) {
        return {};
    }
    switch (*stage) {
        case SyncStage::Observing:
            return "observing";
        case SyncStage::Calculating:
            return "calculating";
        case SyncStage::Applying:
            return "applying";
        case SyncStage::Publishing:
            return "publishing";
        case SyncStage::Finalizing:
            return "finalizing";
    }
    return {};
}

} // namespace

ExecutionResult track_execution(std::expected<Response, Error> response) {
    ExecutionTracking tracking;
    if (!response) {
        tracking.status = platform::cancellation::requested()
                              ? state_storage::LocalExecutionStatus::Cancelled
                              : state_storage::LocalExecutionStatus::Failed;
        tracking.stage = sync_stage_label(response.error().stage);
        tracking.detail = response.error().detail;
    }
    return {.response = std::move(response), .tracking = std::move(tracking)};
}

} // namespace kasumi::application::detail
