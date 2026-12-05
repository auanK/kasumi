#pragma once

#include "history_storage/activity.hpp"
#include "application/result.hpp"
#include "state_storage/database.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace kasumi::application::detail {

struct ExecutionTracking {
    state_storage::LocalExecutionStatus status =
        state_storage::LocalExecutionStatus::InProgress;
    bool recovered = false;
    std::string stage;
    std::string detail;
    std::string commit_id;
    std::uint64_t summary_a = 0;
    std::uint64_t summary_b = 0;
    std::uint64_t summary_c = 0;
    std::uint64_t summary_bytes = 0;
    std::uint32_t flags = 0;
};

struct RemoteExecutionActivity {
    history_storage::activity::ActivityOperation operation;
    history_storage::activity::ActivityOutcome outcome;
    bool publish;
    std::optional<std::vector<history_storage::activity::LoadedActivity>>
        retained_cache;
};

struct ExecutionResult {
    std::expected<Response, Error> response;
    ExecutionTracking tracking;
    std::optional<RemoteExecutionActivity> remote_activity;
};

ExecutionResult track_execution(std::expected<Response, Error> response);

} // namespace kasumi::application::detail
