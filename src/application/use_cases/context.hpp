#ifndef KASUMI_APPLICATION_USE_CASES_CONTEXT_HPP
#define KASUMI_APPLICATION_USE_CASES_CONTEXT_HPP

#include "application/execute.hpp"
#include "application/observation/state.hpp"
#include "core/history.hpp"
#include "history_storage/commit_cache.hpp"
#include "platform/path.hpp"
#include "platform/profile_lock.hpp"
#include "runtime/machine.hpp"
#include "runtime/resolver.hpp"
#include "runtime/vault.hpp"
#include "transport/transport.hpp"

#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace kasumi::application::detail {

// Resolved resources for an application execution.
struct OperationContext {
    Operation operation;
    std::filesystem::path app_data_dir;
    runtime::RuntimeData runtime;
    RuntimeSummary summary;
    std::optional<runtime::MachineIdentity> machine_identity;
    std::size_t transfer_concurrency = 0;
    bool has_remote_history_objects = false;
    std::intptr_t profile_lock = platform::invalid_profile_lock;
    runtime::vault::KeyBytes key{};
    transport::Transport storage;
    ProgressCallback on_progress{};
    observation::LocalObservationSession* warm_observation = nullptr;
    history_storage::CommitCache* commit_cache = nullptr;
    std::unique_ptr<history_storage::CommitCache> owned_commit_cache;
};

inline std::optional<std::filesystem::file_time_type>
rclone_config_stamp(const std::optional<std::filesystem::path>& configured) {
    const auto path = configured
                          ? configured
                          : platform::path::environment_value("RCLONE_CONFIG");
    if (!path)
        return std::nullopt;
    std::error_code ec;
    const auto stamp = std::filesystem::last_write_time(*path, ec);
    return ec ? std::nullopt : std::optional{stamp};
}

struct TransportBinding {
    std::string storage_location;
    std::filesystem::path forbidden_executable_root;
    std::optional<std::filesystem::path> rclone_config;
    std::optional<std::string> bandwidth_limit;
    std::optional<std::filesystem::path> rclone_working_dir = std::nullopt;

    std::optional<std::filesystem::file_time_type> config_stamp = std::nullopt;

    bool operator==(const TransportBinding&) const = default;
};

[[nodiscard]] inline TransportBinding make_transport_binding(
    const runtime::RuntimeData& runtime_data,
    const std::optional<std::string>& request_bandwidth_limit = std::nullopt) {
    return TransportBinding{
        .storage_location = runtime_data.storage_location,
        .forbidden_executable_root = runtime_data.local_dir,
        .rclone_config = runtime_data.rclone_config,
        .bandwidth_limit = request_bandwidth_limit
                               ? request_bandwidth_limit
                               : runtime_data.bandwidth_limit,
        .rclone_working_dir = runtime_data.rclone_working_dir,
        .config_stamp = rclone_config_stamp(runtime_data.rclone_config),
    };
}

[[nodiscard]] inline TransportBinding
make_transport_binding(const runtime::ProfileData& profile) {
    return TransportBinding{
        .storage_location = profile.remote_dir,
        .forbidden_executable_root = profile.local_dir,
        .rclone_config = profile.rclone_config,
        .bandwidth_limit = profile.bandwidth_limit,
        .rclone_working_dir = profile.rclone_working_dir,
        .config_stamp = rclone_config_stamp(profile.rclone_config),
    };
}

struct WarmExecutionContext {
    transport::Transport* borrowed_transport = nullptr;
    std::optional<TransportBinding> borrowed_transport_binding = std::nullopt;
    transport::SharedRclonePool* shared_rclone_pool = nullptr;
    observation::LocalObservationSession* warm_observation = nullptr;
    history_storage::CommitCache* commit_cache = nullptr;
    std::function<void()> on_lock_acquired{};
    bool origin_daemon = false;
    bool borrowed_transport_rejected = false;
};

[[nodiscard]] inline history::CommitAuthorship
make_commit_authorship(history::CommitOriginOperation origin,
                       const runtime::MachineIdentity& machine) {
    return history::CommitAuthorship{
        .operation = origin,
        .machine_id = machine.id,
        .machine_name = machine.name,
    };
}

inline Error make_error(const OperationContext& context,
                        ErrorCode code,
                        std::string detail,
                        std::optional<SyncStage> stage = std::nullopt) {
    return Error{.operation = context.operation,
                 .code = code,
                 .detail = std::move(detail),
                 .runtime = context.summary,
                 .stage = stage};
}

inline std::unexpected<Error>
fail_app(const OperationContext& context,
         ErrorCode code,
         std::string detail,
         std::optional<SyncStage> stage = std::nullopt) {
    return std::unexpected(make_error(context, code, std::move(detail), stage));
}

inline Response make_response(const OperationContext& context,
                              ResponseData data) {
    return Response{.operation = context.operation,
                    .runtime = context.summary,
                    .data = std::move(data)};
}

// Prepares the session and runs operation checks at the required phases.
std::expected<void, Error>
prepare_operation(const ExecutionInput& input,
                  OperationContext& output,
                  WarmExecutionContext* warm = nullptr);

std::expected<Response, Error> execute_warm(ExecutionInput input,
                                            WarmExecutionContext& warm);

// Wipes key material and releases the profile lock.
void wipe_operation(OperationContext& context) noexcept;

} // namespace kasumi::application::detail

#endif
