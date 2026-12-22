#ifndef KASUMI_TRANSPORT_RCLONE_DETAIL_HPP
#define KASUMI_TRANSPORT_RCLONE_DETAIL_HPP

#include "../detail.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <reproc++/reproc.hpp>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kasumi::transport::rclone_detail {

struct RcRuntime;
void destroy_rc_runtime(RcRuntime* runtime) noexcept;

struct HashCapabilities {
    bool individual = false;
    bool listing = false;
    std::vector<std::string> hashes;
};

// State of the rclone process and its RC connection.
struct State {
    detail::RcloneConfiguration configuration;
    std::string username;
    std::string password;
    std::string base_url;
    std::uint16_t port = 0;
    int child_pid = 0;
    reproc::process process;
    std::mutex process_mutex;
    std::future<std::error_code> drain_future;
    std::atomic_bool stop_drain = false;
    std::function<void(std::string_view)> report_status;
    bool process_started = false;
    std::atomic_bool ready{false};
    std::atomic<std::int64_t> last_activity_ns{0};
    std::shared_ptr<State> shared_daemon;
    std::mutex hash_capabilities_mutex;
    std::optional<HashCapabilities> hash_capabilities;
    std::optional<std::filesystem::path> hash_config_path;
    std::optional<std::filesystem::file_time_type> hash_config_stamp;
#if defined(_WIN32)
    void* job_handle = nullptr;
    void* process_wait_handle = nullptr;
#endif
    std::once_flag rc_runtime_once;
    std::unique_ptr<RcRuntime, void (*)(RcRuntime*) noexcept> rc_runtime{
        nullptr, destroy_rc_runtime};
};

inline State& rc_process_state(State& state) noexcept {
    return state.shared_daemon ? *state.shared_daemon : state;
}

inline const State& rc_process_state(const State& state) noexcept {
    return state.shared_daemon ? *state.shared_daemon : state;
}

inline std::int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline void touch_rc_activity(State& proc) noexcept {
    proc.last_activity_ns.store(steady_now_ns(), std::memory_order_relaxed);
}

void stop_rc_runtime(State& state) noexcept;

using ChildEnvironment = std::vector<std::pair<std::string, std::string>>;

// Resolves only a regular executable, using explicit path or PATH lookup.
std::expected<std::filesystem::path, Error>
resolve_rclone_executable(const detail::RcloneConfiguration& configuration);

// Copies required environment without exposing private Kasumi variables.
std::expected<ChildEnvironment, Error>
make_child_environment(const State& state);

// Starts session; returned state must be freed via destroy_state.
std::expected<State*, Error>
start_state(detail::RcloneConfiguration configuration);

// Acquires a lightweight view backed by a pooled rclone rcd process.
std::expected<State*, Error>
acquire_pooled_state(detail::RcloneConfiguration configuration);

// Terminates process and releases state, if present.
void destroy_state(void* state) noexcept;

// Awaits and validates connection to the RC API.
std::expected<void, Error> establish_rc_connection(State& state, int child_pid);

// Verifies an existing RC session child process and HTTP endpoint are healthy.
Result check_rc_health(State& state);

// Returns true if the rclone child process has actually exited.
bool child_process_exited(const State& state) noexcept;

// Requests shutdown and reports whether RC acknowledged the request.
bool request_core_quit_best_effort(State& state) noexcept;

std::string rc_error_detail(const State& state,
                            std::string_view message,
                            std::string_view fallback);

// Sends an RC request adhering to response size and read timeout limits.
std::expected<std::string, Error>
post_rc(State& state,
        std::string_view endpoint,
        std::string_view request_body,
        std::size_t response_limit,
        std::chrono::milliseconds read_timeout,
        bool honour_cancellation = true);

// Retries only transient failures of an idempotent read, without exceeding the
// specified total deadline.
std::expected<std::string, Error>
post_rc_read_only(State& state,
                  std::string_view endpoint,
                  std::string_view request_body,
                  std::size_t response_limit,
                  std::chrono::milliseconds deadline);

// Decodes an operations/list response.
ListingResult parse_list_response(std::string_view response_body);
// Decodes an operations/list response with timestamps and byte sizes.
MetadataListingResult
parse_list_metadata_response(std::string_view response_body);

// Compares the actual per-object digests in a scoped operations/list response.
PhysicalHashBatchResult
parse_physical_hash_batch_response(std::string_view response_body,
                                   const PhysicalHashBatchRequest& request);

// Decodes a control-plane read job/batch envelope.
ControlReadBatchResponse
parse_control_read_batch_response(std::string_view response_body,
                                  const ControlReadBatchRequest& request);

// Builds the storage operations table for the rclone transport.
StorageOperations make_storage_operations() noexcept;

} // namespace kasumi::transport::rclone_detail

#endif
