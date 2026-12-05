#ifndef KASUMI_APPLICATION_DAEMON_PROFILE_STATE_HPP
#define KASUMI_APPLICATION_DAEMON_PROFILE_STATE_HPP

#include "daemon/engine/session_state.hpp"

namespace kasumi::application::daemon_detail {

std::optional<std::size_t> find_profile_slot(const ProfileTable& table,
                                             std::string_view name) noexcept;

struct WarmTransportLease {
    transport::Transport transport;
    std::optional<std::uint64_t> generation;
    std::optional<detail::TransportBinding> binding;
};

// The caller holds state.mutex. A taken or rejected handle must be
// destroyed outside the mutex because closing a backend may block.
std::optional<CachedProfileTransport>
take_warm_transport_locked(ProfileWarmSlot& warm) noexcept;

bool stash_warm_transport_locked(const ProfileHotSchedule& hot,
                                 const ProfileColdMeta& cold,
                                 ProfileWarmSlot& warm,
                                 std::uint64_t generation,
                                 const detail::TransportBinding& binding,
                                 transport::Transport& returned,
                                 std::chrono::steady_clock::time_point now);

WarmTransportLease borrow_warm_transport(DaemonSessionState& state,
                                         std::string_view name,
                                         const runtime::ProfileData& config);

void return_warm_transport(
    DaemonSessionState& state,
    std::string_view name,
    std::optional<std::uint64_t> generation,
    const std::optional<detail::TransportBinding>& binding,
    transport::Transport returned);

std::chrono::seconds next_vault_recheck_delay(std::uint32_t attempts) noexcept;

void clear_active_telemetry(ProfileTelemetryRow& telemetry) noexcept;

observation::DatabaseMetadataStamp
read_file_stamp(const std::filesystem::path& path);

void refresh_ignore_state(ProfileColdMeta& cold, ProfileWarmSlot& warm);

void ensure_watcher_started_unlocked(DaemonSessionState& state,
                                     std::string_view profile_name);

bool db_schema_valid(const std::filesystem::path& db_path);
bool db_initialized_and_has_state(const std::filesystem::path& db_path);

bool refresh_key_status_for_slot(DaemonSessionState& state,
                                 std::size_t idx,
                                 bool force_probe);

struct ConsistentProfilesLoad {
    std::vector<runtime::ProfileData> profiles;
    observation::DatabaseMetadataStamp stamp{};
    bool stamp_consistent = false;
};

std::expected<ConsistentProfilesLoad, DaemonError>
load_consistent_profiles(const std::filesystem::path& cfg_path);

std::expected<void, DaemonError>
sync_profiles_from_disk_locked(DaemonSessionState& state,
                               std::unique_lock<std::mutex>& lock,
                               bool force_key_recheck = false);

namespace testing {

void handle_watch_event_for_testing(DaemonSessionState& state,
                                    std::string_view profile_name,
                                    const platform::WatchEvent& ev) noexcept;

} // namespace testing

} // namespace kasumi::application::daemon_detail

#endif
