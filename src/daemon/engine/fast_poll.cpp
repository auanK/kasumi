#include "daemon/engine/fast_poll.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/file_metadata.hpp"
#include "application/sync/journal.hpp"
#include "platform/path.hpp"
#include "platform/profile_lock.hpp"
#include "state_storage/database.hpp"

#include <filesystem>
#include <optional>
#include <system_error>
#include <utility>

namespace kasumi::application::daemon_detail {
namespace {

bool journal_evidence_present(const std::filesystem::path& profile_dir) {
    const auto paths = sync::journal::make_paths(profile_dir);
    if (!paths) {
        return true;
    }
    const auto check_absent = [&](const std::filesystem::path& path) {
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(path, ec);
        return ec != std::errc::no_such_file_or_directory &&
               (ec || status.type() != std::filesystem::file_type::not_found);
    };
    if (check_absent(paths->final_path) ||
        check_absent(paths->final_path.parent_path())) {
        return true;
    }
    auto cleared_name = paths->final_path.filename().native();
    cleared_name += platform::path::from_utf8(".cleared").native();
    const auto cleared_path =
        paths->final_path.parent_path() / std::move(cleared_name);
    return check_absent(cleared_path);
}

bool ignore_stamp_matches(
    const std::filesystem::path& local_dir,
    bool expected_present,
    const observation::DatabaseMetadataStamp& expected_stamp) {
    const auto ignore_path = local_dir / ".kasumiignore";
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(ignore_path, ec);
    if (ec == std::errc::no_such_file_or_directory ||
        (!ec && status.type() == std::filesystem::file_type::not_found)) {
        return !expected_present;
    }
    if (ec || std::filesystem::is_symlink(status) ||
        !std::filesystem::is_regular_file(status) || !expected_present) {
        return false;
    }
    const auto utf8 = platform::path::to_utf8(ignore_path);
    const auto meta = observation::cache::read_file_metadata(ignore_path, utf8);
    if (!meta || !meta->has_value() || !(*meta)->identity.has_value()) {
        return false;
    }
    const auto& m = **meta;
    return expected_stamp.present && expected_stamp.size == m.size &&
           expected_stamp.mtime_ns == m.mtime_nanoseconds &&
           expected_stamp.volume == m.identity->volume &&
           expected_stamp.file_low == m.identity->file_low &&
           expected_stamp.file_high == m.identity->file_high;
}

} // namespace

FastPollReport try_fast_remote_noop_poll(
    const ExecutionEnvironment& environment,
    std::string_view profile_name,
    const runtime::RuntimeData& runtime_data,
    transport::Transport& borrowed_transport,
    const detail::TransportBinding& borrowed_binding,
    std::span<const std::uint8_t, 32> master_key,
    observation::LocalObservationSession& warm_observation,
    bool ignore_file_present,
    const observation::DatabaseMetadataStamp& expected_ignore_stamp) {
    if (!transport::valid(borrowed_transport)) {
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = "warm transport unavailable"};
    }

    auto lock = platform::acquire_profile_lock(
        environment.app_data_dir /
        ("profile-" + std::string{profile_name} + ".lock"));
    if (!lock) {
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = lock.error(),
                .profile_locked =
                    lock.error() ==
                    "profile is already in use by another execution"};
    }
    struct LockGuard {
        std::intptr_t handle;
        ~LockGuard() noexcept {
            platform::release_profile_lock(handle);
        }
    } lock_guard{*lock};

    const auto fresh_runtime = runtime::resolve(environment.app_data_dir,
                                                profile_name,
                                                runtime::AccessMode::ReadOnly,
                                                false);
    if (!fresh_runtime || fresh_runtime->paused ||
        detail::make_transport_binding(*fresh_runtime) != borrowed_binding) {
        warm_observation = {.database_path = fresh_runtime
                                                 ? fresh_runtime->database_path
                                                 : runtime_data.database_path};
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = "profile configuration changed",
                .config_changed = true};
    }
    const auto& active_runtime = *fresh_runtime;

    if (!ignore_stamp_matches(active_runtime.local_dir,
                              ignore_file_present,
                              expected_ignore_stamp)) {
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = ".kasumiignore changed"};
    }

    if (!observation::warm_session_db_matches(warm_observation,
                                              active_runtime.database_path)) {
        warm_observation.accepted_frontier.reset();
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = "local database modified externally"};
    }
    if (journal_evidence_present(active_runtime.database_path.parent_path())) {
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = "pending transaction journal"};
    }
    if (!state_storage::validate(active_runtime.database_path)) {
        warm_observation.accepted_frontier.reset();
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = "database validation failed"};
    }
    if (!warm_observation.accepted_frontier ||
        !observation::warm_session_db_matches(warm_observation,
                                              active_runtime.database_path)) {
        // validate() may recover a stale WAL. Take a new stamp before reading
        // the state, then cache the frontier only if that state stayed stable.
        observation::refresh_warm_session_db_stamp(
            warm_observation, active_runtime.database_path);
        auto persisted =
            state_storage::load_state(active_runtime.database_path);
        if (!persisted || !persisted->has_value()) {
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "no accepted local commit yet"};
        }
        auto& state = **persisted;
        if (state.commit_id.empty() || state.ciphertext_id.empty() ||
            !state.pending_materializations.empty()) {
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "incomplete local accepted state"};
        }
        if (!observation::warm_session_db_matches(
                warm_observation, active_runtime.database_path)) {
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "local database changed during state read"};
        }

        observation::AcceptedFrontier frontier{
            .head = {.commit_id = std::move(state.commit_id),
                     .ciphertext_id = std::move(state.ciphertext_id)}};
        if (!state.epoch_id.empty()) {
            frontier.epoch = history_storage::epoch::Reference{
                .sequence = state.epoch_sequence,
                .epoch_id = std::move(state.epoch_id)};
        }
        warm_observation.accepted_frontier = std::move(frontier);
    }
    const auto& frontier = *warm_observation.accepted_frontier;
    auto comparison = history_storage::compare_remote_frontier(
        borrowed_transport,
        history_storage::derive_remote_layout(master_key),
        frontier.head,
        frontier.epoch);
    if (!comparison) {
        return {.verdict = FastPollVerdict::FullSyncRequired,
                .reason = std::move(comparison.error().detail),
                .transport_error = true};
    }

    using C = history_storage::FrontierComparison;
    switch (*comparison) {
        case C::Unchanged:
            return {.verdict = FastPollVerdict::NoChanges,
                    .reason = "remote unchanged"};
        case C::HeadsChanged:
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "remote head markers changed"};
        case C::UnrecognizedEpoch:
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "unrecognized remote epoch object"};
        case C::NewEpoch:
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "new remote epoch created"};
        case C::EpochDiverged:
            return {.verdict = FastPollVerdict::FullSyncRequired,
                    .reason = "remote epoch advanced or diverged"};
    }
    std::unreachable();
}

} // namespace kasumi::application::daemon_detail
