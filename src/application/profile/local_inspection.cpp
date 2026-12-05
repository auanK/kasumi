#include "application/detail.hpp"
#include "application/profile.hpp"
#include "application/profile/file_entry.hpp"
#include "application/profile/support.hpp"
#include "application/sync/journal.hpp"
#include "crypto/content.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/private_storage.hpp"
#include "platform/profile_lock.hpp"
#include "platform/random.hpp"
#include "runtime/paths.hpp"
#include "runtime/profile.hpp"
#include "runtime/vault.hpp"
#include "state_storage/database.hpp"

#ifdef KASUMI_MUTATION_FAULT_TESTS
#include "application/profile_fault_test.hpp"
#endif

#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace kasumi::application {
namespace {

using platform::private_storage::DirectoryIdentity;
using platform::private_storage::query_directory_identity;
using profile_detail::EntryInfo;
using profile_detail::EntryState;
using profile_detail::has_reparse_point;
using profile_detail::is_plain_dir;
using profile_detail::is_plain_file;
using profile_detail::OptionalKeyWiper;
using profile_detail::path_missing;
using profile_detail::query_entry;
using profile_detail::wipe_optional_key;

enum class LockProbe {
    Inactive,
    Active,
    Error
};

bool can_read_first_byte(const std::filesystem::path& path) {
    std::array<std::uint8_t, 1> buffer{};
    bool read_any = false;
    static_cast<void>(platform::private_storage::stream_regular_file(
        path, buffer, [&](std::span<const std::uint8_t> chunk) {
            if (!chunk.empty()) {
                read_any = true;
                return false;
            }
            return true;
        }));
    return read_any;
}

// Opening an existing lock without creating or modifying it: only an absent
// lock is inactive; any unexpected failure is an error.
LockProbe probe_profile_lock(const std::filesystem::path& path) {
    const auto entry = query_entry(path);
    if (entry.state == EntryState::Absent) {
        return LockProbe::Inactive;
    }
    if (entry.state == EntryState::Error || !entry.regular || entry.link) {
        return LockProbe::Error;
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_path == path &&
        fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::FailLockOpen) {
        return LockProbe::Error;
    }
#endif
#if defined(_WIN32)
    const auto handle =
        CreateFileW(path.c_str(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        if (code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION) {
            return LockProbe::Active;
        }
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
            return LockProbe::Inactive;
        }
        return LockProbe::Error;
    }
    CloseHandle(handle);
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_path == path &&
        fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::FailLockAcquire) {
        return LockProbe::Error;
    }
#endif
    return LockProbe::Inactive;
#else
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int handle = ::open(path.c_str(), flags);
    if (handle < 0) {
        return errno == ENOENT ? LockProbe::Inactive : LockProbe::Error;
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_path == path &&
        fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::FailLockAcquire) {
        static_cast<void>(::close(handle));
        return LockProbe::Error;
    }
#endif
    if (::flock(handle, LOCK_EX | LOCK_NB) == 0) {
        static_cast<void>(::flock(handle, LOCK_UN));
        static_cast<void>(::close(handle));
        return LockProbe::Inactive;
    }
    const int code = errno;
    static_cast<void>(::close(handle));
    if (code == EWOULDBLOCK || code == EAGAIN) {
        return LockProbe::Active;
    }
    return LockProbe::Error;
#endif
}

struct InspectionTempDirectory;
bool cleanup_inspection_temp_directory(InspectionTempDirectory& temp);

struct InspectionTempDirectory {
    std::filesystem::path path;
    DirectoryIdentity identity;
    bool owns = false;

    InspectionTempDirectory() = default;

    explicit InspectionTempDirectory(const std::filesystem::path& value)
        : path(value) {
    }

    ~InspectionTempDirectory() {
        static_cast<void>(cleanup_inspection_temp_directory(*this));
    }

    InspectionTempDirectory(const InspectionTempDirectory&) = delete;
    InspectionTempDirectory& operator=(const InspectionTempDirectory&) = delete;
    InspectionTempDirectory(InspectionTempDirectory&&) = delete;
    InspectionTempDirectory& operator=(InspectionTempDirectory&&) = delete;
};

bool cleanup_inspection_temp_directory(InspectionTempDirectory& temp) {
    if (!temp.owns) {
        return true;
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    ++fault_test::g_inspect_cleanup_attempts;
    if (fault_test::inject_cleanup_failure_once(
            fault_test::InspectFaultStage::FailCleanup)) {
        return false;
    }
#endif
    std::error_code error;
    const auto status = std::filesystem::symlink_status(temp.path, error);
    if (path_missing(error) ||
        (!error && status.type() == std::filesystem::file_type::not_found)) {
        temp.owns = false;
        return true;
    }
    if (error || !std::filesystem::is_directory(status) ||
        std::filesystem::is_symlink(status) || has_reparse_point(temp.path)) {
        return false;
    }
    // Ownership is confirmed before deleting anything, so a substituted
    // directory is preserved.
    if (!(query_directory_identity(temp.path) == temp.identity)) {
        return false;
    }

    bool safe = true;
    std::vector<std::filesystem::path> removable;
    std::filesystem::directory_iterator entry(temp.path, error);
    const std::filesystem::directory_iterator end;
    while (!error && entry != end) {
        const auto name = entry->path().filename().string();
        const bool known = name == "db.sqlite" || name == "db.sqlite-wal" ||
                           name == "db.sqlite-shm" ||
                           name == "db.sqlite-journal";
        const auto info = query_entry(entry->path());
        if (!is_plain_file(info) || !known) {
            safe = false;
        } else {
            removable.push_back(entry->path());
        }
        entry.increment(error);
    }
    if (error) {
        safe = false;
    }

#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::inject_cleanup_failure_once(
            fault_test::InspectFaultStage::FailCleanupFileRemove)) {
        return false;
    }
#endif

    bool removed = true;
    for (const auto& file : removable) {
        std::error_code remove_error;
        std::filesystem::remove(file, remove_error);
        if (remove_error) {
            removed = false;
        }
    }
    if (!safe || !removed) {
        return false;
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::inject_cleanup_failure_once(
            fault_test::InspectFaultStage::FailCleanupDirectoryRemove)) {
        return false;
    }
#endif
    std::error_code remove_error;
    std::filesystem::remove(temp.path, remove_error);
    if (remove_error) {
        return false;
    }
    std::error_code verify_error;
    if (std::filesystem::exists(temp.path, verify_error) || verify_error) {
        return false;
    }
    temp.owns = false;
    return true;
}

struct SnapshotFileMetadata {
    platform::private_storage::FileIdentity identity;
    std::int64_t last_write = 0;
    std::int64_t change_time = 0;
    bool operator==(const SnapshotFileMetadata&) const = default;
};

// SQLite rollback restores bytes but does not restore native change times.
std::optional<SnapshotFileMetadata>
snapshot_file_metadata(const std::filesystem::path& path) {
#if defined(_WIN32)
    const auto handle =
        CreateFileW(path.c_str(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    FILE_BASIC_INFO basic{};
    const bool read = GetFileInformationByHandleEx(
        handle, FileBasicInfo, &basic, sizeof(basic));
    CloseHandle(handle);
    const auto identity = platform::private_storage::query_file_identity(path);
    if (!read || !identity.valid) {
        return std::nullopt;
    }
    return SnapshotFileMetadata{.identity = identity,
                                .last_write = basic.LastWriteTime.QuadPart,
                                .change_time = basic.ChangeTime.QuadPart};
#else
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0 || !S_ISREG(status.st_mode)) {
        return std::nullopt;
    }
    return SnapshotFileMetadata{
        .identity = {.volume_or_dev = static_cast<std::uint64_t>(status.st_dev),
                     .file_id_low = static_cast<std::uint64_t>(status.st_ino),
                     .file_id_high = 0,
                     .valid = true},
        .last_write =
            static_cast<std::int64_t>(status.st_mtim.tv_sec) * 1'000'000'000LL +
            static_cast<std::int64_t>(status.st_mtim.tv_nsec),
        .change_time =
            static_cast<std::int64_t>(status.st_ctim.tv_sec) * 1'000'000'000LL +
            static_cast<std::int64_t>(status.st_ctim.tv_nsec)};
#endif
}

struct SnapshotFileState {
    Hash hash;
    SnapshotFileMetadata metadata;
    bool operator==(const SnapshotFileState&) const = default;
};

std::optional<SnapshotFileState>
snapshot_file_state(const std::filesystem::path& path) {
    const auto before = snapshot_file_metadata(path);
    if (!before) {
        return std::nullopt;
    }
    const auto hash = crypto::content::hash_file(path);
    const auto after = snapshot_file_metadata(path);
    if (!hash || !after || *before != *after) {
        return std::nullopt;
    }
    return SnapshotFileState{.hash = *hash, .metadata = *after};
}

// Copy a stable database and its transaction sidecars before SQLite opens the
// disposable copy and applies any hot journal.
bool take_sqlite_snapshot(const std::filesystem::path& source,
                          const std::filesystem::path& destination,
                          bool wal_was_present,
                          bool rollback_was_present) {
    const auto sources = detail::sqlite_sidecar_paths(source);
    const auto& wal_source = sources[0];
    const auto& rollback_source = sources[2];
    const auto wal = query_entry(wal_source);
    const auto rollback = query_entry(rollback_source);
    if ((wal_was_present && wal.state != EntryState::Present) ||
        (rollback_was_present &&
         (rollback.state != EntryState::Present || rollback.size == 0)) ||
        wal.state == EntryState::Error ||
        (wal.state == EntryState::Present && (!wal.regular || wal.link)) ||
        rollback.state == EntryState::Error ||
        (rollback.state == EntryState::Present &&
         (!rollback.regular || rollback.link)) ||
        (wal.state == EntryState::Present && wal.size > 0 &&
         rollback.state == EntryState::Present && rollback.size > 0)) {
        return false;
    }

    const auto database_before = snapshot_file_state(source);
    if (!database_before) {
        return false;
    }
    struct Sidecar {
        std::filesystem::path source;
        std::string_view suffix;
        std::optional<SnapshotFileState> before;
    };
    std::vector<Sidecar> sidecars;
    if (wal.state == EntryState::Present) {
        auto state = snapshot_file_state(wal_source);
        if (!state) {
            return false;
        }
        sidecars.push_back(Sidecar{wal_source, "-wal", *state});
    }
    if (rollback.state == EntryState::Present && rollback.size > 0) {
        auto state = snapshot_file_state(rollback_source);
        if (!state) {
            return false;
        }
        sidecars.push_back(Sidecar{rollback_source, "-journal", *state});
    }

#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::ConcurrentSnapshotBarrier &&
        fault_test::g_inspect_fault_observer) {
        fault_test::g_inspect_fault_observer(
            fault_test::InspectFaultStage::ConcurrentSnapshotBarrier);
    }
#endif
    std::error_code error;
    if (!std::filesystem::copy_file(source, destination, error) || error) {
        return false;
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::ConcurrentSnapshotBarrier &&
        fault_test::g_inspect_fault_observer) {
        fault_test::g_inspect_fault_observer(
            fault_test::InspectFaultStage::SnapshotDatabaseCopied);
    }
#endif
    for (const auto& item : sidecars) {
        auto sidecar_dest = destination;
        sidecar_dest += item.suffix;
        error.clear();
        if (!std::filesystem::copy_file(item.source, sidecar_dest, error) ||
            error) {
            return false;
        }
    }
    const auto database_after = snapshot_file_state(source);
    if (!database_after || *database_after != *database_before) {
        return false;
    }
    for (const auto& item : sidecars) {
        const auto state = snapshot_file_state(item.source);
        if (!state || *state != *item.before) {
            return false;
        }
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::ConcurrentSnapshotBarrier &&
        fault_test::g_inspect_fault_observer) {
        fault_test::g_inspect_fault_path = destination;
        fault_test::g_inspect_fault_observer(
            fault_test::InspectFaultStage::SnapshotReady);
    }
#endif
    return true;
}

struct PreparedLocalInspection {
    runtime::ProfilePaths paths;
    std::optional<runtime::vault::KeyBytes> key_bytes;
    EntryInfo wal{};
    EntryInfo shm{};
    EntryInfo rollback{};
};

bool is_auxiliary_sidecar_corrupt(const EntryInfo& entry) noexcept {
    return entry.state == EntryState::Error ||
           (entry.state == EntryState::Present &&
            (!entry.regular || entry.link));
}

bool is_rollback_sidecar_corrupt(
    const EntryInfo& entry,
    const std::filesystem::path& rollback_path) noexcept {
    return is_auxiliary_sidecar_corrupt(entry) ||
           (entry.state == EntryState::Present && entry.size > 0 &&
            !can_read_first_byte(rollback_path));
}

std::expected<PreparedLocalInspection, ProfileLocalProblem>
prepare_local_inspection(const ExecutionEnvironment& environment,
                         std::string_view profile_name,
                         bool load_key) {
    if (!runtime::is_valid_profile_name(profile_name)) {
        return std::unexpected(ProfileLocalProblem::InvalidName);
    }
    auto paths =
        runtime::resolve_profile_paths(environment.app_data_dir, profile_name);
    if (!paths) {
        return std::unexpected(ProfileLocalProblem::Paths);
    }
    const auto profiles_dir = paths->profile_dir.parent_path();
    for (const auto& directory :
         {environment.app_data_dir, profiles_dir, paths->profile_dir}) {
        if (!is_plain_dir(query_entry(directory))) {
            return std::unexpected(ProfileLocalProblem::Directory);
        }
    }

    PreparedLocalInspection prep{.paths = std::move(*paths)};
    if (load_key) {
        runtime::KeyStorage key_storage = runtime::KeyStorage::File;
        if (auto loaded_profile = runtime::load_profile(
                environment.app_data_dir / "config.toml", profile_name)) {
            key_storage = loaded_profile->key_storage;
        }
        if (key_storage == runtime::KeyStorage::File) {
            const auto key = query_entry(prep.paths.key_path);
            if (!is_plain_file(key) || key.size != crypto::KEY_SIZE) {
                return std::unexpected(ProfileLocalProblem::Key);
            }
            auto read_res = runtime::vault::read_only(prep.paths.key_path);
            if (!read_res) {
                return std::unexpected(ProfileLocalProblem::Key);
            }
            prep.key_bytes = *read_res;
            crypto::secure_memory::wipe(read_res->data(), read_res->size());
        } else if (key_storage == runtime::KeyStorage::Vault) {
            auto read_res = runtime::vault::read_vault(prep.paths.key_path);
            if (!read_res) {
                wipe_optional_key(prep.key_bytes);
                return std::unexpected(ProfileLocalProblem::Key);
            }
            prep.key_bytes = *read_res;
            crypto::secure_memory::wipe(read_res->data(), read_res->size());
        }
    }

    if (!is_plain_file(query_entry(prep.paths.database_path))) {
        wipe_optional_key(prep.key_bytes);
        return std::unexpected(ProfileLocalProblem::Database);
    }

    const auto sidecars =
        detail::sqlite_sidecar_paths(prep.paths.database_path);
    prep.wal = query_entry(sidecars[0]);
    prep.shm = query_entry(sidecars[1]);
    prep.rollback = query_entry(sidecars[2]);
    return prep;
}

sync::journal::InspectionResult inspect_profile_journal_readonly(
    const sync::journal::Paths& journal_paths,
    const std::filesystem::path& profile_dir,
    const std::optional<runtime::vault::KeyBytes>& key_bytes) {
    if (key_bytes) {
        return sync::journal::inspect(journal_paths, *key_bytes);
    }
    const auto active_dir = query_entry(journal_paths.final_path.parent_path());
    const auto retired_dir =
        query_entry(profile_dir / "transaction.bin.enc.cleared");
    if (active_dir.state == EntryState::Error ||
        retired_dir.state == EntryState::Error) {
        return sync::journal::InspectionResult::Corrupted;
    }
    if ((active_dir.state == EntryState::Present &&
         !is_plain_dir(active_dir)) ||
        (retired_dir.state == EntryState::Present &&
         !is_plain_dir(retired_dir)) ||
        (active_dir.state == EntryState::Present &&
         retired_dir.state == EntryState::Present)) {
        return sync::journal::InspectionResult::Corrupted;
    }
    if (active_dir.state == EntryState::Absent &&
        retired_dir.state == EntryState::Absent) {
        return sync::journal::InspectionResult::Absent;
    }
    if (retired_dir.state == EntryState::Present) {
        return sync::journal::InspectionResult::Retired;
    }
    const auto retired_marker =
        query_entry(journal_paths.final_path.parent_path() / "retired.enc");
    if (retired_marker.state == EntryState::Error ||
        (retired_marker.state == EntryState::Present &&
         !is_plain_file(retired_marker))) {
        return sync::journal::InspectionResult::Corrupted;
    }
    return retired_marker.state == EntryState::Present
               ? sync::journal::InspectionResult::Retired
               : sync::journal::InspectionResult::Active;
}

std::optional<std::filesystem::path>
create_snapshot_temp_dir(std::string_view prefix,
                         InspectionTempDirectory& guard) {
    auto random_id = platform::random::hex_id(16);
    std::error_code temp_error;
    const auto temp_root = std::filesystem::temp_directory_path(temp_error);
    if (!random_id || random_id->empty() || temp_error) {
        return std::nullopt;
    }
    const auto temp_dir = temp_root / (std::string{prefix} + *random_id);
    if (query_entry(temp_dir).state != EntryState::Absent ||
        !platform::private_storage::create_directory(temp_dir)) {
        return std::nullopt;
    }
    guard.path = temp_dir;
    guard.owns = true;
    guard.identity = query_directory_identity(temp_dir);
    if (!guard.identity.valid) {
        return std::nullopt;
    }
    return temp_dir / "db.sqlite";
}

std::optional<state_storage::LocalActivitySnapshot>
snapshot_local_activity_best_effort(const std::filesystem::path& database_path,
                                    const EntryInfo& wal,
                                    const EntryInfo& shm,
                                    const EntryInfo& rollback,
                                    std::string_view temp_prefix) {
    if (is_auxiliary_sidecar_corrupt(wal) ||
        is_auxiliary_sidecar_corrupt(shm) ||
        is_auxiliary_sidecar_corrupt(rollback)) {
        return std::nullopt;
    }
    // Always snapshot db.sqlite to a temporary directory before opening with
    // SQLite so read-only queries never touch WAL/SHM sidecars or DB mtimes.
    InspectionTempDirectory guard;
    const auto copy_path = create_snapshot_temp_dir(temp_prefix, guard);
    if (!copy_path) {
        return std::nullopt;
    }
    const bool active_rollback =
        rollback.state == EntryState::Present && rollback.size > 0;
    if (!take_sqlite_snapshot(database_path,
                              *copy_path,
                              wal.state == EntryState::Present,
                              active_rollback)) {
        return std::nullopt;
    }
    auto loaded = state_storage::load_local_activity(*copy_path);
    static_cast<void>(cleanup_inspection_temp_directory(guard));
    if (!loaded) {
        return std::nullopt;
    }
    return std::move(*loaded);
}

} // namespace

ProfileLocalState
inspect_profile_local_state(const ExecutionEnvironment& environment,
                            std::string_view profile_name,
                            ProfileLocalProblem* problem) {
    if (problem) {
        *problem = ProfileLocalProblem::None;
    }
    const auto fail_inspection = [&](ProfileLocalProblem reason) {
        if (problem) {
            *problem = reason;
        }
        return ProfileLocalState::Problem;
    };
    auto prep = prepare_local_inspection(environment, profile_name, true);
    if (!prep) {
        return fail_inspection(prep.error());
    }
    OptionalKeyWiper key_wiper{prep->key_bytes};

    const auto lock_path = environment.app_data_dir /
                           ("profile-" + std::string(profile_name) + ".lock");
    const auto lock_probe = probe_profile_lock(lock_path);
    if (lock_probe == LockProbe::Active) {
        return ProfileLocalState::Running;
    }
    if (lock_probe != LockProbe::Inactive) {
        return fail_inspection(ProfileLocalProblem::Lock);
    }

    const auto sidecars =
        detail::sqlite_sidecar_paths(prep->paths.database_path);
    const auto& rollback_path = sidecars[2];
    if (is_auxiliary_sidecar_corrupt(prep->wal) ||
        is_auxiliary_sidecar_corrupt(prep->shm) ||
        is_rollback_sidecar_corrupt(prep->rollback, rollback_path)) {
        return fail_inspection(ProfileLocalProblem::Sidecar);
    }

    auto journal_paths = sync::journal::make_paths(prep->paths.profile_dir);
    if (!journal_paths) {
        return fail_inspection(ProfileLocalProblem::Journal);
    }
    const auto journal = inspect_profile_journal_readonly(
        *journal_paths, prep->paths.profile_dir, prep->key_bytes);
    if (journal == sync::journal::InspectionResult::Corrupted) {
        return fail_inspection(ProfileLocalProblem::Journal);
    }
    const bool active_journal =
        journal == sync::journal::InspectionResult::Active;
    bool active_rollback_journal =
        prep->rollback.state == EntryState::Present && prep->rollback.size > 0;

    auto random_id = platform::random::hex_id(16);
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
        fault_test::InspectFaultStage::FailRandomId) {
        random_id = std::unexpected("injected random id failure");
    }
#endif
    if (!random_id || random_id->empty()) {
        return fail_inspection(ProfileLocalProblem::Workspace);
    }

    std::error_code temp_error;
    const auto temp_root = std::filesystem::temp_directory_path(temp_error);
    if (temp_error) {
        return fail_inspection(ProfileLocalProblem::Workspace);
    }

    std::filesystem::path candidate;
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
        fault_test::InspectFaultStage::SimulateTempDirCollision) {
        candidate = fault_test::g_inspect_fault_path.empty()
                        ? temp_root / "kasumi_insp_collision_test_dir"
                        : fault_test::g_inspect_fault_path;
    } else {
        candidate = temp_root / ("kasumi_insp_" + *random_id);
    }
#else
    candidate = temp_root / ("kasumi_insp_" + *random_id);
#endif
    if (query_entry(candidate).state != EntryState::Absent) {
        return fail_inspection(ProfileLocalProblem::Workspace);
    }
    if (!platform::private_storage::create_directory(candidate)) {
        return fail_inspection(ProfileLocalProblem::Workspace);
    }
    InspectionTempDirectory temporary{candidate};
    temporary.owns = true;
    temporary.identity = query_directory_identity(candidate);
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::FailDirectoryIdentity &&
        !fault_test::g_inspect_identity_failure_consumed) {
        fault_test::g_inspect_identity_failure_consumed = true;
        temporary.identity = {};
    }
#endif
    if (!temporary.identity.valid) {
        return fail_inspection(ProfileLocalProblem::Workspace);
    }
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_observer &&
        fault_test::g_inspect_fault_stage !=
            fault_test::InspectFaultStage::ConcurrentSnapshotBarrier) {
        fault_test::g_inspect_fault_observer(fault_test::g_inspect_fault_stage);
    }
#endif
    {
        const auto entry = query_entry(candidate);
        if (!is_plain_dir(entry) ||
            !(query_directory_identity(candidate) == temporary.identity)) {
            return fail_inspection(ProfileLocalProblem::Workspace);
        }
    }

#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
        fault_test::InspectFaultStage::FailSnapshot) {
        return fail_inspection(ProfileLocalProblem::Snapshot);
    }
#endif

    const auto copy_path = candidate / "db.sqlite";
    if (query_entry(copy_path).state != EntryState::Absent) {
        return fail_inspection(ProfileLocalProblem::Snapshot);
    }
    if (!take_sqlite_snapshot(prep->paths.database_path,
                              copy_path,
                              prep->wal.state == EntryState::Present,
                              active_rollback_journal)) {
        return fail_inspection(ProfileLocalProblem::Snapshot);
    }

    auto loaded = state_storage::load_state(copy_path);
    if (!loaded.has_value()) {
        return fail_inspection(ProfileLocalProblem::Database);
    }

    const auto final_journal = inspect_profile_journal_readonly(
        *journal_paths, prep->paths.profile_dir, prep->key_bytes);
    if (final_journal == sync::journal::InspectionResult::Corrupted) {
        return fail_inspection(ProfileLocalProblem::Journal);
    }
    const auto final_rollback = query_entry(rollback_path);
    if (is_rollback_sidecar_corrupt(final_rollback, rollback_path)) {
        return fail_inspection(ProfileLocalProblem::Sidecar);
    }
    active_rollback_journal = active_rollback_journal ||
                              (final_rollback.state == EntryState::Present &&
                               final_rollback.size > 0);

    if (!cleanup_inspection_temp_directory(temporary)) {
        return fail_inspection(ProfileLocalProblem::Cleanup);
    }

    if (active_journal || active_rollback_journal ||
        final_journal == sync::journal::InspectionResult::Active) {
        return ProfileLocalState::Pending;
    }
    if (!loaded->has_value()) {
        return ProfileLocalState::Initialized;
    }
    if (!(*loaded)->pending_materializations.empty()) {
        return ProfileLocalState::Pending;
    }
    return ProfileLocalState::Ready;
}

std::string_view to_string(ProfileLocalState state) noexcept {
    switch (state) {
        case ProfileLocalState::Initialized:
            return "Initialized";
        case ProfileLocalState::Ready:
            return "Ready";
        case ProfileLocalState::Pending:
            return "Pending";
        case ProfileLocalState::Running:
            return "Running";
        case ProfileLocalState::Problem:
            return "Problem";
    }
    return "Problem";
}

std::string_view to_string(ProfileOperationKind operation) noexcept {
    switch (operation) {
        case ProfileOperationKind::Sync:
            return "sync";
        case ProfileOperationKind::Fsck:
            return "fsck";
        case ProfileOperationKind::GarbageCollect:
            return "gc";
        case ProfileOperationKind::Repack:
            return "repack";
        case ProfileOperationKind::ResolveMissing:
            return "resolve-missing";
        case ProfileOperationKind::RemoveWriter:
            return "gc remove-writer";
        case ProfileOperationKind::RemoveBarrier:
            return "gc remove-barrier";
    }
    return "unknown";
}

std::optional<std::string_view>
active_profile_operation(const ProfileActivityReport& activity) noexcept {
    if (activity.last_attempt &&
        activity.last_attempt->status == ProfileExecutionStatus::InProgress) {
        return to_string(activity.last_attempt->operation);
    }
    return std::nullopt;
}

namespace {

ProfileOperationKind
to_profile_op(state_storage::LocalOperationKind kind) noexcept {
    using SK = state_storage::LocalOperationKind;
    using PK = ProfileOperationKind;
    switch (kind) {
        case SK::Sync:
            return PK::Sync;
        case SK::Fsck:
            return PK::Fsck;
        case SK::GarbageCollect:
            return PK::GarbageCollect;
        case SK::Repack:
            return PK::Repack;
        case SK::ResolveMissing:
            return PK::ResolveMissing;
        case SK::RemoveWriter:
            return PK::RemoveWriter;
        case SK::RemoveBarrier:
            return PK::RemoveBarrier;
    }
    return PK::Sync;
}

ProfileExecutionStatus
to_profile_status(state_storage::LocalExecutionStatus status,
                  bool lock_held) noexcept {
    using SS = state_storage::LocalExecutionStatus;
    using PS = ProfileExecutionStatus;
    switch (status) {
        case SS::InProgress:
            return lock_held ? PS::InProgress : PS::Interrupted;
        case SS::Succeeded:
            return PS::Succeeded;
        case SS::SucceededNoChanges:
            return PS::SucceededNoChanges;
        case SS::SucceededDownloadedOnly:
            return PS::SucceededDownloadedOnly;
        case SS::Partial:
            return PS::SucceededPartial;
        case SS::IssuesFound:
            return PS::IssuesFound;
        case SS::Blocked:
            return PS::Blocked;
        case SS::Cancelled:
            return PS::Cancelled;
        case SS::Failed:
            return PS::Failed;
        case SS::Uncertain:
            return PS::Uncertain;
    }
    return PS::Failed;
}

ProfileRemotePublishState
to_profile_publish(state_storage::RemotePublishState state) noexcept {
    using SP = state_storage::RemotePublishState;
    using PP = ProfileRemotePublishState;
    switch (state) {
        case SP::NotApplicable:
            return PP::NotApplicable;
        case SP::Published:
            return PP::Published;
        case SP::Pending:
            return PP::Pending;
    }
    return PP::NotApplicable;
}

void populate_profile_activity(
    ProfileActivityReport& report,
    const state_storage::LocalActivitySnapshot& loaded_activity,
    bool lock_held) {
    report.database_present = true;
    if (loaded_activity.accepted_commit) {
        const auto& meta = *loaded_activity.accepted_commit;
        report.accepted_commit = ProfileCommitAuthorship{
            .commit_id = meta.commit_id,
            .height = meta.height,
            .created_at = meta.created_at,
            .origin_operation =
                static_cast<std::uint8_t>(meta.origin_operation),
            .machine_id_hex = meta.machine_id_hex,
            .machine_name = meta.machine_name,
            .accepted_at = meta.accepted_at,
        };
    }

    report.recent_executions.reserve(loaded_activity.executions.size());
    for (const auto& rec : loaded_activity.executions) {
        ProfileExecutionSummary item{
            .execution_id = rec.execution_id,
            .operation = to_profile_op(rec.operation),
            .machine_id_hex = rec.machine_id_hex,
            .machine_name = rec.machine_name,
            .started_at = rec.started_at,
            .finished_at = rec.finished_at,
            .duration_ms = rec.duration_ms,
            .status = to_profile_status(rec.status, lock_held),
            .recovered = rec.recovered,
            .stage = rec.stage,
            .detail = rec.detail,
            .commit_id = rec.commit_id,
            .summary_a = rec.summary_a,
            .summary_b = rec.summary_b,
            .summary_c = rec.summary_c,
            .summary_bytes = rec.summary_bytes,
            .flags = rec.flags,
            .remote_publish_state =
                to_profile_publish(rec.remote_publish_state),
        };
        if (!report.last_attempt) {
            report.last_attempt = item;
        }
        if (!report.last_complete_sync &&
            item.operation == ProfileOperationKind::Sync &&
            (item.status == ProfileExecutionStatus::Succeeded ||
             item.status == ProfileExecutionStatus::SucceededNoChanges ||
             item.status == ProfileExecutionStatus::SucceededDownloadedOnly)) {
            report.last_complete_sync = item;
        }
        report.recent_executions.push_back(std::move(item));
    }

    report.cached_remote_activities.reserve(
        loaded_activity.cached_remote_activities.size());
    for (const auto& entry : loaded_activity.cached_remote_activities) {
        report.cached_remote_activities.push_back(ProfileCachedRemoteActivity{
            .event_id = entry.event_id,
            .operation = entry.operation,
            .outcome = entry.outcome,
            .machine_id_hex = entry.machine_id_hex,
            .machine_name = entry.machine_name,
            .started_at = entry.started_at,
            .finished_at = entry.finished_at,
            .duration_ms = entry.duration_ms,
            .metric_primary = entry.metric_primary,
            .metric_secondary = entry.metric_secondary,
            .metric_bytes = entry.metric_bytes,
            .flags = entry.flags,
            .stage = entry.stage,
            .detail = entry.detail,
            .cached_at = entry.cached_at,
        });
    }
}

} // namespace

ProfileLocalSummary
inspect_profile_local_summary(const ExecutionEnvironment& environment,
                              std::string_view profile_name) {
    ProfileLocalSummary summary;
    const auto fail_summary = [&](ProfileLocalProblem reason) {
        summary.state = ProfileLocalState::Problem;
        summary.problem = reason;
        return summary;
    };
    auto prep = prepare_local_inspection(environment, profile_name, true);
    if (!prep) {
        return fail_summary(prep.error());
    }
    OptionalKeyWiper key_wiper{prep->key_bytes};

    const auto lock_path = environment.app_data_dir /
                           ("profile-" + std::string{profile_name} + ".lock");
    const auto lock_probe = probe_profile_lock(lock_path);
    if (lock_probe == LockProbe::Active) {
        summary.state = ProfileLocalState::Running;
        summary.problem = ProfileLocalProblem::None;
        if (const auto act =
                snapshot_local_activity_best_effort(prep->paths.database_path,
                                                    prep->wal,
                                                    prep->shm,
                                                    prep->rollback,
                                                    "kasumi_sum_")) {
            populate_profile_activity(summary.activity, *act, true);
        }
        return summary;
    }
    if (lock_probe != LockProbe::Inactive) {
        return fail_summary(ProfileLocalProblem::Lock);
    }

    const auto sidecars =
        detail::sqlite_sidecar_paths(prep->paths.database_path);
    const auto& rollback_path = sidecars[2];
    if (is_auxiliary_sidecar_corrupt(prep->wal) ||
        is_auxiliary_sidecar_corrupt(prep->shm) ||
        is_rollback_sidecar_corrupt(prep->rollback, rollback_path)) {
        return fail_summary(ProfileLocalProblem::Sidecar);
    }

    auto journal_paths = sync::journal::make_paths(prep->paths.profile_dir);
    if (!journal_paths) {
        return fail_summary(ProfileLocalProblem::Journal);
    }
    const auto journal = inspect_profile_journal_readonly(
        *journal_paths, prep->paths.profile_dir, prep->key_bytes);
    if (journal == sync::journal::InspectionResult::Corrupted) {
        return fail_summary(ProfileLocalProblem::Journal);
    }
    const bool active_journal =
        journal == sync::journal::InspectionResult::Active;
    bool active_rollback_journal =
        prep->rollback.state == EntryState::Present && prep->rollback.size > 0;

    InspectionTempDirectory temporary;
    auto copy_path = create_snapshot_temp_dir("kasumi_sum_", temporary);
    if (!copy_path) {
        return fail_summary(ProfileLocalProblem::Workspace);
    }
    if (!take_sqlite_snapshot(prep->paths.database_path,
                              *copy_path,
                              prep->wal.state == EntryState::Present,
                              active_rollback_journal)) {
        return fail_summary(ProfileLocalProblem::Snapshot);
    }
    auto loaded = state_storage::load_state_and_activity_summary(*copy_path);
    if (!loaded) {
        return fail_summary(ProfileLocalProblem::Database);
    }

    const auto final_journal = inspect_profile_journal_readonly(
        *journal_paths, prep->paths.profile_dir, prep->key_bytes);
    if (final_journal == sync::journal::InspectionResult::Corrupted) {
        return fail_summary(ProfileLocalProblem::Journal);
    }
    const auto final_rollback = query_entry(rollback_path);
    if (is_rollback_sidecar_corrupt(final_rollback, rollback_path)) {
        return fail_summary(ProfileLocalProblem::Sidecar);
    }
    active_rollback_journal = active_rollback_journal ||
                              (final_rollback.state == EntryState::Present &&
                               final_rollback.size > 0);
    if (!cleanup_inspection_temp_directory(temporary)) {
        return fail_summary(ProfileLocalProblem::Cleanup);
    }

    populate_profile_activity(summary.activity, loaded->activity, false);
    summary.problem = ProfileLocalProblem::None;
    if (active_journal || active_rollback_journal ||
        final_journal == sync::journal::InspectionResult::Active) {
        summary.state = ProfileLocalState::Pending;
    } else if (!loaded->has_state) {
        summary.state = ProfileLocalState::Initialized;
    } else if (loaded->has_pending_materializations) {
        summary.state = ProfileLocalState::Pending;
    } else {
        summary.state = ProfileLocalState::Ready;
    }
    return summary;
}

ProfileActivityReport
inspect_profile_activity(const ExecutionEnvironment& environment,
                         std::string_view profile_name) {
    ProfileActivityReport report;
    auto prep = prepare_local_inspection(environment, profile_name, false);
    if (!prep) {
        return report;
    }
    const auto loaded_activity =
        snapshot_local_activity_best_effort(prep->paths.database_path,
                                            prep->wal,
                                            prep->shm,
                                            prep->rollback,
                                            "kasumi_act_");
    if (!loaded_activity) {
        return report;
    }

    const auto lock_path = environment.app_data_dir /
                           ("profile-" + std::string{profile_name} + ".lock");
    const bool lock_held = platform::is_profile_lock_held(lock_path);
    populate_profile_activity(report, *loaded_activity, lock_held);
    return report;
}

} // namespace kasumi::application
