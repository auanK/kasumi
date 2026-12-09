#include "application/execute.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/history.hpp"
#include "application/profile.hpp"
#include "application/profile_fault_test.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/mutation/fault_test.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/ignore.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/scoped_environment.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/durability.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "platform/profile_lock.hpp"
#include "runtime/paths.hpp"
#include "runtime/profile.hpp"
#include "runtime/resolver.hpp"
#include "runtime/vault.hpp"
#include "state_storage/database.hpp"
#include "state_storage/database_connection.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
// clang-format off
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <winioctl.h>
// clang-format on
#else
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
extern char** environ;
#endif
namespace {

using kasumi::application::ExecutionEnvironment;

namespace app_fault = kasumi::application::fault_test;
using kasumi::application::clone_profile;
using kasumi::application::inspect_profile_local_state;
using kasumi::application::KeyStorage;
using kasumi::application::MasterKeyHex;
using kasumi::application::Profile;
using kasumi::application::ProfileCredentials;
using kasumi::application::ProfileErrorCode;
using kasumi::application::ProfileLocalProblem;
using kasumi::application::ProfileLocalState;
using kasumi::test::TempWorkspace;

struct TestDirectoryIdentity {
#if defined(_WIN32)
    std::uint64_t volume = 0;
    std::uint64_t low = 0;
    std::uint64_t high = 0;
#else
    std::uint64_t device = 0;
    std::uint64_t inode = 0;
#endif
    bool valid = false;
    bool operator==(const TestDirectoryIdentity&) const = default;
};

TestDirectoryIdentity
test_directory_identity(const std::filesystem::path& path) noexcept {
    TestDirectoryIdentity result;
#if defined(_WIN32)
    const auto handle =
        CreateFileW(path.c_str(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return result;
    }
    FILE_ID_INFO info{};
    if (GetFileInformationByHandleEx(handle, FileIdInfo, &info, sizeof(info))) {
        result.volume = info.VolumeSerialNumber;
        std::memcpy(&result.low, info.FileId.Identifier, sizeof(result.low));
        std::memcpy(&result.high,
                    info.FileId.Identifier + sizeof(result.low),
                    sizeof(result.high));
        result.valid = true;
    }
    CloseHandle(handle);
#else
    struct stat status{};
    if (::lstat(path.c_str(), &status) == 0 && S_ISDIR(status.st_mode)) {
        result.device = static_cast<std::uint64_t>(status.st_dev);
        result.inode = static_cast<std::uint64_t>(status.st_ino);
        result.valid = true;
    }
#endif
    return result;
}

MasterKeyHex key() {
    return MasterKeyHex{std::string(64, '1')};
}

struct FileReplacementEvidence {
    kasumi::platform::private_storage::FileIdentity original;
    kasumi::platform::private_storage::FileIdentity replacement;
    bool completed = false;
};

FileReplacementEvidence replace_file(const std::filesystem::path& path,
                                     const std::filesystem::path& staged_path,
                                     std::string_view replacement_contents) {
    using kasumi::platform::private_storage::query_file_identity;
    FileReplacementEvidence evidence;
    evidence.original = query_file_identity(path);
    {
        std::ofstream stream(staged_path, std::ios::binary);
        stream.write(replacement_contents.data(),
                     static_cast<std::streamsize>(replacement_contents.size()));
        if (!stream) {
            return evidence;
        }
    }
    const auto staged_identity = query_file_identity(staged_path);
    if (!evidence.original.valid || !staged_identity.valid ||
        evidence.original == staged_identity) {
        return evidence;
    }
    std::error_code error;
    if (!std::filesystem::remove(path, error) || error) {
        return evidence;
    }
    std::filesystem::rename(staged_path, path, error);
    if (error) {
        return evidence;
    }
    evidence.replacement = query_file_identity(path);
    evidence.completed = evidence.replacement == staged_identity &&
                         evidence.replacement != evidence.original;
    return evidence;
}

bool install_file(const std::filesystem::path& path,
                  const std::filesystem::path& staged_path,
                  std::string_view contents) {
    {
        std::ofstream stream(staged_path, std::ios::binary);
        stream.write(contents.data(),
                     static_cast<std::streamsize>(contents.size()));
        if (!stream) {
            return false;
        }
    }
    std::error_code error;
    std::filesystem::rename(staged_path, path, error);
    return !error &&
           kasumi::platform::private_storage::query_file_identity(path).valid;
}

#if defined(_WIN32)
bool create_directory_junction(const std::filesystem::path& link,
                               const std::filesystem::path& target,
                               std::error_code& error) {
    if (!std::filesystem::create_directory(link, error)) {
        return false;
    }
    const auto handle =
        CreateFileW(link.c_str(),
                    GENERIC_WRITE,
                    0,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = std::error_code{static_cast<int>(GetLastError()),
                                std::system_category()};
        std::error_code ignored;
        std::filesystem::remove(link, ignored);
        return false;
    }

    struct MountPointReparseData {
        DWORD tag;
        WORD data_length;
        WORD reserved;
        WORD substitute_offset;
        WORD substitute_length;
        WORD print_offset;
        WORD print_length;
        wchar_t path_buffer[1];
    };
    auto substitute = std::wstring{L"\\??\\"} + target.native();
    const auto printable = target.native();
    const auto substitute_bytes = substitute.size() * sizeof(wchar_t);
    const auto printable_bytes = printable.size() * sizeof(wchar_t);
    const auto path_bytes =
        substitute_bytes + sizeof(wchar_t) + printable_bytes + sizeof(wchar_t);
    const auto header_bytes = offsetof(MountPointReparseData, path_buffer);
    std::vector<std::byte> buffer(header_bytes + path_bytes);
    auto* data = reinterpret_cast<MountPointReparseData*>(buffer.data());
    data->tag = IO_REPARSE_TAG_MOUNT_POINT;
    data->data_length = static_cast<WORD>(8 + path_bytes);
    data->reserved = 0;
    data->substitute_offset = 0;
    data->substitute_length = static_cast<WORD>(substitute_bytes);
    data->print_offset = static_cast<WORD>(substitute_bytes + sizeof(wchar_t));
    data->print_length = static_cast<WORD>(printable_bytes);
    std::memcpy(data->path_buffer, substitute.data(), substitute_bytes);
    data->path_buffer[substitute.size()] = L'\0';
    std::memcpy(data->path_buffer + substitute.size() + 1,
                printable.data(),
                printable_bytes);
    data->path_buffer[substitute.size() + 1 + printable.size()] = L'\0';
    DWORD returned = 0;
    const bool created = DeviceIoControl(handle,
                                         FSCTL_SET_REPARSE_POINT,
                                         data,
                                         static_cast<DWORD>(buffer.size()),
                                         nullptr,
                                         0,
                                         &returned,
                                         nullptr) != 0;
    const auto code = created ? ERROR_SUCCESS : GetLastError();
    CloseHandle(handle);
    if (!created) {
        error = std::error_code{static_cast<int>(code), std::system_category()};
        std::error_code ignored;
        std::filesystem::remove(link, ignored);
        return false;
    }
    return true;
}
#endif

struct ProfileEnv {
    kasumi::test::TempWorkspace workspace;
    ExecutionEnvironment environment;

    explicit ProfileEnv(std::string_view fixture_name)
        : workspace(kasumi::test::make_temp_workspace(fixture_name)),
          environment{kasumi::test::workspace_path(workspace, "app")} {
    }

    Profile make_profile(std::string name,
                         std::string_view local_subdir = "local",
                         std::string remote = "remote:root",
                         std::uint32_t depth = 5,
                         std::uint32_t age_hours = 6) const {
        return Profile{std::move(name),
                       kasumi::test::workspace_path(workspace, local_subdir),
                       std::move(remote),
                       depth,
                       age_hours,
                       KeyStorage::File};
    }

    Profile create_profile(std::string name = "source",
                           std::string_view local_subdir = "local",
                           std::string remote = "remote:root",
                           std::uint32_t depth = 5,
                           std::uint32_t age_hours = 6) const {
        auto profile = make_profile(
            std::move(name), local_subdir, std::move(remote), depth, age_hours);
        EXPECT_TRUE(
            kasumi::application::create_profile(environment, profile, key()));
        return profile;
    }

    ProfileLocalState local_state(std::string_view name = "main") const {
        return inspect_profile_local_state(environment, name);
    }

    kasumi::runtime::ProfilePaths resolve(std::string_view name) const {
        auto paths = kasumi::runtime::resolve_profile_paths(
            environment.app_data_dir, name);
        EXPECT_TRUE(paths.has_value());
        return paths.value_or(kasumi::runtime::ProfilePaths{});
    }
};

void expect_profile_intact(const ProfileEnv& env,
                           std::string_view name = "source") {
    const auto paths = env.resolve(name);
    EXPECT_TRUE(std::filesystem::exists(paths.profile_dir));
    EXPECT_TRUE(std::filesystem::exists(paths.key_path));
    EXPECT_TRUE(std::filesystem::exists(paths.database_path));
}

void expect_clone_rollback_preserves_substituted_file(
    std::string_view fixture_name,
    std::string_view relative_path,
    std::string_view replacement_contents) {
    ProfileEnv env(fixture_name);
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto replaced_path =
        destination.profile_dir / std::filesystem::path(relative_path);
    const auto staged_path =
        kasumi::test::workspace_path(env.workspace, "replacement.bin");

    TestDirectoryIdentity directory_identity;
    FileReplacementEvidence replacement;
    bool reached_failure = false;
    {
        kasumi::application::fault_test::ScopedCloneFaultInjection fault(
            kasumi::application::fault_test::CloneFaultStage::FailConfigSave,
            [&](kasumi::application::fault_test::CloneFaultStage) {
                reached_failure = true;
                directory_identity =
                    test_directory_identity(destination.profile_dir);
                replacement = replace_file(
                    replaced_path, staged_path, replacement_contents);
            });
        const auto result = kasumi::application::clone_profile(
            env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().code,
                  kasumi::application::ProfileErrorCode::ConfigFailure);
        EXPECT_NE(result.error().detail.find("rollback also failed"),
                  std::string::npos);
    }

    EXPECT_TRUE(reached_failure);
    ASSERT_TRUE(directory_identity.valid);
    ASSERT_TRUE(replacement.completed);
    EXPECT_EQ(test_directory_identity(destination.profile_dir),
              directory_identity);
    EXPECT_EQ(
        kasumi::platform::private_storage::query_file_identity(replaced_path),
        replacement.replacement);
    EXPECT_EQ(kasumi::test::read_text(replaced_path), replacement_contents);
}

bool save_height(const std::filesystem::path& database_path,
                 std::uint64_t height,
                 bool pending = false) {
    kasumi::Snapshot tree{{
        {.path = "", .is_directory = true},
        {.path = "file-" + std::to_string(height) + ".txt",
         .hash = kasumi::hasher::hash_string("sample_content"),
         .size = height * 100,
         .mtime = static_cast<std::int64_t>(height * 200),
         .is_directory = false},
    }};
    kasumi::finalize_snapshot(tree);
    kasumi::state_storage::StoredState state{
        .tree = std::move(tree),
        .height = height,
        .commit_id =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    };
    if (pending) {
        state.pending_materializations.push_back(state.tree.rows[1]);
    }
    return kasumi::state_storage::save_state(database_path, state);
}

TEST(ApplicationProfileTest, ListMissingConfigIsEmptyAndCreateListsProfile) {
    auto workspace = kasumi::test::make_temp_workspace("application-profile");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const auto before = kasumi::application::list_profiles(environment);
    ASSERT_TRUE(before.has_value());
    EXPECT_TRUE(before->empty());

    const Profile profile{
        .name = "main",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string(),
        .key_storage = KeyStorage::File};
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto listed = kasumi::application::list_profiles(environment);
    ASSERT_TRUE(listed.has_value());
    ASSERT_EQ(listed->size(), 1U);
    EXPECT_EQ(listed->front().name, "main");
    EXPECT_TRUE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/main/key.bin")));
    const auto paths = kasumi::runtime::resolve_profile_paths(
        environment.app_data_dir, "main");
    ASSERT_TRUE(paths.has_value());
    EXPECT_TRUE(kasumi::state_storage::validate(paths->database_path));
}

TEST(ApplicationProfileTest, RejectsDuplicateNames) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-errors");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile profile{
        .name = "main",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string(),
        .key_storage = KeyStorage::File};
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto duplicate =
        kasumi::application::create_profile(environment, profile, key());
    ASSERT_FALSE(duplicate.has_value());
    EXPECT_EQ(duplicate.error().code, ProfileErrorCode::AlreadyExists);
    auto case_duplicate = profile;
    case_duplicate.name = "Main";
    const auto same_name =
        kasumi::application::create_profile(environment, case_duplicate, key());
    ASSERT_FALSE(same_name);
    EXPECT_EQ(same_name.error().code, ProfileErrorCode::AlreadyExists);
    const Profile invalid{
        "../escape",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    EXPECT_EQ(kasumi::application::create_profile(environment, invalid, key())
                  .error()
                  .code,
              ProfileErrorCode::InvalidName);
}

TEST(ApplicationProfileTest,
     UnsupportedConfigFieldsAreRejectedWithoutOverwritingThem) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-unknown-config");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    std::filesystem::create_directories(environment.app_data_dir);
    const auto config = environment.app_data_dir / "config.toml";
    const std::string original = "format_version = 99\n"
                                 "[profiles.existing]\n"
                                 "local_dir = '/tmp/existing'\n"
                                 "remote_dir = '/tmp/remote'\n"
                                 "min_history_depth = 5\n"
                                 "min_history_age_hours = 6\n"
                                 "future_option = true\n";
    kasumi::test::write_text(config, original);

    const auto result = kasumi::application::create_profile(
        environment,
        Profile{"new",
                kasumi::test::workspace_path(workspace, "local"),
                kasumi::test::workspace_path(workspace, "remote").string()},
        key());

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(kasumi::test::read_text(config), original);
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/new")));
}

TEST(ApplicationProfileTest, UnknownProfileFieldsAreRejectedOnLoad) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-unknown-field");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    std::filesystem::create_directories(environment.app_data_dir);
    const auto config = environment.app_data_dir / "config.toml";
    kasumi::test::write_text(config,
                             "[profiles.demo]\n"
                             "local_dir = '/tmp/local'\n"
                             "remote_dir = '/tmp/remote'\n"
                             "min_history_depth = 5\n"
                             "min_history_age_hours = 6\n"
                             "future_option = true\n");

    const auto result = kasumi::runtime::load_profiles(config);

    EXPECT_FALSE(result.has_value());
}

TEST(ApplicationProfileTest, RejectsRelativeLocalAndStoragePaths) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-paths");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};

    const auto relative_local = kasumi::application::create_profile(
        environment, Profile{"local", "relative", "remote:root"}, key());
    ASSERT_FALSE(relative_local.has_value());
    EXPECT_EQ(relative_local.error().code, ProfileErrorCode::StorageFailure);

    const auto relative_storage = kasumi::application::create_profile(
        environment,
        Profile{"storage",
                kasumi::test::workspace_path(workspace, "local"),
                "relative"},
        key());
    ASSERT_FALSE(relative_storage.has_value());
    EXPECT_EQ(relative_storage.error().code, ProfileErrorCode::StorageFailure);
}

TEST(ApplicationProfileTest, RejectsDirectoryAsRcloneConfigOnCreateAndEdit) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-rclone-config-dir");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const auto directory = kasumi::test::workspace_path(workspace, "rclone");
    ASSERT_TRUE(std::filesystem::create_directory(directory));
    Profile profile{.name = "demo",
                    .local_dir =
                        kasumi::test::workspace_path(workspace, "local"),
                    .remote_dir = "remote:root",
                    .key_storage = KeyStorage::File,
                    .rclone_config = directory};
    const auto created =
        kasumi::application::create_profile(environment, profile, key());
    ASSERT_FALSE(created.has_value());
    EXPECT_EQ(created.error().code, ProfileErrorCode::ConfigFailure);
    EXPECT_FALSE(
        std::filesystem::exists(environment.app_data_dir / "config.toml"));

    const auto config_file = directory / "rclone.conf";
    kasumi::test::write_text(config_file, "[remote]\ntype = local\n");
    profile.rclone_config = config_file;
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    profile.rclone_config = directory;
    const auto updated =
        kasumi::application::update_profile(environment, profile);
    ASSERT_FALSE(updated.has_value());
    EXPECT_EQ(updated.error().code, ProfileErrorCode::ConfigFailure);
    const auto persisted = kasumi::application::list_profiles(environment);
    ASSERT_TRUE(persisted.has_value());
    ASSERT_EQ(persisted->size(), 1U);
    EXPECT_EQ(persisted->front().rclone_config, config_file);
}

TEST(ApplicationProfileTest, InvalidRetentionDoesNotCreateProfileArtifacts) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-retention");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile invalid{
        .name = "demo",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string(),
        .min_history_depth = kasumi::history::maximum_graph_depth + 1,
        .min_history_age_hours = 6};

    const auto result =
        kasumi::application::create_profile(environment, invalid, key());
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ProfileErrorCode::ConfigFailure);
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/config.toml")));
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/demo")));
}

TEST(ApplicationProfileTest,
     UpdateRenameAndDeleteKeepConfigAndStorageCoherent) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-lifecycle");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    Profile profile{
        "old",
        kasumi::test::workspace_path(workspace, "local old"),
        kasumi::test::workspace_path(workspace, "remote old").string()};
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));

    profile.local_dir = kasumi::test::workspace_path(workspace, "local new");
    profile.remote_dir =
        kasumi::test::workspace_path(workspace, "remote new").string();
    ASSERT_TRUE(kasumi::application::update_profile(environment, profile));
    ASSERT_TRUE(kasumi::application::rename_profile(environment, "old", "new"));
    EXPECT_TRUE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/new")));
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/old")));

    const auto collision =
        kasumi::application::rename_profile(environment, "new", "new");
    EXPECT_FALSE(collision.has_value());
    const auto renamed =
        kasumi::application::rename_profile(environment, "new", "New");
    ASSERT_TRUE(renamed) << renamed.error().detail;
    ASSERT_EQ(kasumi::application::list_profiles(environment)->front().name,
              "New");
    EXPECT_TRUE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/New/db.sqlite")));
    ASSERT_TRUE(kasumi::application::delete_profile(environment, "New"));
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "app/profiles/new")));
    EXPECT_TRUE(kasumi::application::list_profiles(environment)->empty());
}

TEST(ApplicationProfileTest,
     PendingDeletionReservesNameAndResumesAfterRestart) {
    auto workspace =
        kasumi::test::make_temp_workspace("pending-profile-delete");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    Profile profile{"Demo",
                    kasumi::test::workspace_path(workspace, "local"),
                    kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(kasumi::application::create_profile(env, profile, key()));
    const auto intent =
        env.app_data_dir / "locks" / "profile-demo.delete-pending";
    const auto retired = env.app_data_dir / "profiles/.retired-demo";
    // Persist the state left by a crash immediately after directory retirement.
    ASSERT_TRUE(
        kasumi::platform::private_storage::write_atomically(intent, "PDemo"));
    ASSERT_TRUE(
        kasumi::runtime::save_profiles(env.app_data_dir / "config.toml", {}));
    std::filesystem::rename(env.app_data_dir / "profiles/Demo", retired);
    auto other = profile;
    other.name = "other";
    other.local_dir = kasumi::test::workspace_path(workspace, "local_other");
    ASSERT_TRUE(kasumi::application::create_profile(env, other, key()));
    EXPECT_FALSE(kasumi::application::create_profile(env, profile, key()));
    EXPECT_FALSE(clone_profile(env, "other", "demo"));
    EXPECT_FALSE(kasumi::application::rename_profile(env, "other", "Demo"));
    EXPECT_FALSE(kasumi::application::delete_profile(env, "demo"));
    ASSERT_TRUE(std::filesystem::exists(retired / "db.sqlite"));
    ASSERT_TRUE(kasumi::application::delete_profile(env, "Demo"));
    EXPECT_FALSE(std::filesystem::exists(intent));
    EXPECT_FALSE(std::filesystem::exists(retired));
    EXPECT_TRUE(kasumi::application::create_profile(env, profile, key()));
}

TEST(ApplicationProfileTest, UpdateProfileValidatesAndPersistsRetentionPolicy) {
    auto workspace = kasumi::test::make_temp_workspace(
        "application-profile-update-retention");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    Profile profile{"demo",
                    kasumi::test::workspace_path(workspace, "local"),
                    kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));

    profile.min_history_depth = 0;
    const auto invalid =
        kasumi::application::update_profile(environment, profile);
    ASSERT_FALSE(invalid.has_value());
    EXPECT_EQ(invalid.error().code,
              kasumi::application::ProfileErrorCode::ConfigFailure);

    profile.min_history_depth = 12;
    profile.min_history_age_hours = 48;
    ASSERT_TRUE(kasumi::application::update_profile(environment, profile));

    const auto profiles = kasumi::application::list_profiles(environment);
    ASSERT_TRUE(profiles.has_value());
    ASSERT_EQ(profiles->size(), 1U);
    EXPECT_EQ(profiles->front().min_history_depth, 12U);
    EXPECT_EQ(profiles->front().min_history_age_hours, 48U);
}

TEST(ApplicationProfileTest,
     PasswordPairCreatesUsableVaultWithoutExposingSecrets) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-password-profile");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    ProfileCredentials credentials =
        kasumi::application::PasswordPair{"test password", "test salt secret"};
    const Profile profile{
        .name = "password",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string(),
        .key_storage = KeyStorage::File};
    ASSERT_TRUE(kasumi::application::create_profile(
        environment, profile, std::move(credentials)));
    EXPECT_TRUE(std::filesystem::exists(kasumi::test::workspace_path(
        workspace, "app/profiles/password/key.bin")));
}

TEST(ApplicationProfileTest, CloneRejectsNonexistentSource) {
    ProfileEnv env("app-profile-clone-no-source");
    auto res = clone_profile(env.environment, "nonexistent", "destination");
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().code, ProfileErrorCode::NotFound);
}

TEST(ApplicationProfileTest, CloneRejectsDuplicateDestination) {
    ProfileEnv env("app-profile-clone-dup-dest");
    env.create_profile("source");
    auto res = clone_profile(env.environment, "source", "source");
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().code, ProfileErrorCode::AlreadyExists);
}

TEST(ApplicationProfileTest, CloneRejectsOccupiedPrivateDirectory) {
    ProfileEnv env("app-profile-clone-occupied");
    env.create_profile("source");
    const auto dest_paths = env.resolve("destination");
    std::filesystem::create_directories(dest_paths.profile_dir);

    auto res = clone_profile(env.environment, "source", "destination");
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().code, ProfileErrorCode::StorageFailure);
}

TEST(ApplicationProfileTest,
     CloneCopiesConfigurationAndKeyWithoutInheritingState) {
    ProfileEnv env("app-profile-clone-copy");
    const auto profile =
        env.create_profile("source", "local", "remote:root", 7, 12);

    const auto src_paths = env.resolve("source");
    ASSERT_TRUE(save_height(src_paths.database_path, 1));
    const auto source_key =
        kasumi::runtime::vault::read_only(src_paths.key_path);
    ASSERT_TRUE(source_key.has_value());
    const auto source_journal =
        kasumi::application::sync::journal::create_record(
            0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(source_journal.has_value());
    const auto source_journal_paths =
        kasumi::application::sync::journal::make_paths(src_paths.profile_dir);
    ASSERT_TRUE(source_journal_paths.has_value());
    ASSERT_TRUE(kasumi::application::sync::journal::save(
        *source_journal_paths, *source_journal, *source_key));

    auto res = clone_profile(env.environment, "source", "destination");
    ASSERT_TRUE(res.has_value()) << res.error().detail;

    auto profiles_res = kasumi::application::list_profiles(env.environment);
    ASSERT_TRUE(profiles_res.has_value());
    auto it = std::ranges::find_if(*profiles_res, [](const auto& p) {
        return p.name == "destination";
    });
    ASSERT_NE(it, profiles_res->end());
    EXPECT_EQ(it->local_dir, profile.local_dir);
    EXPECT_EQ(it->remote_dir, profile.remote_dir);
    EXPECT_EQ(it->min_history_depth, 7U);
    EXPECT_EQ(it->min_history_age_hours, 12U);

    const auto dest_paths = env.resolve("destination");
    const auto source_state =
        kasumi::state_storage::load_state(src_paths.database_path);
    ASSERT_TRUE(source_state.has_value());
    ASSERT_TRUE(source_state->has_value());
    EXPECT_EQ(source_state->value().height, 1U);
    const auto destination_state =
        kasumi::state_storage::load_state(dest_paths.database_path);
    ASSERT_TRUE(destination_state.has_value());
    EXPECT_FALSE(destination_state->has_value());

    auto src_key = kasumi::runtime::vault::read_only(src_paths.key_path);
    auto dest_key = kasumi::runtime::vault::read_only(dest_paths.key_path);
    ASSERT_TRUE(src_key.has_value());
    ASSERT_TRUE(dest_key.has_value());
    EXPECT_EQ(*src_key, *dest_key);
    const auto destination_journal =
        kasumi::application::sync::journal::make_paths(dest_paths.profile_dir);
    ASSERT_TRUE(destination_journal.has_value());
    EXPECT_EQ(kasumi::application::sync::journal::inspect(*destination_journal,
                                                          *dest_key),
              kasumi::application::sync::journal::InspectionResult::Absent);
}

TEST(ApplicationProfileTest, CloneInitializesIndependentDatabaseSchema) {
    ProfileEnv env("app-profile-clone-schema");
    env.create_profile("source");

    ASSERT_TRUE(clone_profile(env.environment, "source", "destination"));
    EXPECT_TRUE(kasumi::state_storage::validate(
        env.resolve("destination").database_path));

    const auto profiles = list_profiles(env.environment);
    ASSERT_TRUE(profiles.has_value());
    const auto src = std::ranges::find(*profiles, "source", &Profile::name);
    const auto dst =
        std::ranges::find(*profiles, "destination", &Profile::name);
    ASSERT_NE(src, profiles->end());
    ASSERT_NE(dst, profiles->end());
    EXPECT_FALSE(src->paused);
    EXPECT_TRUE(dst->paused);
}

TEST(ApplicationProfileTest, CloneRollbackPreservesSubstitutedKey) {
    expect_clone_rollback_preserves_substituted_file(
        "app-profile-clone-key-substitute",
        "key.bin",
        "replacement key owned by another process");
}

TEST(ApplicationProfileTest, CloneRollbackPreservesSubstitutedDatabase) {
    expect_clone_rollback_preserves_substituted_file(
        "app-profile-clone-db-substitute",
        "db.sqlite",
        "replacement database owned by another process");
}

TEST(ApplicationProfileTest,
     CloneRollbackPreservesUnownedOrSubstitutedSqliteSidecar) {
    ProfileEnv env("app-profile-clone-wal-substitute");
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto wal_path =
        std::filesystem::path{destination.database_path.string() + "-wal"};
    const auto staged_path =
        kasumi::test::workspace_path(env.workspace, "replacement-wal");
    constexpr std::string_view contents = "foreign WAL sidecar";

    TestDirectoryIdentity directory_identity;
    kasumi::platform::private_storage::FileIdentity sidecar_identity;
    FileReplacementEvidence replacement;
    bool sidecar_preexisted = false;
    bool sidecar_installed = false;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailConfigSave,
            [&](app_fault::CloneFaultStage) {
                directory_identity =
                    test_directory_identity(destination.profile_dir);
                sidecar_preexisted =
                    kasumi::platform::private_storage::query_file_identity(
                        wal_path)
                        .valid;
                if (sidecar_preexisted) {
                    replacement = replace_file(wal_path, staged_path, contents);
                    sidecar_identity = replacement.replacement;
                    sidecar_installed = replacement.completed;
                } else {
                    sidecar_installed =
                        install_file(wal_path, staged_path, contents);
                    sidecar_identity =
                        kasumi::platform::private_storage::query_file_identity(
                            wal_path);
                }
            });
        const auto result =
            clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().code, ProfileErrorCode::ConfigFailure);
        EXPECT_NE(result.error().detail.find("rollback also failed"),
                  std::string::npos);
    }

    EXPECT_TRUE(sidecar_installed);
    ASSERT_TRUE(directory_identity.valid);
    ASSERT_TRUE(sidecar_identity.valid);
    if (sidecar_preexisted) {
        EXPECT_TRUE(replacement.original.valid);
        EXPECT_NE(replacement.original, replacement.replacement);
    }
    EXPECT_EQ(test_directory_identity(destination.profile_dir),
              directory_identity);
    EXPECT_EQ(kasumi::platform::private_storage::query_file_identity(wal_path),
              sidecar_identity);
    EXPECT_EQ(kasumi::test::read_text(wal_path), contents);
}

TEST(ApplicationProfileTest,
     CloneRollbackAcceptsSqliteSidecarsRemovedBeforeRollback) {
    ProfileEnv env("app-profile-clone-sqlite-sidecars");
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto wal_path =
        std::filesystem::path{destination.database_path.string() + "-wal"};
    const auto shm_path =
        std::filesystem::path{destination.database_path.string() + "-shm"};

    bool sidecars_created = false;
    bool sidecars_removed = false;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailConfigSave,
            [&](app_fault::CloneFaultStage) {
                auto database = kasumi::sqlite::open(destination.database_path,
                                                     SQLITE_OPEN_READWRITE);
                if (!database ||
                    !kasumi::sqlite::execute(database->get(),
                                             "BEGIN IMMEDIATE") ||
                    !kasumi::sqlite::execute(
                        database->get(),
                        "INSERT INTO metadata(key, value) "
                        "VALUES ('rollback_probe', '1')")) {
                    return;
                }
                sidecars_created = std::filesystem::exists(wal_path) &&
                                   std::filesystem::exists(shm_path);
                static_cast<void>(
                    kasumi::sqlite::execute(database->get(), "ROLLBACK"));
                database->reset();
                sidecars_removed = !std::filesystem::exists(wal_path) &&
                                   !std::filesystem::exists(shm_path);
            });
        const auto result =
            clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().code, ProfileErrorCode::ConfigFailure);
        EXPECT_EQ(result.error().detail.find("rollback also failed"),
                  std::string::npos);
    }

    EXPECT_TRUE(sidecars_created);
    EXPECT_TRUE(sidecars_removed);
    EXPECT_FALSE(std::filesystem::exists(destination.profile_dir));
}

TEST(ApplicationProfileTest,
     CloneRollbackPreservesUnknownFileInsertedAfterInitialization) {
    ProfileEnv env("app-profile-clone-unknown-entry");
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto unknown_path = destination.profile_dir / "unrecognized.bin";
    const auto staged_path =
        kasumi::test::workspace_path(env.workspace, "unknown-entry.bin");
    constexpr std::string_view contents = "unowned profile data";

    TestDirectoryIdentity directory_identity;
    kasumi::platform::private_storage::FileIdentity unknown_identity;
    bool installed = false;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailConfigSave,
            [&](app_fault::CloneFaultStage) {
                directory_identity =
                    test_directory_identity(destination.profile_dir);
                installed = install_file(unknown_path, staged_path, contents);
                unknown_identity =
                    kasumi::platform::private_storage::query_file_identity(
                        unknown_path);
            });
        const auto result =
            clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        EXPECT_NE(result.error().detail.find("rollback also failed"),
                  std::string::npos);
        EXPECT_NE(result.error().detail.find("unknown data"),
                  std::string::npos);
    }

    EXPECT_TRUE(installed);
    ASSERT_TRUE(directory_identity.valid);
    ASSERT_TRUE(unknown_identity.valid);
    EXPECT_EQ(test_directory_identity(destination.profile_dir),
              directory_identity);
    EXPECT_EQ(
        kasumi::platform::private_storage::query_file_identity(unknown_path),
        unknown_identity);
    EXPECT_EQ(kasumi::test::read_text(unknown_path), contents);
}

TEST(ApplicationProfileTest,
     CloneRollbackPreservesSymlinkSubstitutedKeyAndTarget) {
    ProfileEnv env("app-profile-clone-symlink-key");
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto target =
        kasumi::test::workspace_path(env.workspace, "outside.txt");
    constexpr std::string_view contents = "outside data must survive";
    kasumi::test::write_text(target, contents);

    kasumi::platform::private_storage::FileIdentity original_identity;
    TestDirectoryIdentity directory_identity;
    std::error_code error;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailConfigSave,
            [&](app_fault::CloneFaultStage) {
                directory_identity =
                    test_directory_identity(destination.profile_dir);
                original_identity =
                    kasumi::platform::private_storage::query_file_identity(
                        destination.key_path);
                std::filesystem::remove(destination.key_path, error);
                if (!error) {
                    std::filesystem::create_symlink(
                        target, destination.key_path, error);
                }
            });
        const auto result =
            clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().code, ProfileErrorCode::ConfigFailure);
        if (!error) {
            EXPECT_NE(result.error().detail.find("rollback also failed"),
                      std::string::npos);
        }
    }

    if (error) {
        GTEST_SKIP() << "file symlinks unavailable: " << error.message();
    }
    ASSERT_TRUE(original_identity.valid);
    ASSERT_TRUE(directory_identity.valid);
    EXPECT_TRUE(std::filesystem::is_symlink(
        std::filesystem::symlink_status(destination.key_path)));
    EXPECT_FALSE(kasumi::platform::private_storage::query_file_identity(
                     destination.key_path)
                     .valid);
    EXPECT_EQ(test_directory_identity(destination.profile_dir),
              directory_identity);
    EXPECT_EQ(kasumi::test::read_text(target), contents);
}

#if defined(_WIN32)
TEST(ApplicationProfileTest,
     CloneRollbackPreservesJunctionSubstitutedDestination) {
    ProfileEnv env("app-profile-clone-junction");
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto moved =
        kasumi::test::workspace_path(env.workspace, "moved-destination");
    const auto outside =
        kasumi::test::workspace_path(env.workspace, "outside-directory");
    const auto important = outside / "important.txt";
    constexpr std::string_view contents = "junction target data";
    std::filesystem::create_directories(outside);
    kasumi::test::write_text(important, contents);

    bool fault_reached = false;
    bool directory_moved = false;
    bool junction_created = false;
    std::error_code move_error;
    std::error_code junction_error;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailDatabaseInit,
            [&](app_fault::CloneFaultStage) {
                fault_reached = true;
                std::filesystem::rename(
                    destination.profile_dir, moved, move_error);
                directory_moved = !move_error;
                if (directory_moved) {
                    junction_created = create_directory_junction(
                        destination.profile_dir, outside, junction_error);
                }
            });
        const auto result =
            clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        if (junction_created) {
            EXPECT_NE(result.error().detail.find("rollback also failed"),
                      std::string::npos);
        }
    }

    ASSERT_TRUE(fault_reached);
    ASSERT_TRUE(directory_moved) << move_error.message();
    if (!junction_created) {
        GTEST_SKIP() << "directory junction unavailable: "
                     << junction_error.message();
    }
    const auto attributes = GetFileAttributesW(destination.profile_dir.c_str());
    ASSERT_NE(attributes, INVALID_FILE_ATTRIBUTES);
    EXPECT_NE(attributes & FILE_ATTRIBUTE_REPARSE_POINT, 0U);
    EXPECT_TRUE(std::filesystem::exists(important));
    EXPECT_EQ(kasumi::test::read_text(important), contents);
}
#endif

TEST(ApplicationProfileTest, CloneRollbackPreservesSubstitutedDestination) {
    ProfileEnv env("app-profile-clone-substitute");
    env.create_profile("source");
    const auto destination = env.resolve("destination");
    const auto moved =
        kasumi::test::workspace_path(env.workspace, "moved-destination");
    const auto important = destination.profile_dir / "important.txt";
    constexpr std::string_view contents = "preserve substituted data";
    bool fault_reached = false;
    bool replacement_created = false;
    std::error_code error;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailDatabaseInit,
            [&](app_fault::CloneFaultStage) {
                fault_reached = true;
                std::filesystem::rename(destination.profile_dir, moved, error);
                if (error) {
                    return;
                }
                std::filesystem::create_directory(destination.profile_dir,
                                                  error);
                if (error) {
                    return;
                }
                std::ofstream stream(important, std::ios::binary);
                stream << contents;
                replacement_created = static_cast<bool>(stream);
            });
        const auto result =
            clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(result.has_value());
        EXPECT_NE(result.error().detail.find("rollback also failed"),
                  std::string::npos);
    }

    EXPECT_TRUE(fault_reached);
    ASSERT_TRUE(replacement_created);
    ASSERT_TRUE(std::filesystem::exists(important));
    EXPECT_EQ(kasumi::test::read_text(important), contents);
}

TEST(ApplicationProfileTest, CloneRollbackOnKeyWriteFailure) {
    ProfileEnv env("app-profile-clone-rb-key");
    env.create_profile("source");
    const auto dest_paths = env.resolve("destination");

    bool reached_stage = false;
    bool profile_dir_existed = false;
    bool key_not_yet_created = false;

    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailKeyWrite,
            [&](app_fault::CloneFaultStage) {
                reached_stage = true;
                profile_dir_existed =
                    std::filesystem::exists(dest_paths.profile_dir);
                key_not_yet_created =
                    !std::filesystem::exists(dest_paths.key_path);
            });

        auto res = clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, ProfileErrorCode::StorageFailure);
    }

    EXPECT_TRUE(reached_stage);
    EXPECT_TRUE(profile_dir_existed);
    EXPECT_TRUE(key_not_yet_created);
    EXPECT_FALSE(std::filesystem::exists(dest_paths.profile_dir));
    expect_profile_intact(env);
}

TEST(ApplicationProfileTest, CloneRollbackOnDatabaseInitFailure) {
    ProfileEnv env("app-profile-clone-rb-db");
    env.create_profile("source");
    const auto dest_paths = env.resolve("destination");

    bool reached_stage = false;
    bool profile_dir_existed = false;
    bool key_existed = false;

    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailDatabaseInit,
            [&](app_fault::CloneFaultStage) {
                reached_stage = true;
                profile_dir_existed =
                    std::filesystem::exists(dest_paths.profile_dir);
                key_existed = std::filesystem::exists(dest_paths.key_path);
            });

        auto res = clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, ProfileErrorCode::StorageFailure);
    }

    EXPECT_TRUE(reached_stage);
    EXPECT_TRUE(profile_dir_existed);
    EXPECT_TRUE(key_existed);
    EXPECT_FALSE(std::filesystem::exists(dest_paths.profile_dir));
    EXPECT_FALSE(std::filesystem::exists(dest_paths.key_path));
    expect_profile_intact(env);
}

TEST(ApplicationProfileTest, CloneRollbackOnConfigSaveFailure) {
    ProfileEnv env("app-profile-clone-rb-cfg");
    env.create_profile("source");
    const auto dest_paths = env.resolve("destination");

    bool reached_stage = false;
    bool profile_dir_existed = false;
    bool key_existed = false;
    bool db_existed = false;

    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailConfigSave,
            [&](app_fault::CloneFaultStage) {
                reached_stage = true;
                profile_dir_existed =
                    std::filesystem::exists(dest_paths.profile_dir);
                key_existed = std::filesystem::exists(dest_paths.key_path);
                db_existed = std::filesystem::exists(dest_paths.database_path);
            });

        auto res = clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, ProfileErrorCode::ConfigFailure);
    }

    EXPECT_TRUE(reached_stage);
    EXPECT_TRUE(profile_dir_existed);
    EXPECT_TRUE(key_existed);
    EXPECT_TRUE(db_existed);
    EXPECT_FALSE(std::filesystem::exists(dest_paths.profile_dir));

    auto profiles_res = kasumi::application::list_profiles(env.environment);
    ASSERT_TRUE(profiles_res.has_value());
    EXPECT_EQ(profiles_res->size(), 1U);
    EXPECT_EQ((*profiles_res)[0].name, "source");
    expect_profile_intact(env);
}

TEST(ApplicationProfileTest, CloneRollbackFailureReportsBothErrors) {
    ProfileEnv env("app-profile-clone-rb-fail");
    env.create_profile("source");

    bool fault_hit = false;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailRollbackRemove,
            [&](app_fault::CloneFaultStage) {
                fault_hit = true;
            });

        auto res = clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(res.has_value());
        EXPECT_NE(res.error().detail.find("rollback also failed"),
                  std::string::npos);
        EXPECT_NE(res.error().detail.find("injected rollback deletion failure"),
                  std::string::npos);
    }

    EXPECT_TRUE(fault_hit);
}

TEST(ApplicationProfileTest, CloneRetryAfterPartialFailureSucceeds) {
    ProfileEnv env("app-profile-clone-retry");
    env.create_profile("source");
    const auto dest_paths = env.resolve("destination");

    bool first_attempt_failed_at_db = false;
    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailDatabaseInit,
            [&](app_fault::CloneFaultStage) {
                first_attempt_failed_at_db = true;
            });

        auto fail_res = clone_profile(env.environment, "source", "destination");
        ASSERT_FALSE(fail_res.has_value());
    }

    EXPECT_TRUE(first_attempt_failed_at_db);
    EXPECT_FALSE(std::filesystem::exists(dest_paths.profile_dir));

    auto retry_res = clone_profile(env.environment, "source", "destination");
    ASSERT_TRUE(retry_res.has_value()) << retry_res.error().detail;

    expect_profile_intact(env, "destination");
    EXPECT_TRUE(kasumi::state_storage::validate(dest_paths.database_path));

    auto profiles_res = kasumi::application::list_profiles(env.environment);
    ASSERT_TRUE(profiles_res.has_value());
    EXPECT_EQ(profiles_res->size(), 2U);
}

TEST(ApplicationProfileTest, CloneSourceRemainsIntactOnFailure) {
    ProfileEnv env("app-profile-clone-src-intact");
    env.create_profile("source");
    const auto src_paths = env.resolve("source");
    const auto key_before =
        kasumi::runtime::vault::read_only(src_paths.key_path);
    ASSERT_TRUE(key_before.has_value());

    auto fail_res =
        clone_profile(env.environment, "source", "invalid name with spaces");
    ASSERT_FALSE(fail_res.has_value());

    const auto key_after =
        kasumi::runtime::vault::read_only(src_paths.key_path);
    ASSERT_TRUE(key_after.has_value());
    EXPECT_EQ(*key_before, *key_after);
}

TEST(ApplicationProfileTest, ClonePreservesOtherProfilesResources) {
    ProfileEnv env("app-profile-clone-preserves");
    env.create_profile("source", "local1", "remote:root1");
    env.create_profile("other", "local2", "remote:root2");
    const auto other_paths = env.resolve("other");

    {
        app_fault::ScopedCloneFaultInjection fault(
            app_fault::CloneFaultStage::FailKeyWrite);
        auto fail_res = clone_profile(env.environment, "source", "target");
        ASSERT_FALSE(fail_res.has_value());
    }

    expect_profile_intact(env, "other");
    EXPECT_TRUE(kasumi::state_storage::validate(other_paths.database_path));
}

TEST(ApplicationProfileTest, ConfigOperationFailsWhenLockAcquisitionFails) {
    ProfileEnv env("app-profile-lock-fail");
    env.create_profile("source");

    auto lock_path = env.environment.app_data_dir / "locks" / "config.lock";
    auto held_lock = kasumi::platform::acquire_profile_lock(lock_path);
    ASSERT_TRUE(held_lock.has_value());

    auto res = clone_profile(env.environment, "source", "target");

    kasumi::platform::release_profile_lock(*held_lock);

    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error().code, ProfileErrorCode::LockFailure);
}

struct FileSnapshot {
    std::filesystem::file_type type = std::filesystem::file_type::none;
    std::uintmax_t size = 0;
    std::array<std::byte, 32> sha256{};
    std::int64_t mtime = 0;
    std::int64_t change_time = 0;
    std::array<std::byte, 32> security{};
    bool operator==(const FileSnapshot&) const = default;
};

#if defined(_WIN32)
std::int64_t windows_basic_time(const std::filesystem::path& path,
                                bool change) {
    HANDLE handle =
        CreateFileW(path.c_str(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return 0;
    }
    FILE_BASIC_INFO info{};
    const BOOL ok = GetFileInformationByHandleEx(
        handle, FileBasicInfo, &info, sizeof(info));
    CloseHandle(handle);
    if (!ok) {
        return 0;
    }
    return change ? info.ChangeTime.QuadPart : info.LastWriteTime.QuadPart;
}

std::array<std::byte, 32>
windows_security_hash(const std::filesystem::path& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;
    if (GetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()),
                              SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION,
                              nullptr,
                              nullptr,
                              &dacl,
                              nullptr,
                              &descriptor) != ERROR_SUCCESS) {
        return {};
    }
    std::array<std::byte, 32> hash{};
    if (dacl != nullptr) {
        hash = kasumi::hasher::hash_bytes(dacl, dacl->AclSize);
    }
    if (descriptor != nullptr) {
        LocalFree(descriptor);
    }
    return hash;
}
#else
#include <sys/stat.h>
#include <unistd.h>

std::int64_t posix_time_ns(const timespec& value) {
    return static_cast<std::int64_t>(value.tv_sec) * 1'000'000'000LL +
           static_cast<std::int64_t>(value.tv_nsec);
}
#endif

FileSnapshot capture_path(const std::filesystem::path& path) {
    FileSnapshot snapshot;
    std::error_code ec;
    snapshot.type = std::filesystem::symlink_status(path, ec).type();
    if (ec) {
        return snapshot;
    }
    if (snapshot.type == std::filesystem::file_type::regular) {
        snapshot.size = std::filesystem::file_size(path, ec);
        if (ec) {
            return snapshot;
        }
        std::vector<std::byte> bytes(static_cast<std::size_t>(snapshot.size));
        if (!bytes.empty()) {
            std::ifstream stream(path, std::ios::binary);
            stream.read(reinterpret_cast<char*>(bytes.data()),
                        static_cast<std::streamsize>(bytes.size()));
        }
        snapshot.sha256 =
            kasumi::hasher::hash_bytes(bytes.data(), bytes.size());
    }
#if defined(_WIN32)
    snapshot.mtime = windows_basic_time(path, false);
    snapshot.change_time = windows_basic_time(path, true);
    snapshot.security = windows_security_hash(path);
#else
    struct stat status{};
    if (::lstat(path.c_str(), &status) == 0) {
        snapshot.mtime = posix_time_ns(status.st_mtim);
        snapshot.change_time = posix_time_ns(status.st_ctim);
        snapshot.security =
            kasumi::hasher::hash_bytes(&status.st_mode, sizeof(status.st_mode));
    }
#endif
    return snapshot;
}

std::map<std::string, FileSnapshot>
capture_directory_snapshot(const std::filesystem::path& dir) {
    std::map<std::string, FileSnapshot> result;
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        return result;
    }
    for (const auto& entry :
         std::filesystem::recursive_directory_iterator(dir)) {
        auto relative = std::filesystem::relative(entry.path(), dir).string();
        std::ranges::replace(relative, '\\', '/');
        result[relative] = capture_path(entry.path());
    }
    return result;
}

bool grant_everyone_read(const std::filesystem::path& path) {
#if defined(_WIN32)
    PSID everyone = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-1-0", &everyone)) {
        return false;
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL original = nullptr;
    if (GetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()),
                              SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION,
                              nullptr,
                              nullptr,
                              &original,
                              nullptr,
                              &descriptor) != ERROR_SUCCESS) {
        LocalFree(everyone);
        return false;
    }
    EXPLICIT_ACCESSW access{};
    access.grfAccessPermissions = GENERIC_READ;
    access.grfAccessMode = GRANT_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    access.Trustee.ptstrName = static_cast<LPWSTR>(everyone);
    PACL updated = nullptr;
    const DWORD built = SetEntriesInAclW(1, &access, original, &updated);
    const bool applied =
        built == ERROR_SUCCESS &&
        SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()),
                              SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION |
                                  PROTECTED_DACL_SECURITY_INFORMATION,
                              nullptr,
                              nullptr,
                              updated,
                              nullptr) == ERROR_SUCCESS;
    if (updated != nullptr) {
        LocalFree(updated);
    }
    if (descriptor != nullptr) {
        LocalFree(descriptor);
    }
    LocalFree(everyone);
    return applied;
#else
    return ::chmod(path.c_str(), 0640) == 0;
#endif
}

struct ScopedDeniedDataRead {
    explicit ScopedDeniedDataRead(std::filesystem::path path)
        : path_(std::move(path)) {
        deny();
    }

    ~ScopedDeniedDataRead() {
        static_cast<void>(restore());
    }

    ScopedDeniedDataRead(const ScopedDeniedDataRead&) = delete;
    ScopedDeniedDataRead& operator=(const ScopedDeniedDataRead&) = delete;

    bool active() const noexcept {
        return active_;
    }

    bool restore() {
        if (!active_) {
            return true;
        }
#if defined(_WIN32)
        const bool restored =
            SetNamedSecurityInfoW(const_cast<wchar_t*>(path_.c_str()),
                                  SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION |
                                      PROTECTED_DACL_SECURITY_INFORMATION,
                                  nullptr,
                                  nullptr,
                                  original_dacl_,
                                  nullptr) == ERROR_SUCCESS;
        if (restored) {
            active_ = false;
            if (original_descriptor_ != nullptr) {
                LocalFree(original_descriptor_);
                original_descriptor_ = nullptr;
                original_dacl_ = nullptr;
            }
            if (sid_ != nullptr) {
                LocalFree(sid_);
                sid_ = nullptr;
            }
        }
        return restored;
#else
        if (have_mode_ && ::chmod(path_.c_str(), original_mode_) != 0) {
            return false;
        }
        active_ = false;
        return true;
#endif
    }

    void deny() {
#if defined(_WIN32)
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return;
        }
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        std::vector<std::byte> token_user(size);
        const bool token_ok =
            size != 0 && GetTokenInformation(
                             token, TokenUser, token_user.data(), size, &size);
        CloseHandle(token);
        if (!token_ok) {
            return;
        }
        wchar_t* sid_text = nullptr;
        const auto* user =
            reinterpret_cast<const TOKEN_USER*>(token_user.data());
        if (!ConvertSidToStringSidW(user->User.Sid, &sid_text)) {
            return;
        }
        const std::wstring sid_string = sid_text;
        LocalFree(sid_text);
        if (!ConvertStringSidToSidW(sid_string.c_str(), &sid_)) {
            return;
        }
        if (GetNamedSecurityInfoW(const_cast<wchar_t*>(path_.c_str()),
                                  SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION,
                                  nullptr,
                                  nullptr,
                                  &original_dacl_,
                                  nullptr,
                                  &original_descriptor_) != ERROR_SUCCESS) {
            return;
        }
        EXPLICIT_ACCESSW access{};
        // Keep FILE_READ_ATTRIBUTES so metadata-only inspection still works.
        access.grfAccessPermissions = FILE_READ_DATA;
        access.grfAccessMode = DENY_ACCESS;
        access.grfInheritance = NO_INHERITANCE;
        access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        access.Trustee.TrusteeType = TRUSTEE_IS_USER;
        access.Trustee.ptstrName = static_cast<LPWSTR>(sid_);
        PACL denied = nullptr;
        const DWORD built =
            SetEntriesInAclW(1, &access, original_dacl_, &denied);
        const bool applied =
            built == ERROR_SUCCESS &&
            SetNamedSecurityInfoW(const_cast<wchar_t*>(path_.c_str()),
                                  SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION |
                                      PROTECTED_DACL_SECURITY_INFORMATION,
                                  nullptr,
                                  nullptr,
                                  denied,
                                  nullptr) == ERROR_SUCCESS;
        if (denied != nullptr) {
            LocalFree(denied);
        }
        active_ = applied;
#else
        if (::geteuid() == 0) {
            return;
        }
        struct stat status{};
        if (::lstat(path_.c_str(), &status) != 0) {
            return;
        }
        original_mode_ = status.st_mode;
        have_mode_ = true;
        active_ = ::chmod(path_.c_str(), 0000) == 0;
#endif
    }

    std::filesystem::path path_;
    bool active_ = false;
#if defined(_WIN32)
    PSECURITY_DESCRIPTOR original_descriptor_ = nullptr;
    PACL original_dacl_ = nullptr;
    PSID sid_ = nullptr;
#else
    mode_t original_mode_ = 0;
    bool have_mode_ = false;
#endif
};

struct ScopedTempRoot {
    explicit ScopedTempRoot(const TempWorkspace& workspace)
        : root_(kasumi::test::workspace_path(workspace, "inspect-temp")) {
        std::filesystem::create_directories(root_);
        tmp_ = kasumi::test::scoped_environment_variable("TMP", root_.string());
        temp_ =
            kasumi::test::scoped_environment_variable("TEMP", root_.string());
        tmpdir_ =
            kasumi::test::scoped_environment_variable("TMPDIR", root_.string());
    }

    ~ScopedTempRoot() {
        tmpdir_.reset();
        temp_.reset();
        tmp_.reset();
        std::error_code ec;
        std::filesystem::remove_all(root_, ec);
        if (ec) {
            ADD_FAILURE() << "could not clean inspection temp fixture: "
                          << ec.message();
            return;
        }
        if (std::filesystem::exists(root_, ec) || ec) {
            ADD_FAILURE() << "inspection temp fixture remains after cleanup";
        }
    }

    ScopedTempRoot(const ScopedTempRoot&) = delete;
    ScopedTempRoot& operator=(const ScopedTempRoot&) = delete;

    const std::filesystem::path& root() const noexcept {
        return root_;
    }

    std::set<std::filesystem::path> inspection_directories() const {
        std::set<std::filesystem::path> result;
        std::error_code ec;
        for (const auto& entry :
             std::filesystem::directory_iterator(root_, ec)) {
            if (entry.path().filename().string().starts_with("kasumi_insp_")) {
                result.insert(entry.path());
            }
        }
        return result;
    }

    std::filesystem::path root_;
    kasumi::test::ScopedEnvironmentVariable tmp_{nullptr, nullptr};
    kasumi::test::ScopedEnvironmentVariable temp_{nullptr, nullptr};
    kasumi::test::ScopedEnvironmentVariable tmpdir_{nullptr, nullptr};
};

struct ProfileFixture {
    TempWorkspace workspace;
    ExecutionEnvironment environment;
    Profile profile;

    explicit ProfileFixture(std::string name)
        : workspace(kasumi::test::make_temp_workspace(std::move(name))),
          environment{kasumi::test::workspace_path(workspace, "app")},
          profile{.name = "main",
                  .local_dir = kasumi::test::workspace_path(workspace, "local"),
                  .remote_dir = "remote:root",
                  .key_storage = KeyStorage::File} {
        EXPECT_TRUE(
            kasumi::application::create_profile(environment, profile, key()));
    }

    ProfileLocalState local_state(std::string_view name = "main") const {
        return inspect_profile_local_state(environment, name);
    }

    std::filesystem::path profile_dir() const {
        auto paths = kasumi::runtime::resolve_profile_paths(
            environment.app_data_dir, "main");
        EXPECT_TRUE(paths.has_value());
        return paths ? paths->profile_dir : std::filesystem::path{};
    }

    std::filesystem::path database_path() const {
        auto paths = kasumi::runtime::resolve_profile_paths(
            environment.app_data_dir, "main");
        EXPECT_TRUE(paths.has_value());
        return paths ? paths->database_path : std::filesystem::path{};
    }

    std::filesystem::path key_path() const {
        auto paths = kasumi::runtime::resolve_profile_paths(
            environment.app_data_dir, "main");
        EXPECT_TRUE(paths.has_value());
        return paths ? paths->key_path : std::filesystem::path{};
    }
};

TEST(ApplicationProfileTest, ClonesAndConfigReadersKeepCompleteSnapshots) {
    ProfileFixture fixture{"app-profile-clone-readers"};
    ASSERT_TRUE(save_height(fixture.database_path(), 7));
    const Profile other{.name = "other",
                        .local_dir = fixture.profile.local_dir.parent_path() /
                                     "local_other",
                        .remote_dir = "remote:other",
                        .key_storage = KeyStorage::File};
    ASSERT_TRUE(
        kasumi::application::create_profile(fixture.environment, other, key()));
    const auto other_paths = kasumi::runtime::resolve_profile_paths(
        fixture.environment.app_data_dir, "other");
    ASSERT_TRUE(other_paths.has_value());
    const auto main_key = kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(main_key.has_value());
    const auto main_database = capture_path(fixture.database_path()).sha256;
    const auto other_key = capture_path(other_paths->key_path).sha256;
    const auto other_database = capture_path(other_paths->database_path).sha256;
    const auto config_path = fixture.environment.app_data_dir / "config.toml";
    auto initial = kasumi::runtime::load_profiles(config_path);
    if (!initial) {
        FAIL() << "failed to load initial profiles: " << initial.error().detail;
    }
    std::map<std::string, kasumi::runtime::ProfileData> expected;
    for (const auto& profile : *initial) {
        expected.emplace(profile.name, profile);
    }
    constexpr std::size_t clones = 6;
    for (std::size_t i = 0; i < clones; ++i) {
        auto profile = expected.at("main");
        profile.name = "clone_" + std::to_string(i);
        expected.emplace(profile.name, std::move(profile));
    }

    using ReadResult = decltype(kasumi::runtime::load_profiles(config_path));
    using ResolveResult = decltype(kasumi::runtime::resolve(
        fixture.environment.app_data_dir,
        "main",
        kasumi::runtime::AccessMode::ReadOnly));
    std::array<std::vector<ReadResult>, 2> reads;
    std::array<std::vector<ResolveResult>, 2> resolutions;
    std::array<std::expected<void, kasumi::application::ProfileError>, clones>
        cloned;
    std::barrier start_gate{
        static_cast<std::ptrdiff_t>(clones + reads.size() + 1)};
    std::vector<std::jthread> workers;
    for (std::size_t i = 0; i < clones; ++i) {
        workers.emplace_back([&, i] {
            start_gate.arrive_and_wait();
            cloned[i] = clone_profile(
                fixture.environment, "main", "clone_" + std::to_string(i));
        });
    }
    for (std::size_t i = 0; i < reads.size(); ++i) {
        workers.emplace_back([&, i] {
            start_gate.arrive_and_wait();
            for (std::size_t round = 0; round < 64; ++round) {
                reads[i].push_back(kasumi::runtime::load_profiles(config_path));
                resolutions[i].push_back(kasumi::runtime::resolve(
                    fixture.environment.app_data_dir,
                    "main",
                    kasumi::runtime::AccessMode::ReadOnly));
            }
        });
    }
    start_gate.arrive_and_wait();
    workers.clear();

    const auto check_snapshot = [&](const auto& profiles) {
        std::set<std::string> names;
        for (const auto& profile : profiles) {
            EXPECT_TRUE(names.insert(profile.name).second);
            const auto wanted = expected.find(profile.name);
            ASSERT_NE(wanted, expected.end());
            EXPECT_EQ(profile.local_dir, wanted->second.local_dir);
            EXPECT_EQ(profile.remote_dir, wanted->second.remote_dir);
            EXPECT_EQ(profile.min_history_depth,
                      wanted->second.min_history_depth);
            EXPECT_EQ(profile.min_history_age_hours,
                      wanted->second.min_history_age_hours);
        }
        EXPECT_TRUE(names.contains("main"));
        EXPECT_TRUE(names.contains("other"));
    };
    int io_failures = 0;
    int complete_reads = 0;
    std::string first_io_error;
    const auto record_error = [&](const kasumi::runtime::Error& error) {
        EXPECT_EQ(error.code, kasumi::runtime::ErrorCode::IoFailure)
            << error.detail;
        ++io_failures;
        if (first_io_error.empty()) {
            first_io_error = error.detail;
        }
    };
    for (std::size_t i = 0; i < reads.size(); ++i) {
        for (const auto& result : reads[i]) {
            if (result) {
                check_snapshot(*result);
                ++complete_reads;
            } else {
                record_error(result.error());
            }
        }
        for (const auto& result : resolutions[i]) {
            if (result) {
                EXPECT_EQ(result->local_dir, fixture.profile.local_dir);
                EXPECT_EQ(result->storage_location, fixture.profile.remote_dir);
                EXPECT_EQ(result->key_path, fixture.key_path());
                EXPECT_EQ(result->database_path, fixture.database_path());
            } else {
                record_error(result.error());
            }
        }
    }
    RecordProperty("concurrent_read_io_failures", io_failures);
    RecordProperty("first_concurrent_read_io_error", first_io_error);
    EXPECT_EQ(io_failures, 0)
        << "First concurrent read failure: " << first_io_error;
    EXPECT_GT(complete_reads, 0);
    for (std::size_t i = 0; i < clones; ++i) {
        if (!cloned[i]) {
            ADD_FAILURE() << "clone_" << i << ": " << cloned[i].error().detail;
        }
    }
    auto final = kasumi::runtime::load_profiles(config_path);
    if (!final) {
        FAIL() << "failed to load final profiles: " << final.error().detail;
    }
    check_snapshot(*final);
    EXPECT_EQ(final->size(), expected.size());
    for (const auto& profile : *final) {
        const auto paths = kasumi::runtime::resolve_profile_paths(
            fixture.environment.app_data_dir, profile.name);
        ASSERT_TRUE(paths.has_value());
        EXPECT_TRUE(kasumi::state_storage::validate(paths->database_path));
        if (profile.name != "other") {
            const auto cloned_key =
                kasumi::runtime::vault::read_only(paths->key_path);
            ASSERT_TRUE(cloned_key.has_value());
            EXPECT_EQ(*cloned_key, *main_key);
        }
    }
    EXPECT_EQ(capture_path(fixture.database_path()).sha256, main_database);
    EXPECT_EQ(capture_path(other_paths->key_path).sha256, other_key);
    EXPECT_EQ(capture_path(other_paths->database_path).sha256, other_database);
}

TEST(ApplicationProfileTest,
     DistinctProfileLockDoesNotInterfereWithConfigWrites) {
    ProfileFixture fixture{"app-profile-distinct-locks"};
    const auto directory = fixture.environment.app_data_dir;
    const auto config_path = directory / "config.toml";
    auto profiles = kasumi::runtime::load_profiles(config_path);
    if (!profiles) {
        FAIL() << "failed to load profiles: " << profiles.error().detail;
    }
    const auto key_before = capture_path(fixture.key_path()).sha256;
    const auto database_before = capture_path(fixture.database_path()).sha256;
#if defined(_WIN32)
    const auto directory_acl = windows_security_hash(directory);
    const auto config_acl = windows_security_hash(config_path);
#endif
    constexpr std::size_t rounds = 64;
    std::array<std::string, rounds> write_errors;
    std::array<std::string, rounds> lock_errors;
    std::string config_lock_error;
    std::barrier phase{2};
    std::jthread writer([&] {
        auto lock = kasumi::platform::acquire_profile_lock(
            directory / "locks" / "config.lock");
        if (!lock) {
            config_lock_error = lock.error();
        }
        for (std::size_t i = 0; i < rounds; ++i) {
            phase.arrive_and_wait();
            if (lock) {
                profiles->front().min_history_depth =
                    5U + static_cast<std::uint32_t>(i % 2);
                auto saved =
                    kasumi::runtime::save_profiles(config_path, *profiles);
                if (!saved) {
                    write_errors[i] = saved.error().detail;
                }
            }
            phase.arrive_and_wait();
        }
        if (lock) {
            kasumi::platform::release_profile_lock(*lock);
        }
    });
    std::jthread locker([&] {
        for (std::size_t i = 0; i < rounds; ++i) {
            phase.arrive_and_wait();
            auto lock = kasumi::platform::acquire_profile_lock(
                directory / "locks" / "profile-main.lock");
            if (lock) {
                kasumi::platform::release_profile_lock(*lock);
            } else {
                lock_errors[i] = lock.error();
            }
            phase.arrive_and_wait();
        }
    });
    writer.join();
    locker.join();
    EXPECT_TRUE(config_lock_error.empty()) << config_lock_error;
    for (std::size_t i = 0; i < rounds; ++i) {
        EXPECT_TRUE(write_errors[i].empty())
            << "write " << i << ": " << write_errors[i];
        EXPECT_TRUE(lock_errors[i].empty())
            << "lock " << i << ": " << lock_errors[i];
    }
    const auto final = kasumi::runtime::load_profiles(config_path);
    if (!final) {
        FAIL() << "failed to load final profiles: " << final.error().detail;
    }
    ASSERT_EQ(final->size(), 1U);
    EXPECT_EQ(final->front().min_history_depth, 6U);
    EXPECT_EQ(capture_path(fixture.key_path()).sha256, key_before);
    EXPECT_EQ(capture_path(fixture.database_path()).sha256, database_before);
#if defined(_WIN32)
    EXPECT_EQ(windows_security_hash(directory), directory_acl);
    EXPECT_EQ(windows_security_hash(config_path), config_acl);
#endif
}

#if defined(_WIN32)
TEST(ApplicationProfileTest, BusyConfigLockDoesNotModifyParentAcl) {
    ProfileFixture fixture{"app-profile-busy-lock-acl"};
    const auto directory = fixture.environment.app_data_dir;
    const auto lock_path = directory / "locks" / "config.lock";
    auto held = kasumi::platform::acquire_profile_lock(lock_path);
    if (!held) {
        FAIL() << "failed to acquire config lock: " << held.error();
    }

    ASSERT_TRUE(grant_everyone_read(directory));
    const auto before = windows_security_hash(directory);
    const std::array<std::byte, 32> empty_acl{};
    ASSERT_NE(before, empty_acl);
    const auto resources_before = capture_directory_snapshot(directory);

    auto contender = kasumi::platform::acquire_profile_lock(lock_path);
    EXPECT_FALSE(contender.has_value());
    const auto clone = clone_profile(fixture.environment, "main", "blocked");
    EXPECT_FALSE(clone.has_value());
    if (!clone) {
        EXPECT_EQ(clone.error().code, ProfileErrorCode::LockFailure);
    }
    EXPECT_EQ(windows_security_hash(directory), before);
    EXPECT_EQ(capture_directory_snapshot(directory), resources_before);
    kasumi::platform::release_profile_lock(*held);
}
#else
TEST(ApplicationProfileTest, RecoversExistingConfigDirectoryWithoutReadAccess) {
    if (::geteuid() == 0) {
        GTEST_SKIP() << "permission recovery must run as an unprivileged user";
    }
    auto workspace =
        kasumi::test::make_temp_workspace("app-profile-recover-config-dir");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    ASSERT_TRUE(kasumi::platform::private_storage::create_directory(
        environment.app_data_dir));
    ASSERT_EQ(::chmod(environment.app_data_dir.c_str(), 0300), 0);

    const Profile profile{"main",
                          kasumi::test::workspace_path(workspace, "local"),
                          "remote:root"};
    auto result =
        kasumi::application::create_profile(environment, profile, key());
    const bool succeeded = result.has_value();
    const std::string detail =
        succeeded ? std::string{} : result.error().detail;
    struct stat status{};
    const bool inspected =
        ::lstat(environment.app_data_dir.c_str(), &status) == 0;
    const auto mode = inspected ? status.st_mode & 0777 : mode_t{};
    const bool restored = ::chmod(environment.app_data_dir.c_str(), 0700) == 0;

    EXPECT_TRUE(restored);
    ASSERT_TRUE(succeeded) << detail;
    ASSERT_TRUE(inspected);
    EXPECT_EQ(mode, 0700);
}
#endif

bool remove_sidecars_after_checkpoint(const std::filesystem::path& db) {
    auto opened = kasumi::sqlite::open(db, SQLITE_OPEN_READWRITE);
    if (!opened) {
        return false;
    }
    if (!kasumi::sqlite::execute(opened->get(),
                                 "PRAGMA wal_checkpoint(TRUNCATE)")) {
        return false;
    }
    opened->reset();
    std::error_code ec;
    std::filesystem::remove(std::filesystem::path{db.string() + "-wal"}, ec);
    ec.clear();
    std::filesystem::remove(std::filesystem::path{db.string() + "-shm"}, ec);
    return !std::filesystem::exists(
               std::filesystem::path{db.string() + "-wal"}) &&
           !std::filesystem::exists(
               std::filesystem::path{db.string() + "-shm"});
}

struct WalReaderGuard {
    std::unique_ptr<sqlite3, int (*)(sqlite3*)> db;
    sqlite3_stmt* stmt{nullptr};

    static std::optional<WalReaderGuard>
    open_and_hold_reader(const std::filesystem::path& db_path) {
        auto opened = kasumi::sqlite::open(db_path, SQLITE_OPEN_READONLY);
        if (!opened) {
            return std::nullopt;
        }
        sqlite3* raw_db = opened->get();
        char* err = nullptr;
        if (sqlite3_exec(raw_db, "BEGIN", nullptr, nullptr, &err) !=
            SQLITE_OK) {
            sqlite3_free(err);
            return std::nullopt;
        }
        sqlite3_stmt* statement = nullptr;
        if (sqlite3_prepare_v2(raw_db,
                               "SELECT count(*) FROM metadata",
                               -1,
                               &statement,
                               nullptr) != SQLITE_OK) {
            return std::nullopt;
        }
        if (sqlite3_step(statement) != SQLITE_ROW) {
            sqlite3_finalize(statement);
            return std::nullopt;
        }
        return WalReaderGuard{std::move(*opened), statement};
    }

    ~WalReaderGuard() {
        if (stmt != nullptr) {
            sqlite3_finalize(stmt);
        }
        if (db) {
            char* err = nullptr;
            sqlite3_exec(db.get(), "ROLLBACK", nullptr, nullptr, &err);
            sqlite3_free(err);
        }
    }

    WalReaderGuard(std::unique_ptr<sqlite3, int (*)(sqlite3*)> d,
                   sqlite3_stmt* s)
        : db(std::move(d)), stmt(s) {
    }
    WalReaderGuard(WalReaderGuard&& other) noexcept
        : db(std::move(other.db)), stmt(std::exchange(other.stmt, nullptr)) {
    }
    WalReaderGuard(const WalReaderGuard&) = delete;
    WalReaderGuard& operator=(const WalReaderGuard&) = delete;
};

struct InspectionWriterProcess {
#if defined(_WIN32)
    HANDLE handle = nullptr;
#else
    pid_t pid = -1;
#endif

    InspectionWriterProcess() = default;
    InspectionWriterProcess(const InspectionWriterProcess&) = delete;
    InspectionWriterProcess& operator=(const InspectionWriterProcess&) = delete;
    InspectionWriterProcess(InspectionWriterProcess&& other) noexcept {
#if defined(_WIN32)
        handle = std::exchange(other.handle, nullptr);
#else
        pid = std::exchange(other.pid, -1);
#endif
    }

    ~InspectionWriterProcess() {
#if defined(_WIN32)
        if (handle != nullptr) {
            if (WaitForSingleObject(handle, 0) == WAIT_TIMEOUT) {
                TerminateProcess(handle, 1);
                WaitForSingleObject(handle, 5000);
            }
            CloseHandle(handle);
        }
#else
        if (pid > 0) {
            kill(pid, SIGTERM);
            int status = 0;
            waitpid(pid, &status, 0);
        }
#endif
    }

    bool wait_for(const std::filesystem::path& path,
                  std::chrono::seconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            std::error_code error;
            if (std::filesystem::exists(path, error)) {
                return !error;
            }
            if (error || exited()) {
                return false;
            }
#if defined(_WIN32)
            Sleep(5);
#else
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
#endif
        }
        return false;
    }

    int wait_for_exit(std::chrono::seconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
#if defined(_WIN32)
            if (WaitForSingleObject(handle, 5) == WAIT_OBJECT_0) {
                DWORD code = 1;
                GetExitCodeProcess(handle, &code);
                CloseHandle(handle);
                handle = nullptr;
                return static_cast<int>(code);
            }
#else
            int status = 0;
            const auto result = waitpid(pid, &status, WNOHANG);
            if (result == pid) {
                pid = -1;
                return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
            }
            if (result < 0) {
                pid = -1;
                return 1;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
#endif
        }
        return 1;
    }

    bool exited() {
#if defined(_WIN32)
        return handle == nullptr ||
               WaitForSingleObject(handle, 0) == WAIT_OBJECT_0;
#else
        if (pid <= 0)
            return true;
        int status = 0;
        const auto result = waitpid(pid, &status, WNOHANG);
        if (result == pid) {
            pid = -1;
            return true;
        }
        return result < 0;
#endif
    }
};

std::optional<InspectionWriterProcess>
launch_inspection_writer(std::string_view mode,
                         const std::filesystem::path& database,
                         const std::filesystem::path& ready,
                         const std::filesystem::path& trigger,
                         const std::filesystem::path& done,
                         const std::filesystem::path& release) {
    InspectionWriterProcess child;
#if defined(_WIN32)
    const std::filesystem::path executable{KASUMI_INSPECT_SNAPSHOT_CHILD_PATH};
    const auto quote = [](const std::filesystem::path& path) {
        return L"\"" + path.native() + L"\"";
    };
    const auto mode_wide = std::wstring(mode.begin(), mode.end());
    std::wstring command = quote(executable) + L" " + mode_wide + L" " +
                           quote(database) + L" " + quote(ready) + L" " +
                           quote(trigger) + L" " + quote(done) + L" " +
                           quote(release);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(),
                        command.data(),
                        nullptr,
                        nullptr,
                        FALSE,
                        CREATE_NO_WINDOW,
                        nullptr,
                        nullptr,
                        &startup,
                        &process)) {
        return std::nullopt;
    }
    CloseHandle(process.hThread);
    child.handle = process.hProcess;
#else
    const auto executable = std::string{KASUMI_INSPECT_SNAPSHOT_CHILD_PATH};
    const std::array<std::string, 7> arguments{
        executable,
        std::string{mode},
        kasumi::platform::path::to_utf8(database),
        kasumi::platform::path::to_utf8(ready),
        kasumi::platform::path::to_utf8(trigger),
        kasumi::platform::path::to_utf8(done),
        kasumi::platform::path::to_utf8(release),
    };
    std::array<char*, 8> pointers{};
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        pointers[index] = const_cast<char*>(arguments[index].c_str());
    }
    pid_t pid = -1;
    if (posix_spawn(&pid,
                    executable.c_str(),
                    nullptr,
                    nullptr,
                    pointers.data(),
                    environ) != 0) {
        return std::nullopt;
    }
    child.pid = pid;
#endif
    return child;
}

bool create_signal(const std::filesystem::path& path) {
    std::ofstream stream(path, std::ios::binary);
    return static_cast<bool>(stream);
}

TEST(ApplicationProfileTest,
     InspectLocalStateInitializedDatabaseHasNoAcceptedState) {
    ProfileFixture fixture{"app-profile-state-init"};
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Initialized);
}

TEST(ApplicationProfileTest, InspectLocalStateReadyHasConsistentAcceptedState) {
    ProfileFixture fixture{"app-profile-state-ready"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    auto problem = kasumi::application::ProfileLocalProblem::Key;
    EXPECT_EQ(
        inspect_profile_local_state(fixture.environment, "main", &problem),
        ProfileLocalState::Ready);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::None);
}

TEST(ApplicationProfileTest,
     InspectLocalStateReadyWithConfirmedTransactionsInWal) {
    ProfileFixture fixture{"app-profile-state-wal-ready"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    auto reader = WalReaderGuard::open_and_hold_reader(fixture.database_path());
    ASSERT_TRUE(reader.has_value());
    ASSERT_TRUE(save_height(fixture.database_path(), 2));

    const auto wal_path = fixture.profile_dir() / "db.sqlite-wal";
    ASSERT_TRUE(std::filesystem::exists(wal_path));
    std::error_code ec;
    ASSERT_GT(std::filesystem::file_size(wal_path, ec), 0U);

    auto loaded = kasumi::state_storage::load_state(fixture.database_path());
    ASSERT_TRUE(loaded.has_value());
    ASSERT_TRUE(loaded->has_value());
    EXPECT_EQ((*loaded)->height, 2U);

    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
}

TEST(ApplicationProfileTest,
     InspectLocalStatePendingMaterializationsInWalIsPending) {
    ProfileFixture fixture{"app-profile-state-wal-pending"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    auto reader = WalReaderGuard::open_and_hold_reader(fixture.database_path());
    ASSERT_TRUE(reader.has_value());
    ASSERT_TRUE(save_height(fixture.database_path(), 2, true));
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
}

TEST(ApplicationProfileTest,
     InspectLocalStatePendingMaterializationsInTableIsPending) {
    ProfileFixture fixture{"app-profile-state-pending"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1, true));
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
}

TEST(ApplicationProfileTest, InspectLocalStateRollbackJournalIsPending) {
    ProfileFixture fixture{"app-profile-state-journal"};
    const auto journal_file = fixture.profile_dir() / "db.sqlite-journal";
    auto writer =
        kasumi::sqlite::open(fixture.database_path(), SQLITE_OPEN_READWRITE);
    ASSERT_TRUE(writer.has_value());
    ASSERT_TRUE(
        kasumi::sqlite::execute(writer->get(), "PRAGMA journal_mode=DELETE"));
    ASSERT_TRUE(kasumi::sqlite::execute(writer->get(), "BEGIN EXCLUSIVE"));
    ASSERT_TRUE(kasumi::sqlite::execute(
        writer->get(), "CREATE TABLE interrupted_write (value INTEGER)"));
    ASSERT_TRUE(std::filesystem::exists(journal_file));
    ASSERT_GT(std::filesystem::file_size(journal_file), 0U);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
    EXPECT_TRUE(kasumi::sqlite::execute(writer->get(), "ROLLBACK"));
}

TEST(ApplicationProfileTest,
     InspectRejectsRollbackJournalRemovedAfterSnapshotPreflight) {
    ProfileFixture fixture{"app-profile-rollback-journal-disappears"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    auto writer =
        kasumi::sqlite::open(fixture.database_path(), SQLITE_OPEN_READWRITE);
    ASSERT_TRUE(writer.has_value());
    ASSERT_TRUE(
        kasumi::sqlite::execute(writer->get(), "PRAGMA journal_mode=DELETE"));
    ASSERT_TRUE(kasumi::sqlite::execute(writer->get(), "BEGIN EXCLUSIVE"));
    ASSERT_TRUE(kasumi::sqlite::execute(
        writer->get(), "CREATE TABLE interrupted_write (value INTEGER)"));
    const auto rollback = fixture.profile_dir() / "db.sqlite-journal";
    ASSERT_TRUE(std::filesystem::exists(rollback));
    ASSERT_GT(std::filesystem::file_size(rollback), 0U);

    bool barrier_reached = false;
    bool rollback_succeeded = false;
    bool journal_removed = false;
    ScopedTempRoot temp(fixture.workspace);
    auto state = ProfileLocalState::Ready;
    {
        app_fault::ScopedInspectFaultInjection fault(
            app_fault::InspectFaultStage::ConcurrentSnapshotBarrier,
            [&](app_fault::InspectFaultStage stage) {
                if (stage ==
                    app_fault::InspectFaultStage::ConcurrentSnapshotBarrier) {
                    barrier_reached = true;
                    rollback_succeeded = static_cast<bool>(
                        kasumi::sqlite::execute(writer->get(), "ROLLBACK"));
                    journal_removed = rollback_succeeded &&
                                      !std::filesystem::exists(rollback);
                }
            });
        state = fixture.local_state();
    }

    EXPECT_TRUE(barrier_reached);
    EXPECT_TRUE(rollback_succeeded);
    EXPECT_TRUE(journal_removed);
    EXPECT_EQ(state, ProfileLocalState::Problem);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest, InspectLocalStateKasumiSyncJournalIsPending) {
    ProfileFixture fixture{"app-profile-state-sync-journal"};
    const auto key_bytes =
        kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(key_bytes.has_value());
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    auto journal_paths =
        kasumi::application::sync::journal::make_paths(fixture.profile_dir());
    ASSERT_TRUE(journal_paths.has_value());
    ASSERT_TRUE(kasumi::application::sync::journal::save(
        *journal_paths, *record, *key_bytes));
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
}

TEST(ApplicationProfileTest, InspectActiveJournalDoesNotHideCorruptedDatabase) {
    ProfileFixture fixture{"app-profile-state-corrupt-db-active-journal"};
    const auto key_bytes =
        kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(key_bytes.has_value());
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    auto journal_paths =
        kasumi::application::sync::journal::make_paths(fixture.profile_dir());
    ASSERT_TRUE(journal_paths.has_value());
    ASSERT_TRUE(kasumi::application::sync::journal::save(
        *journal_paths, *record, *key_bytes));
    kasumi::test::write_text(fixture.database_path(), "not a SQLite database");

    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest, InspectDetectsJournalCreatedDuringSnapshot) {
    ProfileFixture fixture{"app-profile-state-late-sync-journal"};
    const auto key_bytes =
        kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(key_bytes.has_value());
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    auto journal_paths =
        kasumi::application::sync::journal::make_paths(fixture.profile_dir());
    ASSERT_TRUE(journal_paths.has_value());
    bool journal_created = false;
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::AfterTempDirCreated,
        [&](app_fault::InspectFaultStage) {
            journal_created = kasumi::application::sync::journal::save(
                                  *journal_paths, *record, *key_bytes)
                                  .has_value();
        });

    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
    EXPECT_TRUE(journal_created);
}

TEST(ApplicationProfileTest, InspectLocalStateCorruptedKasumiJournalIsProblem) {
    ProfileFixture fixture{"app-profile-state-corrupt-journal"};
    const auto journal_dir = fixture.profile_dir() / "transaction.bin.enc";
    std::filesystem::create_directories(journal_dir);
    std::ofstream fake_snapshot(journal_dir / "snapshot.enc", std::ios::binary);
    fake_snapshot << "corrupted random data not matching magic header";
    fake_snapshot.close();
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest,
     InspectLocalStateAcceptedStateWithKasumiJournalIsPending) {
    ProfileFixture fixture{"app-profile-state-accepted-sync-journal"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto key_bytes =
        kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(key_bytes.has_value());
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    auto journal_paths =
        kasumi::application::sync::journal::make_paths(fixture.profile_dir());
    ASSERT_TRUE(journal_paths.has_value());
    auto saved = kasumi::application::sync::journal::save(
        *journal_paths, *record, *key_bytes);
    ASSERT_TRUE(saved.has_value()) << saved.error();
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
}

TEST(ApplicationProfileTest, InspectLocalStateRetiredKasumiJournalIsReady) {
    ProfileFixture fixture{"app-profile-state-retired-journal"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto key_bytes =
        kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(key_bytes.has_value());
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    auto journal_paths =
        kasumi::application::sync::journal::make_paths(fixture.profile_dir());
    ASSERT_TRUE(journal_paths.has_value());
    ASSERT_TRUE(kasumi::application::sync::journal::save(
        *journal_paths, *record, *key_bytes));
    ASSERT_TRUE(
        kasumi::application::sync::journal::clear(*journal_paths, *key_bytes));
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
}

TEST(ApplicationProfileTest,
     InspectLocalStateInconsistentRetiredMarkerIsProblem) {
    ProfileFixture fixture{"app-profile-state-inconsistent-retired"};
    const auto journal_dir = fixture.profile_dir() / "transaction.bin.enc";
    std::filesystem::create_directories(journal_dir);
    std::ofstream fake_retired(journal_dir / "retired.enc", std::ios::binary);
    fake_retired << "forged unauthenticated retired marker";
    fake_retired.close();
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest,
     InspectLocalStateAfterRetirementProofRemovalIsReady) {
    ProfileFixture fixture{"app-profile-state-empty-retired"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    std::filesystem::create_directories(fixture.profile_dir() /
                                        "transaction.bin.enc.cleared");
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
}

TEST(ApplicationProfileTest,
     InspectLocalStateCoexistingActiveAndRetiredJournalsIsProblem) {
    ProfileFixture fixture{"app-profile-state-coexist-journals"};
    std::filesystem::create_directories(fixture.profile_dir() /
                                        "transaction.bin.enc");
    std::filesystem::create_directories(fixture.profile_dir() /
                                        "transaction.bin.enc.cleared");
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest,
     InspectLocalStateMissingOrCorruptedArtifactsIsProblem) {
    ProfileFixture fixture{"app-profile-state-corrupt"};
    auto problem = kasumi::application::ProfileLocalProblem::None;
    std::filesystem::remove(fixture.key_path());
    EXPECT_EQ(
        inspect_profile_local_state(fixture.environment, "main", &problem),
        ProfileLocalState::Problem);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::Key);

    std::ofstream bad_key(fixture.key_path(), std::ios::binary);
    bad_key << std::string(31, 'a');
    bad_key.close();
    EXPECT_EQ(
        inspect_profile_local_state(fixture.environment, "main", &problem),
        ProfileLocalState::Problem);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::Key);

    std::ofstream good_key(fixture.key_path(), std::ios::binary);
    good_key << std::string(32, 'a');
    good_key.close();

    std::filesystem::remove(fixture.database_path());
    EXPECT_EQ(
        inspect_profile_local_state(fixture.environment, "main", &problem),
        ProfileLocalState::Problem);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::Database);
}

TEST(ApplicationProfileTest, InspectLocalStateJunctionIsProblem) {
#if defined(_WIN32)
    auto workspace =
        kasumi::test::make_temp_workspace("app-profile-state-junction");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    std::filesystem::create_directories(environment.app_data_dir / "profiles");

    auto target_dir =
        kasumi::test::workspace_path(workspace, "junction_target");
    std::filesystem::create_directories(target_dir);
    auto junction_dir = environment.app_data_dir / "profiles" / "junction_prof";
    std::string command = "cmd.exe /c mklink /J \"" + junction_dir.string() +
                          "\" \"" + target_dir.string() + "\"";
    if (std::system(command.c_str()) != 0) {
        GTEST_SKIP() << "junction creation is unavailable";
    }
    EXPECT_EQ(inspect_profile_local_state(environment, "junction_prof"),
              ProfileLocalState::Problem);
#endif
}

TEST(ApplicationProfileTest, InspectLockPathDirectoryIsProblem) {
    ProfileFixture fixture{"app-profile-state-lock-directory"};
    const auto lock_path =
        fixture.environment.app_data_dir / "locks" / "profile-main.lock";
    ASSERT_TRUE(std::filesystem::create_directory(lock_path));
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest, InspectAvailableLockIsReadOnlyAndInactive) {
    ProfileFixture fixture{"app-profile-state-lock-available"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto lock_path =
        fixture.environment.app_data_dir / "locks" / "profile-main.lock";
    {
        std::ofstream stream(lock_path, std::ios::binary);
        stream << "available lock contents";
    }
    const auto before = capture_path(lock_path);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
    EXPECT_EQ(before, capture_path(lock_path));
}

TEST(ApplicationProfileTest, InspectLockSymlinkIsProblem) {
    ProfileFixture fixture{"app-profile-state-lock-symlink"};
    const auto lock_path =
        fixture.environment.app_data_dir / "locks" / "profile-main.lock";
    const auto target =
        kasumi::test::workspace_path(fixture.workspace, "outside-lock");
    ASSERT_TRUE(std::filesystem::create_directory(target));
#if defined(_WIN32)
    const std::string command = "cmd.exe /c mklink /J \"" + lock_path.string() +
                                "\" \"" + target.string() + "\"";
    ASSERT_EQ(std::system(command.c_str()), 0);
#else
    std::error_code error;
    std::filesystem::remove(target);
    {
        std::ofstream stream(target, std::ios::binary);
        stream << "external lock target";
    }
    std::filesystem::create_symlink(target, lock_path, error);
    ASSERT_FALSE(error) << error.message();
#endif
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest, InspectLockOpenAndAcquireErrorsAreProblem) {
    ProfileFixture fixture{"app-profile-state-lock-errors"};
    const auto lock_path =
        fixture.environment.app_data_dir / "locks" / "profile-main.lock";
    {
        std::ofstream stream(lock_path, std::ios::binary);
        stream << "available lock";
    }
    for (const auto stage : {app_fault::InspectFaultStage::FailLockOpen,
                             app_fault::InspectFaultStage::FailLockAcquire}) {
        app_fault::ScopedInspectFaultInjection fault(stage, nullptr, lock_path);
        EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    }
}

TEST(ApplicationProfileTest, InspectSidecarMetadataErrorIsProblem) {
    ProfileFixture fixture{"app-profile-state-metadata-error"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto wal_path = fixture.profile_dir() / "db.sqlite-wal";
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailMetadataQuery, nullptr, wal_path);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest, InspectLockPathUnreadableIsProblem) {
    ProfileFixture fixture{"app-profile-state-lock-unreadable"};
    const auto lock_path =
        fixture.environment.app_data_dir / "locks" / "profile-main.lock";
    {
        std::ofstream stream(lock_path, std::ios::binary);
        stream << "lock";
    }
    ScopedDeniedDataRead denied(lock_path);
    if (!denied.active()) {
        GTEST_SKIP() << "access denial is unavailable";
    }
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(denied.restore());
}

TEST(ApplicationProfileTest, InspectActiveProfileLockIsRunning) {
    ProfileFixture fixture{"app-profile-state-lock-active"};
    auto held = kasumi::platform::acquire_profile_lock(
        fixture.environment.app_data_dir / "locks" / "profile-main.lock");
    ASSERT_TRUE(held.has_value());
    auto problem = kasumi::application::ProfileLocalProblem::Lock;
    EXPECT_EQ(
        inspect_profile_local_state(fixture.environment, "main", &problem),
        ProfileLocalState::Running);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::None);
    EXPECT_EQ(kasumi::application::to_string(ProfileLocalState::Running),
              "Running");

    // Recording an active InProgress gc execution enriches
    // active_profile_operation and lock failure messages without altering
    // healthy Running status.
    ASSERT_TRUE(kasumi::state_storage::record_execution_start(
        fixture.database_path(),
        kasumi::state_storage::LocalExecutionRecord{
            .execution_id = "active-gc",
            .operation =
                kasumi::state_storage::LocalOperationKind::GarbageCollect,
            .machine_id_hex = std::string(32, 'a'),
            .machine_name = "BoxA",
            .started_at = 1700000200,
        }));
    const auto activity = kasumi::application::inspect_profile_activity(
        fixture.environment, "main");
    EXPECT_EQ(kasumi::application::active_profile_operation(activity), "gc");
    const auto del_blocked =
        kasumi::application::delete_profile(fixture.environment, "main");
    ASSERT_FALSE(del_blocked.has_value());
    EXPECT_EQ(del_blocked.error().code,
              kasumi::application::ProfileErrorCode::LockFailure);
    EXPECT_NE(del_blocked.error().detail.find("(running gc)"),
              std::string::npos);

    kasumi::platform::release_profile_lock(*held);
}

TEST(ApplicationProfileTest, InspectLocalStateHasNoSideEffectsWithWalAndShm) {
    ProfileFixture fixture{"app-profile-state-sideeffects"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto ready =
        kasumi::test::workspace_path(fixture.workspace, "writer-ready");
    const auto trigger =
        kasumi::test::workspace_path(fixture.workspace, "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(fixture.workspace, "writer-done");
    const auto release =
        kasumi::test::workspace_path(fixture.workspace, "writer-release");
    auto child = launch_inspection_writer(
        "hold", fixture.database_path(), ready, trigger, done, release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));

    const auto wal_path = fixture.profile_dir() / "db.sqlite-wal";
    const auto shm_path = fixture.profile_dir() / "db.sqlite-shm";
    ASSERT_TRUE(std::filesystem::exists(wal_path));
    ASSERT_TRUE(std::filesystem::exists(shm_path));

    const auto before = capture_directory_snapshot(fixture.profile_dir());
    const auto app_data_before =
        capture_directory_snapshot(fixture.environment.app_data_dir);
    ASSERT_FALSE(before.empty());
    EXPECT_TRUE(before.contains("db.sqlite-wal"));
    EXPECT_TRUE(before.contains("db.sqlite-shm"));

    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
    }

    EXPECT_EQ(before, capture_directory_snapshot(fixture.profile_dir()));
    EXPECT_EQ(app_data_before,
              capture_directory_snapshot(fixture.environment.app_data_dir));
    ASSERT_TRUE(create_signal(release));
    EXPECT_EQ(child->wait_for_exit(std::chrono::seconds{10}), 0);
}

TEST(ApplicationProfileTest, InspectLocalStateDoesNotCreateSqliteSidecars) {
    ProfileFixture fixture{"app-profile-state-no-sidecars"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    ASSERT_TRUE(remove_sidecars_after_checkpoint(fixture.database_path()));
    const auto wal_path = fixture.profile_dir() / "db.sqlite-wal";
    const auto shm_path = fixture.profile_dir() / "db.sqlite-shm";
    ASSERT_FALSE(std::filesystem::exists(wal_path));
    ASSERT_FALSE(std::filesystem::exists(shm_path));

    const auto before = capture_directory_snapshot(fixture.profile_dir());
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
    EXPECT_EQ(before, capture_directory_snapshot(fixture.profile_dir()));
    EXPECT_FALSE(std::filesystem::exists(wal_path));
    EXPECT_FALSE(std::filesystem::exists(shm_path));
}

TEST(ApplicationProfileTest,
     InspectReadsWalWithoutSharedMemoryWithoutSideEffects) {
    ProfileFixture writer_fixture{"app-profile-wal-only-writer"};
    ProfileFixture wal_only_fixture{"app-profile-wal-only-reader"};
    ASSERT_TRUE(save_height(writer_fixture.database_path(), 1));

    const auto ready =
        kasumi::test::workspace_path(writer_fixture.workspace, "writer-ready");
    const auto trigger = kasumi::test::workspace_path(writer_fixture.workspace,
                                                      "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(writer_fixture.workspace, "writer-done");
    const auto release = kasumi::test::workspace_path(writer_fixture.workspace,
                                                      "writer-release");
    auto child = launch_inspection_writer(
        "hold", writer_fixture.database_path(), ready, trigger, done, release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));

    const auto source_db = writer_fixture.database_path();
    const auto source_wal = std::filesystem::path(source_db.string() + "-wal");
    const auto target_db = wal_only_fixture.database_path();
    const auto target_wal = std::filesystem::path(target_db.string() + "-wal");
    std::error_code error;
    ASSERT_TRUE(std::filesystem::remove(target_db, error));
    ASSERT_FALSE(error);
    ASSERT_TRUE(std::filesystem::copy_file(
        source_db,
        target_db,
        std::filesystem::copy_options::overwrite_existing,
        error));
    ASSERT_FALSE(error);
    ASSERT_TRUE(std::filesystem::copy_file(source_wal, target_wal, error));
    ASSERT_FALSE(error);

    const auto target_shm = std::filesystem::path(target_db.string() + "-shm");
    ASSERT_FALSE(std::filesystem::exists(target_shm));
    const auto before =
        capture_directory_snapshot(wal_only_fixture.profile_dir());
    ScopedTempRoot temp(wal_only_fixture.workspace);
    EXPECT_EQ(wal_only_fixture.local_state(), ProfileLocalState::Ready);
    EXPECT_TRUE(temp.inspection_directories().empty());
    EXPECT_EQ(before,
              capture_directory_snapshot(wal_only_fixture.profile_dir()));
    EXPECT_FALSE(std::filesystem::exists(target_shm));
    ASSERT_TRUE(create_signal(release));
    EXPECT_EQ(child->wait_for_exit(std::chrono::seconds{10}), 0);
}

TEST(ApplicationProfileTest, InspectDoesNotRecreateWalRemovedAfterPreflight) {
    ProfileFixture writer_fixture{"app-profile-wal-disappears-writer"};
    ProfileFixture target_fixture{"app-profile-wal-disappears-target"};
    ASSERT_TRUE(save_height(writer_fixture.database_path(), 1));

    const auto ready =
        kasumi::test::workspace_path(writer_fixture.workspace, "writer-ready");
    const auto trigger = kasumi::test::workspace_path(writer_fixture.workspace,
                                                      "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(writer_fixture.workspace, "writer-done");
    const auto release = kasumi::test::workspace_path(writer_fixture.workspace,
                                                      "writer-release");
    auto child = launch_inspection_writer(
        "hold", writer_fixture.database_path(), ready, trigger, done, release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));

    const auto source_db = writer_fixture.database_path();
    const auto target_db = target_fixture.database_path();
    const auto source_wal = std::filesystem::path(source_db.string() + "-wal");
    const auto source_shm = std::filesystem::path(source_db.string() + "-shm");
    const auto target_wal = std::filesystem::path(target_db.string() + "-wal");
    const auto target_shm = std::filesystem::path(target_db.string() + "-shm");
    std::error_code error;
    ASSERT_TRUE(std::filesystem::remove(target_db, error));
    ASSERT_FALSE(error);
    for (const auto& [source, target] : {std::pair{source_db, target_db},
                                         std::pair{source_wal, target_wal},
                                         std::pair{source_shm, target_shm}}) {
        ASSERT_TRUE(std::filesystem::copy_file(
            source,
            target,
            std::filesystem::copy_options::overwrite_existing,
            error))
            << error.message();
        ASSERT_FALSE(error);
    }
    const auto before =
        capture_directory_snapshot(target_fixture.profile_dir());
    auto expected = before;
    expected.erase("db.sqlite-wal");
    bool wal_removed = false;
    ScopedTempRoot temp(target_fixture.workspace);
    kasumi::application::ProfileLocalState state = ProfileLocalState::Problem;
    {
        app_fault::ScopedInspectFaultInjection fault(
            app_fault::InspectFaultStage::AfterTempDirCreated,
            [&](app_fault::InspectFaultStage stage) {
                if (stage ==
                    app_fault::InspectFaultStage::AfterTempDirCreated) {
                    wal_removed =
                        std::filesystem::remove(target_wal, error) && !error;
                }
            });
        state = target_fixture.local_state();
    }

    EXPECT_TRUE(wal_removed);
    EXPECT_EQ(state, ProfileLocalState::Problem);
    EXPECT_TRUE(temp.inspection_directories().empty());
    EXPECT_EQ(expected,
              capture_directory_snapshot(target_fixture.profile_dir()));
    EXPECT_FALSE(std::filesystem::exists(target_wal));
    ASSERT_TRUE(create_signal(release));
    EXPECT_EQ(child->wait_for_exit(std::chrono::seconds{10}), 0);
}

TEST(ApplicationProfileTest, InspectSeesWalCreatedAfterPreflight) {
    ProfileFixture fixture{"app-profile-wal-created-after-preflight"};
    const auto ready =
        kasumi::test::workspace_path(fixture.workspace, "writer-ready");
    const auto trigger =
        kasumi::test::workspace_path(fixture.workspace, "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(fixture.workspace, "writer-done");
    const auto release =
        kasumi::test::workspace_path(fixture.workspace, "writer-release");
    const auto wal =
        std::filesystem::path{fixture.database_path().string() + "-wal"};
    const auto shm =
        std::filesystem::path{fixture.database_path().string() + "-shm"};
    ASSERT_FALSE(std::filesystem::exists(wal));
    ASSERT_FALSE(std::filesystem::exists(shm));

    auto child = launch_inspection_writer(
        "late-write", fixture.database_path(), ready, trigger, done, release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));

    bool preflight_saw_no_sidecars = false;
    bool writer_committed = false;
    std::map<std::string, FileSnapshot> before_inspection;
    std::map<std::string, FileSnapshot> app_data_before;
    ScopedTempRoot temp(fixture.workspace);
    auto state = ProfileLocalState::Problem;
    {
        app_fault::ScopedInspectFaultInjection fault(
            app_fault::InspectFaultStage::AfterTempDirCreated,
            [&](app_fault::InspectFaultStage stage) {
                if (stage !=
                    app_fault::InspectFaultStage::AfterTempDirCreated) {
                    return;
                }
                preflight_saw_no_sidecars = !std::filesystem::exists(wal) &&
                                            !std::filesystem::exists(shm);
                writer_committed =
                    create_signal(trigger) &&
                    child->wait_for(done, std::chrono::seconds{10});
                before_inspection =
                    capture_directory_snapshot(fixture.profile_dir());
                app_data_before = capture_directory_snapshot(
                    fixture.environment.app_data_dir);
            });
        state = fixture.local_state();
    }
    const auto profile_after =
        capture_directory_snapshot(fixture.profile_dir());
    const auto app_data_after =
        capture_directory_snapshot(fixture.environment.app_data_dir);
    const bool wal_has_commit =
        std::filesystem::exists(wal) && std::filesystem::file_size(wal) > 0;
    ASSERT_TRUE(create_signal(release));
    EXPECT_EQ(child->wait_for_exit(std::chrono::seconds{10}), 0);

    EXPECT_TRUE(preflight_saw_no_sidecars);
    EXPECT_TRUE(writer_committed);
    EXPECT_TRUE(wal_has_commit);
    EXPECT_EQ(state, ProfileLocalState::Ready);
    EXPECT_EQ(before_inspection, profile_after);
    EXPECT_EQ(app_data_before, app_data_after);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectKeepsEarlierReadySnapshotWhenPendingWalAppearsAtBarrier) {
    ProfileFixture fixture{"app-profile-wal-created-at-snapshot-barrier"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto wal = fixture.profile_dir() / "db.sqlite-wal";
    const auto shm = fixture.profile_dir() / "db.sqlite-shm";
    auto initial = kasumi::state_storage::load_state(fixture.database_path());
    ASSERT_TRUE(initial.has_value());
    ASSERT_TRUE(initial->has_value());
    ASSERT_EQ(initial->value().height, 1U);
    ASSERT_TRUE(initial->value().pending_materializations.empty());
    ASSERT_TRUE(remove_sidecars_after_checkpoint(fixture.database_path()));
    ASSERT_FALSE(std::filesystem::exists(wal));
    ASSERT_FALSE(std::filesystem::exists(shm));
    const auto database_before = capture_path(fixture.database_path());

    const auto ready =
        kasumi::test::workspace_path(fixture.workspace, "writer-ready");
    const auto trigger =
        kasumi::test::workspace_path(fixture.workspace, "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(fixture.workspace, "writer-done");
    const auto release =
        kasumi::test::workspace_path(fixture.workspace, "writer-release");
    auto child = launch_inspection_writer(
        "late-pending", fixture.database_path(), ready, trigger, done, release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));

    bool barrier_saw_no_wal = false;
    bool writer_committed = false;
    bool wal_was_readable = false;
    bool main_database_unchanged_after_writer = false;
    bool copy_kept_initial_state = false;
    ScopedTempRoot temp(fixture.workspace);
    auto state = ProfileLocalState::Problem;
    {
        app_fault::ScopedInspectFaultInjection fault(
            app_fault::InspectFaultStage::ConcurrentSnapshotBarrier,
            [&](app_fault::InspectFaultStage stage) {
                if (stage ==
                    app_fault::InspectFaultStage::ConcurrentSnapshotBarrier) {
                    barrier_saw_no_wal = !std::filesystem::exists(wal) &&
                                         !std::filesystem::exists(shm);
                    writer_committed =
                        create_signal(trigger) &&
                        child->wait_for(done, std::chrono::seconds{10});
                    std::error_code wal_error;
                    const auto wal_size =
                        std::filesystem::file_size(wal, wal_error);
                    auto confirmed = kasumi::state_storage::load_state(
                        fixture.database_path());
                    wal_was_readable =
                        !wal_error && wal_size > 32 && confirmed &&
                        confirmed->has_value() &&
                        confirmed->value().height == 3U &&
                        !confirmed->value().pending_materializations.empty();
                    main_database_unchanged_after_writer =
                        capture_path(fixture.database_path()).sha256 ==
                        database_before.sha256;
                } else if (stage == app_fault::InspectFaultStage::
                                        SnapshotDatabaseCopied) {
                    const auto directories = temp.inspection_directories();
                    if (directories.size() == 1) {
                        auto copied = kasumi::state_storage::load_state(
                            *directories.begin() / "db.sqlite");
                        copy_kept_initial_state =
                            copied && copied->has_value() &&
                            copied->value().height == 1U &&
                            copied->value().pending_materializations.empty();
                    }
                }
            });
        state = fixture.local_state();
    }
    ASSERT_TRUE(create_signal(release));
    EXPECT_EQ(child->wait_for_exit(std::chrono::seconds{10}), 0);

    EXPECT_EQ(state, ProfileLocalState::Ready);
    EXPECT_TRUE(barrier_saw_no_wal);
    EXPECT_TRUE(writer_committed);
    EXPECT_TRUE(wal_was_readable);
    EXPECT_TRUE(main_database_unchanged_after_writer);
    EXPECT_TRUE(copy_kept_initial_state);
    EXPECT_EQ(database_before.sha256,
              capture_path(fixture.database_path()).sha256);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectRejectsRollbackPagesCopiedAcrossAnUncommittedRollback) {
    ProfileFixture fixture{"app-profile-rollback-spill-copy"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    {
        auto database = kasumi::sqlite::open(fixture.database_path(),
                                             SQLITE_OPEN_READWRITE);
        ASSERT_TRUE(database.has_value());
        ASSERT_TRUE(kasumi::sqlite::execute(database->get(),
                                            "PRAGMA journal_mode=DELETE"));
    }
    const auto wal = fixture.profile_dir() / "db.sqlite-wal";
    const auto shm = fixture.profile_dir() / "db.sqlite-shm";
    const auto rollback = fixture.profile_dir() / "db.sqlite-journal";
    ASSERT_FALSE(std::filesystem::exists(wal));
    ASSERT_FALSE(std::filesystem::exists(shm));
    ASSERT_FALSE(std::filesystem::exists(rollback));
    const auto database_before = capture_path(fixture.database_path());

    const auto ready =
        kasumi::test::workspace_path(fixture.workspace, "writer-ready");
    const auto trigger =
        kasumi::test::workspace_path(fixture.workspace, "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(fixture.workspace, "writer-done");
    const auto release =
        kasumi::test::workspace_path(fixture.workspace, "writer-release");
    auto child = launch_inspection_writer("rollback-spill",
                                          fixture.database_path(),
                                          ready,
                                          trigger,
                                          done,
                                          release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));

    bool transaction_spilled = false;
    bool writer_blocked = false;
    bool writer_attempt_finished = false;
    bool rollback_was_present = false;
    bool copied_while_uncommitted = false;
    bool source_was_restored = false;
    bool source_mtime_changed_after_rollback = false;
    bool source_metadata_changed_after_rollback = false;
    bool database_copy_completed = false;
    std::uint64_t copied_height = 0;
    std::size_t copied_nodes = 0;
    bool copied_state_valid = false;
    ScopedTempRoot temp(fixture.workspace);
    auto state = ProfileLocalState::Problem;
    {
        app_fault::ScopedInspectFaultInjection fault(
            app_fault::InspectFaultStage::ConcurrentSnapshotBarrier,
            [&](app_fault::InspectFaultStage stage) {
                if (stage ==
                    app_fault::InspectFaultStage::ConcurrentSnapshotBarrier) {
                    if (create_signal(trigger) &&
                        child->wait_for(done, std::chrono::seconds{10})) {
                        writer_attempt_finished = true;
                        std::ifstream status_file(done, std::ios::binary);
                        std::string status;
                        std::getline(status_file, status);
                        transaction_spilled = status == "spilled";
                        writer_blocked = status == "blocked";
                    }
                    rollback_was_present =
                        std::filesystem::exists(rollback) &&
                        std::filesystem::file_size(rollback) > 0;
                    if (transaction_spilled) {
                        const auto changed =
                            capture_path(fixture.database_path());
                        copied_while_uncommitted =
                            changed.type ==
                                std::filesystem::file_type::regular &&
                            changed.size == database_before.size &&
                            changed.sha256 != database_before.sha256;
                    }
                } else if (stage == app_fault::InspectFaultStage::
                                        SnapshotDatabaseCopied) {
                    database_copy_completed = true;
                    if (transaction_spilled) {
                        const bool released = create_signal(release);
                        const auto exit_code =
                            child->wait_for_exit(std::chrono::seconds{10});
                        const auto restored =
                            capture_path(fixture.database_path());
                        source_was_restored =
                            released && exit_code == 0 &&
                            restored.sha256 == database_before.sha256;
                        source_metadata_changed_after_rollback =
                            restored.mtime != database_before.mtime ||
                            restored.change_time != database_before.change_time;
                        source_mtime_changed_after_rollback =
                            restored.mtime != database_before.mtime;
                    } else {
                        create_signal(release);
                        child->wait_for_exit(std::chrono::seconds{10});
                    }
                } else if (stage ==
                           app_fault::InspectFaultStage::SnapshotReady) {
                    auto copied = kasumi::state_storage::load_state(
                        app_fault::g_inspect_fault_path);
                    if (copied && copied->has_value()) {
                        copied_state_valid = true;
                        copied_height = copied->value().height;
                        copied_nodes = copied->value().tree.rows.size();
                    }
                }
            });
        state = fixture.local_state();
    }
    if (!std::filesystem::exists(release)) {
        create_signal(release);
        child->wait_for_exit(std::chrono::seconds{10});
    }
    auto original_after =
        kasumi::state_storage::load_state(fixture.database_path());

    EXPECT_TRUE(writer_attempt_finished);
    EXPECT_TRUE(database_copy_completed);
    RecordProperty("writer_outcome",
                   transaction_spilled ? "spilled" : "blocked");
    RecordProperty("writer_attempt_finished",
                   writer_attempt_finished ? "true" : "false");
    RecordProperty("writer_blocked", writer_blocked ? "true" : "false");
    RecordProperty("rollback_file_present",
                   rollback_was_present ? "true" : "false");
    RecordProperty("copied_while_uncommitted",
                   copied_while_uncommitted ? "true" : "false");
    RecordProperty("source_restored_after_rollback",
                   source_was_restored ? "true" : "false");
    RecordProperty("native_metadata_changed_after_rollback",
                   source_metadata_changed_after_rollback ? "true" : "false");
    RecordProperty("mtime_changed_after_rollback",
                   source_mtime_changed_after_rollback ? "true" : "false");
    RecordProperty("inspection_result",
                   state == ProfileLocalState::Problem ? "Problem" : "Ready");
    if (transaction_spilled) {
        EXPECT_EQ(state, ProfileLocalState::Problem);
        EXPECT_TRUE(rollback_was_present);
        EXPECT_TRUE(copied_while_uncommitted);
        EXPECT_TRUE(source_was_restored);
        EXPECT_TRUE(source_mtime_changed_after_rollback);
        EXPECT_TRUE(source_metadata_changed_after_rollback);
        EXPECT_FALSE(copied_state_valid);
    } else {
        EXPECT_TRUE(writer_blocked);
        EXPECT_EQ(state, ProfileLocalState::Ready);
        EXPECT_TRUE(copied_state_valid);
        EXPECT_EQ(copied_height, 1U);
        EXPECT_EQ(copied_nodes, 2U);
    }
    ASSERT_TRUE(original_after.has_value());
    ASSERT_TRUE(original_after->has_value());
    EXPECT_EQ(original_after->value().height, 1U);
    EXPECT_TRUE(original_after->value().pending_materializations.empty());
    EXPECT_FALSE(std::filesystem::exists(rollback));
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest, InspectTempDirFailsExplicitlyOnRandomIdFailure) {
    ProfileFixture fixture{"app-profile-rand-fail"};
    ScopedTempRoot temp(fixture.workspace);
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailRandomId);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest, InspectTempDirCollisionPreservesImportantFiles) {
    ProfileFixture fixture{"app-profile-coll-files"};
    const auto colliding_path =
        kasumi::test::workspace_path(fixture.workspace, "collision");
    ASSERT_TRUE(std::filesystem::create_directory(colliding_path));
    const auto important_file = colliding_path / "important.txt";
    const std::string important_content = "CRITICAL USER DATA DO NOT DELETE";
    {
        std::ofstream stream(important_file, std::ios::binary);
        stream << important_content;
    }
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::SimulateTempDirCollision,
        nullptr,
        colliding_path);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(std::filesystem::exists(important_file));
    std::string read_content;
    {
        std::ifstream stream(important_file, std::ios::binary);
        read_content.assign(std::istreambuf_iterator<char>(stream),
                            std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(read_content, important_content);
}

TEST(ApplicationProfileTest,
     InspectSnapshotFailureLeavesNoTemporarySqliteCopies) {
    ProfileFixture fixture{"app-profile-snapshot-fail"};
    ScopedTempRoot temp(fixture.workspace);
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailSnapshot);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectCleanupFailureReportsProblemAndRetainsOwnership) {
    ProfileFixture fixture{"app-profile-clean-fail"};
    ScopedTempRoot temp(fixture.workspace);
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailCleanup);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(app_fault::g_inspect_cleanup_failure_consumed);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest, InspectCleanupRetriesAfterFileRemovalFailure) {
    ProfileFixture fixture{"app-profile-clean-file-retry"};
    ScopedTempRoot temp(fixture.workspace);
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailCleanupFileRemove);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(app_fault::g_inspect_cleanup_failure_consumed);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectCleanupRetriesAfterDirectoryRemovalFailure) {
    ProfileFixture fixture{"app-profile-clean-directory-retry"};
    ScopedTempRoot temp(fixture.workspace);
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailCleanupDirectoryRemove);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(app_fault::g_inspect_cleanup_failure_consumed);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectSuccessfulOperationCleansUpTemporaryResources) {
    ProfileFixture fixture{"app-profile-succ-clean"};
    ScopedTempRoot temp(fixture.workspace);
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Initialized);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectDirectoryIdentityFailureLeavesNoUnownedCleanup) {
    ProfileFixture fixture{"app-profile-inspect-identity-failure"};
    ScopedTempRoot temp(fixture.workspace);
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::FailDirectoryIdentity);

    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(app_fault::g_inspect_identity_failure_consumed);
    EXPECT_GT(app_fault::g_inspect_cleanup_attempts, 0U);

    const auto directories = temp.inspection_directories();
    ASSERT_EQ(directories.size(), 1U);
    const auto candidate = *directories.begin();
    ASSERT_TRUE(std::filesystem::is_empty(candidate));
    std::error_code error;
    EXPECT_TRUE(std::filesystem::remove(candidate, error));
    EXPECT_FALSE(error);
    EXPECT_TRUE(temp.inspection_directories().empty());
}

TEST(ApplicationProfileTest,
     InspectCleanupRefusesUnknownEntriesAndPreservesThem) {
    ProfileFixture fixture{"app-profile-clean-unknown"};
    ScopedTempRoot temp(fixture.workspace);
    std::filesystem::path important_file;
    const std::string content = "external data must survive inspection cleanup";
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::AfterTempDirCreated,
        [&](app_fault::InspectFaultStage) {
            const auto directories = temp.inspection_directories();
            if (directories.empty()) {
                return;
            }
            important_file = *directories.begin() / "important.txt";
            std::ofstream stream(important_file, std::ios::binary);
            stream << content;
        });
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    ASSERT_FALSE(important_file.empty());
    ASSERT_TRUE(std::filesystem::exists(important_file));
    std::ifstream stream(important_file, std::ios::binary);
    std::string read_content{std::istreambuf_iterator<char>(stream),
                             std::istreambuf_iterator<char>()};
    EXPECT_EQ(read_content, content);
}

TEST(ApplicationProfileTest,
     InspectCleanupRefusesSubstitutedTemporaryDirectory) {
    ProfileFixture fixture{"app-profile-clean-substitute"};
    ScopedTempRoot temp(fixture.workspace);
    std::filesystem::path replacement;
    const std::string content = "replacement data must survive";
    app_fault::ScopedInspectFaultInjection fault(
        app_fault::InspectFaultStage::AfterTempDirCreated,
        [&](app_fault::InspectFaultStage) {
            const auto directories = temp.inspection_directories();
            if (directories.empty()) {
                return;
            }
            const auto original = *directories.begin();
            std::filesystem::rename(original, temp.root() / "moved-original");
            replacement = original;
            std::filesystem::create_directory(replacement);
            std::ofstream stream(replacement / "important.txt",
                                 std::ios::binary);
            stream << content;
        });
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    ASSERT_FALSE(replacement.empty());
    EXPECT_TRUE(std::filesystem::exists(replacement / "important.txt"));
    EXPECT_FALSE(std::filesystem::exists(replacement / "db.sqlite"));
    std::ifstream stream(replacement / "important.txt", std::ios::binary);
    std::string read_content{std::istreambuf_iterator<char>(stream),
                             std::istreambuf_iterator<char>()};
    EXPECT_EQ(read_content, content);
}

TEST(ApplicationProfileTest, InspectDoesNotTreatUnreadableWalAsAbsent) {
    ProfileFixture fixture{"app-profile-state-wal-denied"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    auto reader = WalReaderGuard::open_and_hold_reader(fixture.database_path());
    ASSERT_TRUE(reader.has_value());
    ASSERT_TRUE(save_height(fixture.database_path(), 2));
    const auto wal_path = fixture.profile_dir() / "db.sqlite-wal";
    ASSERT_TRUE(std::filesystem::exists(wal_path));
    ScopedDeniedDataRead denied(wal_path);
    if (!denied.active()) {
        GTEST_SKIP() << "access denial is unavailable";
    }
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(denied.restore());
}

TEST(ApplicationProfileTest, InspectDoesNotNeedReadableShm) {
    ProfileFixture fixture{"app-profile-state-shm-denied"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    auto reader = WalReaderGuard::open_and_hold_reader(fixture.database_path());
    ASSERT_TRUE(reader.has_value());
    ASSERT_TRUE(save_height(fixture.database_path(), 2));
    const auto shm_path = fixture.profile_dir() / "db.sqlite-shm";
    ASSERT_TRUE(std::filesystem::exists(shm_path));
    ScopedDeniedDataRead denied(shm_path);
    if (!denied.active()) {
        GTEST_SKIP() << "access denial is unavailable";
    }
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Ready);
    EXPECT_TRUE(denied.restore());
}

TEST(ApplicationProfileTest,
     InspectDoesNotTreatUnreadableRollbackJournalAsAbsent) {
    ProfileFixture fixture{"app-profile-state-journal-denied"};
    const auto journal_path = fixture.profile_dir() / "db.sqlite-journal";
    {
        std::ofstream stream(journal_path, std::ios::binary);
        stream << "rollback journal";
    }
    ScopedDeniedDataRead denied(journal_path);
    if (!denied.active()) {
        GTEST_SKIP() << "access denial is unavailable";
    }
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(denied.restore());
}

TEST(ApplicationProfileTest,
     InspectDoesNotHideCorruptedDatabaseBehindRollbackJournal) {
    ProfileFixture fixture{"app-profile-state-corrupt-db-rollback-journal"};
    const auto journal_path = fixture.profile_dir() / "db.sqlite-journal";
    {
        std::ofstream stream(journal_path, std::ios::binary);
        stream << "rollback journal evidence";
    }
    kasumi::test::write_text(fixture.database_path(), "not a SQLite database");
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
}

TEST(ApplicationProfileTest, InspectDoesNotTreatUnreadableDatabaseAsAbsent) {
    ProfileFixture fixture{"app-profile-state-db-denied"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    ScopedDeniedDataRead denied(fixture.database_path());
    if (!denied.active()) {
        GTEST_SKIP() << "access denial is unavailable";
    }
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Problem);
    EXPECT_TRUE(denied.restore());
}

TEST(ApplicationProfileTest, InspectJournalInspectionDoesNotModifyArtifacts) {
    ProfileFixture fixture{"app-profile-journal-passive"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto key_bytes =
        kasumi::runtime::vault::read_only(fixture.key_path());
    ASSERT_TRUE(key_bytes.has_value());
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    auto journal_paths =
        kasumi::application::sync::journal::make_paths(fixture.profile_dir());
    ASSERT_TRUE(journal_paths.has_value());
    ASSERT_TRUE(kasumi::application::sync::journal::save(
        *journal_paths, *record, *key_bytes));

    const auto journal_dir = journal_paths->final_path.parent_path();
    for (const auto& entry : std::filesystem::directory_iterator(journal_dir)) {
        if (entry.is_regular_file()) {
            ASSERT_TRUE(grant_everyone_read(entry.path()));
        }
    }

    const auto before = capture_directory_snapshot(fixture.profile_dir());
    for (int i = 0; i < 3; ++i) {
        EXPECT_EQ(kasumi::application::sync::journal::inspect(*journal_paths,
                                                              *key_bytes),
                  kasumi::application::sync::journal::InspectionResult::Active);
    }
    EXPECT_EQ(before, capture_directory_snapshot(fixture.profile_dir()));

    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Pending);
    EXPECT_EQ(before, capture_directory_snapshot(fixture.profile_dir()));
}

TEST(ApplicationProfileTest, InspectSnapshotIsConsistentUnderConcurrentWriter) {
    ProfileFixture fixture{"app-profile-concurrent-snapshot"};
    ASSERT_TRUE(save_height(fixture.database_path(), 1));
    const auto ready =
        kasumi::test::workspace_path(fixture.workspace, "writer-ready");
    const auto trigger =
        kasumi::test::workspace_path(fixture.workspace, "writer-trigger");
    const auto done =
        kasumi::test::workspace_path(fixture.workspace, "writer-done");
    const auto release =
        kasumi::test::workspace_path(fixture.workspace, "writer-release");
    auto child = launch_inspection_writer(
        "write", fixture.database_path(), ready, trigger, done, release);
    ASSERT_TRUE(child.has_value());
    ASSERT_TRUE(child->wait_for(ready, std::chrono::seconds{10}));
    ASSERT_TRUE(
        std::filesystem::exists(fixture.profile_dir() / "db.sqlite-wal"));
    ASSERT_TRUE(
        std::filesystem::exists(fixture.profile_dir() / "db.sqlite-shm"));

    bool writer_committed_during_snapshot = false;
    bool snapshot_was_consistent = false;
    ScopedTempRoot temp(fixture.workspace);
    kasumi::application::ProfileLocalState state = ProfileLocalState::Problem;
    {
        app_fault::ScopedInspectFaultInjection fault(
            app_fault::InspectFaultStage::ConcurrentSnapshotBarrier,
            [&](app_fault::InspectFaultStage stage) {
                if (stage ==
                    app_fault::InspectFaultStage::ConcurrentSnapshotBarrier) {
                    writer_committed_during_snapshot =
                        create_signal(trigger) &&
                        child->wait_for(done, std::chrono::seconds{10});
                } else if (stage ==
                           app_fault::InspectFaultStage::SnapshotReady) {
                    const auto snapshot = kasumi::state_storage::load_state(
                        app_fault::g_inspect_fault_path);
                    snapshot_was_consistent = snapshot &&
                                              snapshot->has_value() &&
                                              (snapshot->value().height == 2 ||
                                               snapshot->value().height == 3);
                }
            });
        state = fixture.local_state();
    }

    EXPECT_EQ(state, ProfileLocalState::Problem);
    EXPECT_TRUE(writer_committed_during_snapshot);
    EXPECT_FALSE(snapshot_was_consistent);
    EXPECT_TRUE(temp.inspection_directories().empty());
    ASSERT_TRUE(create_signal(release));
    EXPECT_EQ(child->wait_for_exit(std::chrono::seconds{10}), 0);
}

TEST(ApplicationProfileTest,
     InspectLocalStateDoesNotCreateLockFilesOrModifyAppData) {
    ProfileFixture fixture{"app-profile-state-no-lock"};
    const auto before =
        capture_directory_snapshot(fixture.environment.app_data_dir);
    EXPECT_FALSE(std::filesystem::exists(fixture.environment.app_data_dir /
                                         "locks" / "profile-main.lock"));
    EXPECT_EQ(fixture.local_state(), ProfileLocalState::Initialized);
    EXPECT_EQ(before,
              capture_directory_snapshot(fixture.environment.app_data_dir));
    EXPECT_FALSE(std::filesystem::exists(fixture.environment.app_data_dir /
                                         "locks" / "profile-main.lock"));
}

#if defined(_WIN32) || defined(__linux__)
TEST(ApplicationProfileTest, DefaultVaultStorageLifecycleDoesNotWriteKeyFile) {
    auto workspace = kasumi::test::make_temp_workspace("app-profile-vault-os");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile profile{
        .name = "main",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string()};
    EXPECT_EQ(profile.key_storage, KeyStorage::Vault);
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto paths = kasumi::runtime::resolve_profile_paths(
        environment.app_data_dir, "main");
    ASSERT_TRUE(paths.has_value());
    EXPECT_FALSE(std::filesystem::exists(paths->key_path));
    auto problem = kasumi::application::ProfileLocalProblem::None;
    EXPECT_EQ(inspect_profile_local_state(environment, "main", &problem),
              ProfileLocalState::Initialized);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::None);

    const auto listed = kasumi::application::list_profiles(environment);
    ASSERT_TRUE(listed.has_value());
    ASSERT_EQ(listed->size(), 1U);
    EXPECT_EQ(listed->front().key_storage, KeyStorage::Vault);

    ASSERT_TRUE(clone_profile(environment, "main", "copy"));
    const auto copy_paths = kasumi::runtime::resolve_profile_paths(
        environment.app_data_dir, "copy");
    ASSERT_TRUE(copy_paths.has_value());
    EXPECT_FALSE(std::filesystem::exists(copy_paths->key_path));
    EXPECT_EQ(inspect_profile_local_state(environment, "copy"),
              ProfileLocalState::Initialized);

    ASSERT_TRUE(rename_profile(environment, "copy", "renamed"));
    const auto renamed_paths = kasumi::runtime::resolve_profile_paths(
        environment.app_data_dir, "renamed");
    ASSERT_TRUE(renamed_paths.has_value());
    EXPECT_FALSE(kasumi::runtime::vault::read_vault(copy_paths->key_path));
    EXPECT_EQ(inspect_profile_local_state(environment, "renamed"),
              ProfileLocalState::Initialized);

    ASSERT_TRUE(delete_profile(environment, "renamed"));
    EXPECT_FALSE(kasumi::runtime::vault::read_vault(renamed_paths->key_path));
    ASSERT_TRUE(delete_profile(environment, "main"));
    EXPECT_FALSE(kasumi::runtime::vault::read_vault(paths->key_path));
}
#endif

TEST(ApplicationProfileTest,
     MemoryStorageAndSwitchToFileDetectsMissingKeyUntilSetProfileKey) {
    auto workspace =
        kasumi::test::make_temp_workspace("app-profile-memory-switch");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile profile{
        .name = "mem",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string(),
        .key_storage = KeyStorage::Memory};
    ProfileCredentials creds = kasumi::application::PasswordPair{
        "memory-password-long", "memory-salt-secret-16"};
    ASSERT_TRUE(kasumi::application::create_profile(
        environment, profile, std::move(creds)));

    const auto paths =
        kasumi::runtime::resolve_profile_paths(environment.app_data_dir, "mem");
    ASSERT_TRUE(paths.has_value());
    EXPECT_FALSE(std::filesystem::exists(paths->key_path));
    EXPECT_EQ(inspect_profile_local_state(environment, "mem"),
              ProfileLocalState::Initialized);

    const auto set_mem = kasumi::application::set_profile_key(
        environment, "mem", MasterKeyHex{std::string(64, '4')});
    EXPECT_FALSE(set_mem.has_value());

    const auto config_path = environment.app_data_dir / "config.toml";
    auto config_text = kasumi::test::read_text(config_path);
    const auto pos = config_text.find("key_storage = 'memory'");
    const auto pos_dq = config_text.find("key_storage = \"memory\"");
    if (pos != std::string::npos) {
        config_text.replace(pos,
                            std::string("key_storage = 'memory'").size(),
                            "key_storage = 'file'");
    } else {
        ASSERT_NE(pos_dq, std::string::npos) << config_text;
        config_text.replace(pos_dq,
                            std::string("key_storage = \"memory\"").size(),
                            "key_storage = \"file\"");
    }
    kasumi::test::write_text(config_path, config_text);

    auto problem = kasumi::application::ProfileLocalProblem::None;
    EXPECT_EQ(inspect_profile_local_state(environment, "mem", &problem),
              ProfileLocalState::Problem);
    EXPECT_EQ(problem, kasumi::application::ProfileLocalProblem::Key);

    ASSERT_TRUE(kasumi::application::set_profile_key(
        environment,
        "mem",
        kasumi::application::PasswordPair{"memory-password-long",
                                          "memory-salt-secret-16"}));
    EXPECT_TRUE(std::filesystem::exists(paths->key_path));
    EXPECT_EQ(inspect_profile_local_state(environment, "mem"),
              ProfileLocalState::Initialized);
}

TEST(ApplicationProfileTest, SetProfileKeyGuardsAgainstSilentOverwrite) {
    auto workspace = kasumi::test::make_temp_workspace("app-profile-key-guard");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const std::string key_a_hex(64, 'a');
    const std::string key_b_hex(64, 'b');
    const std::string key_c_hex(64, 'c');
    const Profile profile{
        .name = "guard",
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .remote_dir =
            kasumi::test::workspace_path(workspace, "remote").string(),
        .key_storage = KeyStorage::File};
    ASSERT_TRUE(kasumi::application::create_profile(
        environment, profile, MasterKeyHex{key_a_hex}));

    const auto paths = kasumi::runtime::resolve_profile_paths(
        environment.app_data_dir, "guard");
    ASSERT_TRUE(paths.has_value());
    const auto expected_a = kasumi::runtime::vault::decode_hex(key_a_hex);
    const auto expected_b = kasumi::runtime::vault::decode_hex(key_b_hex);
    const auto expected_c = kasumi::runtime::vault::decode_hex(key_c_hex);
    ASSERT_TRUE(expected_a.has_value());
    ASSERT_TRUE(expected_b.has_value());
    ASSERT_TRUE(expected_c.has_value());

    // Idempotent re-entry with the identical key succeeds without
    // allow_replace.
    EXPECT_TRUE(kasumi::application::set_profile_key(
        environment, "guard", MasterKeyHex{key_a_hex}));

    // Different key without allow_replace fails with AlreadyExists and
    // preserves key A.
    const auto blocked = kasumi::application::set_profile_key(
        environment, "guard", MasterKeyHex{key_b_hex});
    ASSERT_FALSE(blocked.has_value());
    EXPECT_EQ(blocked.error().code, ProfileErrorCode::AlreadyExists);
    const auto still_a = kasumi::runtime::vault::read_only(paths->key_path);
    ASSERT_TRUE(still_a.has_value());
    EXPECT_EQ(*still_a, *expected_a);

    // Explicit allow_replace=true replaces key A with key B.
    ASSERT_TRUE(kasumi::application::set_profile_key(
        environment, "guard", MasterKeyHex{key_b_hex}, true));
    const auto now_b = kasumi::runtime::vault::read_only(paths->key_path);
    ASSERT_TRUE(now_b.has_value());
    EXPECT_EQ(*now_b, *expected_b);

    // Corrupt key.bin (invalid size) can still be recovered without
    // allow_replace.
    kasumi::test::write_text(paths->key_path,
                             "this-corrupt-key-file-exceeds-32-bytes");
    ASSERT_TRUE(kasumi::application::set_profile_key(
        environment, "guard", MasterKeyHex{key_c_hex}));
    const auto now_c = kasumi::runtime::vault::read_only(paths->key_path);
    ASSERT_TRUE(now_c.has_value());
    EXPECT_EQ(*now_c, *expected_c);
}

TEST(ApplicationProfileTest,
     InspectProfileActivityReportsOfflineExecutionInterruptedAndLifecycle) {
    ProfileFixture fixture{"app-profile-activity"};
    const auto lock_path =
        fixture.environment.app_data_dir / "locks" / "profile-main.lock";

    // Absent lock + InProgress row maps to Interrupted without creating lock.
    ASSERT_TRUE(kasumi::state_storage::record_execution_start(
        fixture.database_path(),
        kasumi::state_storage::LocalExecutionRecord{
            .execution_id = "exec-interrupted",
            .operation = kasumi::state_storage::LocalOperationKind::Sync,
            .machine_id_hex = std::string(32, 'a'),
            .machine_name = "BoxA",
            .started_at = 1700000100,
        }));
    const auto interrupted_report =
        kasumi::application::inspect_profile_activity(fixture.environment,
                                                      "main");
    EXPECT_TRUE(interrupted_report.database_present);
    EXPECT_FALSE(std::filesystem::exists(lock_path));
    ASSERT_TRUE(interrupted_report.last_attempt.has_value());
    EXPECT_EQ(interrupted_report.last_attempt->status,
              kasumi::application::ProfileExecutionStatus::Interrupted);
    EXPECT_FALSE(interrupted_report.last_complete_sync.has_value());

    // Held lock reports live InProgress.
    auto held = kasumi::platform::acquire_profile_lock(lock_path);
    ASSERT_TRUE(held.has_value()) << held.error();
    const auto running_report = kasumi::application::inspect_profile_activity(
        fixture.environment, "main");
    ASSERT_TRUE(running_report.last_attempt.has_value());
    EXPECT_EQ(running_report.last_attempt->status,
              kasumi::application::ProfileExecutionStatus::InProgress);
    kasumi::platform::release_profile_lock(*held);

    // Clone starts with empty activity/authorship; rename preserves it.
    ASSERT_TRUE(kasumi::application::clone_profile(
        fixture.environment, "main", "cloned"));
    const auto cloned_report = kasumi::application::inspect_profile_activity(
        fixture.environment, "cloned");
    EXPECT_TRUE(cloned_report.database_present);
    EXPECT_FALSE(cloned_report.last_attempt.has_value());
    EXPECT_TRUE(cloned_report.recent_executions.empty());

    ASSERT_TRUE(kasumi::application::rename_profile(
        fixture.environment, "main", "moved"));
    const auto moved_report = kasumi::application::inspect_profile_activity(
        fixture.environment, "moved");
    ASSERT_TRUE(moved_report.last_attempt.has_value());
    EXPECT_EQ(moved_report.last_attempt->execution_id, "exec-interrupted");

    ASSERT_TRUE(delete_profile(fixture.environment, "cloned"));
    ASSERT_TRUE(delete_profile(fixture.environment, "moved"));
}

TEST(ApplicationProfileTest,
     CollectDiagnosticsInspectsEnvironmentAndProfilesReadOnly) {
    const auto empty_ws = kasumi::test::make_temp_workspace("app-diag-empty");
    const ExecutionEnvironment empty_env{
        kasumi::test::workspace_path(empty_ws, "app")};
    const auto empty_diag = kasumi::application::collect_diagnostics(empty_env);
    ASSERT_TRUE(empty_diag.has_value()) << empty_diag.error().detail;
    EXPECT_FALSE(empty_diag->config_exists);
    EXPECT_TRUE(empty_diag->profiles.empty());
    EXPECT_TRUE(empty_diag->overall_ok);
    EXPECT_FALSE(empty_diag->os_name.empty());

    const auto ws = kasumi::test::make_temp_workspace("app-diag-profile");
    const ExecutionEnvironment env{kasumi::test::workspace_path(ws, "app")};
    const auto local_dir = kasumi::test::workspace_path(ws, "local");
    const auto remote_dir = kasumi::test::workspace_path(ws, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    const Profile profile{
        .name = "main",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = KeyStorage::File,
    };
    ASSERT_TRUE(kasumi::application::create_profile(env, profile, key()));

    const auto all = kasumi::application::collect_diagnostics(env);
    ASSERT_TRUE(all.has_value()) << all.error().detail;
    EXPECT_TRUE(all->config_exists);
    ASSERT_EQ(all->profiles.size(), 1U);
    EXPECT_TRUE(all->profiles.front().healthy) << all->profiles.front().detail;
    EXPECT_TRUE(all->profiles.front().local_dir_exists);
    EXPECT_TRUE(all->profiles.front().local_dir_writable);
    EXPECT_TRUE(all->profiles.front().local_free_bytes.has_value());
    EXPECT_FALSE(all->profiles.front().uses_rclone);
    EXPECT_FALSE(all->profiles.front().lock_active);
    EXPECT_FALSE(all->profiles.front().journal_present);
    EXPECT_TRUE(all->profiles.front().key_accessible);
    EXPECT_TRUE(all->overall_ok);

    // An actively held execution lock marks profile Running and healthy, not
    // Problem.
    auto held = kasumi::platform::acquire_profile_lock(
        env.app_data_dir / "locks" / "profile-main.lock");
    ASSERT_TRUE(held.has_value()) << held.error();
    const auto running = kasumi::application::collect_diagnostics(env, "main");
    kasumi::platform::release_profile_lock(*held);
    ASSERT_TRUE(running.has_value()) << running.error().detail;
    ASSERT_EQ(running->profiles.size(), 1U);
    EXPECT_EQ(running->profiles.front().local_state,
              ProfileLocalState::Running);
    EXPECT_EQ(running->profiles.front().local_problem,
              kasumi::application::ProfileLocalProblem::None);
    EXPECT_TRUE(running->profiles.front().lock_active);
    EXPECT_TRUE(running->profiles.front().healthy);
    EXPECT_EQ(running->profiles.front().detail, "running");
    EXPECT_TRUE(running->overall_ok);

    const auto config_path = env.app_data_dir / "config.toml";
    auto config = kasumi::runtime::load_profiles(config_path);
    ASSERT_TRUE(config && config->size() == 1);
    config->front().remote_dir.clear();
    config->front().min_history_depth = 5000;
    config->front().rclone_config = local_dir;
    ASSERT_TRUE(kasumi::runtime::save_profiles(config_path, *config));
    const auto invalid = kasumi::application::collect_diagnostics(env, "main");
    ASSERT_TRUE(invalid && invalid->profiles.size() == 1);
    EXPECT_FALSE(invalid->overall_ok);
    const auto& detail = invalid->profiles.front().detail;
    EXPECT_NE(detail.find("storage location is empty"), std::string::npos);
    EXPECT_NE(detail.find("invalid retention policy"), std::string::npos);
    EXPECT_NE(
        detail.find("rclone_config must point to an existing regular file"),
        std::string::npos);

    // Missing local directory marks profile unhealthy without mutating disk.
    std::filesystem::remove_all(local_dir);
    const auto broken = kasumi::application::collect_diagnostics(env, "main");
    ASSERT_TRUE(broken.has_value()) << broken.error().detail;
    ASSERT_EQ(broken->profiles.size(), 1U);
    EXPECT_FALSE(broken->profiles.front().local_dir_exists);
    EXPECT_FALSE(broken->profiles.front().healthy);
    EXPECT_FALSE(broken->overall_ok);

    const auto missing =
        kasumi::application::collect_diagnostics(env, "missing");
    ASSERT_FALSE(missing.has_value());
    EXPECT_EQ(missing.error().code,
              kasumi::application::ProfileErrorCode::NotFound);
}

TEST(ApplicationProfileTest,
     ListLocalConflictsGroupsArtifactsAndRespectsIgnore) {
    const auto workspace =
        kasumi::test::make_temp_workspace("application-local-conflicts");
    const ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);

    const auto created = create_profile(
        env,
        Profile{.name = "demo",
                .local_dir = local_dir,
                .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
                .key_storage = KeyStorage::File},
        ProfileCredentials{MasterKeyHex{std::string(64, 'a')}});
    ASSERT_TRUE(created.has_value()) << created.error().detail;

    kasumi::test::write_text(local_dir / ".kasumiignore", "ignored/\n");
    kasumi::test::write_text(local_dir / "doc.txt", "canonical");
    kasumi::test::write_text(local_dir / "doc.txt.kasumiconflict_local",
                             "local-edit");
    kasumi::test::write_text(local_dir / "doc.txt.kasumiconflict_remote.1",
                             "remote-edit");
    kasumi::test::write_text(local_dir / "sub" /
                                 "note.md.kasumiconflict_0123456789ab",
                             "branch-edit");
    kasumi::test::write_text(local_dir / "ignored" /
                                 "skip.txt.kasumiconflict_local",
                             "ignored-conflict");
    kasumi::test::write_text(local_dir / "bad.txt.kasumiconflict_invalidtag",
                             "not-a-conflict");

    const auto report = kasumi::application::list_local_conflicts(env, "demo");
    ASSERT_TRUE(report.has_value()) << report.error().detail;
    EXPECT_EQ(report->profile_name, "demo");
    EXPECT_EQ(report->total_artifacts, 3U);
    ASSERT_EQ(report->groups.size(), 2U);

    EXPECT_EQ(report->groups[0].canonical_path, "doc.txt");
    EXPECT_TRUE(report->groups[0].canonical_exists);
    EXPECT_EQ(report->groups[0].canonical_size, 9U);
    ASSERT_EQ(report->groups[0].artifacts.size(), 2U);
    EXPECT_EQ(report->groups[0].artifacts[0].origin,
              kasumi::application::ConflictOrigin::Local);
    EXPECT_EQ(report->groups[0].artifacts[0].origin_tag, "local");
    EXPECT_EQ(report->groups[0].artifacts[1].origin,
              kasumi::application::ConflictOrigin::Remote);
    EXPECT_EQ(report->groups[0].artifacts[1].origin_tag, "remote");

    EXPECT_EQ(report->groups[1].canonical_path, "sub/note.md");
    EXPECT_FALSE(report->groups[1].canonical_exists);
    ASSERT_EQ(report->groups[1].artifacts.size(), 1U);
    EXPECT_EQ(report->groups[1].artifacts[0].origin,
              kasumi::application::ConflictOrigin::BranchCommit);
    EXPECT_EQ(report->groups[1].artifacts[0].origin_tag, "0123456789ab");

    const auto not_found =
        kasumi::application::list_local_conflicts(env, "missing");
    ASSERT_FALSE(not_found.has_value());
    EXPECT_EQ(not_found.error().code, ProfileErrorCode::NotFound);
}

TEST(ApplicationProfileTest,
     ResolveLocalConflictPromotesArtifactsAndHonorsDryRunAndLocks) {
    const auto workspace =
        kasumi::test::make_temp_workspace("application-resolve-conflicts");
    const ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);

    const auto created = create_profile(
        env,
        Profile{.name = "demo",
                .local_dir = local_dir,
                .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
                .key_storage = KeyStorage::File},
        ProfileCredentials{MasterKeyHex{std::string(64, 'a')}});
    ASSERT_TRUE(created.has_value()) << created.error().detail;

    kasumi::test::write_text(local_dir / "doc.txt", "canonical-v1");
    kasumi::test::write_text(local_dir / "doc.txt.kasumiconflict_local",
                             "local-v2");
    kasumi::test::write_text(local_dir / "doc.txt.kasumiconflict_remote",
                             "remote-v3");
    kasumi::test::write_text(local_dir / "sub" /
                                 "note.md.kasumiconflict_0123456789ab",
                             "branch-only");

    // Lock contention blocks real mutation with LockFailure.
    {
        auto held = kasumi::platform::acquire_profile_lock(
            env.app_data_dir / "locks" / "profile-demo.lock");
        ASSERT_TRUE(held.has_value());
        const auto locked = kasumi::application::resolve_local_conflict(
            env,
            kasumi::application::ResolveConflictRequest{
                .profile_name = "demo",
                .canonical_path = "doc.txt",
                .choice = kasumi::application::ConflictResolutionChoice::
                    KeepCanonical,
            });
        ASSERT_FALSE(locked.has_value());
        EXPECT_EQ(locked.error().code, ProfileErrorCode::LockFailure);
        kasumi::platform::release_profile_lock(*held);
    }

    // Dry-run reports the plan without modifying files or artifacts.
    const auto dry = kasumi::application::resolve_local_conflict(
        env,
        kasumi::application::ResolveConflictRequest{
            .profile_name = "demo",
            .canonical_path = "doc.txt",
            .choice =
                kasumi::application::ConflictResolutionChoice::KeepArtifact,
            .artifact_selector = "local",
            .dry_run = true,
        });
    ASSERT_TRUE(dry.has_value()) << dry.error().detail;
    EXPECT_TRUE(dry->dry_run);
    EXPECT_EQ(dry->selected_artifact, "doc.txt.kasumiconflict_local");
    EXPECT_EQ(dry->removed_artifacts.size(), 2U);
    EXPECT_EQ(kasumi::test::read_text(local_dir / "doc.txt"), "canonical-v1");
    EXPECT_TRUE(
        std::filesystem::exists(local_dir / "doc.txt.kasumiconflict_local"));

    // KeepCanonical leaves canonical untouched, retires doc.txt artifacts into
    // recovery directory.
    const auto keep_can = kasumi::application::resolve_local_conflict(
        env,
        kasumi::application::ResolveConflictRequest{
            .profile_name = "demo",
            .canonical_path = "doc.txt",
            .choice =
                kasumi::application::ConflictResolutionChoice::KeepCanonical,
        });
    ASSERT_TRUE(keep_can.has_value()) << keep_can.error().detail;
    EXPECT_EQ(keep_can->removed_artifacts.size(), 2U);
    ASSERT_TRUE(keep_can->recovery_directory.has_value());
    EXPECT_EQ(kasumi::test::read_text(local_dir / "doc.txt"), "canonical-v1");
    EXPECT_FALSE(
        std::filesystem::exists(local_dir / "doc.txt.kasumiconflict_local"));
    EXPECT_FALSE(
        std::filesystem::exists(local_dir / "doc.txt.kasumiconflict_remote"));
    EXPECT_EQ(
        kasumi::test::read_text(local_dir / *keep_can->recovery_directory /
                                "doc.txt.kasumiconflict_local"),
        "local-v2");
    EXPECT_EQ(
        kasumi::test::read_text(local_dir / *keep_can->recovery_directory /
                                "doc.txt.kasumiconflict_remote"),
        "remote-v3");
    EXPECT_TRUE(std::filesystem::exists(local_dir / "sub" /
                                        "note.md.kasumiconflict_0123456789ab"));

    // KeepCanonical fails closed when canonical file does not exist.
    const auto missing_can = kasumi::application::resolve_local_conflict(
        env,
        kasumi::application::ResolveConflictRequest{
            .profile_name = "demo",
            .canonical_path = "sub/note.md",
            .choice =
                kasumi::application::ConflictResolutionChoice::KeepCanonical,
        });
    ASSERT_FALSE(missing_can.has_value());
    EXPECT_EQ(missing_can.error().code, ProfileErrorCode::InvalidPath);

    // KeepArtifact promotes orphan branch conflict into absent canonical path.
    const auto keep_art = kasumi::application::resolve_local_conflict(
        env,
        kasumi::application::ResolveConflictRequest{
            .profile_name = "demo",
            .canonical_path = "sub/note.md",
            .choice =
                kasumi::application::ConflictResolutionChoice::KeepArtifact,
            .artifact_selector = "0123456789ab",
        });
    ASSERT_TRUE(keep_art.has_value()) << keep_art.error().detail;
    EXPECT_FALSE(keep_art->recovery_directory.has_value());
    EXPECT_EQ(kasumi::test::read_text(local_dir / "sub" / "note.md"),
              "branch-only");
    EXPECT_FALSE(std::filesystem::exists(
        local_dir / "sub" / "note.md.kasumiconflict_0123456789ab"));
}

TEST(ApplicationProfileTest, ResolutionPreservesRecreatedNamesAndOpenWriters) {
    namespace ps = kasumi::platform::private_storage;
    namespace fault = kasumi::application::sync::mutation_fault_test;
    const auto workspace =
        kasumi::test::make_temp_workspace("conflict-writers");
    const auto root = kasumi::test::workspace_root(workspace);
    const ExecutionEnvironment env{root / "app"};
    const auto local = root / "local";
    std::filesystem::create_directory(local);
    ASSERT_TRUE(create_profile(
        env, Profile{"demo", local, (root / "remote").string()}, key()));

    const auto winner = local / "note.kasumiconflict_local";
    const auto other = local / "note.kasumiconflict_remote";
    auto winner_writer = ps::create_private_file(winner);
    auto other_writer = ps::create_private_file(other);
    ASSERT_TRUE(winner_writer);
    ASSERT_TRUE(other_writer);
    ASSERT_TRUE(ps::write_private_file(*winner_writer, "chosen", 6));
    ASSERT_TRUE(ps::write_private_file(*other_writer, "other", 5));
    kasumi::test::write_text(local / "note", "canonical");

    // Model an editor saving both names between reservation and promotion.
    fault::set_hook([&](std::string_view point, const auto&) {
        if (point == "conflict_artifacts_reserved") {
            kasumi::test::write_text(winner, "new local");
            kasumi::test::write_text(other, "new remote");
        }
    });
    struct ResetHook {
        ~ResetHook() {
            fault::clear_hook();
        }
    } reset;
    const auto result = kasumi::application::resolve_local_conflict(
        env,
        {.profile_name = "demo",
         .canonical_path = "note",
         .choice = kasumi::application::ConflictResolutionChoice::KeepArtifact,
         .artifact_selector = "local"});
    ASSERT_TRUE(result) << result.error().detail;
    ASSERT_TRUE(result->recovery_directory);
    ASSERT_TRUE(ps::write_private_file(*winner_writer, "+edit", 5));
    ASSERT_TRUE(ps::write_private_file(*other_writer, "+edit", 5));
    ps::close_private_file(*winner_writer);
    ps::close_private_file(*other_writer);

    EXPECT_EQ(kasumi::test::read_text(local / "note"), "chosen+edit");
    EXPECT_EQ(kasumi::test::read_text(local / *result->recovery_directory /
                                      other.filename()),
              "other+edit");
    EXPECT_EQ(kasumi::test::read_text(winner), "new local");
    EXPECT_EQ(kasumi::test::read_text(other), "new remote");
    const auto listed = kasumi::application::list_local_conflicts(env, "demo");
    ASSERT_TRUE(listed);
    EXPECT_EQ(listed->total_artifacts, 2U);
}

TEST(ApplicationProfileTest,
     ResolutionHandlesAtomicRenameReplacementKeepCanonicalAndRollback) {
    namespace ps = kasumi::platform::private_storage;
    namespace durability = kasumi::platform::durability;
    namespace fault = kasumi::application::sync::mutation_fault_test;
    const auto workspace =
        kasumi::test::make_temp_workspace("conflict-rename-and-rollback");
    const auto root = kasumi::test::workspace_root(workspace);
    const ExecutionEnvironment env{root / "app"};
    const auto local = root / "local";
    std::filesystem::create_directory(local);
    ASSERT_TRUE(create_profile(
        env, Profile{"demo", local, (root / "remote").string()}, key()));

    struct ResetHook {
        ~ResetHook() {
            fault::clear_hook();
        }
    } reset;

    // 1. KeepCanonical with open writer + atomic rename replacement by an
    // editor.
    const auto art = local / "note.kasumiconflict_local";
    auto art_writer = ps::create_private_file(art);
    ASSERT_TRUE(art_writer);
    ASSERT_TRUE(ps::write_private_file(*art_writer, "open-art", 8));
    kasumi::test::write_text(local / "note", "canonical");

    fault::set_hook([&](std::string_view point, const auto&) {
        if (point == "conflict_artifacts_reserved") {
            const auto staged = local / "editor-temp.txt";
            kasumi::test::write_text(staged, "editor-atomic");
            ASSERT_TRUE(durability::replace_atomically(staged, art));
        }
    });
    const auto keep_can = kasumi::application::resolve_local_conflict(
        env,
        {.profile_name = "demo",
         .canonical_path = "note",
         .choice =
             kasumi::application::ConflictResolutionChoice::KeepCanonical});
    ASSERT_TRUE(keep_can) << keep_can.error().detail;
    ASSERT_TRUE(keep_can->recovery_directory);
    ASSERT_TRUE(ps::write_private_file(*art_writer, "+tail", 5));
    ps::close_private_file(*art_writer);

    EXPECT_EQ(kasumi::test::read_text(local / "note"), "canonical");
    EXPECT_EQ(kasumi::test::read_text(local / *keep_can->recovery_directory /
                                      art.filename()),
              "open-art+tail");
    EXPECT_EQ(kasumi::test::read_text(art), "editor-atomic");

    // 2. Rollback preserves both a newly created canonical and newly saved
    // artifact.
    fault::clear_hook();
    const auto rb_local = root / "rb_local";
    std::filesystem::create_directory(rb_local);
    ASSERT_TRUE(create_profile(
        env, Profile{"rb", rb_local, (root / "rb_remote").string()}, key()));
    const auto canon_rb = rb_local / "report.txt";
    const auto art_rb = rb_local / "report.txt.kasumiconflict_local";
    kasumi::test::write_text(art_rb, "original-artifact");

    std::filesystem::path recovery_path;
    fault::set_hook(
        [&](std::string_view point, const std::filesystem::path& p) {
            if (point == "conflict_artifacts_reserved") {
                recovery_path = p;
                kasumi::test::write_text(canon_rb, "late-canonical");
                kasumi::test::write_text(art_rb, "late-editor");
            }
        });
    const auto failed = kasumi::application::resolve_local_conflict(
        env,
        {.profile_name = "rb",
         .canonical_path = "report.txt",
         .choice = kasumi::application::ConflictResolutionChoice::KeepArtifact,
         .artifact_selector = "local"});
    ASSERT_FALSE(failed.has_value());
    EXPECT_EQ(failed.error().code, ProfileErrorCode::StorageFailure);
    EXPECT_NE(
        failed.error().detail.find(kasumi::ignore::conflict_recovery_prefix),
        std::string::npos);
    EXPECT_EQ(kasumi::test::read_text(canon_rb), "late-canonical");
    EXPECT_EQ(kasumi::test::read_text(art_rb), "late-editor");
    ASSERT_FALSE(recovery_path.empty());
    EXPECT_EQ(kasumi::test::read_text(recovery_path / art_rb.filename()),
              "original-artifact");
}

TEST(ApplicationProfileTest, EmptyLocalGuardsProtectSyncAndProfileRelocation) {
    auto workspace = kasumi::test::make_temp_workspace("app-empty-local-guard");
    const auto root = kasumi::test::workspace_root(workspace);
    const kasumi::application::ExecutionEnvironment env{root / "kasumi"};
    const auto local_dir = root / "local";
    const auto remote_dir = root / "remote";
    std::filesystem::create_directories(local_dir);
    kasumi::test::write_text(local_dir / "file.txt", "payload");

    const kasumi::application::Profile profile{
        .name = "guard",
        .local_dir = local_dir,
        .remote_dir = remote_dir.string(),
        .key_storage = kasumi::application::KeyStorage::File,
    };
    const auto key = kasumi::application::MasterKeyHex{std::string(64, 'a')};
    ASSERT_TRUE(
        kasumi::application::create_profile(env, profile, key).has_value());

    const auto synced = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "guard"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(synced.has_value()) << synced.error().detail;

    // update_profile blocks relocating a populated profile to missing or empty
    // local dir.
    const auto alt_missing = root / "missing-reloc";
    auto reloc_profile = profile;
    reloc_profile.local_dir = alt_missing;
    const auto reloc_blocked =
        kasumi::application::update_profile(env, reloc_profile, false);
    ASSERT_FALSE(reloc_blocked.has_value());
    EXPECT_NE(reloc_blocked.error().detail.find("--allow-empty-local"),
              std::string::npos);

    const auto alt_empty = root / "empty-reloc";
    std::filesystem::create_directories(alt_empty);
    reloc_profile.local_dir = alt_empty;
    ASSERT_FALSE(kasumi::application::update_profile(env, reloc_profile, false)
                     .has_value());
    ASSERT_TRUE(kasumi::application::update_profile(env, reloc_profile, true)
                    .has_value());
    ASSERT_TRUE(
        kasumi::application::update_profile(env, profile, true).has_value());

    // Emptying even a one-file vault blocks remote deletion.
    ASSERT_TRUE(std::filesystem::remove(local_dir / "file.txt"));
    const auto guard_b = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "guard"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_FALSE(guard_b.has_value());
    EXPECT_TRUE(guard_b.error().empty_local_blocked);
    const auto repair = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "guard",
                    .repair = true},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_FALSE(repair);
    EXPECT_TRUE(repair.error().empty_local_blocked);

    // An empty peer can enroll by downloading. A later peer upload must not
    // conceal the remote deletion in the empty origin's mixed plan.
    auto peer = profile;
    peer.name = "peer";
    peer.local_dir = root / "peer";
    ASSERT_TRUE(kasumi::application::create_profile(env, peer, key));
    const auto sync_peer = [&] {
        return kasumi::application::execute({
            .request = {.operation = kasumi::application::Operation::Sync,
                        .profile_name = "peer"},
            .credentials = kasumi::application::NoCredentials{},
            .environment = env,
        });
    };
    ASSERT_TRUE(sync_peer());
    EXPECT_EQ(kasumi::test::read_text(peer.local_dir / "file.txt"), "payload");
    kasumi::test::write_text(peer.local_dir / "peer.txt", "from peer");
    ASSERT_TRUE(sync_peer());
    const auto mixed = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "guard"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_FALSE(mixed);
    EXPECT_TRUE(mixed.error().empty_local_blocked);
    EXPECT_FALSE(std::filesystem::exists(local_dir / "peer.txt"));

    // Guard A: removing local_dir completely blocks Sync without recreating
    // local_dir.
    std::filesystem::remove_all(local_dir);
    const auto guard_a = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "guard"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_FALSE(guard_a.has_value());
    EXPECT_TRUE(guard_a.error().empty_local_blocked);
    EXPECT_FALSE(std::filesystem::exists(local_dir));

    // Explicit allow_empty_local permits sync and recreates local_dir cleanly.
    const auto allowed = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "guard",
                    .allow_empty_local = true},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(allowed.has_value()) << allowed.error().detail;
    EXPECT_EQ(kasumi::test::read_text(local_dir / "peer.txt"), "from peer");
    ASSERT_TRUE(sync_peer());
    EXPECT_FALSE(std::filesystem::exists(peer.local_dir / "file.txt"));
}

TEST(ApplicationProfileTest, EmptyLocalGuardBlocksDeletionAfterReobservation) {
    namespace fault = kasumi::application::sync::mutation_fault_test;
    auto workspace =
        kasumi::test::make_temp_workspace("app-empty-local-reobservation");
    const auto root = kasumi::test::workspace_root(workspace);
    const kasumi::application::ExecutionEnvironment env{root / "kasumi"};
    const auto local_dir = root / "local";
    const auto remote_dir = root / "remote";
    std::filesystem::create_directories(local_dir);
    for (int i = 0; i < 6; ++i) {
        kasumi::test::write_text(local_dir /
                                     ("file" + std::to_string(i) + ".txt"),
                                 "payload-" + std::to_string(i));
    }

    const kasumi::application::Profile profile{
        .name = "reobs",
        .local_dir = local_dir,
        .remote_dir = remote_dir.string(),
        .key_storage = kasumi::application::KeyStorage::File,
    };
    const auto key = kasumi::application::MasterKeyHex{std::string(64, 'b')};
    ASSERT_TRUE(
        kasumi::application::create_profile(env, profile, key).has_value());

    const auto synced = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "reobs"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(synced.has_value()) << synced.error().detail;

    const auto runtime_rw = kasumi::runtime::resolve(
        env.app_data_dir, "reobs", kasumi::runtime::AccessMode::ReadOnly);
    ASSERT_TRUE(runtime_rw.has_value());
    const auto initial_state =
        kasumi::state_storage::load_state(runtime_rw->database_path);
    ASSERT_TRUE(initial_state.has_value() && *initial_state);
    const std::string initial_commit_id = (*initial_state)->commit_id;
    ASSERT_EQ((*initial_state)->tree.rows.size(), 7U);

    // Delete 1 file so initial pass passes the guard, then empty local_dir
    // before stabilize's final local reobservation.
    std::filesystem::remove(local_dir / "file0.txt");
    fault::set_hook([&](std::string_view point, const std::filesystem::path&) {
        if (point == "before_final_local_observation") {
            for (int i = 1; i < 6; ++i) {
                std::filesystem::remove(local_dir /
                                        ("file" + std::to_string(i) + ".txt"));
            }
        }
    });
    struct ResetHook {
        ~ResetHook() {
            fault::clear_hook();
        }
    } reset_hook;

    const auto blocked = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "reobs"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    fault::clear_hook();
    ASSERT_FALSE(blocked.has_value());
    EXPECT_TRUE(blocked.error().empty_local_blocked) << blocked.error().detail;

    // Verify neither remote HEAD nor accepted local DB recorded deletions.
    auto transport = kasumi::transport::open_transport(remote_dir.string());
    ASSERT_TRUE(transport.has_value());
    const auto key_bytes =
        kasumi::runtime::vault::read_only(runtime_rw->key_path);
    ASSERT_TRUE(key_bytes.has_value());
    const auto remote_obs = kasumi::application::observation::history::observe(
        *transport, *key_bytes, runtime_rw->database_path.parent_path(), false);
    ASSERT_TRUE(remote_obs.has_value()) << remote_obs.error().detail;
    EXPECT_EQ(remote_obs->logical_heads, std::vector{initial_commit_id});

    const auto after_blocked_state =
        kasumi::state_storage::load_state(runtime_rw->database_path);
    ASSERT_TRUE(after_blocked_state.has_value() && *after_blocked_state);
    EXPECT_EQ((*after_blocked_state)->commit_id, initial_commit_id);
    EXPECT_EQ((*after_blocked_state)->tree.rows.size(), 7U);

    // Passing --allow-empty-local still allows intentional full deletion.
    const auto allowed = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "reobs",
                    .allow_empty_local = true},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(allowed.has_value()) << allowed.error().detail;

    const auto after_allowed_state =
        kasumi::state_storage::load_state(runtime_rw->database_path);
    ASSERT_TRUE(after_allowed_state.has_value() && *after_allowed_state);
    EXPECT_NE((*after_allowed_state)->commit_id, initial_commit_id);
    EXPECT_EQ((*after_allowed_state)->tree.rows.size(), 1U);
}

TEST(ApplicationProfileTest,
     TestProfileConnectionCoversVaultStatesAndMasterKeyBytes) {
    auto workspace = kasumi::test::make_temp_workspace("app-profile-test-conn");
    const auto root = kasumi::test::workspace_root(workspace);
    const kasumi::application::ExecutionEnvironment env{root / "kasumi"};
    const auto local_dir = root / "local";
    const auto remote_dir = root / "remote";
    std::filesystem::create_directories(local_dir);
    kasumi::test::write_text(local_dir / "note.txt", "hello-vault");

    const kasumi::application::Profile file_profile{
        .name = "fileconn",
        .local_dir = local_dir,
        .remote_dir = remote_dir.string(),
        .key_storage = kasumi::application::KeyStorage::File,
    };
    std::array<std::uint8_t, 32> raw_key{};
    raw_key.fill(0xAAU);
    ASSERT_TRUE(
        kasumi::application::create_profile(
            env, file_profile, kasumi::application::MasterKeyBytes{raw_key})
            .has_value());

    const auto empty_conn = kasumi::application::test_profile_connection(
        env, "fileconn", kasumi::application::NoCredentials{});
    ASSERT_TRUE(empty_conn.has_value()) << empty_conn.error().detail;
    EXPECT_TRUE(empty_conn->ready);
    EXPECT_TRUE(empty_conn->transport_ok);
    EXPECT_EQ(empty_conn->vault_state,
              kasumi::application::RemoteVaultState::EmptyReadyForInit);

    const auto synced = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "fileconn"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(synced.has_value()) << synced.error().detail;

    const auto auth_conn = kasumi::application::test_profile_connection(
        env, "fileconn", kasumi::application::NoCredentials{});
    ASSERT_TRUE(auth_conn.has_value()) << auth_conn.error().detail;
    EXPECT_TRUE(auth_conn->ready);
    EXPECT_EQ(auth_conn->vault_state,
              kasumi::application::RemoteVaultState::AuthenticatedVault);
    EXPECT_GE(auth_conn->head_count, 1U);
    EXPECT_EQ(auth_conn->history_root.size(), 64U);
    EXPECT_EQ(auth_conn->retention_sequence, std::optional<std::uint64_t>{0U});
    EXPECT_EQ(auth_conn->retention_id.size(), 64U);

    // Memory profile authenticates with matching MasterKeyBytes and rejects
    // wrong key.
    const kasumi::application::Profile mem_profile{
        .name = "memconn",
        .local_dir = root / "local_mem",
        .remote_dir = remote_dir.string(),
        .key_storage = kasumi::application::KeyStorage::Memory,
    };
    ASSERT_TRUE(
        kasumi::application::create_profile(
            env, mem_profile, kasumi::application::MasterKeyBytes{raw_key})
            .has_value());
    const auto mem_ok = kasumi::application::test_profile_connection(
        env, "memconn", kasumi::application::MasterKeyBytes{raw_key});
    ASSERT_TRUE(mem_ok.has_value()) << mem_ok.error().detail;
    EXPECT_TRUE(mem_ok->ready);
    EXPECT_EQ(mem_ok->vault_state,
              kasumi::application::RemoteVaultState::AuthenticatedVault);

    std::array<std::uint8_t, 32> wrong_key{};
    wrong_key.fill(0x55U);
    const auto mem_bad = kasumi::application::test_profile_connection(
        env, "memconn", kasumi::application::MasterKeyBytes{wrong_key});
    ASSERT_TRUE(mem_bad.has_value()) << mem_bad.error().detail;
    EXPECT_FALSE(mem_bad->ready);
    EXPECT_EQ(
        mem_bad->vault_state,
        kasumi::application::RemoteVaultState::KeyMismatchOrInvalidHistory);

    // Regular file at remote_dir fails with TransportFailure.
    const auto file_remote = root / "not-a-dir";
    kasumi::test::write_text(file_remote, "not-a-dir");
    const kasumi::application::Profile bad_transport_profile{
        .name = "badconn",
        .local_dir = root / "local_bad",
        .remote_dir = file_remote.string(),
        .key_storage = kasumi::application::KeyStorage::File,
    };
    ASSERT_TRUE(kasumi::application::create_profile(
                    env,
                    bad_transport_profile,
                    kasumi::application::MasterKeyBytes{raw_key})
                    .has_value());
    const auto bad_conn = kasumi::application::test_profile_connection(
        env, "badconn", kasumi::application::NoCredentials{});
    ASSERT_TRUE(bad_conn.has_value()) << bad_conn.error().detail;
    EXPECT_FALSE(bad_conn->ready);
    EXPECT_FALSE(bad_conn->transport_ok);
    EXPECT_EQ(bad_conn->vault_state,
              kasumi::application::RemoteVaultState::TransportFailure);
}

TEST(ApplicationProfileTest, IgnoreInitCheckAndDiagnosticsSyntaxValidation) {
    auto workspace = kasumi::test::make_temp_workspace("app-ignore-tools");
    const auto root = kasumi::test::workspace_root(workspace);
    const kasumi::application::ExecutionEnvironment env{root / "kasumi"};
    const auto local_dir = root / "local";
    const auto remote_dir = root / "remote";
    std::filesystem::create_directories(local_dir);

    const kasumi::application::Profile profile{
        .name = "igntest",
        .local_dir = local_dir,
        .remote_dir = remote_dir.string(),
        .key_storage = kasumi::application::KeyStorage::File,
    };
    ASSERT_TRUE(kasumi::application::create_profile(
                    env,
                    profile,
                    kasumi::application::MasterKeyHex{std::string(64, 'c')})
                    .has_value());

    // Dry-run does not create .kasumiignore on disk.
    const auto dry = kasumi::application::init_profile_ignore(
        env, "igntest", kasumi::application::IgnorePreset::Dev, false, true);
    ASSERT_TRUE(dry.has_value()) << dry.error().detail;
    EXPECT_TRUE(dry->dry_run);
    EXPECT_FALSE(dry->created);
    EXPECT_FALSE(std::filesystem::exists(local_dir / ".kasumiignore"));

    for (auto preset : {kasumi::application::IgnorePreset::Default,
                        kasumi::application::IgnorePreset::Office,
                        kasumi::application::IgnorePreset::Minimal,
                        kasumi::application::IgnorePreset::Dev}) {
        const auto res = kasumi::application::init_profile_ignore(
            env, "igntest", preset, true, false);
        ASSERT_TRUE(res.has_value()) << res.error().detail;
    }

    // Without force, overwriting an existing .kasumiignore fails with
    // AlreadyExists.
    const auto dup = kasumi::application::init_profile_ignore(
        env, "igntest", kasumi::application::IgnorePreset::Dev, false, false);
    ASSERT_FALSE(dup.has_value());
    EXPECT_EQ(dup.error().code, ProfileErrorCode::AlreadyExists);

    const std::vector<std::string> check_paths{
        "build/app.o", "src/main.cpp", "kasumi.db"};
    const auto checked =
        kasumi::application::check_profile_ignore(env, "igntest", check_paths);
    ASSERT_TRUE(checked.has_value()) << checked.error().detail;
    EXPECT_TRUE(checked->ignore_file_present);
    ASSERT_EQ(checked->items.size(), 3U);
    EXPECT_EQ(checked->items[0].disposition,
              kasumi::application::IgnoreDispositionKind::IgnoredProtected);
    EXPECT_TRUE(checked->items[0].matched_rule);
    EXPECT_GT(checked->items[0].rule_line, 0U);
    EXPECT_EQ(checked->items[1].disposition,
              kasumi::application::IgnoreDispositionKind::Managed);
    EXPECT_EQ(checked->items[2].disposition,
              kasumi::application::IgnoreDispositionKind::IgnoredProtected);
    EXPECT_TRUE(checked->items[2].reserved_internal);

    std::filesystem::create_directories(root / "linked");
    std::error_code link_error;
    std::filesystem::create_directory_symlink(
        root / "linked", local_dir / "link", link_error);
    if (!link_error) {
        const std::vector<std::string> link_paths{
            "link", "link/", "link/child"};
        const auto links = kasumi::application::check_profile_ignore(
            env, "igntest", link_paths);
        ASSERT_TRUE(links) << links.error().detail;
        ASSERT_EQ(links->items.size(), link_paths.size());
        for (const auto& item : links->items) {
            EXPECT_EQ(
                item.disposition,
                kasumi::application::IgnoreDispositionKind::UnsupportedLink);
            EXPECT_FALSE(item.matched_rule);
        }
    }

    // Malformed .kasumiignore surfaces in collect_diagnostics.
    kasumi::test::write_text(local_dir / ".kasumiignore",
                             "valid/\n!(?d)*.tmp\n");
    const auto diag = kasumi::application::collect_diagnostics(env, "igntest");
    ASSERT_TRUE(diag.has_value()) << diag.error().detail;
    ASSERT_EQ(diag->profiles.size(), 1U);
    EXPECT_TRUE(diag->profiles[0].ignore_file_present);
    EXPECT_FALSE(diag->profiles[0].ignore_file_valid);
    EXPECT_EQ(diag->profiles[0].ignore_error_line,
              std::optional<std::size_t>{2U});
    EXPECT_FALSE(diag->profiles[0].ignore_error_detail.empty());
    EXPECT_FALSE(diag->profiles[0].healthy);
    EXPECT_FALSE(diag->overall_ok);
}

TEST(ApplicationProfileTest,
     InspectProfileLocalSummaryMatchesLocalStateAndActivityCoherently) {
    const auto ws = kasumi::test::make_temp_workspace("app-profile-summary");
    const ExecutionEnvironment env{kasumi::test::workspace_path(ws, "app")};
    const auto local_dir = kasumi::test::workspace_path(ws, "local");
    const auto remote_dir = kasumi::test::workspace_path(ws, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    ASSERT_TRUE(kasumi::application::create_profile(
        env,
        Profile{
            .name = "sum",
            .local_dir = local_dir,
            .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
            .key_storage = KeyStorage::File,
        },
        key()));

    const auto init_sum =
        kasumi::application::inspect_profile_local_summary(env, "sum");
    EXPECT_EQ(init_sum.state, ProfileLocalState::Initialized);
    EXPECT_EQ(init_sum.problem, ProfileLocalProblem::None);
    EXPECT_TRUE(init_sum.activity.database_present);
    EXPECT_TRUE(init_sum.activity.recent_executions.empty());

    const auto db_path = env.app_data_dir / "profiles" / "sum" / "db.sqlite";
    const auto lock_path = env.app_data_dir / "locks" / "profile-sum.lock";
    kasumi::Snapshot snap{{
        {.path = "", .is_directory = true},
        {.path = "note.txt", .size = 4, .is_directory = false},
    }};
    kasumi::finalize_snapshot(snap);
    ASSERT_TRUE(kasumi::state_storage::save_state(
        db_path,
        kasumi::state_storage::StoredState{
            .tree = snap,
            .height = 1,
            .commit_id = std::string(64, 'a'),
        },
        kasumi::state_storage::AcceptedCommitMeta{
            .commit_id = std::string(64, 'a'),
            .height = 1,
            .created_at = 1700000100,
            .origin_operation = kasumi::history::CommitOriginOperation::Sync,
            .machine_id_hex = std::string(32, 'b'),
            .machine_name = "Host",
            .accepted_at = 1700000105,
        }));
    ASSERT_TRUE(kasumi::state_storage::record_execution_start(
        db_path,
        kasumi::state_storage::LocalExecutionRecord{
            .execution_id = "run-1",
            .operation = kasumi::state_storage::LocalOperationKind::Sync,
            .machine_id_hex = std::string(32, 'b'),
            .machine_name = "Host",
            .started_at = 1700000200,
        }));

    const auto offline_sum =
        kasumi::application::inspect_profile_local_summary(env, "sum");
    EXPECT_EQ(offline_sum.state, ProfileLocalState::Ready);
    EXPECT_EQ(offline_sum.problem, ProfileLocalProblem::None);
    ASSERT_TRUE(offline_sum.activity.accepted_commit.has_value());
    EXPECT_EQ(offline_sum.activity.accepted_commit->commit_id,
              std::string(64, 'a'));
    ASSERT_TRUE(offline_sum.activity.last_attempt.has_value());
    EXPECT_EQ(offline_sum.activity.last_attempt->status,
              kasumi::application::ProfileExecutionStatus::Interrupted);

    auto held = kasumi::platform::acquire_profile_lock(lock_path);
    ASSERT_TRUE(held.has_value()) << held.error();
    const auto running_sum =
        kasumi::application::inspect_profile_local_summary(env, "sum");
    EXPECT_EQ(running_sum.state, ProfileLocalState::Running);
    EXPECT_EQ(running_sum.problem, ProfileLocalProblem::None);
    ASSERT_TRUE(running_sum.activity.last_attempt.has_value());
    EXPECT_EQ(running_sum.activity.last_attempt->status,
              kasumi::application::ProfileExecutionStatus::InProgress);
    kasumi::platform::release_profile_lock(*held);
}

TEST(ApplicationProfileTest,
     IgnoreInitWithoutForceIsAtomicAcrossConcurrentThreads) {
    const auto ws = kasumi::test::make_temp_workspace("app-ignore-concurrent");
    const ExecutionEnvironment env{kasumi::test::workspace_path(ws, "app")};
    const auto local_dir = kasumi::test::workspace_path(ws, "local");
    const auto remote_dir = kasumi::test::workspace_path(ws, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    ASSERT_TRUE(kasumi::application::create_profile(
        env,
        Profile{
            .name = "demo",
            .local_dir = local_dir,
            .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
            .key_storage = KeyStorage::File,
        },
        key()));

    const auto ignore_path = local_dir / ".kasumiignore";
    for (int round = 0; round < 8; ++round) {
        std::filesystem::remove(ignore_path);
        std::barrier sync_start(2);
        std::array<std::expected<kasumi::application::IgnoreInitReport,
                                 kasumi::application::ProfileError>,
                   2>
            results{
                std::unexpected(kasumi::application::ProfileError{}),
                std::unexpected(kasumi::application::ProfileError{}),
            };
        const std::array<kasumi::application::IgnorePreset, 2> presets{
            kasumi::application::IgnorePreset::Dev,
            kasumi::application::IgnorePreset::Office,
        };

        std::array<std::thread, 2> workers;
        for (std::size_t idx = 0; idx < 2; ++idx) {
            workers[idx] = std::thread([&, idx]() {
                sync_start.arrive_and_wait();
                results[idx] =
                    kasumi::application::init_profile_ignore(env,
                                                             "demo",
                                                             presets[idx],
                                                             /*force=*/false,
                                                             /*dry_run=*/false);
            });
        }
        for (auto& worker : workers) {
            worker.join();
        }

        const int successes =
            (results[0].has_value() ? 1 : 0) + (results[1].has_value() ? 1 : 0);
        ASSERT_EQ(successes, 1) << "round=" << round;
        const std::size_t winner = results[0].has_value() ? 0U : 1U;
        const std::size_t loser = 1U - winner;

        EXPECT_TRUE(results[winner]->created);
        EXPECT_FALSE(results[winner]->overwritten);
        EXPECT_EQ(results[loser].error().code,
                  kasumi::application::ProfileErrorCode::AlreadyExists);
        EXPECT_EQ(kasumi::test::read_text(ignore_path),
                  results[winner]->content);
    }

    const std::string preserved_before_dry_run =
        kasumi::test::read_text(ignore_path);
    const auto dry = kasumi::application::init_profile_ignore(
        env, "demo", kasumi::application::IgnorePreset::Minimal, false, true);
    ASSERT_TRUE(dry.has_value()) << dry.error().detail;
    EXPECT_FALSE(dry->created);
    EXPECT_FALSE(dry->overwritten);
    EXPECT_TRUE(dry->dry_run);
    EXPECT_EQ(kasumi::test::read_text(ignore_path), preserved_before_dry_run);

    const auto forced = kasumi::application::init_profile_ignore(
        env,
        "demo",
        kasumi::application::IgnorePreset::Minimal,
        /*force=*/true,
        /*dry_run=*/false);
    ASSERT_TRUE(forced.has_value()) << forced.error().detail;
    EXPECT_FALSE(forced->created);
    EXPECT_TRUE(forced->overwritten);
    EXPECT_EQ(kasumi::test::read_text(ignore_path), forced->content);
}

TEST(ApplicationProfileTest,
     RejectsNonDirLocalUnrelatedRelocationAndActiveOverlap) {
    const auto workspace =
        kasumi::test::make_temp_workspace("application-qa-guards");
    const ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    const auto regular_file =
        kasumi::test::workspace_path(workspace, "regular.txt");
    const auto unrelated = kasumi::test::workspace_path(workspace, "unrelated");
    std::filesystem::create_directories(local_a);
    std::filesystem::create_directories(remote_dir);
    std::filesystem::create_directories(unrelated);
    kasumi::test::write_text(regular_file, "not a directory");
    kasumi::test::write_text(unrelated / "other.txt", "unrelated content");

    const Profile bad_file_profile{
        .name = "bad_file",
        .local_dir = regular_file,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = KeyStorage::File,
    };
    const auto bad_res =
        kasumi::application::create_profile(env, bad_file_profile, key());
    ASSERT_FALSE(bad_res.has_value());
    EXPECT_EQ(bad_res.error().code, ProfileErrorCode::StorageFailure);

    const Profile base_profile{
        .name = "primary",
        .local_dir = local_a,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = KeyStorage::File,
    };
    ASSERT_TRUE(kasumi::application::create_profile(env, base_profile, key())
                    .has_value());
    kasumi::test::write_text(local_a / "tracked.txt", "vault payload");
    ASSERT_TRUE(
        kasumi::application::execute(
            {
                .request = {.operation = kasumi::application::Operation::Sync,
                            .profile_name = "primary"},
                .credentials = kasumi::application::NoCredentials{},
                .environment = env,
            })
            .has_value());

    // Overlapping active profiles are rejected by create_profile and
    // pause/resume.
    const Profile overlapping{
        .name = "dup_active",
        .local_dir = local_a / "nested",
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = KeyStorage::File,
        .paused = false,
    };
    const auto overlap_res =
        kasumi::application::create_profile(env, overlapping, key());
    ASSERT_FALSE(overlap_res.has_value());
    EXPECT_EQ(overlap_res.error().code, ProfileErrorCode::ConfigFailure);

    Profile paused_dup = overlapping;
    paused_dup.name = "dup_paused";
    paused_dup.paused = true;
    ASSERT_TRUE(kasumi::application::create_profile(env, paused_dup, key())
                    .has_value());
    const auto unpause_res =
        kasumi::application::set_profile_paused(env, "dup_paused", false);
    ASSERT_FALSE(unpause_res.has_value());
    EXPECT_EQ(unpause_res.error().code, ProfileErrorCode::ConfigFailure);

    // Switching local_dir to an unrelated non-empty directory is rejected
    // unless
    // --allow-empty-local is set, and allowed once tracked files exist there.
    Profile reloc = base_profile;
    reloc.local_dir = unrelated;
    const auto reloc_blocked =
        kasumi::application::update_profile(env, reloc, false);
    ASSERT_FALSE(reloc_blocked.has_value());
    EXPECT_NE(reloc_blocked.error().detail.find("unrelated local directory"),
              std::string::npos);

    kasumi::test::write_text(unrelated / "tracked.txt", "vault payload");
    ASSERT_TRUE(
        kasumi::application::update_profile(env, reloc, false).has_value());
}

TEST(ApplicationProfileTest,
     IgnoreAllTripsGuardInStatusAndDeleteHeadCommitDetectedOnRepairSync) {
    const auto workspace =
        kasumi::test::make_temp_workspace("application-qa-ignore-head");
    const ExecutionEnvironment env{
        .app_data_dir = kasumi::test::workspace_path(workspace, "app")};
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto remote_dir = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);

    const Profile profile{
        .name = "demo",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = KeyStorage::File,
    };
    std::array<std::uint8_t, 32> raw_key{};
    raw_key.fill(0xAAU);
    ASSERT_TRUE(kasumi::application::create_profile(
                    env, profile, kasumi::application::MasterKeyBytes{raw_key})
                    .has_value());
    kasumi::test::write_text(local_dir / "keep.txt", "hello");
    const auto first_sync = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "demo"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(first_sync.has_value()) << first_sync.error().detail;

    // .kasumiignore = * hides all files while local dir physically has entries.
    kasumi::test::write_text(local_dir / ".kasumiignore", "*\n");
    const auto status_res = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Status,
                    .profile_name = "demo"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(status_res.has_value()) << status_res.error().detail;
    const auto* plan =
        std::get_if<kasumi::application::PlanReport>(&status_res->data);
    ASSERT_NE(plan, nullptr);
    EXPECT_TRUE(plan->empty_local_blocked);
    EXPECT_NE(plan->empty_local_guard_detail.find(".kasumiignore"),
              std::string::npos);

    const auto sync_blocked = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "demo"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_FALSE(sync_blocked.has_value());
    EXPECT_TRUE(sync_blocked.error().empty_local_blocked);
    EXPECT_NE(sync_blocked.error().detail.find(".kasumiignore"),
              std::string::npos);

    // Delete HEAD commit object on remote -> scoped status, sync, and repair
    // all detect it.
    ASSERT_TRUE(std::filesystem::remove(local_dir / ".kasumiignore"));
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(raw_key);
    const auto commits_dir =
        remote_dir / kasumi::platform::path::from_utf8(layout.commits_prefix);
    bool removed_commit = false;
    if (std::filesystem::exists(commits_dir)) {
        for (const auto& entry :
             std::filesystem::recursive_directory_iterator(commits_dir)) {
            if (entry.is_regular_file()) {
                std::filesystem::remove(entry.path());
                removed_commit = true;
            }
        }
    }
    ASSERT_TRUE(removed_commit);

    const auto missing_status = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Status,
                    .profile_name = "demo"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    EXPECT_FALSE(missing_status.has_value());

    const auto missing_repair = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "demo",
                    .repair = true},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    EXPECT_FALSE(missing_repair.has_value());
}

TEST(ApplicationProfileTest,
     Lote3WrongKeyVaultMessageAndFriendlyMissingLocalStatus) {
    auto workspace = kasumi::test::make_temp_workspace("app-lote3-profile");
    const auto root = kasumi::test::workspace_root(workspace);
    const kasumi::application::ExecutionEnvironment env{root / "kasumi"};
    const auto local_dir = root / "local";
    const auto remote_dir = root / "remote";
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(remote_dir);
    kasumi::test::write_text(local_dir / "note.txt", "hello");

    const std::string key_a(64, 'a');
    const std::string key_b(64, 'b');
    const kasumi::application::Profile profile{
        .name = "demo",
        .local_dir = local_dir,
        .remote_dir = kasumi::platform::path::to_utf8(remote_dir),
        .key_storage = kasumi::application::KeyStorage::File,
    };
    ASSERT_TRUE(kasumi::application::create_profile(
                    env, profile, kasumi::application::MasterKeyHex{key_a})
                    .has_value());
    const auto synced = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Sync,
                    .profile_name = "demo"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_TRUE(synced.has_value()) << synced.error().detail;

    // QA-11: set_profile_key with wrong key against initialized vault explains
    // mismatch.
    const auto mismatch = kasumi::application::set_profile_key(
        env, "demo", kasumi::application::MasterKeyHex{key_b}, true);
    ASSERT_FALSE(mismatch.has_value());
    EXPECT_NE(
        mismatch.error().detail.find("key does not match the remote vault"),
        std::string::npos);

    // QA-06: missing local_dir during Status produces friendly PlanFailure.
    std::filesystem::remove_all(local_dir);
    const auto status_missing = kasumi::application::execute({
        .request = {.operation = kasumi::application::Operation::Status,
                    .profile_name = "demo"},
        .credentials = kasumi::application::NoCredentials{},
        .environment = env,
    });
    ASSERT_FALSE(status_missing.has_value());
    EXPECT_EQ(status_missing.error().code,
              kasumi::application::ErrorCode::PlanFailure);
    EXPECT_TRUE(status_missing.error().empty_local_blocked);
    EXPECT_EQ(
        status_missing.error().detail.find("recursive_directory_iterator"),
        std::string::npos);
}

} // namespace
