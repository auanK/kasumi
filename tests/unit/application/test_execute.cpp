#include "daemon/error_classification.hpp"
#include "application/execute.hpp"
#include "history_storage/retention.hpp"
#include "history_storage/history_storage.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/inspection/inspect.hpp"
#include "application/profile.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/plan_support.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/clock.hpp"
#include "platform/metadata.hpp"
#include "platform/path.hpp"
#include "platform/profile_lock.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

using kasumi::application::Credentials;
using kasumi::application::ErrorCode;
using kasumi::application::ExecutionEnvironment;
using kasumi::application::GarbageCollectCompleted;
using kasumi::application::MasterKeyHex;
using kasumi::application::NoCredentials;
using kasumi::application::Operation;
using kasumi::application::Profile;
using kasumi::application::RepackCompleted;
using kasumi::application::Request;
using kasumi::application::RuntimeSummary;
using kasumi::application::SyncCompleted;
using kasumi::test::TempWorkspace;

MasterKeyHex key() {
    return MasterKeyHex{std::string(64, '2')};
}

void write_profile(const TempWorkspace& workspace) {
    std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "app"));
    std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "app/profiles/demo"));
    kasumi::test::write_text(
        kasumi::test::workspace_path(workspace, "app/config.toml"),
        "version = 1\n[profiles.demo]\nlocal_dir = '" +
            kasumi::test::workspace_path(workspace, "local").string() +
            "'\nremote_dir = '" +
            kasumi::test::workspace_path(workspace, "remote").string() +
            "'\nmin_history_depth = 5\nmin_history_age_hours = 6\n"
            "key_storage = 'file'\n");
    ASSERT_TRUE(kasumi::state_storage::initialize(kasumi::test::workspace_path(
        workspace, "app/profiles/demo/db.sqlite")));
}

RuntimeSummary summary() {
    return {.local_dir = "local", .remote_dir = "remote"};
}

std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> application_key() {
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> value{};
    value.fill(0x22U);
    return value;
}

std::string put_application_content(const TempWorkspace& workspace,
                                    kasumi::transport::Transport& transport,
                                    std::string_view contents,
                                    std::string_view suffix) {
    const auto key = application_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto identifier = kasumi::application::history_storage::content_object(
        layout,
        kasumi::crypto::content_identifier(
            key, kasumi::hasher::hash_string(contents)));
    const auto plain =
        kasumi::test::workspace_path(workspace, std::string{suffix} + ".plain");
    const auto cipher = kasumi::test::workspace_path(
        workspace, std::string{suffix} + ".cipher");
    kasumi::test::write_text(plain, contents);
    EXPECT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));
    EXPECT_TRUE(kasumi::transport::put(transport, cipher, identifier));
    return identifier;
}

void seed_remote_history(const TempWorkspace& workspace,
                         std::string& orphan_content) {
    const auto key = application_key();
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "remote").string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    kasumi::Snapshot tree{
        .rows = {kasumi::NodeRow{.path = "", .is_directory = true},
                 kasumi::NodeRow{.path = "live.txt",
                                 .hash = kasumi::hasher::hash_string("live"),
                                 .size = 4,
                                 .is_directory = false}}};
    kasumi::finalize_snapshot(tree);
    const std::string history_root(64, '4');
    const auto commit =
        kasumi::history::make_commit(history_root, 0, {}, std::move(tree))
            .value();
    const auto serialized = kasumi::history::serialize(commit).value();
    const auto cid = kasumi::crypto::commit_identifier(key, serialized);
    const auto genesis =
        kasumi::application::history_storage::retention::make_genesis_retention(
            history_root, {}, cid, 0, key)
            .value();
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        *opened,
        key,
        commit,
        genesis.state,
        kasumi::test::workspace_root(workspace)));

    put_application_content(workspace, *opened, "live", "live-content");
    orphan_content =
        put_application_content(workspace, *opened, "orphan", "orphan-content");
}

auto execute_initial_sync(const ExecutionEnvironment& environment,
                          std::string profile_name = "demo") {
    return kasumi::application::execute(
        {Request{.operation = Operation::Sync,
                 .profile_name = std::move(profile_name),
                 .initial = true},
         Credentials{NoCredentials{}},
         environment});
}

TEST(ApplicationExecuteTest, MissingProfileMapsToPublicApplicationError) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-missing");
    write_profile(workspace);
    const auto result = kasumi::application::execute(
        {Request{Operation::Status, "missing"},
         Credentials{NoCredentials{}},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")}});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().operation, Operation::Status);
    EXPECT_EQ(result.error().code, ErrorCode::ProfileNotFound);
}

TEST(ApplicationExecuteTest, RequestErrorsPrecedeProfileResolution) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-validation-order");
    write_profile(workspace);
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    Request request{.operation = Operation::Preview,
                    .profile_name = "missing",
                    .initial = true,
                    .transfer_concurrency = 0};

    const auto execute_request = [&] {
        return kasumi::application::execute(
            {request, Credentials{NoCredentials{}}, env});
    };
    const auto invalid_flag = execute_request();
    ASSERT_FALSE(invalid_flag);
    EXPECT_EQ(invalid_flag.error().code, ErrorCode::RuntimeFailure);
    EXPECT_EQ(invalid_flag.error().detail, "--initial is only valid for sync");
    EXPECT_FALSE(invalid_flag.error().runtime);

    request.initial = false;
    const auto invalid_concurrency = execute_request();
    ASSERT_FALSE(invalid_concurrency);
    EXPECT_EQ(invalid_concurrency.error().code, ErrorCode::RuntimeFailure);
    EXPECT_EQ(invalid_concurrency.error().detail,
              "--concurrency must be between 1 and 16");
    EXPECT_FALSE(invalid_concurrency.error().runtime);

    request.transfer_concurrency.reset();
    const auto missing_profile = execute_request();
    ASSERT_FALSE(missing_profile);
    EXPECT_EQ(missing_profile.error().code, ErrorCode::ProfileNotFound);
}

TEST(ApplicationExecuteTest, NoCredentialsUsesDifferentPublicCodesByOperation) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-credentials");
    write_profile(workspace);
    const auto sync = kasumi::application::execute(
        {Request{Operation::Sync, "demo"},
         Credentials{NoCredentials{}},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")}});
    ASSERT_FALSE(sync.has_value());
    EXPECT_EQ(sync.error().code, ErrorCode::CredentialFailure);

    const auto status = kasumi::application::execute(
        {Request{Operation::Status, "demo"},
         Credentials{NoCredentials{}},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")}});
    ASSERT_FALSE(status.has_value());
    EXPECT_EQ(status.error().code, ErrorCode::CredentialFailure);
}

TEST(ApplicationExecuteTest,
     InvalidMasterKeyIsCredentialFailureAndCredentialsAreWiped) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-key");
    write_profile(workspace);
    const auto result = kasumi::application::execute(
        {Request{Operation::Preview, "demo"},
         Credentials{MasterKeyHex{"invalid"}},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")}});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().operation, Operation::Preview);
    EXPECT_EQ(result.error().code, ErrorCode::CredentialFailure);
}

TEST(ApplicationExecuteTest, ProvidedMasterKeyMustMatchProfileVault) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-wrong-key");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(kasumi::application::create_profile(
        environment, profile, MasterKeyHex{std::string(64, '5')}));

    const auto result = kasumi::application::execute(
        {Request{Operation::Preview, "demo"},
         Credentials{MasterKeyHex{std::string(64, '6')}},
         environment});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::RuntimeFailure);
}

TEST(ApplicationExecuteTest, ValidKeyCanReachReadOnlyApplicationBoundary) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-valid");
    write_profile(workspace);
    std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "local"));
    const auto result = kasumi::application::execute(
        {Request{Operation::Preview, "demo"},
         Credentials{key()},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")}});
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(result->operation, Operation::Preview);
}

TEST(ApplicationExecuteTest,
     MissingProfileDatabaseIsRejectedWithoutReinitialization) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-missing-db");
    write_profile(workspace);
    const auto database =
        kasumi::test::workspace_path(workspace, "app/profiles/demo/db.sqlite");
    ASSERT_TRUE(std::filesystem::remove(database));

    const auto result = kasumi::application::execute(
        {Request{Operation::Sync, "demo"},
         Credentials{key()},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")}});

    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().detail.find("profile state database"),
              std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(database));
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "remote")));
}

TEST(ApplicationExecuteTest,
     FirstSyncRejectsAStoredVaultWithADifferentKeyWithoutWriting) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-foreign-vault");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local_a = kasumi::test::workspace_path(workspace, "local-a");
    const auto local_b = kasumi::test::workspace_path(workspace, "local-b");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment environment{app};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    kasumi::test::write_text(local_a / "a.txt", "first vault");
    kasumi::test::write_text(local_b / "b.txt", "second vault");
    ASSERT_TRUE(kasumi::application::create_profile(
        environment,
        Profile{.name = "first",
                .local_dir = local_a,
                .remote_dir = remote.string(),
                .key_storage = kasumi::application::KeyStorage::File},
        key()));
    const auto sync = [&](std::string profile) {
        return kasumi::application::execute(
            {Request{Operation::Sync, std::move(profile)},
             Credentials{NoCredentials{}},
             environment});
    };
    const auto first = sync("first");
    ASSERT_TRUE(first.has_value()) << first.error().detail;
    const auto before = kasumi::test::snapshot_tree(remote);
    ASSERT_TRUE(kasumi::application::create_profile(
        environment,
        Profile{.name = "second",
                .local_dir = local_b,
                .remote_dir = remote.string(),
                .key_storage = kasumi::application::KeyStorage::File},
        MasterKeyHex{std::string(64, '3')}));

    const auto rejected = sync("second");
    ASSERT_FALSE(rejected.has_value());
    EXPECT_EQ(rejected.error().code, ErrorCode::PlanFailure);
    EXPECT_EQ(rejected.error().cause,
              kasumi::application::ErrorCause::BootstrapDestinationConflict);
    EXPECT_FALSE(kasumi::application::daemon_detail::is_transient_sync_error(
        rejected.error()));
    EXPECT_NE(rejected.error().detail.find("without authenticated history"),
              std::string::npos);
    EXPECT_EQ(kasumi::test::snapshot_tree(remote), before);
}

TEST(ApplicationExecuteTest,
     FirstSyncRecoversAnUnmarkedCommitFromAnInterruptedBootstrap) {
    namespace sync = kasumi::application::sync;
    namespace history_storage = kasumi::application::history_storage;
    auto workspace =
        kasumi::test::make_temp_workspace("application-bootstrap-recovery");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment environment{app};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "live.txt", "publish after recovery");
    ASSERT_TRUE(kasumi::application::create_profile(
        environment,
        Profile{.name = "demo",
                .local_dir = local,
                .remote_dir = remote.string(),
                .key_storage = kasumi::application::KeyStorage::File},
        key()));

    const auto master = application_key();
    auto storage = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(storage.has_value()) << storage.error().message;
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const std::string history_root(64, '5');
    auto prepared = sync::publication::prepare_commit(
        kasumi::Snapshot{.rows = {{.path = "", .is_directory = true}}},
        false,
        history_root,
        0,
        {},
        90,
        master);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto object = sync::publication::publish_commit_object(
        *storage, master, *prepared, local);
    ASSERT_TRUE(object.has_value()) << object.error().detail;
    const auto genesis =
        history_storage::retention::make_genesis_retention(
            history_root, {}, object->head.commit_id, 0, master)
            .value();

    const auto profile_dir = app / "profiles/demo";
    auto paths = sync::journal::make_paths(profile_dir);
    ASSERT_TRUE(paths.has_value()) << paths.error();
    auto record =
        sync::journal::create_record(0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value()) << record.error();
    record->phase = kasumi::transaction::Phase::CommitUploaded;
    record->commit_id = object->head.commit_id;
    record->ciphertext_id = object->head.ciphertext_id;
    record->history_root = history_root;
    record->retention_id = genesis.reference().retention_id;
    record->retention_sequence = genesis.reference().sequence;
    record->retention_min_history_depth = genesis.state.policy.min_history_depth;
    record->retention_min_history_age_hours =
        genesis.state.policy.min_history_age_hours;
    ASSERT_TRUE(sync::journal::save(*paths, *record, master));
    ASSERT_TRUE(sync::coordinator::detail::create_transaction_workspace(
        profile_dir, record->operation_id, master));

    const auto recovered =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      environment});
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    const auto accepted =
        kasumi::state_storage::load_state(profile_dir / "db.sqlite");
    ASSERT_TRUE(accepted.has_value() && *accepted);
    EXPECT_NE(kasumi::find_row((**accepted).tree, "live.txt"), nullptr);
}

TEST(ApplicationExecuteTest,
     InitialSyncReusesProfileKeyAndCompatibleContentThenAllowsNormalSync) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment environment{app};
    const Profile profile{.name = "demo",
                          .local_dir = local,
                          .remote_dir = remote.string(),
                          .key_storage = kasumi::application::KeyStorage::File};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "reused.txt", "reused-content");
    kasumi::test::write_text(local / "replaced.txt", "replaced-content");
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));

    const auto database = app / "profiles/demo/db.sqlite";
    const auto key_path = app / "profiles/demo/key.bin";
    const auto config_path = app / "config.toml";
    const auto key_before = kasumi::test::read_binary(key_path);
    const auto config_before = kasumi::test::read_text(config_path);
    ASSERT_TRUE(std::filesystem::create_directories(
        app / "profiles/demo/.transactions"));

    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    ASSERT_TRUE(kasumi::transport::initialize(*opened));
    const auto content_id = put_application_content(
        workspace, *opened, "reused-content", "preexisting-content");
    const auto content_before = kasumi::test::read_binary(remote / content_id);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto replaced_id = kasumi::application::history_storage::content_object(
        layout,
        kasumi::crypto::content_identifier(
            application_key(), kasumi::hasher::hash_string("replaced-content")));
    const auto corrupt_path =
        kasumi::test::workspace_path(workspace, "corrupt-content");
    kasumi::test::write_text(corrupt_path, "not encrypted Content");
    ASSERT_TRUE(kasumi::transport::put(*opened, corrupt_path, replaced_id));
    const auto corrupt_before = kasumi::test::read_binary(remote / replaced_id);
    ASSERT_TRUE(std::filesystem::remove(database));

    const auto initial = execute_initial_sync(environment);
    ASSERT_TRUE(initial.has_value()) << initial.error().detail;
    ASSERT_TRUE(kasumi::state_storage::validate(database));
    auto accepted = kasumi::state_storage::load_state(database);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    ASSERT_TRUE(accepted->has_value());
    EXPECT_FALSE((**accepted).commit_id.empty());
    EXPECT_FALSE((**accepted).history_root.empty());
    EXPECT_FALSE((**accepted).head_object_id.empty());
    EXPECT_FALSE((**accepted).retention_id.empty());
    EXPECT_EQ((**accepted).tree.rows.size(), 3U);
    const kasumi::application::history_storage::HeadReference head{
        .commit_id = (**accepted).commit_id,
        .ciphertext_id = (**accepted).ciphertext_id,
    };
    const auto remote_ids = kasumi::transport::list(*opened);
    ASSERT_TRUE(remote_ids.has_value()) << remote_ids.error().message;
    EXPECT_NE(std::find(remote_ids->begin(),
                        remote_ids->end(),
                        kasumi::application::history_storage::commit_object(
                            layout, head)),
              remote_ids->end());
    EXPECT_NE(std::find(remote_ids->begin(),
                        remote_ids->end(),
                        (**accepted).head_object_id),
              remote_ids->end());
    EXPECT_EQ(kasumi::test::read_binary(key_path), key_before);
    EXPECT_EQ(kasumi::test::read_text(config_path), config_before);
    EXPECT_EQ(kasumi::test::read_binary(remote / content_id), content_before);
    EXPECT_NE(kasumi::test::read_binary(remote / replaced_id), corrupt_before);
    const auto replaced_plain =
        kasumi::test::workspace_path(workspace, "replaced-verified.txt");
    ASSERT_TRUE(kasumi::crypto::decrypt_file(
        remote / replaced_id, replaced_plain, application_key()));
    EXPECT_EQ(kasumi::test::read_text(replaced_plain), "replaced-content");

    const auto synchronized =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      environment});
    ASSERT_TRUE(synchronized.has_value()) << synchronized.error().detail;
}

TEST(ApplicationExecuteTest,
     InitialSyncEnrollsIntoExistingAuthenticatedRemoteVaultSuccessfully) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-enroll");
    const auto app_a = kasumi::test::workspace_path(workspace, "app_a");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env_a{app_a};
    const Profile profile_a{"demo", local_a, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    kasumi::test::write_text(local_a / "file.txt", "remote-content-from-a");
    ASSERT_TRUE(kasumi::application::create_profile(env_a, profile_a, key()));
    const auto sync_a =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      env_a});
    ASSERT_TRUE(sync_a.has_value()) << sync_a.error().detail;

    // Client B has no SQLite database and an empty local directory
    const auto app_b = kasumi::test::workspace_path(workspace, "app_b");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const ExecutionEnvironment env_b{app_b};
    const Profile profile_b{"demo", local_b, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    ASSERT_TRUE(kasumi::application::create_profile(env_b, profile_b, key()));
    const auto db_b = app_b / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(db_b));
    ASSERT_FALSE(std::filesystem::exists(db_b));

    // Client B joins with --initial
    const auto result = execute_initial_sync(env_b);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(std::filesystem::exists(db_b));
    EXPECT_TRUE(kasumi::state_storage::validate(db_b));
    auto state_b = kasumi::state_storage::load_state(db_b);
    ASSERT_TRUE(state_b.has_value()) << state_b.error();
    ASSERT_TRUE(state_b->has_value());
    EXPECT_FALSE((**state_b).commit_id.empty());
    EXPECT_TRUE(std::filesystem::exists(local_b / "file.txt"));
    EXPECT_EQ(kasumi::test::read_text(local_b / "file.txt"),
              "remote-content-from-a");
}

TEST(ApplicationExecuteTest,
     InitialSyncEnrollsIntoExistingVaultWithAdditionalLocalFiles) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-add-files");
    const auto app_a = kasumi::test::workspace_path(workspace, "app_a");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env_a{app_a};
    const Profile profile_a{"demo", local_a, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    kasumi::test::write_text(local_a / "from_a.txt", "content-from-a");
    ASSERT_TRUE(kasumi::application::create_profile(env_a, profile_a, key()));
    const auto sync_a =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      env_a});
    ASSERT_TRUE(sync_a.has_value()) << sync_a.error().detail;

    // Client B has no SQLite database and an extra local file
    const auto app_b = kasumi::test::workspace_path(workspace, "app_b");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const ExecutionEnvironment env_b{app_b};
    const Profile profile_b{"demo", local_b, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    kasumi::test::write_text(local_b / "from_b.txt", "content-from-b");
    ASSERT_TRUE(kasumi::application::create_profile(env_b, profile_b, key()));
    const auto db_b = app_b / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(db_b));

    // Client B joins with --initial
    const auto result_b = execute_initial_sync(env_b);
    ASSERT_TRUE(result_b.has_value()) << result_b.error().detail;
    EXPECT_TRUE(std::filesystem::exists(local_b / "from_a.txt"));
    EXPECT_TRUE(std::filesystem::exists(local_b / "from_b.txt"));
    EXPECT_EQ(kasumi::test::read_text(local_b / "from_a.txt"),
              "content-from-a");
    EXPECT_EQ(kasumi::test::read_text(local_b / "from_b.txt"),
              "content-from-b");

    // Client A syncs normally and receives from_b.txt
    const auto sync_a2 =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      env_a});
    ASSERT_TRUE(sync_a2.has_value()) << sync_a2.error().detail;
    EXPECT_TRUE(std::filesystem::exists(local_a / "from_b.txt"));
    EXPECT_EQ(kasumi::test::read_text(local_a / "from_b.txt"),
              "content-from-b");
}

TEST(ApplicationExecuteTest,
     InitialSyncEnrollsIntoExistingVaultWithConflictingLocalFile) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-conflict");
    const auto app_a = kasumi::test::workspace_path(workspace, "app_a");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env_a{app_a};
    const Profile profile_a{"demo", local_a, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    kasumi::test::write_text(local_a / "shared.txt", "content-version-a");
    ASSERT_TRUE(kasumi::application::create_profile(env_a, profile_a, key()));
    const auto sync_a =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      env_a});
    ASSERT_TRUE(sync_a.has_value()) << sync_a.error().detail;

    // Client B has conflicting shared.txt
    const auto app_b = kasumi::test::workspace_path(workspace, "app_b");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const ExecutionEnvironment env_b{app_b};
    const Profile profile_b{"demo", local_b, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    kasumi::test::write_text(local_b / "shared.txt", "content-version-b");
    ASSERT_TRUE(kasumi::application::create_profile(env_b, profile_b, key()));
    const auto db_b = app_b / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(db_b));

    // Client B joins with --initial
    const auto result_b = execute_initial_sync(env_b);
    ASSERT_TRUE(result_b.has_value()) << result_b.error().detail;

    // Verify neither content was lost: local uncommitted version preserved,
    // remote version saved to conflict copy
    EXPECT_EQ(kasumi::test::read_text(local_b / "shared.txt"),
              "content-version-b");
    bool found_conflict_copy = false;
    for (const auto& entry : std::filesystem::directory_iterator(local_b)) {
        const auto filename = entry.path().filename().string();
        if (filename.starts_with("shared.conflict") ||
            filename.find("conflict") != std::string::npos) {
            found_conflict_copy = true;
            EXPECT_EQ(kasumi::test::read_text(entry.path()),
                      "content-version-a");
        }
    }
    EXPECT_TRUE(found_conflict_copy);
}

TEST(ApplicationExecuteTest,
     InitialSyncRejectsPartialRemoteHistoryWithoutCreatingDatabase) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-partial");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment environment{app};
    const Profile profile{.name = "demo",
                          .local_dir = local,
                          .remote_dir = remote.string(),
                          .key_storage = kasumi::application::KeyStorage::File};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    ASSERT_TRUE(kasumi::transport::initialize(*opened));
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto partial_id = layout.commits_prefix + "unknown-partial-object";
    const auto partial_path =
        kasumi::test::workspace_path(workspace, "partial-object");
    kasumi::test::write_text(partial_path, "partial protocol");
    ASSERT_TRUE(kasumi::transport::put(*opened, partial_path, partial_id));
    const auto before = kasumi::transport::list(*opened);
    ASSERT_TRUE(before.has_value()) << before.error().message;
    const auto database = app / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(database));

    const auto result = execute_initial_sync(environment);
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(std::filesystem::exists(database));
    const auto after = kasumi::transport::list(*opened);
    ASSERT_TRUE(after.has_value()) << after.error().message;
    EXPECT_EQ(*after, *before);
}

TEST(ApplicationExecuteTest,
     InitialSyncRejectsPendingLocalTransactionEvidence) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-journal");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const ExecutionEnvironment environment{app};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(std::filesystem::create_directories(profile.local_dir));
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto database = app / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(database));
    const auto journal = app / "profiles/demo/transaction.bin.enc";
    ASSERT_TRUE(std::filesystem::create_directories(journal));
    kasumi::test::write_text(journal / "snapshot.enc", "unfinished");

    const auto result = execute_initial_sync(environment);
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(std::filesystem::exists(database));
    EXPECT_TRUE(std::filesystem::exists(journal / "snapshot.enc"));

    std::error_code error;
    ASSERT_TRUE(std::filesystem::remove_all(journal, error) > 0U)
        << error.message();
    const auto workspace_evidence =
        app / "profiles/demo/.transactions/unfinished-workspace";
    ASSERT_TRUE(std::filesystem::create_directories(workspace_evidence));
    const auto workspace_retry = execute_initial_sync(environment);
    ASSERT_FALSE(workspace_retry.has_value());
    EXPECT_FALSE(std::filesystem::exists(database));
    EXPECT_TRUE(std::filesystem::exists(workspace_evidence));
}

TEST(ApplicationExecuteTest,
     FailedInitialSyncLeavesValidDatabaseForNormalSyncRecovery) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-recovery");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment environment{app};
    const Profile profile{.name = "demo",
                          .local_dir = local,
                          .remote_dir = remote.string(),
                          .key_storage = kasumi::application::KeyStorage::File};
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto database = app / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(database));
    kasumi::test::write_text(local, "not a directory");

    const auto initial = execute_initial_sync(environment);
    ASSERT_FALSE(initial.has_value());
    ASSERT_TRUE(kasumi::state_storage::validate(database));
    auto empty = kasumi::state_storage::load_state(database);
    ASSERT_TRUE(empty.has_value()) << empty.error();
    EXPECT_FALSE(empty->has_value());

    ASSERT_TRUE(std::filesystem::remove(local));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "recovered.txt", "after-failure");
    const auto retry =
        kasumi::application::execute({Request{Operation::Sync, "demo"},
                                      Credentials{NoCredentials{}},
                                      environment});
    ASSERT_TRUE(retry.has_value()) << retry.error().detail;
    auto accepted = kasumi::state_storage::load_state(database);
    ASSERT_TRUE(accepted.has_value()) << accepted.error();
    ASSERT_TRUE(accepted->has_value());
    EXPECT_FALSE((**accepted).commit_id.empty());
}

TEST(ApplicationExecuteTest,
     InitialSyncRejectsAndPreservesExistingInvalidDatabase) {
    auto workspace = kasumi::test::make_temp_workspace(
        "application-initial-sync-corrupt-db");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const ExecutionEnvironment environment{app};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(std::filesystem::create_directories(profile.local_dir));
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto database = app / "profiles/demo/db.sqlite";
    const std::array<std::byte, 8> corrupt{std::byte{'n'},
                                           std::byte{'o'},
                                           std::byte{'t'},
                                           std::byte{'d'},
                                           std::byte{'b'},
                                           std::byte{'!'},
                                           std::byte{'!'},
                                           std::byte{'!'}};
    kasumi::test::write_binary(database, corrupt);
    const auto before = kasumi::test::read_binary(database);

    const auto result = execute_initial_sync(environment);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(kasumi::test::read_binary(database), before);
}

TEST(ApplicationExecuteTest,
     MalformedRetentionFailsBeforeKeyLockOrTransportPreparation) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-execute-retention");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    std::filesystem::create_directories(app);
    kasumi::test::write_text(
        app / "config.toml",
        "version = 1\n[profiles.demo]\nlocal_dir = '" +
            kasumi::test::workspace_path(workspace, "local").string() +
            "'\nremote_dir = 'remote:root'\nmin_history_depth = 4097\n"
            "min_history_age_hours = 6\nkey_storage = 'file'\n");

    const auto result =
        kasumi::application::execute({Request{Operation::Preview, "demo"},
                                      Credentials{NoCredentials{}},
                                      ExecutionEnvironment{app}});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::RuntimeFailure);
    EXPECT_FALSE(std::filesystem::exists(app / "profiles"));
}

TEST(ApplicationExecuteTest, SyncCompletesItsPlanBeforeReportingPublication) {
    using kasumi::application::Activity;
    using kasumi::application::ActivityProgress;
    using kasumi::application::SyncCompleted;
    using kasumi::application::SyncProgress;
    using kasumi::application::SyncStage;

    auto workspace =
        kasumi::test::make_temp_workspace("application-sync-public");
    write_profile(workspace);
    ASSERT_TRUE(std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "local/nested")));
    kasumi::test::write_text(
        kasumi::test::workspace_path(workspace, "local/nested/child.txt"),
        "child");
    kasumi::test::write_text(
        kasumi::test::workspace_path(workspace, "local/root.txt"), "root");

    std::vector<SyncProgress> progress;
    std::optional<ActivityProgress> preparation;
    std::uint64_t upload_stage = 0;
    std::uint64_t announced_upload_bytes = 0;
    const auto result = kasumi::application::execute(
        {Request{Operation::Sync, "demo"},
         Credentials{key()},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")},
         [&](const auto& event) {
             if (const auto* sync = std::get_if<SyncProgress>(&event)) {
                 progress.push_back(*sync);
             } else if (const auto* activity =
                            std::get_if<ActivityProgress>(&event)) {
                 if (activity->activity == Activity::PreparingPlan) {
                     preparation = *activity;
                 } else if (activity->activity == Activity::Uploading &&
                            activity->stage_id != upload_stage) {
                     upload_stage = activity->stage_id;
                     EXPECT_EQ(activity->bytes, 0U);
                     EXPECT_GT(activity->total_bytes.value_or(0), 0U);
                     announced_upload_bytes +=
                         activity->total_bytes.value_or(0);
                 }
             }
         }});
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto& completed = std::get<SyncCompleted>(result->data);
    ASSERT_TRUE(completed.published);
    ASSERT_GT(completed.total, 1U);
    ASSERT_TRUE(preparation);
    EXPECT_EQ(preparation->total_objects, completed.total);
    EXPECT_EQ(preparation->objects, completed.total);
    EXPECT_GT(completed.wire_upload_bytes, 0U);
    EXPECT_EQ(announced_upload_bytes, completed.wire_upload_bytes);
    std::uint32_t last_applied = 0;
    const auto publish = std::ranges::find(
        progress, SyncStage::Publishing, &SyncProgress::stage);
    ASSERT_NE(publish, progress.end());
    const auto apply = std::ranges::find(
        progress, SyncStage::Applying, &SyncProgress::stage);
    ASSERT_NE(apply, publish);
    ASSERT_NE(apply, progress.end());
    EXPECT_EQ(apply->applied_items, 0U);
    for (auto item = progress.begin(); item != publish; ++item) {
        if (item->stage == SyncStage::Applying) {
            EXPECT_EQ(item->total_items, completed.total);
            EXPECT_GE(item->applied_items.value_or(0), last_applied);
            last_applied = item->applied_items.value_or(0);
        }
    }
    EXPECT_EQ(last_applied, completed.total);
    EXPECT_EQ(publish->total_items, completed.total);
    EXPECT_EQ(publish->applied_items, completed.total);
    const auto finalize = std::ranges::find(
        publish, progress.end(), SyncStage::Finalizing, &SyncProgress::stage);
    ASSERT_NE(finalize, progress.end());
    EXPECT_EQ(finalize->total_items, completed.total);
    EXPECT_EQ(finalize->applied_items, completed.total);
}

TEST(ApplicationExecuteTest,
     GarbageCollectRunsThroughThePublicApplicationBoundary) {
    using kasumi::application::GarbageCollectProgress;
    using kasumi::application::GarbageCollectStage;
    auto workspace = kasumi::test::make_temp_workspace("application-gc-public");
    write_profile(workspace);
    ASSERT_TRUE(std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "local")));
    std::string orphan_content;
    seed_remote_history(workspace, orphan_content);
    ASSERT_FALSE(orphan_content.empty());

    std::optional<std::size_t> listed;
    std::size_t confirmed = 0;
    const auto result = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .gc_min_age_hours = 0},
         Credentials{key()},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")},
         [&](const auto& event) {
             if (const auto* progress =
                     std::get_if<GarbageCollectProgress>(&event)) {
                 if (progress->listed_objects) {
                     listed = progress->listed_objects;
                 }
                 if (progress->stage == GarbageCollectStage::Applying) {
                     confirmed = progress->removed_objects;
                 }
             }
         }});
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto* completed = std::get_if<GarbageCollectCompleted>(&result->data);
    ASSERT_NE(completed, nullptr);
    EXPECT_EQ(completed->candidate_objects, 1U);
    EXPECT_EQ(completed->removed_objects, 1U);
    EXPECT_FALSE(completed->analysis_only);
    EXPECT_GT(listed.value_or(0), completed->candidate_objects);
    EXPECT_EQ(confirmed, completed->removed_objects);
    EXPECT_GT(completed->removal_elapsed.count(), 0);
}

// PARTIAL-R05: a candidate mutated after the single authenticated observation
// is no longer revalidated (cooperative exclusivity). The public partial
// diagnostic is exercised by a genuine REMOVE failure instead.
TEST(ApplicationExecuteTest,
     GarbageCollectPartialFailureKeepsPublicDiagnostics) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-gc-public-partial");
    write_profile(workspace);
    ASSERT_TRUE(std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "local")));
    std::string orphan_content;
    seed_remote_history(workspace, orphan_content);
    ASSERT_FALSE(orphan_content.empty());

    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "remote").string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    ASSERT_TRUE(kasumi::transport::initialize(*opened));
    std::vector<std::string> identifiers{orphan_content};
    for (std::size_t index = 0; index < 99; ++index) {
        const auto contents = "public-partial-" + std::to_string(index);
        identifiers.push_back(
            put_application_content(workspace,
                                    *opened,
                                    contents,
                                    "public-partial-" + std::to_string(index)));
    }
    std::ranges::sort(identifiers);
    ASSERT_EQ(identifiers.size(), 100U);
    const auto target = identifiers[36];
    const auto target_path =
        kasumi::test::workspace_path(workspace, "remote") / target;
    bool corrupted = false;

    const auto result = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .gc_min_age_hours = 0},
         Credentials{key()},
         ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")},
         [&](const kasumi::application::ExecutionProgress& progress) {
             const auto* gc =
                 std::get_if<kasumi::application::GarbageCollectProgress>(
                     &progress);
             if (corrupted || gc == nullptr ||
                 gc->stage !=
                     kasumi::application::GarbageCollectStage::Applying ||
                 gc->removed_objects != 36U) {
                 return;
             }
             corrupted = true;
             const std::array<std::byte, 4> garbage{std::byte{0xde},
                                                    std::byte{0xad},
                                                    std::byte{0xbe},
                                                    std::byte{0xef}};
             try {
                 std::error_code ignored;
                 std::filesystem::remove(target_path, ignored);
                 std::filesystem::create_directories(target_path);
                 kasumi::test::write_binary(target_path / "blocker", garbage);
             } catch (...) {
             }
         }});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().operation, Operation::GarbageCollect);
    EXPECT_EQ(result.error().code, ErrorCode::GarbageCollectionFailure);
    ASSERT_TRUE(result.error().garbage_collection.has_value());
    const auto& diagnostic = *result.error().garbage_collection;
    EXPECT_EQ(diagnostic.candidate_objects, 100U);
    EXPECT_EQ(diagnostic.confirmed_removed, 36U);
    EXPECT_EQ(diagnostic.failed_identifier, std::optional<std::string>{target});
    EXPECT_EQ(diagnostic.stage,
              kasumi::application::GarbageCollectStage::Applying);
    ASSERT_TRUE(diagnostic.transport_error.has_value());
    EXPECT_EQ(diagnostic.mutation_state,
              kasumi::application::GarbageCollectMutationState::Uncertain);
    EXPECT_TRUE(diagnostic.barrier_release_attempted);
    EXPECT_TRUE(diagnostic.barrier_release_confirmed);
}

TEST(ApplicationExecuteTest, ProfileLockRejectsOverlappingExecution) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-profile-lock");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(std::filesystem::create_directories(profile.local_dir));
    ASSERT_TRUE(std::filesystem::create_directories(profile.remote_dir));
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));

    auto acquired = kasumi::platform::acquire_profile_lock(
        environment.app_data_dir / "profile-demo.lock");
    ASSERT_TRUE(acquired.has_value()) << acquired.error();
    auto held = *acquired;

    const auto blocked = kasumi::application::execute(
        {Request{Operation::Status, "demo"}, Credentials{key()}, environment});
    ASSERT_FALSE(blocked.has_value());
    EXPECT_EQ(blocked.error().code, ErrorCode::RuntimeFailure);
    EXPECT_TRUE(blocked.error().lock_busy);
    EXPECT_EQ(blocked.error().detail,
              "profile is already in use by another execution");

    ASSERT_TRUE(kasumi::state_storage::record_execution_start(
        environment.app_data_dir / "profiles/demo/db.sqlite",
        kasumi::state_storage::LocalExecutionRecord{
            .execution_id = "active-gc-exec",
            .operation =
                kasumi::state_storage::LocalOperationKind::GarbageCollect,
            .machine_id_hex = std::string(32, 'b'),
            .machine_name = "HostB",
            .started_at = 1700000300,
        }));
    const auto blocked_with_op = kasumi::application::execute(
        {Request{Operation::Status, "demo"}, Credentials{key()}, environment});
    ASSERT_FALSE(blocked_with_op.has_value());
    EXPECT_TRUE(blocked_with_op.error().lock_busy);
    EXPECT_EQ(blocked_with_op.error().detail,
              "profile is already in use by another execution");

    kasumi::platform::release_profile_lock(held);
    const auto allowed = kasumi::application::execute(
        {Request{Operation::Status, "demo"}, Credentials{key()}, environment});
    ASSERT_TRUE(allowed.has_value()) << allowed.error().detail;
}

TEST(ApplicationExecuteTest, WipeOperationIsIdempotentAndClearsKey) {
    kasumi::application::detail::OperationContext context{};
    std::fill(context.key.begin(), context.key.end(), 0xa5U);
    context.summary = summary();
    context.has_remote_history_objects = true;

    kasumi::application::detail::wipe_operation(context);
    EXPECT_TRUE(std::ranges::all_of(context.key, [](std::uint8_t value) {
        return value == 0;
    }));
    EXPECT_EQ(context.summary.remote_dir, "remote");
    EXPECT_FALSE(context.has_remote_history_objects);

    kasumi::application::detail::wipe_operation(context);
    EXPECT_TRUE(std::ranges::all_of(context.key, [](std::uint8_t value) {
        return value == 0;
    }));
}

TEST(ApplicationExecuteTest,
     PrepareOperationWipesKeyWhenTransportOpeningFails) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-prepare-cleanup");
    const ExecutionEnvironment environment{
        kasumi::test::workspace_path(workspace, "app")};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(kasumi::application::create_profile(
        environment, profile, MasterKeyHex{std::string(64, '5')}));
    kasumi::test::write_text(
        kasumi::test::workspace_path(workspace, "app/config.toml"),
        "version = 1\n[profiles.demo]\nlocal_dir = '" +
            profile.local_dir.string() +
            "'\nremote_dir = 'rclone:'\nmin_history_depth = 5\n"
            "min_history_age_hours = 6\nkey_storage = 'file'\n");

    kasumi::application::detail::OperationContext context{};
    const auto prepared = kasumi::application::detail::prepare_operation(
        {Request{Operation::Preview, "demo"},
         Credentials{MasterKeyHex{std::string(64, '5')}},
         environment},
        context);

    ASSERT_FALSE(prepared.has_value());
    EXPECT_EQ(prepared.error().code, ErrorCode::RuntimeFailure);
    EXPECT_TRUE(std::ranges::all_of(context.key, [](std::uint8_t value) {
        return value == 0;
    }));
    kasumi::application::detail::wipe_operation(context);
}

TEST(ApplicationExecuteTest, InitialSyncRejectsSymlinkAtDatabasePath) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-symlink");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const ExecutionEnvironment environment{app};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(std::filesystem::create_directories(profile.local_dir));
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto database = app / "profiles/demo/db.sqlite";
    const auto target = app / "profiles/demo/target.sqlite";
    ASSERT_TRUE(std::filesystem::remove(database));

    // Test 1: Dangling symlink
    std::error_code ec;
    std::filesystem::create_symlink(target, database, ec);
    if (ec) {
        GTEST_SKIP() << "Symlink creation not supported without elevation: "
                     << ec.message();
    }
    const auto dangling_result = execute_initial_sync(environment);
    EXPECT_FALSE(dangling_result.has_value());
    EXPECT_TRUE(
        std::filesystem::is_symlink(std::filesystem::symlink_status(database)));
    EXPECT_FALSE(std::filesystem::exists(target));

    // Test 2: Symlink pointing to a valid database
    ASSERT_TRUE(kasumi::state_storage::initialize(target));
    const auto valid_symlink_result = execute_initial_sync(environment);
    EXPECT_FALSE(valid_symlink_result.has_value());
    EXPECT_TRUE(
        std::filesystem::is_symlink(std::filesystem::symlink_status(database)));
}

TEST(ApplicationExecuteTest, InitialSyncRejectsDirectoryAtDatabasePath) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-sync-dir-db");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const ExecutionEnvironment environment{app};
    const Profile profile{
        "demo",
        kasumi::test::workspace_path(workspace, "local"),
        kasumi::test::workspace_path(workspace, "remote").string()};
    ASSERT_TRUE(std::filesystem::create_directories(profile.local_dir));
    ASSERT_TRUE(
        kasumi::application::create_profile(environment, profile, key()));
    const auto database = app / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(database));
    ASSERT_TRUE(std::filesystem::create_directories(database));

    const auto result = execute_initial_sync(environment);
    EXPECT_FALSE(result.has_value());
    EXPECT_TRUE(std::filesystem::is_directory(database));
}

TEST(ApplicationExecuteTest,
     InitialSyncRejectsCorruptHeadMarkerPayloadWithoutCreatingDatabase) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-corrupt-head");
    const auto app_a = kasumi::test::workspace_path(workspace, "app_a");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env_a{app_a};
    const Profile profile_a{"demo", local_a, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    kasumi::test::write_text(local_a / "file.txt", "content");
    ASSERT_TRUE(kasumi::application::create_profile(env_a, profile_a, key()));
    ASSERT_TRUE(kasumi::application::execute({Request{Operation::Sync, "demo"},
                                              Credentials{NoCredentials{}},
                                              env_a}));

    // Find head marker on remote and corrupt its contents
    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto list = kasumi::transport::list(*opened);
    ASSERT_TRUE(list.has_value());
    std::string head_marker_id;
    for (const auto& id : *list) {
        if (id.starts_with(layout.heads_prefix)) {
            head_marker_id = id;
            break;
        }
    }
    ASSERT_FALSE(head_marker_id.empty());
    kasumi::test::write_text(remote / head_marker_id, "corrupted-head-payload");

    // Client B attempts to join with --initial
    const auto app_b = kasumi::test::workspace_path(workspace, "app_b");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const ExecutionEnvironment env_b{app_b};
    const Profile profile_b{"demo", local_b, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    ASSERT_TRUE(kasumi::application::create_profile(env_b, profile_b, key()));
    const auto db_b = app_b / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(db_b));

    const auto result = execute_initial_sync(env_b);
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(std::filesystem::exists(db_b));
}

TEST(ApplicationExecuteTest,
     InitialSyncRejectsHeadReferencingMissingCommitWithoutCreatingDatabase) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-initial-missing-commit");
    const auto app_a = kasumi::test::workspace_path(workspace, "app_a");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env_a{app_a};
    const Profile profile_a{"demo", local_a, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    kasumi::test::write_text(local_a / "file.txt", "content");
    ASSERT_TRUE(kasumi::application::create_profile(env_a, profile_a, key()));
    ASSERT_TRUE(kasumi::application::execute({Request{Operation::Sync, "demo"},
                                              Credentials{NoCredentials{}},
                                              env_a}));

    // Remove commit file from remote
    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto list = kasumi::transport::list(*opened);
    ASSERT_TRUE(list.has_value());
    for (const auto& id : *list) {
        if (id.starts_with(layout.commits_prefix)) {
            ASSERT_TRUE(std::filesystem::remove(remote / id));
        }
    }

    // Client B attempts to join with --initial
    const auto app_b = kasumi::test::workspace_path(workspace, "app_b");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const ExecutionEnvironment env_b{app_b};
    const Profile profile_b{"demo", local_b, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    ASSERT_TRUE(kasumi::application::create_profile(env_b, profile_b, key()));
    const auto db_b = app_b / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(db_b));

    const auto result = execute_initial_sync(env_b);
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(std::filesystem::exists(db_b));
}

TEST(ApplicationExecuteTest,
     InitialSyncEnrollmentDoesNotAuditOrDownloadOrphanContent) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-enroll-no-orphan-audit");
    const auto app_a = kasumi::test::workspace_path(workspace, "app_a");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env_a{app_a};
    const Profile profile_a{"demo", local_a, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_a));
    kasumi::test::write_text(local_a / "file_a.txt", "content-from-a");
    ASSERT_TRUE(kasumi::application::create_profile(env_a, profile_a, key()));
    ASSERT_TRUE(kasumi::application::execute({Request{Operation::Sync, "demo"},
                                              Credentials{NoCredentials{}},
                                              env_a}));

    // Place an orphan content on remote with corrupted content bytes
    // (If enrollment tried to audit/verify it, decryption/verification would
    // fail or crash)
    const std::string orphan_text = "orphan-content-that-matches-b";
    const auto orphan_hash = kasumi::hasher::hash_string(orphan_text);
    const auto orphan_id =
        kasumi::crypto::content_identifier(application_key(), orphan_hash);
    kasumi::test::write_text(remote / orphan_id,
                             "corrupted-ciphertext-for-orphan");

    // Client B enrolls with --initial, having a local file that matches the
    // orphan content
    const auto app_b = kasumi::test::workspace_path(workspace, "app_b");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const ExecutionEnvironment env_b{app_b};
    const Profile profile_b{"demo", local_b, remote.string()};
    ASSERT_TRUE(std::filesystem::create_directories(local_b));
    kasumi::test::write_text(local_b / "orphan_b.txt", orphan_text);
    ASSERT_TRUE(kasumi::application::create_profile(env_b, profile_b, key()));
    const auto db_b = app_b / "profiles/demo/db.sqlite";
    ASSERT_TRUE(std::filesystem::remove(db_b));

    // Enrollment must NOT speculatively audit the orphan content.
    // Instead it must treat orphan_b.txt as normal new local content and upload
    // it.
    const auto result = execute_initial_sync(env_b);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
}

TEST(ApplicationExecuteTest, RemoveBarrierRequiresConfirmAbandonedFlag) {
    auto workspace =
        kasumi::test::make_temp_workspace("exec-barrier-confirm-req");
    write_profile(workspace);
    const auto env =
        ExecutionEnvironment{kasumi::test::workspace_path(workspace, "app")};

    const auto result = kasumi::application::execute(
        {Request{.operation = Operation::RemoveBarrier,
                 .profile_name = "demo",
                 .confirm_abandoned = false},
         Credentials{key()},
         env});
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().detail.find("--confirm-abandoned is required"),
              std::string::npos);
}

TEST(ApplicationExecuteTest, RemoveBarrierOperatesWithMissingLocalDatabase) {
    auto workspace =
        kasumi::test::make_temp_workspace("exec-barrier-missing-db");
    write_profile(workspace);
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const auto env = ExecutionEnvironment{app};

    // Remove SQLite database to simulate corrupted/missing local db
    const auto db = app / "profiles/demo/db.sqlite";
    std::filesystem::remove(db);
    ASSERT_FALSE(std::filesystem::exists(db));

    // Place abandoned barrier in remote
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto barrier_id =
        layout.barriers_prefix + "0123456789abcdef0123456789abcdef";
    const auto barrier_path = remote / barrier_id;
    std::filesystem::create_directories(barrier_path.parent_path());
    kasumi::test::write_text(
        barrier_path, "kasumi-gc-v1:barrier:0123456789abcdef0123456789abcdef");

    const auto result = kasumi::application::execute(
        {Request{.operation = Operation::RemoveBarrier,
                 .profile_name = "demo",
                 .confirm_abandoned = true},
         Credentials{key()},
         env});
    ASSERT_TRUE(result.has_value()) << (result ? "" : result.error().detail);
    const auto* completed =
        std::get_if<kasumi::application::ManualBarrierRemovalCompleted>(
            &result->data);
    ASSERT_NE(completed, nullptr);
    EXPECT_EQ(completed->outcome,
              kasumi::application::BarrierRemovalOutcome::Removed);
    EXPECT_FALSE(std::filesystem::exists(barrier_path));
}

TEST(ApplicationExecuteTest, RemoveBarrierFailurePreservesDiagnosticContext) {
    auto workspace = kasumi::test::make_temp_workspace("exec-barrier-diag");
    write_profile(workspace);
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const auto env = ExecutionEnvironment{app};

    // Place corrupt barrier on remote
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto barrier_id =
        layout.barriers_prefix + "0123456789abcdef0123456789abcdef";
    const auto barrier_path = remote / barrier_id;
    std::filesystem::create_directories(barrier_path.parent_path());
    kasumi::test::write_text(barrier_path, "corrupt-payload");

    const auto result = kasumi::application::execute(
        {Request{.operation = Operation::RemoveBarrier,
                 .profile_name = "demo",
                 .confirm_abandoned = true},
         Credentials{key()},
         env});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::application::ErrorCode::BarrierRemovalFailure);
    ASSERT_TRUE(result.error().barrier_removal.has_value());
    EXPECT_EQ(result.error().barrier_removal->barrier_identifier, barrier_id);
    EXPECT_EQ(result.error().barrier_removal->stage,
              kasumi::application::BarrierRemovalStage::ValidatingPayload);
    EXPECT_EQ(result.error().barrier_removal->mutation_state,
              kasumi::application::BarrierRemovalMutationState::NotAttempted);
}

TEST(ApplicationExecuteTest,
     MemoryModeRequiresPasswordPairAndSwitchingStorageRequiresSetProfileKey) {
    auto workspace =
        kasumi::test::make_temp_workspace("exec-key-storage-modes");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{app};
    const Profile profile{.name = "demo",
                          .local_dir = local,
                          .remote_dir = remote.string(),
                          .key_storage =
                              kasumi::application::KeyStorage::Memory};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "note.txt", "hello-memory");
    const kasumi::application::PasswordPair pass_pair{"memory-secret-pass",
                                                      "memory-secret-salt-16"};
    ASSERT_TRUE(kasumi::application::create_profile(env, profile, pass_pair));
    EXPECT_FALSE(std::filesystem::exists(app / "profiles/demo/key.bin"));

    const auto no_creds = kasumi::application::execute(
        {Request{.operation = Operation::Sync, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env});
    ASSERT_FALSE(no_creds.has_value());
    EXPECT_EQ(no_creds.error().code,
              kasumi::application::ErrorCode::CredentialFailure);

    const auto with_pass = kasumi::application::execute(
        {Request{.operation = Operation::Sync, .profile_name = "demo"},
         Credentials{pass_pair},
         env});
    ASSERT_TRUE(with_pass.has_value())
        << (with_pass ? "" : with_pass.error().detail);
    EXPECT_FALSE(std::filesystem::exists(app / "profiles/demo/key.bin"));

    // Switch config.toml key_storage to "file"; missing key must report error
    // until set_profile_key re-enters it.
    const auto config_path = app / "config.toml";
    auto config_text = kasumi::test::read_text(config_path);
    const auto dq = config_text.find("\"memory\"");
    const auto sq = config_text.find("'memory'");
    if (dq != std::string::npos) {
        config_text.replace(dq, 8, "\"file\"");
    } else {
        ASSERT_NE(sq, std::string::npos) << config_text;
        config_text.replace(sq, 8, "'file'");
    }
    kasumi::test::write_text(config_path, config_text);

    const auto missing_file = kasumi::application::execute(
        {Request{.operation = Operation::Status, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env});
    ASSERT_FALSE(missing_file.has_value());
    EXPECT_NE(missing_file.error().detail.find("kasumi key"),
              std::string::npos);

    ASSERT_TRUE(kasumi::application::set_profile_key(env, "demo", pass_pair));
    const auto restored = kasumi::application::execute(
        {Request{.operation = Operation::Status, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env});
    ASSERT_TRUE(restored.has_value())
        << (restored ? "" : restored.error().detail);
}

TEST(ApplicationExecuteTest, RepackRejectsInvalidFlagsOnOtherOperations) {
    auto workspace = kasumi::test::make_temp_workspace("exec-repack-flags");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};

    for (const auto& req : {
             Request{.operation = Operation::Sync,
                     .profile_name = "demo",
                     .dry_run = true},
             Request{.operation = Operation::Sync,
                     .profile_name = "demo",
                     .reclaim_dirty = true},
             Request{.operation = Operation::Sync,
                     .profile_name = "demo",
                     .confirm = true},
             Request{.operation = Operation::ResolveMissing,
                     .profile_name = "demo",
                     .confirm = true,
                     .dry_run = true},
         }) {
        const auto res = kasumi::application::execute(
            {req, Credentials{NoCredentials{}}, env});
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, ErrorCode::RuntimeFailure);
    }
}

TEST(ApplicationExecuteTest, RepackRunsDryRunAndPublishThroughPublicBoundary) {
    auto workspace = kasumi::test::make_temp_workspace("exec-repack-public");
    const auto app = kasumi::test::workspace_path(workspace, "app");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{app};
    const Profile profile{.name = "demo",
                          .local_dir = local,
                          .remote_dir = remote.string(),
                          .key_storage = kasumi::application::KeyStorage::File};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(remote));
    ASSERT_TRUE(kasumi::application::create_profile(env, profile, key()));

    const auto write_settled = [](const std::filesystem::path& path,
                                  std::string_view text) {
        kasumi::test::write_text(path, text);
        const auto settled = std::filesystem::file_time_type::clock::now() -
                             std::chrono::seconds{2};
        ASSERT_TRUE(
            kasumi::platform::metadata::set_last_write_time(path, settled));
    };

    write_settled(local / "alpha.txt", "first loose small file payload");
    const auto sync1 = kasumi::application::execute(
        {Request{.operation = Operation::Sync, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env});
    ASSERT_TRUE(sync1.has_value()) << sync1.error().detail;

    write_settled(local / "beta.txt", "second loose small file payload");
    const auto sync2 = kasumi::application::execute(
        {Request{.operation = Operation::Sync, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env});
    ASSERT_TRUE(sync2.has_value()) << sync2.error().detail;

    const auto dry =
        kasumi::application::execute({Request{.operation = Operation::Repack,
                                              .profile_name = "demo",
                                              .dry_run = true},
                                      Credentials{NoCredentials{}},
                                      env});
    ASSERT_TRUE(dry.has_value()) << dry.error().detail;
    const auto* dry_data = std::get_if<RepackCompleted>(&dry->data);
    ASSERT_NE(dry_data, nullptr);
    EXPECT_TRUE(dry_data->dry_run);
    EXPECT_TRUE(dry_data->actionable);
    EXPECT_FALSE(dry_data->published);
    EXPECT_EQ(dry_data->source_loose_blobs, 2U);
    EXPECT_EQ(dry_data->new_packs, 1U);
    EXPECT_EQ(dry_data->repacked_blobs, 2U);
    EXPECT_EQ(dry_data->wire_upload_bytes, 0U);
    EXPECT_EQ(dry_data->physical_objects_uploaded, 0U);

    bool saw_activity = false;
    const auto run = kasumi::application::execute(
        {Request{.operation = Operation::Repack, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env,
         [&](const kasumi::application::ExecutionProgress& event) {
             if (std::holds_alternative<kasumi::application::ActivityProgress>(
                     event)) {
                 saw_activity = true;
             }
         }});
    ASSERT_TRUE(run.has_value()) << run.error().detail;
    const auto* run_data = std::get_if<RepackCompleted>(&run->data);
    ASSERT_NE(run_data, nullptr);
    EXPECT_FALSE(run_data->dry_run);
    EXPECT_TRUE(run_data->actionable);
    EXPECT_TRUE(run_data->published);
    EXPECT_EQ(run_data->new_packs, 1U);
    EXPECT_EQ(run_data->repacked_blobs, 2U);
    EXPECT_GT(run_data->wire_upload_bytes, 0U);
    EXPECT_GT(run_data->physical_objects_uploaded, 0U);
    EXPECT_FALSE(run_data->published_commit_id.empty());
    EXPECT_GE(run_data->published_height, 2U);
    EXPECT_TRUE(saw_activity);

    const auto noop = kasumi::application::execute(
        {Request{.operation = Operation::Repack, .profile_name = "demo"},
         Credentials{NoCredentials{}},
         env});
    ASSERT_TRUE(noop.has_value()) << noop.error().detail;
    const auto* noop_data = std::get_if<RepackCompleted>(&noop->data);
    ASSERT_NE(noop_data, nullptr);
    EXPECT_FALSE(noop_data->actionable);
    EXPECT_FALSE(noop_data->published);

    const auto checked = kasumi::application::execute(
        {Request{Operation::Fsck, "demo"}, Credentials{NoCredentials{}}, env});
    ASSERT_TRUE(checked.has_value()) << checked.error().detail;
}

TEST(ApplicationExecuteTest,
     MaintenanceAuditAndPostSyncAuditFailureTrackRemoteAndLocalActivity) {
    auto workspace = kasumi::test::make_temp_workspace("exec-activity-audit");
    write_profile(workspace);
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "item.txt", "audit-item");

    const auto sync1 = kasumi::application::execute(
        {Request{Operation::Sync, "demo"}, Credentials{key()}, env});
    ASSERT_TRUE(sync1.has_value()) << sync1.error().detail;

    // Plant a stray object inside the control namespace on remote -> Sync with
    // --audit-inventory succeeds on sync step then fails audit; recorded
    // distinctly in DB.
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto stray_path = remote / (layout.gc_prefix + "stray-object");
    std::error_code dir_ec;
    std::filesystem::create_directories(stray_path.parent_path(), dir_ec);
    ASSERT_FALSE(dir_ec) << dir_ec.message();
    kasumi::test::write_text(stray_path, "foreign");
    const auto audit_sync =
        kasumi::application::execute({Request{.operation = Operation::Sync,
                                              .profile_name = "demo",
                                              .audit_inventory = true},
                                      Credentials{key()},
                                      env});
    ASSERT_FALSE(audit_sync.has_value());
    EXPECT_EQ(audit_sync.error().code, ErrorCode::InventoryAuditFailure);
    EXPECT_TRUE(audit_sync.error().sync_completed.has_value());

    const auto activity =
        kasumi::application::inspect_profile_activity(env, "demo");
    ASSERT_TRUE(activity.last_attempt.has_value());
    EXPECT_EQ(activity.last_attempt->status,
              kasumi::application::ProfileExecutionStatus::Failed);
    EXPECT_EQ(activity.last_attempt->stage, "audit");
    EXPECT_NE(
        activity.last_attempt->flags &
            kasumi::application::profile_execution_flag_audit_failed_after_sync,
        0U);
    ASSERT_TRUE(activity.last_complete_sync.has_value());
    EXPECT_EQ(activity.last_complete_sync->status,
              kasumi::application::ProfileExecutionStatus::Succeeded);
    EXPECT_FALSE(activity.last_attempt->commit_id.empty());
    EXPECT_EQ(activity.last_attempt->commit_id,
              activity.last_complete_sync->commit_id);
}

TEST(ApplicationExecuteTest,
     BestEffortActivityPublishFailureSetsWarningAndPendingPublishState) {
    auto workspace =
        kasumi::test::make_temp_workspace("exec-activity-publish-warning");
    write_profile(workspace);
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    // A regular file named after the keyed activity root blocks creating
    // <activity_ns>/<v1_ns>/*.act while leaving barrier checks and
    // RemoveBarrier intact.
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const auto act_root =
        layout.activity_prefix.substr(0, layout.activity_prefix.find('/'));
    kasumi::test::write_text(remote / act_root, "blocker");

    const auto res = kasumi::application::execute(
        {Request{.operation = Operation::RemoveBarrier,
                 .profile_name = "demo",
                 .confirm_abandoned = true},
         Credentials{key()},
         env});
    ASSERT_TRUE(res.has_value()) << res.error().detail;
    EXPECT_TRUE(res->activity_publish_warning.has_value());

    const auto activity =
        kasumi::application::inspect_profile_activity(env, "demo");
    ASSERT_TRUE(activity.last_attempt.has_value());
    EXPECT_EQ(activity.last_attempt->operation,
              kasumi::application::ProfileOperationKind::RemoveBarrier);
    EXPECT_EQ(activity.last_attempt->status,
              kasumi::application::ProfileExecutionStatus::Succeeded);
    EXPECT_EQ(activity.last_attempt->remote_publish_state,
              kasumi::application::ProfileRemotePublishState::Pending);
}

TEST(ApplicationExecuteTest,
     GcDryRunAnalyzesCandidatesWithoutDeletingOrPublishingActivity) {
    auto workspace = kasumi::test::make_temp_workspace("exec-gc-dry-run");
    write_profile(workspace);
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "item.txt", "gc-dry-run-item");

    const auto sync1 = kasumi::application::execute(
        {Request{Operation::Sync, "demo"}, Credentials{key()}, env});
    ASSERT_TRUE(sync1.has_value()) << sync1.error().detail;

    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    const auto key_bytes = application_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key_bytes);
    const auto orphan_id =
        kasumi::application::history_storage::content_object(
            layout,
            kasumi::crypto::content_identifier(
                key_bytes, kasumi::hasher::hash_string("unreferenced-orphan-payload")));
    const auto orphan_src =
        kasumi::test::workspace_path(workspace, "orphan.bin");
    kasumi::test::write_text(orphan_src, "unreferenced-orphan-bytes");
    ASSERT_TRUE(kasumi::transport::put(*opened, orphan_src, orphan_id));

    const auto dry = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .dry_run = true,
                 .gc_min_age_hours = 0},
         Credentials{key()},
         env});
    ASSERT_TRUE(dry.has_value()) << dry.error().detail;
    const auto* gc = std::get_if<GarbageCollectCompleted>(&dry->data);
    ASSERT_NE(gc, nullptr);
    EXPECT_TRUE(gc->dry_run);
    EXPECT_FALSE(gc->analysis_only);
    EXPECT_EQ(gc->candidate_objects, 1U);
    EXPECT_EQ(gc->candidate_content_objects, 1U);
    EXPECT_EQ(gc->candidate_commit_variants, 0U);
    EXPECT_EQ(gc->candidate_activities, 0U);
    EXPECT_EQ(gc->removed_objects, 0U);

    // Orphan remains present, no barrier remains, and no activity was
    // published.
    EXPECT_EQ(kasumi::transport::presence(*opened, orphan_id).value(),
              kasumi::transport::Presence::Present);
    const auto barriers = kasumi::application::history_storage::
        maintenance_protocol::active_barriers(*opened, layout);
    ASSERT_TRUE(barriers.has_value());
    EXPECT_TRUE(barriers->empty());
    const auto activity =
        kasumi::application::inspect_profile_activity(env, "demo");
    ASSERT_TRUE(activity.last_attempt.has_value());
    EXPECT_EQ(activity.last_attempt->operation,
              kasumi::application::ProfileOperationKind::Sync);

    // Real GC still removes the orphan afterward.
    const auto live_gc = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .gc_min_age_hours = 0},
         Credentials{key()},
         env});
    ASSERT_TRUE(live_gc.has_value()) << live_gc.error().detail;
    const auto* live_data =
        std::get_if<GarbageCollectCompleted>(&live_gc->data);
    ASSERT_NE(live_data, nullptr);
    EXPECT_FALSE(live_data->dry_run);
    EXPECT_EQ(live_data->removed_objects, 1U);
    EXPECT_EQ(kasumi::transport::presence(*opened, orphan_id).value(),
              kasumi::transport::Presence::Absent);
}

TEST(ApplicationExecuteTest, SyncRepairRejectsInvalidCombinations) {
    auto workspace = kasumi::test::make_temp_workspace("exec-repair-invalid");
    write_profile(workspace);
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};

    for (const auto& req : {
             Request{.operation = Operation::Status,
                     .profile_name = "demo",
                     .repair = true},
             Request{.operation = Operation::Sync,
                     .profile_name = "demo",
                     .initial = true,
                     .repair = true},
         }) {
        const auto res =
            kasumi::application::execute({req, Credentials{key()}, env});
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(res.error().code, ErrorCode::RuntimeFailure);
    }
}

TEST(ApplicationExecuteTest,
     SyncRepairReuploadsMissingLooseAndPackedObjectsFromLocalFiles) {
    auto workspace = kasumi::test::make_temp_workspace("exec-sync-repair");
    write_profile(workspace);
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    ASSERT_TRUE(std::filesystem::create_directories(local));

    // > 256 KiB file is stored as a loose Content object; 16 small files
    // trigger Micro-Packing even on local transport (min_pack_blobs == 16 when
    // no backend physical_hash_batch is present).
    std::string loose_payload(300U * 1024U, 'L');
    for (std::size_t i = 0; i < loose_payload.size(); i += 131U) {
        loose_payload[i] = static_cast<char>('A' + (i % 26U));
    }
    kasumi::test::write_text(local / "loose.bin", loose_payload);
    for (int i = 0; i < 16; ++i) {
        kasumi::test::write_text(local /
                                     ("small_" + std::to_string(i) + ".txt"),
                                 "packed-repair-" + std::to_string(i));
    }

    const auto initial = kasumi::application::execute(
        {Request{Operation::Sync, "demo"}, Credentials{key()}, env});
    ASSERT_TRUE(initial.has_value()) << initial.error().detail;

    const auto activity_before =
        kasumi::application::inspect_profile_activity(env, "demo");
    ASSERT_TRUE(activity_before.accepted_commit.has_value());
    const auto head_before = activity_before.accepted_commit->commit_id;

    // Delete both the loose Content object and the Micro-Pack from remote
    // storage.
    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    const auto key_bytes = application_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key_bytes);
    const auto loose_cid =
        kasumi::application::history_storage::content_object(
            layout,
            kasumi::crypto::content_identifier(
                key_bytes, kasumi::hasher::hash_string(loose_payload)));
    ASSERT_EQ(kasumi::transport::presence(*opened, loose_cid).value(),
              kasumi::transport::Presence::Present);
    ASSERT_TRUE(kasumi::transport::remove(*opened, loose_cid));

    auto listed = kasumi::transport::list(*opened);
    ASSERT_TRUE(listed.has_value());
    std::vector<std::string> removed_packs;
    for (const auto& id : *listed) {
        if (kasumi::application::history_storage::is_content_object(layout,
                                                                    id) &&
            id != loose_cid) {
            removed_packs.push_back(id);
            ASSERT_TRUE(kasumi::transport::remove(*opened, id));
        }
    }
    ASSERT_EQ(removed_packs.size(), 1U);

    // Ordinary NOOP sync does not list the full vault or repair unreferenced
    // objects.
    const auto noop = kasumi::application::execute(
        {Request{Operation::Sync, "demo"}, Credentials{key()}, env});
    ASSERT_TRUE(noop.has_value()) << noop.error().detail;
    const auto* noop_sync = std::get_if<SyncCompleted>(&noop->data);
    ASSERT_NE(noop_sync, nullptr);
    EXPECT_EQ(noop_sync->repaired, 0U);
    EXPECT_EQ(kasumi::transport::presence(*opened, loose_cid).value(),
              kasumi::transport::Presence::Absent);

    // --repair lists remote storage, detects missing loose + pack objects, and
    // repairs them.
    const auto repaired =
        kasumi::application::execute({Request{.operation = Operation::Sync,
                                              .profile_name = "demo",
                                              .repair = true},
                                      Credentials{key()},
                                      env});
    ASSERT_TRUE(repaired.has_value()) << repaired.error().detail;
    const auto* repaired_sync = std::get_if<SyncCompleted>(&repaired->data);
    ASSERT_NE(repaired_sync, nullptr);
    EXPECT_EQ(repaired_sync->repaired, 17U);
    EXPECT_FALSE(repaired_sync->published);
    EXPECT_EQ(kasumi::transport::presence(*opened, loose_cid).value(),
              kasumi::transport::Presence::Present);
    EXPECT_EQ(
        kasumi::transport::presence(*opened, removed_packs.front()).value(),
        kasumi::transport::Presence::Present);

    const auto activity_after =
        kasumi::application::inspect_profile_activity(env, "demo");
    ASSERT_TRUE(activity_after.accepted_commit.has_value());
    EXPECT_EQ(activity_after.accepted_commit->commit_id, head_before);

    const auto audit = kasumi::application::execute(
        {Request{Operation::Fsck, "demo"}, Credentials{key()}, env});
    ASSERT_TRUE(audit.has_value()) << audit.error().detail;
}

TEST(ApplicationExecuteTest,
     DiskSpacePreflightEnforcesDownloadAndStagingSpace) {
    using kasumi::Action;
    using kasumi::application::detail::check_sync_disk_space;

    const auto local = std::filesystem::path{"C:/fake/local"};
    const auto profile = std::filesystem::path{"C:/fake/profile"};

    // Plan with Download (1000 bytes) + CopyLocal (500 bytes) requires
    // 1500 + min(1500, 16 MiB) = 3000 bytes on local, and 1000 bytes on
    // staging.
    const auto plan = kasumi::make_sync_plan(
        {
            kasumi::Operation{
                .action = Action::Download, .path = "a.bin", .size = 1000},
            kasumi::Operation{
                .action = Action::CopyLocal, .path = "b.bin", .size = 500},
        },
        1);

    EXPECT_TRUE(check_sync_disk_space(local, profile, plan, [&](const auto&) {
                    return std::optional<std::uint64_t>{4096};
                }).has_value());

    const auto low_local = check_sync_disk_space(
        local,
        profile,
        plan,
        [&](const auto& p) -> std::optional<std::uint64_t> {
            return p == local ? 2999ULL : 4096ULL;
        });
    ASSERT_FALSE(low_local.has_value());
    EXPECT_NE(low_local.error().find("insufficient local disk space"),
              std::string::npos);

    const auto low_staging = check_sync_disk_space(
        local,
        profile,
        plan,
        [&](const auto& p) -> std::optional<std::uint64_t> {
            return p == profile ? 999ULL : 10000ULL;
        });
    ASSERT_FALSE(low_staging.has_value());
    EXPECT_NE(low_staging.error().find("insufficient disk space in profile"),
              std::string::npos);

    // Upload-only plan bypasses download space check even when free space is 0.
    const auto upload_plan = kasumi::make_sync_plan(
        {kasumi::Operation{
            .action = Action::Upload, .path = "up.bin", .size = 5000}},
        1);
    EXPECT_TRUE(
        check_sync_disk_space(local, profile, upload_plan, [](const auto&) {
            return std::optional<std::uint64_t>{0};
        }).has_value());
}

TEST(ApplicationExecuteTest,
     GcDefaultsToSixHourGraceAndSetsRemoteBusyOnWriterOrBarrier) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-gc-default-grace-busy");
    write_profile(workspace);
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    ASSERT_TRUE(std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "local")));
    std::string orphan_content;
    seed_remote_history(workspace, orphan_content);

    // Invalid --min-age combinations fail validation before touching remote.
    for (const auto& bad : {
             Request{.operation = Operation::Status,
                     .profile_name = "demo",
                     .gc_min_age_hours = 0},
             Request{.operation = Operation::GarbageCollect,
                     .profile_name = "demo",
                     .gc_min_age_hours = 8761U},
         }) {
        const auto rejected =
            kasumi::application::execute({bad, Credentials{key()}, env});
        ASSERT_FALSE(rejected.has_value());
        EXPECT_EQ(rejected.error().code, ErrorCode::RuntimeFailure);
    }

    // Default GC defers freshly created orphan under 6h grace period.
    const auto deferred = kasumi::application::execute(
        {Request{Operation::GarbageCollect, "demo"}, Credentials{key()}, env});
    ASSERT_TRUE(deferred.has_value()) << deferred.error().detail;
    const auto* def_gc = std::get_if<GarbageCollectCompleted>(&deferred->data);
    ASSERT_NE(def_gc, nullptr);
    EXPECT_EQ(def_gc->candidate_objects, 0U);
    EXPECT_EQ(def_gc->removed_objects, 0U);
    EXPECT_EQ(def_gc->deferred_recent_objects, 1U);
    EXPECT_EQ(def_gc->min_age_hours, 6U);

    // Active writer blocks GC read-only and marks error.remote_busy.
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "remote").string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    const auto key_bytes = application_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key_bytes);
    const auto stage = kasumi::test::workspace_path(workspace, "writer-stage");
    ASSERT_TRUE(std::filesystem::create_directories(stage));
    auto writer = kasumi::application::history_storage::maintenance_protocol::
        register_writer(*opened, layout, stage);
    ASSERT_TRUE(writer.has_value()) << writer.error().detail;

    const auto busy = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .gc_min_age_hours = 0},
         Credentials{key()},
         env});
    ASSERT_FALSE(busy.has_value());
    EXPECT_TRUE(busy.error().remote_busy);
    const auto barriers = kasumi::application::history_storage::
        maintenance_protocol::active_barriers(*opened, layout);
    ASSERT_TRUE(barriers.has_value());
    EXPECT_TRUE(barriers->empty());

    ASSERT_TRUE(kasumi::application::history_storage::maintenance_protocol::
                    release_registration(*writer));

    // With writer gone and --min-age 0, orphan is reclaimed cleanly.
    const auto reclaimed = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .gc_min_age_hours = 0},
         Credentials{key()},
         env});
    ASSERT_TRUE(reclaimed.has_value()) << reclaimed.error().detail;
    const auto* rec_gc = std::get_if<GarbageCollectCompleted>(&reclaimed->data);
    ASSERT_NE(rec_gc, nullptr);
    EXPECT_EQ(rec_gc->removed_objects, 1U);
    EXPECT_GT(rec_gc->removed_bytes, 0U);
}

TEST(ApplicationExecuteTest, SyncCopyLocalCountsAndRecordsNonNoopStatus) {
    auto workspace =
        kasumi::test::make_temp_workspace("application-copy-local-summary");
    const auto local_a = kasumi::test::workspace_path(workspace, "local_a");
    const auto local_b = kasumi::test::workspace_path(workspace, "local_b");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    std::filesystem::create_directories(local_a);
    std::filesystem::create_directories(local_b);
    std::filesystem::create_directories(remote);

    const ExecutionEnvironment env_a{
        kasumi::test::workspace_path(workspace, "app_a")};
    const ExecutionEnvironment env_b{
        kasumi::test::workspace_path(workspace, "app_b")};
    const auto remote_utf8 = kasumi::platform::path::to_utf8(remote);

    ASSERT_TRUE(kasumi::application::create_profile(
                    env_a,
                    Profile{
                        .name = "peer_a",
                        .local_dir = local_a,
                        .remote_dir = remote_utf8,
                        .key_storage = kasumi::application::KeyStorage::File,
                    },
                    key())
                    .has_value());
    ASSERT_TRUE(kasumi::application::create_profile(
                    env_b,
                    Profile{
                        .name = "peer_b",
                        .local_dir = local_b,
                        .remote_dir = remote_utf8,
                        .key_storage = kasumi::application::KeyStorage::File,
                    },
                    key())
                    .has_value());

    kasumi::test::write_text(local_a / "seed.txt",
                             "shared-copy-local-content-v1");
    ASSERT_TRUE(
        kasumi::application::execute(
            {Request{.operation = Operation::Sync, .profile_name = "peer_a"},
             Credentials{NoCredentials{}},
             env_a})
            .has_value());
    ASSERT_TRUE(
        kasumi::application::execute(
            {Request{.operation = Operation::Sync, .profile_name = "peer_b"},
             Credentials{NoCredentials{}},
             env_b})
            .has_value());

    kasumi::test::write_text(local_a / "duplicate.txt",
                             "shared-copy-local-content-v1");
    ASSERT_TRUE(
        kasumi::application::execute(
            {Request{.operation = Operation::Sync, .profile_name = "peer_a"},
             Credentials{NoCredentials{}},
             env_a})
            .has_value());

    const auto sync_b = kasumi::application::execute(
        {Request{.operation = Operation::Sync, .profile_name = "peer_b"},
         Credentials{NoCredentials{}},
         env_b});
    ASSERT_TRUE(sync_b.has_value()) << sync_b.error().detail;
    const auto* sc = std::get_if<SyncCompleted>(&sync_b->data);
    ASSERT_NE(sc, nullptr);
    EXPECT_EQ(sc->copied, 1U);
    EXPECT_EQ(sc->downloaded, 0U);
    EXPECT_TRUE(std::filesystem::exists(local_b / "duplicate.txt"));

    const auto activity =
        kasumi::application::inspect_profile_activity(env_b, "peer_b");
    ASSERT_TRUE(activity.last_complete_sync.has_value());
    EXPECT_NE(activity.last_complete_sync->status,
              kasumi::application::ProfileExecutionStatus::SucceededNoChanges);
    EXPECT_EQ(
        activity.last_complete_sync->status,
        kasumi::application::ProfileExecutionStatus::SucceededDownloadedOnly);
}

TEST(
    ApplicationExecuteTest,
    WeeklyGcAdvancesEpochReclaimsExpiredLinearHistoryAndPreservesSharedAndLiveData) {
    auto workspace = kasumi::test::make_temp_workspace("exec-weekly-gc-e2e");
    write_profile(workspace);
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto remote = kasumi::test::workspace_path(workspace, "remote");
    const ExecutionEnvironment env{
        kasumi::test::workspace_path(workspace, "app")};
    ASSERT_TRUE(std::filesystem::create_directories(local));

    const auto real_now_tp = std::chrono::system_clock::now();
    const auto real_now = std::chrono::duration_cast<std::chrono::seconds>(
                              real_now_tp.time_since_epoch())
                              .count();

    // Build deterministic >8 MiB payload so FastCDC chunks prefix/middle
    // independently from a trailing slice we mutate in v1.
    std::string chunked_payload(9U * 1024U * 1024U, '\0');
    for (std::size_t i = 0; i < chunked_payload.size(); ++i) {
        chunked_payload[i] =
            static_cast<char>((i * 131U + (i >> 8U) * 17U) & 0xFFU);
    }
    const auto write_chunked_tail = [&](std::string_view tag) {
        std::string bytes = chunked_payload;
        for (std::size_t i = 0; i < tag.size(); ++i) {
            bytes[bytes.size() - 512U + i] = tag[i];
        }
        std::ofstream out(local / "shared_chunked.bin",
                          std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.good());
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        ASSERT_TRUE(out.good());
    };

    const auto sync_at = [&](std::int64_t ts) -> SyncCompleted {
        kasumi::platform::clock::testing::ScopedUnixSecondsOverride clock(ts);
        const auto res = kasumi::application::execute(
            {Request{Operation::Sync, "demo"}, Credentials{key()}, env});
        EXPECT_TRUE(res.has_value()) << (res ? "" : res.error().detail);
        if (!res) {
            return {};
        }
        const auto* completed = std::get_if<SyncCompleted>(&res->data);
        EXPECT_NE(completed, nullptr);
        return completed ? *completed : SyncCompleted{};
    };

    // v0 (height 0) at real_now - 12h: steady 10y-mtime file, exclusive v0
    // file, shared small file, and shared chunked file (tail-v0).
    kasumi::test::write_text(local / "steady_10y.txt", "steady-live-ten-years");
    {
        std::error_code ec;
        std::filesystem::last_write_time(
            local / "steady_10y.txt",
            std::filesystem::file_time_type::clock::now() -
                std::chrono::hours{24LL * 365LL * 10LL},
            ec);
    }
    kasumi::test::write_text(local / "exclusive.txt", "exclusive-content-v0");
    kasumi::test::write_text(local / "shared_small.txt", "shared-live-small");
    kasumi::test::write_text(local / "recent.txt", "recent-v0");
    write_chunked_tail("TAIL-V0");
    sync_at(real_now - 12LL * 3600LL);

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(
            application_key());
    const std::string steady_content_id =
        kasumi::application::history_storage::content_object(
            layout,
            kasumi::crypto::content_identifier(
                application_key(),
                kasumi::hasher::hash_string("steady-live-ten-years")));
    const std::string excl_v0_id =
        kasumi::application::history_storage::content_object(
            layout,
            kasumi::crypto::content_identifier(
                application_key(),
                kasumi::hasher::hash_string("exclusive-content-v0")));
    const std::string excl_v1_id =
        kasumi::application::history_storage::content_object(
            layout,
            kasumi::crypto::content_identifier(
                application_key(),
                kasumi::hasher::hash_string("exclusive-content-v1")));
    const std::string excl_v2_id =
        kasumi::application::history_storage::content_object(
            layout,
            kasumi::crypto::content_identifier(
                application_key(),
                kasumi::hasher::hash_string("exclusive-content-v2")));

    // v1 (height 1) at real_now - 11h: replace exclusive.txt and only the tail
    // of shared_chunked.bin (prefix chunks remain shared with HEAD).
    kasumi::test::write_text(local / "exclusive.txt", "exclusive-content-v1");
    write_chunked_tail("TAIL-V1");
    sync_at(real_now - 11LL * 3600LL);

    // v2 (height 2) at real_now - 10h: replace exclusive.txt again.
    kasumi::test::write_text(local / "exclusive.txt", "exclusive-content-v2");
    sync_at(real_now - 10LL * 3600LL);

    // v3..v7 within the last 2 hours (protected by depth + v2 protected by age
    // since v3 superseded v2 only 2h ago < 6h).
    for (int i = 3; i <= 7; ++i) {
        const std::int64_t age_sec =
            (8 - i) * 20LL * 60LL; // 100m, 80m, 60m, 40m, 20m
        kasumi::test::write_text(local / "recent.txt",
                                 "recent-v" + std::to_string(i));
        sync_at(real_now - age_sec);
    }

    auto opened = kasumi::transport::open_transport(remote.string());
    ASSERT_TRUE(opened.has_value()) << opened.error().message;
    const auto key_bytes = application_key();

    // Capture commit IDs before GC.
    const auto commits_before_res = kasumi::application::inspect(
        {kasumi::application::InspectionRequest{
             .operation =
                 kasumi::application::InspectionOperation::RemoteCommits,
             .profile_name = "demo"},
         Credentials{key()},
         env});
    ASSERT_TRUE(commits_before_res.has_value())
        << commits_before_res.error().detail;
    const auto* commits_before =
        std::get_if<kasumi::application::RemoteCommitsReport>(
            &commits_before_res->payload);
    ASSERT_NE(commits_before, nullptr);
    ASSERT_EQ(commits_before->commits.size(), 8U);

    const auto find_commit_at_height = [&](std::uint64_t h) {
        const auto it =
            std::ranges::find(commits_before->commits,
                              h,
                              &kasumi::application::RemoteCommitInfo::height);
        return it == commits_before->commits.end() ? std::string{}
                                                   : it->commit_id;
    };
    const std::string c0_id = find_commit_at_height(0);
    const std::string c1_id = find_commit_at_height(1);
    const std::string c2_id = find_commit_at_height(2);
    const std::string c7_id = find_commit_at_height(7);
    ASSERT_FALSE(c0_id.empty());
    ASSERT_FALSE(c1_id.empty());
    ASSERT_FALSE(c2_id.empty());
    ASSERT_FALSE(c7_id.empty());

    kasumi::platform::clock::testing::ScopedUnixSecondsOverride now_clock(
        real_now);

    // 1. Dry-run simulates Epoch advancement (0 -> 1, pruning v0 and v1 while
    // anchoring at v2) with zero remote Epoch writes or deletions.
    {
        const auto dry = kasumi::application::execute(
            {Request{.operation = Operation::GarbageCollect,
                     .profile_name = "demo",
                     .dry_run = true,
                     .gc_min_age_hours = 0},
             Credentials{key()},
             env});
        ASSERT_TRUE(dry.has_value()) << dry.error().detail;
        const auto* gc = std::get_if<GarbageCollectCompleted>(&dry->data);
        ASSERT_NE(gc, nullptr);
        EXPECT_TRUE(gc->dry_run);
        EXPECT_TRUE(gc->retention_advancement_planned);
        EXPECT_FALSE(gc->retention_advanced);
        EXPECT_EQ(gc->target_retention_sequence,
                  std::optional<std::uint64_t>{1U});
        EXPECT_EQ(gc->planned_pruned_commits, 2U);
        EXPECT_EQ(gc->candidate_expired_commits, 2U);
        EXPECT_EQ(gc->removed_objects, 0U);
        EXPECT_GE(gc->candidate_content_objects, 2U);

        const auto loaded =
            kasumi::application::history_storage::load_history(
                *opened, key_bytes, kasumi::test::workspace_root(workspace));
        ASSERT_TRUE(loaded.has_value() && loaded->retention.has_value());
        EXPECT_EQ(loaded->retention->reference().sequence, 0U);
        EXPECT_EQ(kasumi::transport::presence(*opened, excl_v0_id).value(),
                  kasumi::transport::Presence::Present);
    }

    // 2. Live GC with default 6h physical grace advances Retention 0 -> 1 via
    // HEAD re-sealing, deferring deletion of recent orphan objects.
    {
        const auto deferred = kasumi::application::execute(
            {Request{.operation = Operation::GarbageCollect,
                     .profile_name = "demo"},
             Credentials{key()},
             env});
        ASSERT_TRUE(deferred.has_value()) << deferred.error().detail;
        const auto* gc = std::get_if<GarbageCollectCompleted>(&deferred->data);
        ASSERT_NE(gc, nullptr);
        EXPECT_FALSE(gc->dry_run);
        EXPECT_TRUE(gc->retention_advanced);
        EXPECT_EQ(gc->target_retention_sequence,
                  std::optional<std::uint64_t>{1U});
        EXPECT_EQ(gc->planned_pruned_commits, 2U);
        EXPECT_GT(gc->deferred_recent_objects, 0U);
        EXPECT_EQ(gc->removed_objects, 0U);
        EXPECT_EQ(kasumi::transport::presence(*opened, excl_v0_id).value(),
                  kasumi::transport::Presence::Present);

        const auto loaded =
            kasumi::application::history_storage::load_history(
                *opened, key_bytes, kasumi::test::workspace_root(workspace));
        ASSERT_TRUE(loaded.has_value() && loaded->retention.has_value());
        EXPECT_EQ(loaded->retention->reference().sequence, 1U);
        ASSERT_EQ(loaded->retention->state.current_frontier.size(), 1U);
        EXPECT_EQ(loaded->retention->state.current_frontier.front().commit_id,
                  c2_id);
        EXPECT_EQ(loaded->retention->state.current_frontier.front().height, 2U);
    }

    // 3. Live GC with --gc-min-age 0 physically deletes expired v0/v1 commits
    // and exclusive objects, keeping v2..v7, shared chunks, and steady_10y.
    {
        const auto live = kasumi::application::execute(
            {Request{.operation = Operation::GarbageCollect,
                     .profile_name = "demo",
                     .gc_min_age_hours = 0},
             Credentials{key()},
             env});
        ASSERT_TRUE(live.has_value()) << live.error().detail;
        const auto* gc = std::get_if<GarbageCollectCompleted>(&live->data);
        ASSERT_NE(gc, nullptr);
        EXPECT_FALSE(gc->retention_advanced);
        EXPECT_GT(gc->removed_objects, 0U);
        EXPECT_EQ(gc->removed_objects, gc->candidate_objects);

        EXPECT_EQ(kasumi::transport::presence(*opened, excl_v0_id).value(),
                  kasumi::transport::Presence::Absent);
        EXPECT_EQ(kasumi::transport::presence(*opened, excl_v1_id).value(),
                  kasumi::transport::Presence::Absent);
        EXPECT_EQ(kasumi::transport::presence(*opened, excl_v2_id).value(),
                  kasumi::transport::Presence::Present);
        EXPECT_EQ(
            kasumi::transport::presence(*opened, steady_content_id).value(),
            kasumi::transport::Presence::Present);
    }

    // Verify retained versions (v2..v7) and current snapshot integrity.
    const auto commits_after_res = kasumi::application::inspect(
        {kasumi::application::InspectionRequest{
             .operation =
                 kasumi::application::InspectionOperation::RemoteCommits,
             .profile_name = "demo"},
         Credentials{key()},
         env});
    ASSERT_TRUE(commits_after_res.has_value())
        << commits_after_res.error().detail;
    const auto* commits_after =
        std::get_if<kasumi::application::RemoteCommitsReport>(
            &commits_after_res->payload);
    ASSERT_NE(commits_after, nullptr);
    EXPECT_EQ(commits_after->commits.size(), 6U);

    // Restoring v2 and v7 (which includes steady_10y.txt + shared_chunked.bin)
    // succeeds with intact bytes; fsck passes.
    const auto restore_v2_dst =
        kasumi::test::workspace_path(workspace, "restored-v2");
    ASSERT_TRUE(
        kasumi::application::inspect(
            {kasumi::application::InspectionRequest{
                 .operation =
                     kasumi::application::InspectionOperation::RemoteRestore,
                 .profile_name = "demo",
                 .commit_id = c2_id,
                 .destination_path =
                     kasumi::platform::path::to_utf8(restore_v2_dst)},
             Credentials{key()},
             env})
            .has_value());
    EXPECT_EQ(kasumi::test::read_text(restore_v2_dst / "exclusive.txt"),
              "exclusive-content-v2");

    const auto restore_v7_dst =
        kasumi::test::workspace_path(workspace, "restored-v7");
    ASSERT_TRUE(
        kasumi::application::inspect(
            {kasumi::application::InspectionRequest{
                 .operation =
                     kasumi::application::InspectionOperation::RemoteRestore,
                 .profile_name = "demo",
                 .commit_id = c7_id,
                 .destination_path =
                     kasumi::platform::path::to_utf8(restore_v7_dst)},
             Credentials{key()},
             env})
            .has_value());
    EXPECT_EQ(kasumi::test::read_text(restore_v7_dst / "steady_10y.txt"),
              "steady-live-ten-years");
    EXPECT_EQ(kasumi::test::read_text(restore_v7_dst / "recent.txt"),
              "recent-v7");
    EXPECT_EQ(std::filesystem::file_size(restore_v7_dst / "shared_chunked.bin"),
              chunked_payload.size());

    const auto fsck_res = kasumi::application::execute(
        {Request{.operation = Operation::Fsck, .profile_name = "demo"},
         Credentials{key()},
         env});
    ASSERT_TRUE(fsck_res.has_value()) << fsck_res.error().detail;

    // 4. Repeat GC with no changes recognizes work already completed (no-op).
    const auto second_gc = kasumi::application::execute(
        {Request{.operation = Operation::GarbageCollect,
                 .profile_name = "demo",
                 .gc_min_age_hours = 0},
         Credentials{key()},
         env});
    ASSERT_TRUE(second_gc.has_value()) << second_gc.error().detail;
    const auto* gc2 = std::get_if<GarbageCollectCompleted>(&second_gc->data);
    ASSERT_NE(gc2, nullptr);
    EXPECT_FALSE(gc2->retention_advanced);
    EXPECT_FALSE(gc2->retention_advancement_planned);
    EXPECT_EQ(gc2->candidate_objects, 0U);
    EXPECT_EQ(gc2->removed_objects, 0U);
}

} // namespace
