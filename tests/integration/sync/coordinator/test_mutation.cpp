#include "support.hpp"

#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/metadata.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "application/sync/mutation/detail.hpp"
#include "application/sync/mutation/fault_test.hpp"
#include "application/sync/publication.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/sync.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/scoped_environment.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/durability.hpp"
#include "platform/metadata.hpp"
#include "platform/path.hpp"
#include "platform/workspace.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <map>
#include <mutex>
#include <span>
#include <sqlite3.h>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace {

using namespace kasumi::test::coordinator;

[[maybe_unused]] void reown_copied_transaction_workspace(
    const std::filesystem::path& profile,
    std::string_view id,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key) {
    namespace sync = kasumi::application::sync::coordinator;
    const auto root = profile / ".transactions" / std::string{id};
    const auto copied = root.parent_path() / (std::string{id} + ".copied");
    std::error_code error;
    std::filesystem::rename(root, copied, error);
    ASSERT_FALSE(error) << error.message();
    auto owned = sync::detail::create_transaction_workspace(profile, id, key);
    ASSERT_TRUE(owned.has_value()) << owned.error().detail;
    for (std::filesystem::directory_iterator entry(copied, error), end;
         !error && entry != end;
         entry.increment(error)) {
        if (entry->path().filename() == ".kasumi-workspace-owner") {
            continue;
        }
        std::filesystem::copy(entry->path(),
                              owned->root / entry->path().filename(),
                              std::filesystem::copy_options::recursive |
                                  std::filesystem::copy_options::copy_symlinks,
                              error);
        ASSERT_FALSE(error) << error.message();
    }
    ASSERT_FALSE(error) << error.message();
    std::filesystem::remove_all(copied, error);
    ASSERT_FALSE(error) << error.message();
}

kasumi::transaction::Record
metadata_record(kasumi::Operation operation,
                kasumi::transaction::OperationState state =
                    kasumi::transaction::OperationState::Applied) {
    auto record = kasumi::transaction::Record{};
    record.plan = kasumi::make_sync_plan({std::move(operation)}, 1);
    record.progress.resize(1);
    record.progress.front().state = state;
    return record;
}

kasumi::Operation metadata_operation(kasumi::Action action,
                                     std::string path,
                                     std::string alt_path = {}) {
    return {.action = action,
            .path = std::move(path),
            .hash = {},
            .alt_path = std::move(alt_path),
            .size = 0,
            .exclusive_destination = false};
}

kasumi::Snapshot metadata_tree(std::initializer_list<std::string> paths) {
    kasumi::Snapshot tree;
    tree.rows.push_back(kasumi::NodeRow{.path = "", .is_directory = true});
    for (const auto& path : paths) {
        tree.rows.push_back(kasumi::NodeRow{
            .path = path, .is_directory = path.find('.') == std::string::npos});
    }
    kasumi::finalize_snapshot(tree);
    return tree;
}

bool has_path(const std::vector<std::string>& paths, std::string_view path) {
    return std::ranges::find(paths, path) != paths.end();
}

TEST(SyncCoordinatorTest, DeleteLocalMetadataRestoreSet) {
    const auto record = metadata_record(
        metadata_operation(kasumi::Action::DeleteLocal, "docs/alpha.txt"));
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"docs", "docs/keep.txt"}));
    ASSERT_TRUE(paths.has_value()) << paths.error();
    EXPECT_TRUE(has_path(*paths, ""));
    EXPECT_TRUE(has_path(*paths, "docs"));
    EXPECT_FALSE(has_path(*paths, "docs/alpha.txt"));
}

TEST(SyncCoordinatorTest, DeleteLocalDirectoryMetadataRestoreSet) {
    const auto record = metadata_record(
        metadata_operation(kasumi::Action::DeleteLocalDirectory, "remove"));
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"keep"}));
    ASSERT_TRUE(paths.has_value()) << paths.error();
    ASSERT_EQ(paths->size(), 1U);
    EXPECT_EQ(paths->front(), "");
    EXPECT_FALSE(has_path(*paths, "remove"));
}

TEST(SyncCoordinatorTest, RenameLocalMetadataRestoreSet) {
    const auto record = metadata_record(metadata_operation(
        kasumi::Action::RenameLocal, "a/file.txt", "b/file.txt"));
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"a", "a/keep.txt", "b", "b/file.txt"}));
    ASSERT_TRUE(paths.has_value()) << paths.error();
    EXPECT_TRUE(has_path(*paths, "a"));
    EXPECT_TRUE(has_path(*paths, "b"));
    EXPECT_TRUE(has_path(*paths, "b/file.txt"));
    EXPECT_TRUE(has_path(*paths, ""));
    EXPECT_FALSE(has_path(*paths, "a/file.txt"));
}

TEST(SyncCoordinatorTest, MetadataRestorePathsRejectsProgressMismatch) {
    auto record = metadata_record(
        metadata_operation(kasumi::Action::Download, "docs/file.txt"));
    record.progress.clear();
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"docs", "docs/file.txt"}));
    ASSERT_FALSE(paths.has_value());
    EXPECT_EQ(paths.error(), "transaction progress does not match its plan");
}

TEST(SyncCoordinatorTest, MetadataRestorePathsIncludesAppliedDownloadInOrder) {
    const auto record = metadata_record(
        metadata_operation(kasumi::Action::Download, "docs/file.txt"));
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"docs", "docs/file.txt"}));
    ASSERT_TRUE(paths.has_value()) << paths.error();
    EXPECT_EQ(*paths, (std::vector<std::string>{"docs/file.txt", "docs", ""}));
}

TEST(SyncCoordinatorTest,
     MetadataRestorePathsIncludesAppliedLocalDirectoryInOrder) {
    const auto record = metadata_record(
        metadata_operation(kasumi::Action::CreateLocalDirectory, "a/b"));
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"a", "a/b"}));
    ASSERT_TRUE(paths.has_value()) << paths.error();
    EXPECT_EQ(*paths, (std::vector<std::string>{"a/b", "a", ""}));
}

TEST(SyncCoordinatorTest,
     MetadataRestorePathsDeduplicatesAncestorsAndRootInDeterministicOrder) {
    auto record = kasumi::transaction::Record{};
    record.plan = kasumi::make_sync_plan(
        {metadata_operation(kasumi::Action::Download, "docs/a.txt"),
         metadata_operation(kasumi::Action::Download, "docs/b.txt")},
        1);
    record.progress.resize(2);
    for (auto& progress : record.progress) {
        progress.state = kasumi::transaction::OperationState::Applied;
    }
    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, metadata_tree({"docs", "docs/a.txt", "docs/b.txt"}));
    ASSERT_TRUE(paths.has_value()) << paths.error();
    EXPECT_EQ(
        *paths,
        (std::vector<std::string>{"docs/a.txt", "docs/b.txt", "docs", ""}));
    EXPECT_EQ(std::ranges::count(*paths, ""), 1);
}

TEST(SyncCoordinatorTest,
     MetadataRestorePathsIncludesObservedRemoteDirectoryDifferences) {
    auto record = kasumi::transaction::Record{};
    record.plan = kasumi::make_sync_plan({}, 1);
    record.publication_required = false;
    auto observed = metadata_tree({"empty"});
    auto expected = observed;
    const auto remote_time =
        std::filesystem::file_time_type::clock::now() - std::chrono::hours{1};
    kasumi::find_row(expected, "")->mtime = canonical_mtime(remote_time);
    kasumi::find_row(expected, "empty")->mtime = canonical_mtime(remote_time);

    const auto paths = kasumi::application::sync::metadata_restore_paths(
        record, expected, &observed);

    ASSERT_TRUE(paths.has_value()) << paths.error();
    EXPECT_EQ(*paths, (std::vector<std::string>{"empty", ""}));
}

TEST(SyncCoordinatorTest, MetadataRestorePathsOnlyUsesAppliedLocalOperations) {
    const auto expected = metadata_tree({"docs", "docs/file.txt"});
    for (const auto state :
         {kasumi::transaction::OperationState::Pending,
          kasumi::transaction::OperationState::Prepared,
          kasumi::transaction::OperationState::BackupCreated}) {
        const auto record = metadata_record(
            metadata_operation(kasumi::Action::Download, "docs/file.txt"),
            state);
        const auto paths =
            kasumi::application::sync::metadata_restore_paths(record, expected);
        ASSERT_TRUE(paths.has_value()) << paths.error();
        EXPECT_TRUE(paths->empty());
    }

    for (const auto action : {kasumi::Action::Upload,
                              kasumi::Action::CreateRemoteDirectory,
                              kasumi::Action::DeleteRemote,
                              kasumi::Action::DeleteRemoteDirectory}) {
        const auto record =
            metadata_record(metadata_operation(action, "docs/file.txt"));
        const auto paths =
            kasumi::application::sync::metadata_restore_paths(record, expected);
        ASSERT_TRUE(paths.has_value()) << paths.error();
        EXPECT_TRUE(paths->empty());
    }
}

TEST(SyncCoordinatorTest,
     LogicalMutationsPrepareApplyReplayAndRollbackWithoutExternalIo) {
    auto workspace =
        kasumi::test::make_temp_workspace("logical-mutation-replay");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    kasumi::test::write_text(local / "untouched.txt", "untouched");
    kasumi::transport::Transport unavailable{};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const kasumi::platform::Workspace tx{.root = transaction};

    for (const auto action : {kasumi::Action::CreateRemoteDirectory,
                              kasumi::Action::DeleteRemote,
                              kasumi::Action::DeleteRemoteDirectory}) {
        SCOPED_TRACE(kasumi::action_index(action));
        const kasumi::Operation operation{
            .action = action,
            .path = action == kasumi::Action::DeleteRemote ? "remote.txt"
                                                           : "remote-dir",
            .hash = {},
            .alt_path = {},
            .size = 0,
            .exclusive_destination = false};
        kasumi::transaction::OperationProgress progress;
        const auto prepared =
            kasumi::application::sync::mutation::prepare_operation(
                operation, 0, local, tx, progress);
        ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
        EXPECT_EQ(prepared->state,
                  kasumi::transaction::OperationState::Prepared);
        EXPECT_TRUE(kasumi::application::sync::mutation::apply_operation(
            operation, 0, local, unavailable, key, tx, *prepared));
        EXPECT_TRUE(kasumi::application::sync::mutation::apply_operation(
            operation, 0, local, unavailable, key, tx, *prepared));
        progress = *prepared;
        progress.state = kasumi::transaction::OperationState::Applied;
        EXPECT_TRUE(kasumi::application::sync::mutation::rollback_operation(
            operation, 0, local, tx, progress));
    }

    EXPECT_TRUE(std::filesystem::is_regular_file(local / "untouched.txt"));
    EXPECT_EQ(std::filesystem::file_size(local / "untouched.txt"), 9U);
    EXPECT_TRUE(std::filesystem::is_empty(transaction));
}

TEST(SyncCoordinatorTest,
     DeleteLocalDirectoryFailsClosedWhenUnexpectedFileAppears) {
    auto workspace =
        kasumi::test::make_temp_workspace("delete-directory-fail-closed");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local / "dir"));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    const kasumi::Operation operation{
        .action = kasumi::Action::DeleteLocalDirectory, .path = "dir"};
    kasumi::transaction::OperationProgress progress{.backup_slot = 0};
    const kasumi::platform::Workspace tx{.root = transaction};
    auto prepared = kasumi::application::sync::mutation::prepare_operation(
        operation, 0, local, tx, progress);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    kasumi::test::write_text(local / "dir/unexpected.txt", "important");
    kasumi::transport::Transport unavailable{};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto applied = kasumi::application::sync::mutation::apply_operation(
        operation, 0, local, unavailable, key, tx, *prepared);

    ASSERT_FALSE(applied.has_value());
    EXPECT_EQ(applied.error().code,
              kasumi::application::sync::mutation::MutationErrorCode::
                  DestinationConflict);
    EXPECT_TRUE(kasumi::application::sync::mutation::rollback_operation(
        operation, 0, local, tx, *prepared));
    EXPECT_EQ(kasumi::test::read_text(local / "dir/unexpected.txt"),
              "important");
}

TEST(ScanEvidenceTest,
     IgnoredSymlinksAreOpaqueAndUnignoredSymlinksAreUnexpected) {
    auto workspace =
        kasumi::test::make_temp_workspace("ignored-symlink-evidence");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto target = kasumi::test::workspace_path(workspace, "target");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(target));
    kasumi::test::write_text(target / "secret.txt", "outside");
    kasumi::test::write_text(local / ".kasumiignore", "ignored-link\n");

    const auto create_link = [&](const std::filesystem::path& link) {
        std::error_code error;
        std::filesystem::create_directory_symlink(target, link, error);
#ifdef _WIN32
        if (error) {
            error.clear();
            if (!create_test_junction(link, target, error)) {
                ADD_FAILURE()
                    << "could not create directory link: " << error.message();
                return false;
            }
        }
#endif
        if (error) {
            ADD_FAILURE() << "could not create directory link: "
                          << error.message();
            return false;
        }
        return true;
    };
    ASSERT_TRUE(create_link(local / "ignored-link"));
    ASSERT_TRUE(create_link(local / "unexpected-link"));

    const auto scanned = app_obs::scanner::scan_result(local);
    ASSERT_TRUE(scanned.has_value())
        << app_obs::scanner::describe(scanned.error());
    EXPECT_EQ(kasumi::find_row(scanned->snapshot, "ignored-link"), nullptr);
    EXPECT_EQ(kasumi::find_row(scanned->snapshot, "unexpected-link"), nullptr);
    EXPECT_EQ(kasumi::find_row(scanned->snapshot, "ignored-link/secret.txt"),
              nullptr);
    EXPECT_NE(
        std::ranges::find(scanned->physical_evidence.ignored_entries,
                          "ignored-link",
                          &kasumi::reconciliation::IgnoredEntryEvidence::path),
        scanned->physical_evidence.ignored_entries.end());

    const auto root_evidence = std::ranges::find(
        scanned->physical_evidence.directories,
        std::string_view{},
        &kasumi::reconciliation::LocalDirectoryEvidence::path);
    ASSERT_NE(root_evidence, scanned->physical_evidence.directories.end());
    EXPECT_TRUE(root_evidence->has_ignored_descendants);
    EXPECT_TRUE(root_evidence->has_unexpected_descendants);
}

TEST(SyncCoordinatorTest, RenameMutationIsExclusiveAndIdempotent) {
    auto workspace =
        kasumi::test::make_temp_workspace("rename-mutation-states");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    kasumi::transport::Transport unavailable{};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const kasumi::platform::Workspace tx{.root = transaction};

    const kasumi::Operation rename{
        .action = kasumi::Action::RenameLocal,
        .path = "source.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string("source")),
        .alt_path = "destination.txt",
        .size = 6,
        .exclusive_destination = true};
    kasumi::test::write_text(local / rename.path, "source");
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        rename, 0, local, unavailable, key, tx, {}));
    EXPECT_FALSE(std::filesystem::exists(local / rename.path));
    EXPECT_EQ(kasumi::test::read_text(local / rename.alt_path), "source");
    EXPECT_TRUE(kasumi::application::sync::mutation::apply_operation(
        rename, 0, local, unavailable, key, tx, {}));

    auto conflict = rename;
    conflict.path = "conflict-source.txt";
    conflict.alt_path = "conflict-destination.txt";
    kasumi::test::write_text(local / conflict.path, "source");
    kasumi::test::write_text(local / conflict.alt_path, "destination");
    const auto conflicted =
        kasumi::application::sync::mutation::apply_operation(
            conflict, 1, local, unavailable, key, tx, {});
    ASSERT_FALSE(conflicted.has_value());
    EXPECT_EQ(conflicted.error().code,
              kasumi::application::sync::mutation::MutationErrorCode::
                  DestinationConflict);
    EXPECT_EQ(kasumi::test::read_text(local / conflict.path), "source");
    EXPECT_EQ(kasumi::test::read_text(local / conflict.alt_path),
              "destination");

    auto missing = rename;
    missing.path = "missing-source.txt";
    missing.alt_path = "missing-destination.txt";
    const auto absent = kasumi::application::sync::mutation::apply_operation(
        missing, 2, local, unavailable, key, tx, {});
    ASSERT_FALSE(absent.has_value());
    EXPECT_EQ(absent.error().code,
              kasumi::application::sync::mutation::MutationErrorCode::LocalIo);
}

TEST(SyncCoordinatorTest, CorruptedRenameBackupFailsClosed) {
    auto workspace =
        kasumi::test::make_temp_workspace("rename-corrupted-backup");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    const kasumi::platform::Workspace tx{.root = transaction};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable{};
    const kasumi::Operation rename{
        .action = kasumi::Action::RenameLocal,
        .path = "source.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string("original")),
        .alt_path = "destination.txt",
        .size = 8,
        .exclusive_destination = true};
    kasumi::test::write_text(local / rename.path, "original");
    kasumi::transaction::OperationProgress progress;
    progress.backup_slot = 0;
    const auto prepared =
        kasumi::application::sync::mutation::prepare_operation(
            rename, 0, local, tx, progress);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        rename, 0, local, unavailable, key, tx, *prepared));
    kasumi::test::write_text(transaction / "0.backup", "corrupt");

    progress = *prepared;
    progress.state = kasumi::transaction::OperationState::Applied;
    const auto rolled = kasumi::application::sync::mutation::rollback_operation(
        rename, 0, local, tx, progress);
    ASSERT_FALSE(rolled.has_value());
    EXPECT_EQ(rolled.error().code,
              kasumi::application::sync::mutation::MutationErrorCode::
                  DestinationConflict);
    EXPECT_FALSE(std::filesystem::exists(local / rename.path));
    EXPECT_EQ(kasumi::test::read_text(local / rename.alt_path), "original");
}

TEST(SyncCoordinatorTest,
     DirectionBInterruptionAfterRenameRollsBackToOriginalFile) {
    auto workspace =
        kasumi::test::make_temp_workspace("dirb-interrupt-after-rename");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    const kasumi::platform::Workspace tx{.root = transaction};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable{};

    const std::string payload = "ORIGINAL-FILE-PAYLOAD";
    kasumi::test::write_text(local / "node", payload);

    const std::vector<kasumi::Operation> plan_ops{
        kasumi::Operation{
            .action = kasumi::Action::RenameLocal,
            .path = "node",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string(payload)),
            .alt_path = "node.kasumiconflict_local",
            .size = payload.size(),
            .exclusive_destination = true},
        kasumi::Operation{.action = kasumi::Action::CreateLocalDirectory,
                          .path = "node"},
        kasumi::Operation{
            .action = kasumi::Action::Download,
            .path = "node/child.txt",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string("CHILD")),
            .size = 5}};

    kasumi::transaction::OperationProgress progress_rename{.backup_slot = 0};
    auto prepared_rename =
        kasumi::application::sync::mutation::prepare_operation(
            plan_ops[0], 0, local, tx, progress_rename, plan_ops);
    ASSERT_TRUE(prepared_rename.has_value()) << prepared_rename.error().detail;

    kasumi::transaction::OperationProgress progress_mkdir{.backup_slot = 1};
    auto prepared_mkdir =
        kasumi::application::sync::mutation::prepare_operation(
            plan_ops[1], 1, local, tx, progress_mkdir, plan_ops);
    ASSERT_TRUE(prepared_mkdir.has_value()) << prepared_mkdir.error().detail;

    // Apply only RenameLocal
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        plan_ops[0], 0, local, unavailable, key, tx, *prepared_rename));
    EXPECT_FALSE(std::filesystem::exists(local / "node"));
    EXPECT_EQ(kasumi::test::read_text(local / "node.kasumiconflict_local"),
              payload);

    // Simulate interruption/failure before applying CreateLocalDirectory:
    // rollback rename
    progress_rename = *prepared_rename;
    progress_rename.state = kasumi::transaction::OperationState::Applied;
    auto rolled = kasumi::application::sync::mutation::rollback_operation(
        plan_ops[0], 0, local, tx, progress_rename);
    ASSERT_TRUE(rolled.has_value()) << rolled.error().detail;

    EXPECT_TRUE(std::filesystem::is_regular_file(local / "node"));
    EXPECT_EQ(kasumi::test::read_text(local / "node"), payload);
    EXPECT_FALSE(std::filesystem::exists(local / "node.kasumiconflict_local"));
}

TEST(SyncCoordinatorTest,
     DirectionBInterruptionDuringDescendantDownloadRollsBackEntirely) {
    auto workspace =
        kasumi::test::make_temp_workspace("dirb-interrupt-during-download");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    const kasumi::platform::Workspace tx{.root = transaction};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable{};

    const std::string payload = "ORIGINAL-FILE-PAYLOAD";
    kasumi::test::write_text(local / "node", payload);

    const std::vector<kasumi::Operation> plan_ops{
        kasumi::Operation{
            .action = kasumi::Action::RenameLocal,
            .path = "node",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string(payload)),
            .alt_path = "node.kasumiconflict_local",
            .size = payload.size(),
            .exclusive_destination = true},
        kasumi::Operation{.action = kasumi::Action::CreateLocalDirectory,
                          .path = "node"},
        kasumi::Operation{
            .action = kasumi::Action::Download,
            .path = "node/child.txt",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string("CHILD")),
            .size = 5}};

    kasumi::transaction::OperationProgress progress_rename{.backup_slot = 0};
    auto prepared_rename =
        kasumi::application::sync::mutation::prepare_operation(
            plan_ops[0], 0, local, tx, progress_rename, plan_ops);
    ASSERT_TRUE(prepared_rename.has_value()) << prepared_rename.error().detail;

    kasumi::transaction::OperationProgress progress_mkdir{.backup_slot = 1};
    auto prepared_mkdir =
        kasumi::application::sync::mutation::prepare_operation(
            plan_ops[1], 1, local, tx, progress_mkdir, plan_ops);
    ASSERT_TRUE(prepared_mkdir.has_value()) << prepared_mkdir.error().detail;

    // Apply RenameLocal then CreateLocalDirectory
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        plan_ops[0], 0, local, unavailable, key, tx, *prepared_rename));
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        plan_ops[1], 1, local, unavailable, key, tx, *prepared_mkdir));
    EXPECT_TRUE(std::filesystem::is_directory(local / "node"));
    EXPECT_EQ(kasumi::test::read_text(local / "node.kasumiconflict_local"),
              payload);

    // Rollback in reverse order:
    // 1. Roll back CreateLocalDirectory (removes empty directory "node")
    progress_mkdir = *prepared_mkdir;
    progress_mkdir.state = kasumi::transaction::OperationState::Applied;
    auto rolled_mkdir = kasumi::application::sync::mutation::rollback_operation(
        plan_ops[1], 1, local, tx, progress_mkdir);
    ASSERT_TRUE(rolled_mkdir.has_value()) << rolled_mkdir.error().detail;
    EXPECT_FALSE(std::filesystem::exists(local / "node"));

    // 2. Roll back RenameLocal (restores original file "node" and removes
    // conflict file)
    progress_rename = *prepared_rename;
    progress_rename.state = kasumi::transaction::OperationState::Applied;
    auto rolled_rename =
        kasumi::application::sync::mutation::rollback_operation(
            plan_ops[0], 0, local, tx, progress_rename);
    ASSERT_TRUE(rolled_rename.has_value()) << rolled_rename.error().detail;

    EXPECT_TRUE(std::filesystem::is_regular_file(local / "node"));
    EXPECT_EQ(kasumi::test::read_text(local / "node"), payload);
    EXPECT_FALSE(std::filesystem::exists(local / "node.kasumiconflict_local"));
}

TEST(SyncCoordinatorTest,
     DirectionBFailureWhenConflictDestinationAlreadyExists) {
    auto workspace = kasumi::test::make_temp_workspace("dirb-dest-conflict");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    const kasumi::platform::Workspace tx{.root = transaction};

    const std::string original = "ORIGINAL";
    const std::string pre_existing = "PRE-EXISTING";
    kasumi::test::write_text(local / "node", original);
    kasumi::test::write_text(local / "node.kasumiconflict_local", pre_existing);

    const kasumi::Operation rename_op{
        .action = kasumi::Action::RenameLocal,
        .path = "node",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string(original)),
        .alt_path = "node.kasumiconflict_local",
        .size = original.size(),
        .exclusive_destination = true};

    kasumi::transaction::OperationProgress progress{.backup_slot = 0};
    auto prepared = kasumi::application::sync::mutation::prepare_operation(
        rename_op, 0, local, tx, progress);
    ASSERT_FALSE(prepared.has_value());
    EXPECT_EQ(prepared.error().code,
              kasumi::application::sync::mutation::MutationErrorCode::
                  DestinationConflict);

    // Verify neither file was altered
    EXPECT_TRUE(std::filesystem::is_regular_file(local / "node"));
    EXPECT_EQ(kasumi::test::read_text(local / "node"), original);
    EXPECT_TRUE(
        std::filesystem::is_regular_file(local / "node.kasumiconflict_local"));
    EXPECT_EQ(kasumi::test::read_text(local / "node.kasumiconflict_local"),
              pre_existing);
}

TEST(SyncCoordinatorTest,
     DirectionBDescendantPreparationSucceedsWithAncestorFile) {
    auto workspace = kasumi::test::make_temp_workspace("dirb-descendant-prep");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    const kasumi::platform::Workspace tx{.root = transaction};

    const std::string payload = "ANCESTOR-PAYLOAD";
    kasumi::test::write_text(local / "node", payload);

    const std::vector<kasumi::Operation> plan_ops{
        kasumi::Operation{
            .action = kasumi::Action::RenameLocal,
            .path = "node",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string(payload)),
            .alt_path = "node.kasumiconflict_local",
            .size = payload.size(),
            .exclusive_destination = true},
        kasumi::Operation{.action = kasumi::Action::CreateLocalDirectory,
                          .path = "node"},
        kasumi::Operation{.action = kasumi::Action::CreateLocalDirectory,
                          .path = "node/nested"},
        kasumi::Operation{
            .action = kasumi::Action::Download,
            .path = "node/child.txt",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string("CHILD")),
            .size = 5},
        kasumi::Operation{
            .action = kasumi::Action::Download,
            .path = "node/nested/deep.txt",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string("DEEP")),
            .size = 4}};

    // While "node" is still a regular file on disk, all operations must prepare
    // successfully
    for (std::size_t i = 0; i < plan_ops.size(); ++i) {
        kasumi::transaction::OperationProgress progress{
            .backup_slot = static_cast<std::uint32_t>(i)};
        auto prepared = kasumi::application::sync::mutation::prepare_operation(
            plan_ops[i], i, local, tx, progress, plan_ops);
        ASSERT_TRUE(prepared.has_value())
            << "Op " << i << " (" << plan_ops[i].path
            << ") failed: " << prepared.error().detail;
    }
}

enum class SyncMutationAction {
    DownloadExisting,
    DownloadAbsent,
    DeleteLocal
};
enum class SyncMutationFailure {
    None,
    ContentGet,
    Database
};

void run_sync_mutation_interruption(
    SyncMutationAction action,
    bool intervene,
    SyncMutationFailure failure = SyncMutationFailure::None,
    bool equal_size = false) {
    namespace sync = kasumi::application::sync;
    const std::string original = "ORIGINAL-CONTENT";
    const std::string user =
        equal_size ? "USER-EDITED-DATA" : "USER-CHANGED-CONTENT";
    const std::string remote =
        equal_size ? "REMOTE-DATA-TEST" : "REMOTE-EXPECTED-CONTENT";
    const auto original_hash = kasumi::hasher::hash_string(original);
    const auto user_hash = kasumi::hasher::hash_string(user);
    const auto remote_hash = kasumi::hasher::hash_string(remote);
    ASSERT_NE(original_hash, user_hash);
    ASSERT_NE(original_hash, remote_hash);
    ASSERT_NE(user_hash, remote_hash);
    if (equal_size) {
        ASSERT_EQ(original.size(), user.size());
        ASSERT_EQ(original.size(), remote.size());
    }
    const bool had_original = action != SyncMutationAction::DownloadAbsent;
    const bool deleting = action == SyncMutationAction::DeleteLocal;
    auto workspace =
        kasumi::test::make_temp_workspace("sync-mutation-interruption");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    const auto target = local / "file.txt";
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    if (had_original) {
        kasumi::test::write_text(target, original);
        ASSERT_TRUE(kasumi::crypto::content::verify_file(
            target, kasumi::hash_hex(original_hash), original.size()));
    } else {
        ASSERT_FALSE(std::filesystem::exists(target));
    }
    auto base_tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(base_tree.has_value()) << base_tree.error();
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    auto runtime = make_runtime(profile, local, root / "storage");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto hroot = test_history_root(key);
    const auto base_commit = sync::publication::prepare_commit(
        *base_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(base_commit.has_value()) << base_commit.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, base_commit->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value()) << g0.error().detail;
    const auto base = sync::publication::publish_commit(
        storage, key, *base_commit, g0->state, profile);
    ASSERT_TRUE(base.has_value()) << base.error().detail;
    ASSERT_TRUE(init_and_save_state(
        runtime.database_path,
        kasumi::state_storage::StoredState{
            .tree = *base_tree,
            .height = base_commit->commit.height,
            .commit_id = base->head.commit_id,
            .ciphertext_id = base->head.ciphertext_id,
            .history_root = hroot,
            .head_object_id = base->head_object_id,
            .retention_id = g0->reference().retention_id,
            .retention_sequence = 0}));

    auto remote_tree = *base_tree;
    if (deleting) {
        std::erase_if(remote_tree.rows, [](const auto& row) {
            return row.path == "file.txt";
        });
    }
    auto* remote_row = kasumi::find_row(remote_tree, "file.txt");
    if (!deleting && remote_row != nullptr) {
        remote_row->hash = remote_hash;
        remote_row->size = remote.size();
    } else {
        remote_tree.rows.push_back({.path = deleting ? "gate.txt" : "file.txt",
                                    .hash = remote_hash,
                                    .size = remote.size(),
                                    .is_directory = false});
    }
    kasumi::finalize_snapshot(remote_tree);
    const std::array parents{base->head.commit_id};
    const auto remote_commit = sync::publication::prepare_commit(
        remote_tree, true, hroot, base_commit->commit.height, parents, 101, key);
    ASSERT_TRUE(remote_commit.has_value()) << remote_commit.error().detail;
    const auto published = sync::publication::publish_commit(
        storage, key, *remote_commit, g0->state, profile);
    ASSERT_TRUE(published.has_value()) << published.error().detail;
    kasumi::test::write_text(root / "remote-source", remote);
    add_storage_object(storage, root / "remote-source", remote_hash);
    ASSERT_FALSE(::testing::Test::HasFatalFailure());

    const auto observed =
        app_obs::collect_reconciliation_input(runtime, storage, key, false);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    const auto planned = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(planned.has_value()) << planned.error().detail;
    ASSERT_FALSE(planned->requires_publication);
    ASSERT_FALSE(planned->has_conflicts);
    ASSERT_EQ(planned->plan.operations.size(), deleting ? 2U : 1U);
    ASSERT_EQ(planned->plan.operations.front().action,
              kasumi::Action::Download);
    ASSERT_EQ(planned->plan.operations.back().action,
              deleting ? kasumi::Action::DeleteLocal
                       : kasumi::Action::Download);

    const auto& layout = test_remote_layout();
    const auto objects_before = state->objects;
    const auto puts_before = state->put_count;
    std::string writer_identifier;
    std::string writer_payload;
    bool checkpoint_confirmed = false;
    std::size_t callback_count = 0;
    std::string backup_bytes;
    kasumi::transaction::Record staged_record;
    const auto checkpoint_profile = root / "checkpoint-profile";
    const auto checkpoint_local = root / "checkpoint-local";
    state->on_content_get = [&]() -> kasumi::transport::Result {
        const auto check = [&]() {
            ++callback_count;
            ASSERT_EQ(callback_count, 1U);
            ASSERT_EQ(state->put_count, puts_before + 1);
            ASSERT_EQ(state->put_identifiers.size(), puts_before + 1);
            writer_identifier = state->put_identifiers[puts_before];
            ASSERT_TRUE(
                kasumi::application::history_storage::valid_writer_identifier(
                    layout, writer_identifier));
            ASSERT_FALSE(objects_before.contains(writer_identifier));
            ASSERT_EQ(state->objects.size(), objects_before.size() + 1);
            ASSERT_TRUE(state->objects.contains(writer_identifier));
            const auto& writer_bytes = state->objects.at(writer_identifier);
            writer_payload.assign(writer_bytes.begin(), writer_bytes.end());
            const auto expected_prefix =
                "kasumi-gc-v1:writer:" +
                writer_identifier.substr(layout.writers_prefix.size());
            ASSERT_TRUE(writer_payload.starts_with(expected_prefix));
            const auto parsed_meta = kasumi::application::history_storage::
                maintenance_protocol::parse_marker_metadata(
                    writer_bytes,
                    "writer",
                    writer_identifier.substr(layout.writers_prefix.size()));
            ASSERT_TRUE(parsed_meta.has_value());
            EXPECT_GT(parsed_meta->pid, 0U);
            EXPECT_FALSE(parsed_meta->machine_name.empty());
            ASSERT_FALSE(
                std::ranges::any_of(state->objects, [&](const auto& entry) {
                    return entry.first.starts_with(layout.barriers_prefix);
                }));
            const auto paths = sync::journal::make_paths(profile);
            ASSERT_TRUE(paths.has_value());
            const auto loaded = sync::journal::load(*paths, key);
            ASSERT_TRUE(loaded.has_value()) << loaded.error();
            ASSERT_TRUE(loaded->has_value());
            staged_record = **loaded;
            ASSERT_EQ(staged_record.phase,
                      kasumi::transaction::Phase::FilesStaged);
            const auto index = deleting ? 1U : 0U;
            const auto& progress = staged_record.progress[index];
            ASSERT_EQ(progress.state,
                      kasumi::transaction::OperationState::BackupCreated);
            ASSERT_EQ(progress.had_original, had_original);
            ASSERT_EQ(progress.previous_hash,
                      had_original ? kasumi::hash_hex(original_hash) : "");
            const auto backup = kasumi::platform::workspace_file(
                kasumi::platform::Workspace{profile / ".transactions" /
                                            staged_record.operation_id},
                progress.backup_slot,
                ".backup");
            if (had_original) {
                backup_bytes = kasumi::test::read_text(backup);
                ASSERT_EQ(backup_bytes, original);
                ASSERT_TRUE(kasumi::crypto::content::verify_file(
                    backup, progress.previous_hash, original.size()));
                ASSERT_EQ(kasumi::test::read_text(target), original);
            } else {
                ASSERT_FALSE(std::filesystem::exists(backup));
                ASSERT_FALSE(std::filesystem::exists(target));
            }
            std::filesystem::copy(profile,
                                  checkpoint_profile,
                                  std::filesystem::copy_options::recursive);
            reown_copied_transaction_workspace(
                checkpoint_profile, staged_record.operation_id, key);
            if (intervene) {
                kasumi::test::write_text(target, user);
                ASSERT_EQ(kasumi::test::read_text(target), user);
                ASSERT_TRUE(kasumi::crypto::content::verify_file(
                    target, kasumi::hash_hex(user_hash), user.size()));
                if (had_original) {
                    ASSERT_EQ(kasumi::test::read_text(backup), original);
                }
            }
            std::filesystem::copy(local,
                                  checkpoint_local,
                                  std::filesystem::copy_options::recursive);
            checkpoint_confirmed = true;
        };
        check();
        if (!checkpoint_confirmed ||
            failure == SyncMutationFailure::ContentGet) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message =
                    "controlled content download failure after intervention"});
        }
        if (failure == SyncMutationFailure::Database) {
            sqlite3* database = nullptr;
            const auto opened =
                sqlite3_open(runtime.database_path.string().c_str(), &database);
            const auto injected =
                opened == SQLITE_OK
                    ? sqlite3_exec(
                          database,
                          "CREATE TRIGGER test_fail_state BEFORE INSERT ON "
                          "nodes "
                          "BEGIN SELECT RAISE(ABORT, 'controlled database "
                          "failure'); END;"
                          "CREATE TRIGGER test_fail_state_update BEFORE UPDATE "
                          "ON nodes "
                          "BEGIN SELECT RAISE(ABORT, 'controlled database "
                          "failure'); END;",
                          nullptr,
                          nullptr,
                          nullptr)
                    : opened;
            EXPECT_EQ(opened, SQLITE_OK);
            EXPECT_EQ(injected, SQLITE_OK);
            EXPECT_EQ(sqlite3_close(database), SQLITE_OK);
        }
        return {};
    };
    kasumi::application::detail::OperationContext context{};
    context.operation = kasumi::application::Operation::Sync;
    context.runtime = runtime;
    context.key = key;
    context.storage = std::move(storage);
    auto profile_lock =
        kasumi::platform::acquire_profile_lock(root / "profile-sync.lock");
    ASSERT_TRUE(profile_lock.has_value()) << profile_lock.error();
    context.profile_lock = *profile_lock;
    const auto executed =
        kasumi::application::detail::run_sync(context, {}).response;
    kasumi::platform::release_profile_lock(context.profile_lock);
    state->on_content_get = {};
    ASSERT_TRUE(checkpoint_confirmed)
        << "harness did not reach authenticated FilesStaged";
    ASSERT_EQ(callback_count, 1U);
    EXPECT_EQ(state->objects, objects_before);
    ASSERT_EQ(state->put_count, puts_before + 1);
    ASSERT_EQ(state->put_identifiers.size(), puts_before + 1);
    EXPECT_EQ(state->put_identifiers.back(), writer_identifier);

    const auto bytes_at = [](const std::filesystem::path& path) {
        return std::filesystem::is_regular_file(path)
                   ? kasumi::test::read_text(path)
                   : std::string{"<absent>"};
    };
    const auto final_bytes = bytes_at(target);
    bool user_preserved = false;
    for (const auto& directory : {local, profile}) {
        for (const auto& entry :
             std::filesystem::recursive_directory_iterator(directory)) {
            if (entry.is_regular_file() &&
                kasumi::test::read_text(entry.path()) == user)
                user_preserved = true;
        }
    }
    const auto record = [&](const char* name, const std::string& value) {
        ::testing::Test::RecordProperty(name, value);
    };
    record("original", original);
    record("user", user);
    record("remote", remote);
    record("original_hash", kasumi::hash_hex(original_hash));
    record("user_hash", kasumi::hash_hex(user_hash));
    record("remote_hash", kasumi::hash_hex(remote_hash));
    record("had_original", had_original ? "true" : "false");
    record("operation_id", staged_record.operation_id);
    record("staged_phase", "FilesStaged");
    record("backup_bytes", backup_bytes.empty() ? "<absent>" : backup_bytes);
    record("backup_hash",
           had_original ? kasumi::hash_hex(original_hash) : "<absent>");
    record("bytes_after_external_write",
           intervene ? user : "<no intervention>");
    record("writer_identifier", writer_identifier);
    record("writer_payload", writer_payload);
    record("writer_and_barrier_validated", "true");
    record("final_bytes", final_bytes);
    record("user_preserved", user_preserved ? "true" : "false");
    record("sync_outcome", executed ? "success" : executed.error().detail);
    record("app_error_code",
           executed ? "none"
                    : std::to_string(static_cast<int>(executed.error().code)));
    record("remote_objects_unchanged",
           state->objects == objects_before ? "true" : "false");
    record("remote_puts_during_sync",
           std::to_string(state->put_count - puts_before));
    record("profile_lock_held_during_sync", "true");
    const auto live_paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(live_paths.has_value());
    const auto live_journal = sync::journal::load(*live_paths, key);
    ASSERT_TRUE(live_journal.has_value()) << live_journal.error();
    record("final_journal_phase",
           live_journal->has_value()
               ? std::to_string(static_cast<int>((**live_journal).phase))
               : "<absent>");
    const auto live_backup = kasumi::platform::workspace_file(
        kasumi::platform::Workspace{profile / ".transactions" /
                                    staged_record.operation_id},
        staged_record.progress[deleting ? 1U : 0U].backup_slot,
        ".backup");
    record("final_backup_bytes", bytes_at(live_backup));
    const auto db_state =
        kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(db_state.has_value()) << db_state.error();
    ASSERT_TRUE(db_state->has_value());
    record("database_commit", (**db_state).commit_id);
    record("base_commit", base->head.commit_id);
    record("remote_commit", published->head.commit_id);

    if (intervene) {
        ASSERT_FALSE(executed.has_value());
        EXPECT_EQ(bytes_at(target), user);
        if (action == SyncMutationAction::DeleteLocal &&
            failure == SyncMutationFailure::ContentGet) {
            ASSERT_TRUE(live_journal->has_value());
            const auto live_recovery = sync::coordinator::recover_if_needed(
                runtime, context.storage, key);
            ASSERT_FALSE(live_recovery.has_value());
            EXPECT_EQ(live_recovery.error().code,
                      sync::coordinator::ErrorCode::RecoveryConflict);
            EXPECT_EQ(bytes_at(target), user);
            const auto retained = sync::journal::load(*live_paths, key);
            ASSERT_TRUE(retained.has_value() && *retained);
            EXPECT_EQ((**retained).operation_id, staged_record.operation_id);
            return;
        }
        ASSERT_FALSE(live_journal->has_value());
        const auto live_recovery =
            sync::coordinator::recover_if_needed(runtime, context.storage, key);
        ASSERT_TRUE(live_recovery.has_value()) << live_recovery.error().detail;
        EXPECT_EQ(*live_recovery, sync::coordinator::RecoveryResult::NoJournal);
        auto restart_runtime = make_runtime(
            checkpoint_profile, checkpoint_local, root / "storage");
        const auto recovered = sync::coordinator::recover_if_needed(
            restart_runtime, context.storage, key);
        ASSERT_FALSE(recovered.has_value());
        EXPECT_EQ(recovered.error().code,
                  sync::coordinator::ErrorCode::RecoveryConflict);
        EXPECT_EQ(bytes_at(checkpoint_local / "file.txt"), user);
        record("crash_before_conflict_detection", recovered.error().detail);
        const auto restart_paths =
            sync::journal::make_paths(checkpoint_profile);
        ASSERT_TRUE(restart_paths.has_value());
        const auto retained = sync::journal::load(*restart_paths, key);
        ASSERT_TRUE(retained.has_value());
        ASSERT_TRUE(retained->has_value());
        EXPECT_EQ((**retained).operation_id, staged_record.operation_id);
        record("crash_journal_retained", "true");
    }

    if (intervene && executed && !user_preserved) {
        // Replay uses a real checkpoint and observed effect, without a process
        // crash.
        const auto replay_profile = root / "replay-profile";
        const auto replay_local = root / "replay-local";
        std::filesystem::copy(checkpoint_profile,
                              replay_profile,
                              std::filesystem::copy_options::recursive);
        reown_copied_transaction_workspace(
            replay_profile, staged_record.operation_id, key);
        std::filesystem::copy(
            local, replay_local, std::filesystem::copy_options::recursive);
        const auto replay_runtime =
            make_runtime(replay_profile, replay_local, root / "storage");
        const auto recovered = sync::coordinator::recover_if_needed(
            replay_runtime, context.storage, key);
        ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
        EXPECT_EQ(*recovered, sync::coordinator::RecoveryResult::RolledBack);
        EXPECT_EQ(bytes_at(replay_local / "file.txt"),
                  had_original ? original : "<absent>");
        record("recovery_after_observed_effect",
               "RolledBack (reconstructed crash state)");
        record("recovery_after_effect_bytes",
               bytes_at(replay_local / "file.txt"));
        EXPECT_EQ(state->objects, objects_before);
    }

    // Synthetic artifacts are optional; live roots alone determine
    // preservation.
    if (const auto* evidence_root =
            std::getenv("KASUMI_SYNC_MUTATION_EVIDENCE_DIR")) {
        // Short paths keep Windows evidence copies below native path limits.
        const auto evidence =
            std::filesystem::path{evidence_root} / root.filename();
        std::filesystem::create_directories(evidence.parent_path());
        std::filesystem::copy(
            root, evidence, std::filesystem::copy_options::recursive);
        std::size_t object_index = 0;
        std::string object_manifest;
        for (const auto& [identifier, bytes] : objects_before) {
            const auto filename = std::to_string(object_index++);
            object_manifest += filename + '\t' + identifier + '\n';
            const auto object = evidence / "remote-objects" / filename;
            std::filesystem::create_directories(object.parent_path());
            std::ofstream output(object, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
            output.close();
            ASSERT_TRUE(output);
        }
        kasumi::test::write_text(evidence / "remote-objects" / "index.tsv",
                                 object_manifest);
        record("evidence_directory", kasumi::platform::path::to_utf8(evidence));
    }
    if (failure != SyncMutationFailure::None) {
        ASSERT_FALSE(executed.has_value());
        if (failure == SyncMutationFailure::Database && !intervene) {
            EXPECT_EQ(executed.error().detail,
                      "database_failure: failed to save state.db");
            EXPECT_EQ((**db_state).commit_id, base->head.commit_id);
        } else if (!intervene) {
            ASSERT_TRUE(live_journal->has_value());
            EXPECT_EQ((**live_journal).phase,
                      kasumi::transaction::Phase::FilesStaged);
            EXPECT_EQ(bytes_at(live_backup),
                      had_original ? original : "<absent>");
        }
    }
    if (intervene) {
        ASSERT_FALSE(executed.has_value());
        EXPECT_FALSE(live_journal->has_value());
        EXPECT_TRUE(user_preserved)
            << "U lost after authenticated FilesStaged; backup=" << backup_bytes
            << "; final=" << final_bytes
            << "; sync=" << (executed ? "success" : executed.error().detail);
        sqlite3* database = nullptr;
        const auto opened =
            sqlite3_open(runtime.database_path.string().c_str(), &database);
        ASSERT_EQ(opened, SQLITE_OK);
        EXPECT_EQ(sqlite3_exec(database,
                               "DROP TRIGGER IF EXISTS test_fail_state;"
                               "DROP TRIGGER IF EXISTS test_fail_state_update;",
                               nullptr,
                               nullptr,
                               nullptr),
                  SQLITE_OK);
        EXPECT_EQ(sqlite3_close(database), SQLITE_OK);
        auto retry_lock =
            kasumi::platform::acquire_profile_lock(root / "profile-sync.lock");
        ASSERT_TRUE(retry_lock.has_value()) << retry_lock.error();
        context.profile_lock = *retry_lock;
        const auto retried =
            kasumi::application::detail::run_sync(context, {}).response;
        kasumi::platform::release_profile_lock(context.profile_lock);
        ASSERT_TRUE(retried.has_value())
            << "re-observation after detected conflict failed: "
            << retried.error().detail;
        const auto after_retry = sync::journal::load(*live_paths, key);
        ASSERT_TRUE(after_retry.has_value()) << after_retry.error();
        EXPECT_FALSE(after_retry->has_value());
        record("retry_after_observed_change", "success");
    } else {
        if (failure == SyncMutationFailure::None) {
            ASSERT_TRUE(executed.has_value()) << executed.error().detail;
            EXPECT_EQ(final_bytes, deleting ? "<absent>" : remote);
        } else {
            EXPECT_EQ(final_bytes, had_original ? original : "<absent>");
        }
    }
}

TEST(SyncMutationRaceTest, DownloadPreservesLateExternalEdit) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadExisting, true);
}

TEST(SyncMutationRaceTest, DownloadPreservesEqualSizeExternalEdit) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadExisting,
                                   true,
                                   SyncMutationFailure::None,
                                   true);
}

TEST(SyncMutationRaceTest, DownloadPreservesLateExternalCreation) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadAbsent, true);
}

TEST(SyncMutationRaceTest, DeleteLocalPreservesLateExternalEdit) {
    run_sync_mutation_interruption(SyncMutationAction::DeleteLocal, true);
}

TEST(SyncMutationRaceTest, DownloadDatabaseFailurePreservesExternalEdit) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadExisting,
                                   true,
                                   SyncMutationFailure::Database);
}

TEST(SyncMutationRaceTest, DeleteLocalDatabaseFailurePreservesExternalEdit) {
    run_sync_mutation_interruption(
        SyncMutationAction::DeleteLocal, true, SyncMutationFailure::Database);
}

TEST(SyncMutationRaceTest,
     DownloadFailureBeforeReplacePreservesExternalEditAndJournal) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadExisting,
                                   true,
                                   SyncMutationFailure::ContentGet);
}

TEST(SyncMutationRaceTest,
     DownloadFailureBeforeInstallPreservesExternalCreationAndJournal) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadAbsent,
                                   true,
                                   SyncMutationFailure::ContentGet);
}

TEST(SyncMutationRaceTest,
     AuxiliaryDownloadFailureBeforeDeletePreservesExternalEditAndJournal) {
    run_sync_mutation_interruption(
        SyncMutationAction::DeleteLocal, true, SyncMutationFailure::ContentGet);
}

TEST(SyncMutationRaceTest, DownloadExistingFile) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadExisting, false);
}

TEST(SyncMutationRaceTest, DownloadAbsentFile) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadAbsent, false);
}

TEST(SyncMutationRaceTest, DeletePlannedFile) {
    run_sync_mutation_interruption(SyncMutationAction::DeleteLocal, false);
}

TEST(SyncMutationRaceTest, DownloadRollbackRestoresOriginal) {
    run_sync_mutation_interruption(SyncMutationAction::DownloadExisting,
                                   false,
                                   SyncMutationFailure::Database);
}

TEST(SyncMutationRaceTest, DeletePlannedFileRollback) {
    run_sync_mutation_interruption(
        SyncMutationAction::DeleteLocal, false, SyncMutationFailure::Database);
}

TEST(SyncMutationRaceTest, AlreadySynchronizedDownloadSkipsContentFetch) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace =
        kasumi::test::make_temp_workspace("download-already-remote");
    const auto root = kasumi::test::workspace_root(workspace);
    const std::string remote = "REMOTE-EXPECTED-CONTENT";
    const auto hash = kasumi::hash_hex(kasumi::hasher::hash_string(remote));
    kasumi::test::write_text(root / "file.txt", remote);
    const kasumi::Operation download{.action = kasumi::Action::Download,
                                     .path = "file.txt",
                                     .hash = hash,
                                     .size = remote.size()};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable;
    const kasumi::platform::Workspace transaction{root};
    const auto prepared = mutation::prepare_operation(
        download, 0, root, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto applied = mutation::apply_operation(
        download, 0, root, unavailable, key, transaction, *prepared);
    ASSERT_TRUE(applied.has_value()) << applied.error().detail;
    EXPECT_EQ(kasumi::test::read_text(root / "file.txt"), remote);
    EXPECT_TRUE(kasumi::crypto::content::verify_file(
        root / "file.txt", hash, remote.size()));
}

TEST(MutationSafetyTest, ConditionalInstallRejectsCreationAfterAbsenceCheck) {
    auto workspace =
        kasumi::test::make_temp_workspace("conditional-download-install");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto candidate = root / "candidate";
    const auto target = root / "target";
    kasumi::test::write_text(candidate, "REMOTE");
    ASSERT_TRUE(kasumi::platform::durability::sync_file(candidate));
    ASSERT_FALSE(std::filesystem::exists(target));
    kasumi::test::write_text(target, "USER");
    const auto installed =
        kasumi::platform::durability::install_without_overwrite(candidate,
                                                                target);
    ASSERT_FALSE(installed.has_value());
    EXPECT_EQ(installed.error(), std::errc::file_exists);
    EXPECT_EQ(kasumi::test::read_text(target), "USER");
    EXPECT_EQ(kasumi::test::read_text(candidate), "REMOTE");
}

TEST(MutationSafetyTest, ConditionalInstallMovesToAbsentDestination) {
    auto workspace =
        kasumi::test::make_temp_workspace("conditional-download-normal");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto candidate = root / "candidate";
    const auto target = root / "target";
    kasumi::test::write_text(candidate, "REMOTE");
    ASSERT_TRUE(kasumi::platform::durability::sync_file(candidate));
    ASSERT_TRUE(kasumi::platform::durability::install_without_overwrite(
        candidate, target));
    ASSERT_TRUE(kasumi::platform::durability::sync_parent_directory(target));
    EXPECT_EQ(kasumi::test::read_text(target), "REMOTE");
    EXPECT_FALSE(std::filesystem::exists(candidate));
}

TEST(MutationSafetyTest, ConditionalInstallErrorsNeverRemoveDestination) {
    auto workspace =
        kasumi::test::make_temp_workspace("conditional-download-errors");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto candidate = root / "candidate";
    const auto target = root / "target";
    kasumi::test::write_text(target, "USER");
    EXPECT_FALSE(kasumi::platform::durability::install_without_overwrite(
        candidate, target));
    EXPECT_EQ(kasumi::test::read_text(target), "USER");
    ASSERT_TRUE(std::filesystem::create_directory(candidate));
    EXPECT_FALSE(kasumi::platform::durability::install_without_overwrite(
        candidate, target));
    EXPECT_EQ(kasumi::test::read_text(target), "USER");
    EXPECT_TRUE(std::filesystem::is_directory(candidate));
}

TEST(MutationSafetyTest, ConditionalInstallRejectsDirectoryAndSymlinkTargets) {
    auto workspace =
        kasumi::test::make_temp_workspace("conditional-download-types");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto candidate = root / "candidate";
    kasumi::test::write_text(candidate, "REMOTE");
    ASSERT_TRUE(std::filesystem::create_directory(root / "directory"));
    EXPECT_FALSE(kasumi::platform::durability::install_without_overwrite(
        candidate, root / "directory"));
    EXPECT_TRUE(std::filesystem::is_directory(root / "directory"));
    kasumi::test::write_text(root / "user", "USER");
    std::error_code error;
    std::filesystem::create_symlink(root / "user", root / "link", error);
#ifdef _WIN32
    if (error) {
        ASSERT_TRUE(std::filesystem::create_directory(root / "user-directory"));
        kasumi::test::write_text(root / "user-directory/file.txt", "USER");
        if (create_test_junction(
                root / "link", root / "user-directory", error)) {
            error.clear();
            ::testing::Test::RecordProperty("reparse_target", "junction");
        }
    }
#endif
    if (error) {
        GTEST_SKIP() << "native symlink unavailable: " << error.message();
    }
    EXPECT_FALSE(kasumi::platform::durability::install_without_overwrite(
        candidate, root / "link"));
#ifdef _WIN32
    EXPECT_NE(GetFileAttributesW((root / "link").c_str()) &
                  FILE_ATTRIBUTE_REPARSE_POINT,
              0U);
    if (std::filesystem::exists(root / "user-directory/file.txt")) {
        EXPECT_EQ(kasumi::test::read_text(root / "user-directory/file.txt"),
                  "USER");
    }
#else
    EXPECT_TRUE(std::filesystem::is_symlink(root / "link"));
#endif
    EXPECT_EQ(kasumi::test::read_text(root / "user"), "USER");
    EXPECT_EQ(kasumi::test::read_text(candidate), "REMOTE");
}

TEST(MutationSafetyTest,
     PreparedProgressRejectsChangedDestinationBeforeMutation) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace = kasumi::test::make_temp_workspace("unproven-remote-state");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto local = root / "local";
    const kasumi::platform::Workspace transaction{root / "transaction"};
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(transaction.root));
    const auto target = local / "file.txt";
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable;
    for (const auto action :
         {kasumi::Action::Download, kasumi::Action::DeleteLocal}) {
        const kasumi::Operation operation{
            .action = action,
            .path = "file.txt",
            .hash = kasumi::hash_hex(kasumi::hasher::hash_string("REMOTE")),
            .size = 6};
        kasumi::test::write_text(target, "ORIGINAL");
        const auto prepared = mutation::prepare_operation(
            operation, 0, local, transaction, {.backup_slot = 0});
        ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
        kasumi::test::write_text(target, "REMOTE");
        const auto applied = mutation::apply_operation(
            operation, 0, local, unavailable, key, transaction, *prepared);
        ASSERT_FALSE(applied.has_value());
        EXPECT_EQ(applied.error().code,
                  mutation::MutationErrorCode::DestinationConflict);
        const auto rolled = mutation::rollback_operation(
            operation, 0, local, transaction, *prepared);
        if (action == kasumi::Action::Download) {
            ASSERT_TRUE(rolled.has_value()) << rolled.error().detail;
            EXPECT_EQ(kasumi::test::read_text(target), "ORIGINAL");
        } else {
            ASSERT_FALSE(rolled.has_value());
            EXPECT_EQ(rolled.error().code,
                      mutation::MutationErrorCode::DestinationConflict);
            EXPECT_EQ(kasumi::test::read_text(target), "REMOTE");
        }
        EXPECT_EQ(kasumi::test::read_text(transaction.root / "0.backup"),
                  "ORIGINAL");
    }
}

TEST(MutationSafetyTest, InvalidProgressAndUnobservedAbsenceAreRejected) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace =
        kasumi::test::make_temp_workspace("invalid-operation-progress");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto target = root / "file.txt";
    const kasumi::platform::Workspace transaction{root};
    const kasumi::Operation operation{.action = kasumi::Action::DeleteLocal,
                                      .path = "file.txt"};
    kasumi::test::write_text(target, "ORIGINAL");
    const auto prepared = mutation::prepare_operation(
        operation, 0, root, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable;
    const auto invalid = mutation::apply_operation(
        operation, 0, root, unavailable, key, transaction, {});
    ASSERT_FALSE(invalid.has_value());
    EXPECT_EQ(invalid.error().code,
              mutation::MutationErrorCode::InvalidOperation);
    ASSERT_TRUE(std::filesystem::remove(target));
    const auto missing = mutation::apply_operation(
        operation, 0, root, unavailable, key, transaction, *prepared);
    ASSERT_FALSE(missing.has_value());
    EXPECT_EQ(missing.error().code,
              mutation::MutationErrorCode::DestinationConflict);
    auto applied_progress = *prepared;
    applied_progress.state = kasumi::transaction::OperationState::Applied;
    EXPECT_TRUE(mutation::apply_operation(
        operation, 0, root, unavailable, key, transaction, applied_progress));
    EXPECT_EQ(kasumi::test::read_text(root / "0.backup"), "ORIGINAL");
}

TEST(MutationSafetyTest, HashReadFailureDoesNotAuthorizeDeletion) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace =
        kasumi::test::make_temp_workspace("mutation-hash-read-failure");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto target = root / "file.txt";
    const kasumi::platform::Workspace transaction{root};
    const kasumi::Operation operation{.action = kasumi::Action::DeleteLocal,
                                      .path = "file.txt"};
    kasumi::test::write_text(target, "ORIGINAL");
    const auto prepared = mutation::prepare_operation(
        operation, 0, root, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value());
#ifdef _WIN32
    const auto handle = CreateFileW(target.c_str(),
                                    GENERIC_READ,
                                    0,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    ASSERT_NE(handle, INVALID_HANDLE_VALUE);
#else
    std::filesystem::permissions(target, std::filesystem::perms::none);
    if (kasumi::crypto::content::hash_file(target)) {
        std::filesystem::permissions(target, std::filesystem::perms::owner_all);
        GTEST_SKIP()
            << "privileged process can read a permission-denied fixture";
    }
#endif
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::transport::Transport unavailable;
    const auto applied = mutation::apply_operation(
        operation, 0, root, unavailable, key, transaction, *prepared);
#ifdef _WIN32
    EXPECT_TRUE(CloseHandle(handle));
#else
    std::filesystem::permissions(target, std::filesystem::perms::owner_all);
#endif
    ASSERT_FALSE(applied.has_value());
    EXPECT_EQ(applied.error().code, mutation::MutationErrorCode::LocalIo);
    EXPECT_EQ(kasumi::test::read_text(target), "ORIGINAL");
}

TEST(MutationSafetyTest, AppliedDownloadRollbackPreservesLateUserEdit) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace =
        kasumi::test::make_temp_workspace("applied-download-rollback");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto local = root / "local";
    const kasumi::platform::Workspace transaction{root / "transaction"};
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(transaction.root));
    kasumi::test::write_text(local / "file.txt", "ORIGINAL");
    kasumi::test::write_text(root / "remote-source", "REMOTE");
    const auto hash = kasumi::hasher::hash_string("REMOTE");
    const kasumi::Operation operation{.action = kasumi::Action::Download,
                                      .path = "file.txt",
                                      .hash = kasumi::hash_hex(hash),
                                      .size = 6};
    const auto prepared = mutation::prepare_operation(
        operation, 0, local, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value());
    auto storage =
        kasumi::transport::open_transport((root / "storage").string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    add_storage_object(*storage, root / "remote-source", hash);
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    ASSERT_TRUE(mutation::apply_operation(
        operation, 0, local, *storage, key, transaction, *prepared));
    ASSERT_EQ(kasumi::test::read_text(local / "file.txt"), "REMOTE");
    auto progress = *prepared;
    progress.state = kasumi::transaction::OperationState::Applied;
    kasumi::test::write_text(local / "file.txt", "USER");
    const auto rolled = mutation::rollback_operation(
        operation, 0, local, transaction, progress);
    ASSERT_FALSE(rolled.has_value());
    EXPECT_EQ(rolled.error().code,
              mutation::MutationErrorCode::DestinationConflict);
    EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "USER");
    EXPECT_EQ(kasumi::test::read_text(transaction.root / "0.backup"),
              "ORIGINAL");
}

TEST(MutationSafetyTest, BackupCorruptedDuringGetIsRejectedOnEveryAttempt) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace =
        kasumi::test::make_temp_workspace("corrupt-backup-during-download");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto local = root / "local";
    const kasumi::platform::Workspace transaction{root / "transaction"};
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(transaction.root));
    kasumi::test::write_text(local / "file.txt", "ORIGINAL");
    kasumi::test::write_text(root / "source", "REMOTE");
    const auto hash = kasumi::hasher::hash_string("REMOTE");
    const kasumi::Operation operation{.action = kasumi::Action::Download,
                                      .path = "file.txt",
                                      .hash = kasumi::hash_hex(hash),
                                      .size = 6};
    const auto prepared = mutation::prepare_operation(
        operation, 0, local, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value());
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    add_storage_object(storage, root / "source", hash);
    state->on_content_get = [&]() -> kasumi::transport::Result {
        kasumi::test::write_text(transaction.root / "0.backup", "CORRUPT!");
        return {};
    };
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto applied = mutation::apply_operation(
            operation, 0, local, storage, key, transaction, *prepared);
        ASSERT_FALSE(applied.has_value());
        EXPECT_EQ(applied.error().code,
                  mutation::MutationErrorCode::IntegrityMismatch);
        EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "ORIGINAL");
        std::error_code error;
        std::filesystem::remove(mutation::detail::download_candidate_path(
                                    local / "file.txt", transaction, 0),
                                error);
        ASSERT_FALSE(error);
    }
}

void interrupt_after_mutation_effect(const std::filesystem::path& root,
                                     kasumi::Action action,
                                     bool had_original,
                                     int crash_stage = 2) {
    namespace sync = kasumi::application::sync;
    const auto local = root / "local";
    const auto profile = root / "profile";
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(profile));
    if (had_original)
        kasumi::test::write_text(local / "file.txt", "ORIGINAL");
    kasumi::test::write_text(root / "source", "REMOTE");
    const auto hash = kasumi::hasher::hash_string("REMOTE");
    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{.action = action,
                           .path = "file.txt",
                           .hash = kasumi::hash_hex(hash),
                           .size = 6}},
        0);
    auto record =
        sync::journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction = sync::coordinator::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction.has_value()) << transaction.error().detail;
    const auto prepared =
        sync::mutation::prepare_operation(record->plan.operations[0],
                                          0,
                                          local,
                                          *transaction,
                                          record->progress[0]);
    ASSERT_TRUE(prepared.has_value());
    record->progress[0] = *prepared;
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    auto storage =
        kasumi::transport::open_transport((root / "storage").string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    add_storage_object(*storage, root / "source", hash);
    if (crash_stage == 1) {
        kasumi::application::sync::mutation_fault_test::set_hook(
            [](std::string_view point, const std::filesystem::path&) {
                if (point == "before_download_replace")
                    std::_Exit(87);
            });
    }
    const auto applied =
        sync::mutation::apply_operation(record->plan.operations[0],
                                        0,
                                        local,
                                        *storage,
                                        key,
                                        *transaction,
                                        record->progress[0]);
    ASSERT_TRUE(applied.has_value());
    if (crash_stage == 3 || crash_stage == 4) {
        record->progress[0].state =
            kasumi::transaction::OperationState::Applied;
        ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    }
    if (crash_stage == 4) {
        kasumi::application::sync::mutation_fault_test::set_hook(
            [](std::string_view point, const std::filesystem::path&) {
                if (point == "after_restore_complete")
                    std::_Exit(90);
            });
        ASSERT_TRUE(
            sync::mutation::rollback_operation(record->plan.operations[0],
                                               0,
                                               local,
                                               *transaction,
                                               record->progress[0]));
    }
    std::_Exit(crash_stage == 3 ? 89 : 86);
}

void check_interrupted_mutation_effect(kasumi::Action action,
                                       bool had_original,
                                       int crash_stage = 2) {
#if GTEST_HAS_DEATH_TEST
    namespace sync = kasumi::application::sync;
    const auto* inherited = std::getenv("KASUMI_MUTATION_CRASH_ROOT");
    auto workspace =
        inherited
            ? kasumi::test::TempWorkspace{nullptr,
                                          kasumi::test::remove_temp_workspace}
            : kasumi::test::make_temp_workspace("mutation-process-crash");
    const auto root = inherited ? kasumi::platform::path::from_utf8(inherited)
                                : kasumi::test::workspace_root(workspace);
    auto environment = kasumi::test::scoped_environment_variable(
        "KASUMI_MUTATION_CRASH_ROOT", kasumi::platform::path::to_utf8(root));
    const int expected_exit = crash_stage == 1   ? 87
                              : crash_stage == 3 ? 89
                              : crash_stage == 4 ? 90
                                                 : 86;
    EXPECT_EXIT(interrupt_after_mutation_effect(
                    root, action, had_original, crash_stage),
                ::testing::ExitedWithCode(expected_exit),
                "");
    ASSERT_FALSE(::testing::Test::HasFailure());
    const auto runtime =
        make_runtime(root / "profile", root / "local", root / "storage");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto paths = sync::journal::make_paths(root / "profile");
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync::journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && *pending);
    ASSERT_EQ((*pending)->phase, kasumi::transaction::Phase::FilesStaged);
    EXPECT_EQ((*pending)->progress[0].state,
              crash_stage == 3 || crash_stage == 4
                  ? kasumi::transaction::OperationState::Applied
                  : kasumi::transaction::OperationState::BackupCreated);
    kasumi::transport::Transport unavailable;
    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto recovered =
            sync::coordinator::recover_if_needed(runtime, unavailable, key);
        ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
        EXPECT_EQ(*recovered,
                  attempt == 0 ? sync::coordinator::RecoveryResult::RolledBack
                               : sync::coordinator::RecoveryResult::NoJournal);
        const auto retained = sync::journal::load(*paths, key);
        ASSERT_TRUE(retained.has_value()) << retained.error();
        EXPECT_FALSE(retained->has_value());
        if (had_original)
            EXPECT_EQ(kasumi::test::read_text(root / "local/file.txt"),
                      "ORIGINAL");
        else
            EXPECT_FALSE(std::filesystem::exists(root / "local/file.txt"));
        const auto backup = root / "profile/.transactions" /
                            (*pending)->operation_id / "0.backup";
        EXPECT_FALSE(std::filesystem::exists(backup));
    }
#else
    (void)action;
    (void)had_original;
    GTEST_SKIP() << "Process interruption requires death test support";
#endif
}

TEST(MutationRecoveryTest,
     DownloadExistingCrashAfterEffectBeforeAppliedRecovers) {
    check_interrupted_mutation_effect(kasumi::Action::Download, true);
}

TEST(MutationRecoveryTest,
     DownloadAbsentCrashAfterEffectBeforeAppliedRecovers) {
    check_interrupted_mutation_effect(kasumi::Action::Download, false);
}

TEST(MutationRecoveryTest, DeleteCrashAfterEffectBeforeAppliedRecovers) {
    check_interrupted_mutation_effect(kasumi::Action::DeleteLocal, true);
}

TEST(MutationRecoveryTest, CrashBeforeDownloadInstallRecoversOriginal) {
    check_interrupted_mutation_effect(kasumi::Action::Download, true, 1);
}

TEST(MutationRecoveryTest, CrashAfterAppliedCheckpointRecoversIdempotently) {
    check_interrupted_mutation_effect(kasumi::Action::Download, true, 3);
}

TEST(MutationRecoveryTest, CrashDuringRollbackRecoversIdempotently) {
    check_interrupted_mutation_effect(kasumi::Action::Download, true, 4);
}

#if defined(KASUMI_JOURNAL_FAULT_TESTS) && GTEST_HAS_DEATH_TEST
void interrupt_after_conflict_reset_checkpoint(
    const std::filesystem::path& root) {
    namespace sync = kasumi::application::sync;
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "a.txt", "A-OLD");
    kasumi::test::write_text(local / "c.txt", "C-OLD");
    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{
             .action = kasumi::Action::Download,
             .path = "a.txt",
             .hash = kasumi::hash_hex(kasumi::hasher::hash_string("A-REMOTE")),
             .size = 8},
         kasumi::Operation{
             .action = kasumi::Action::Download,
             .path = "c.txt",
             .hash = kasumi::hash_hex(kasumi::hasher::hash_string("C-REMOTE")),
             .size = 8}},
        0);
    auto record =
        sync::journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto owned = sync::coordinator::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(owned.has_value()) << owned.error().detail;
    const auto& transaction = *owned;
    for (std::size_t index = 0; index < plan.operations.size(); ++index) {
        const auto prepared =
            sync::mutation::prepare_operation(plan.operations[index],
                                              index,
                                              local,
                                              transaction,
                                              record->progress[index]);
        ASSERT_TRUE(prepared.has_value());
        record->progress[index] = *prepared;
    }
    record->phase = kasumi::transaction::Phase::FilesStaged;
    record->progress[0].state = kasumi::transaction::OperationState::Applied;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));

    // The peer Download completed; the conflicting destination is user-owned.
    kasumi::test::write_text(local / "a.txt", "A-REMOTE");
    kasumi::test::write_text(local / "c.txt", "C-USER");
    for (auto& progress : record->progress)
        progress.state = kasumi::transaction::OperationState::Prepared;
    const auto reset = sync::coordinator::detail::rollback_transaction(
        *paths, *record, transaction, local, key);
    ASSERT_TRUE(reset.has_value()) << reset.error().detail;
    std::_Exit(0);
}

TEST(ConflictResolutionRecoveryTest,
     ResetCheckpointSurvivesProcessExitBeforeCleanup) {
    const auto* inherited = std::getenv("KASUMI_CONFLICT_CRASH_ROOT");
    auto workspace =
        inherited
            ? kasumi::test::TempWorkspace{nullptr,
                                          kasumi::test::remove_temp_workspace}
            : kasumi::test::make_temp_workspace("conflict-reset-crash");
    const auto root = inherited ? kasumi::platform::path::from_utf8(inherited)
                                : kasumi::test::workspace_root(workspace);
    auto root_environment = kasumi::test::scoped_environment_variable(
        "KASUMI_CONFLICT_CRASH_ROOT", kasumi::platform::path::to_utf8(root));
    {
        auto crash = kasumi::test::scoped_environment_variable(
            "KASUMI_TEST_JOURNAL_CRASH", "rollback-reset-saved");
        EXPECT_EXIT(interrupt_after_conflict_reset_checkpoint(root),
                    ::testing::ExitedWithCode(86),
                    "");
    }
    ASSERT_FALSE(::testing::Test::HasFailure());

    namespace sync = kasumi::application::sync;
    const auto profile = root / "profile";
    const auto local = root / "local";
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto pending = sync::journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value()) << pending.error();
    ASSERT_TRUE(pending->has_value());
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::Started);
    for (const auto& progress : (*pending)->progress)
        EXPECT_EQ(progress.state, kasumi::transaction::OperationState::Pending);
    EXPECT_EQ(kasumi::test::read_text(local / "a.txt"), "A-REMOTE");
    EXPECT_EQ(kasumi::test::read_text(local / "c.txt"), "C-USER");

    kasumi::transport::Transport unavailable;
    const auto recovered = sync::coordinator::recover_if_needed(
        make_runtime(profile, local, root / "storage"), unavailable, key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, sync::coordinator::RecoveryResult::RolledBack);
    EXPECT_EQ(kasumi::test::read_text(local / "a.txt"), "A-REMOTE");
    EXPECT_EQ(kasumi::test::read_text(local / "c.txt"), "C-USER");
    const auto again = sync::coordinator::recover_if_needed(
        make_runtime(profile, local, root / "storage"), unavailable, key);
    ASSERT_TRUE(again.has_value()) << again.error().detail;
    EXPECT_EQ(*again, sync::coordinator::RecoveryResult::NoJournal);
}
#endif

TEST(MutationRecoveryTest,
     MatchingRemoteBytesBeforeAppliedAreAcceptedByContentEquivalence) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("equivalent-content-before-applied");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    const auto target = local / "file.txt";
    kasumi::test::write_text(target, "ORIGINAL");
    const auto remote_hash = kasumi::hasher::hash_string("REMOTE");
    const kasumi::Operation operation{.action = kasumi::Action::Download,
                                      .path = "file.txt",
                                      .hash = kasumi::hash_hex(remote_hash),
                                      .size = 6};
    const auto plan = kasumi::make_sync_plan({operation}, 0);
    auto record =
        sync::journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction = sync::coordinator::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction.has_value()) << transaction.error().detail;
    const auto prepared = sync::mutation::prepare_operation(
        operation, 0, local, *transaction, record->progress[0]);
    ASSERT_TRUE(prepared.has_value());
    record->progress[0] = *prepared;
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));

    // Simulate equivalent bytes from an actor whose physical authorship is
    // unknown.
    kasumi::test::write_text(target, "REMOTE");
    EXPECT_EQ(kasumi::test::read_text(transaction->root / "0.backup"),
              "ORIGINAL");
    kasumi::transport::Transport unavailable;
    const auto recovered = sync::coordinator::recover_if_needed(
        make_runtime(profile, local, root / "storage"), unavailable, key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, sync::coordinator::RecoveryResult::RolledBack);
    EXPECT_EQ(kasumi::test::read_text(target), "ORIGINAL");
    const auto pending = sync::journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value()) << pending.error();
    EXPECT_FALSE(pending->has_value());
}

TEST(MutationRecoveryTest,
     UnexpectedBytesBeforeAppliedRemainARecoveryConflict) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("unexpected-content-before-applied");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    const auto target = local / "file.txt";
    kasumi::test::write_text(target, "ORIGINAL");
    const kasumi::Operation operation{
        .action = kasumi::Action::Download,
        .path = "file.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string("REMOTE")),
        .size = 6};
    const auto plan = kasumi::make_sync_plan({operation}, 0);
    auto record =
        sync::journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const kasumi::platform::Workspace transaction{profile / ".transactions" /
                                                  record->operation_id};
    ASSERT_TRUE(std::filesystem::create_directories(transaction.root));
    const auto prepared = sync::mutation::prepare_operation(
        operation, 0, local, transaction, record->progress[0]);
    ASSERT_TRUE(prepared.has_value());
    record->progress[0] = *prepared;
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));

    kasumi::test::write_text(target, "UNEXPECTED_USER_BYTES");
    kasumi::transport::Transport unavailable;
    const auto recovered = sync::coordinator::recover_if_needed(
        make_runtime(profile, local, root / "storage"), unavailable, key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code,
              sync::coordinator::ErrorCode::RecoveryConflict);
    EXPECT_EQ(kasumi::test::read_text(target), "UNEXPECTED_USER_BYTES");
    EXPECT_EQ(kasumi::test::read_text(transaction.root / "0.backup"),
              "ORIGINAL");
    const auto pending = sync::journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value()) << pending.error();
    ASSERT_TRUE(pending->has_value());
    EXPECT_EQ((*pending)->progress[0].state,
              kasumi::transaction::OperationState::BackupCreated);
}

void check_mutation_plan_sequence(bool directory,
                                  bool external_creation,
                                  bool interrupt_get,
                                  bool retry = false,
                                  bool preceding_download = false) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("mutation-plan-sequence");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directory(profile));
    ASSERT_TRUE(std::filesystem::create_directory(local));
    kasumi::test::write_text(local / "file.txt", directory ? "B-V2" : "BASE");
    auto base_tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(base_tree.has_value());
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto hroot = test_history_root(key);
    const auto base_commit = sync::publication::prepare_commit(
        *base_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(base_commit.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, base_commit->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    const auto base = sync::publication::publish_commit(
        storage, key, *base_commit, g0->state, profile);
    ASSERT_TRUE(base.has_value());
    const auto runtime = make_runtime(profile, local, root / "storage");
    ASSERT_TRUE(init_and_save_state(
        runtime.database_path,
        {.tree = *base_tree,
         .height = base_commit->commit.height,
         .commit_id = base->head.commit_id,
         .ciphertext_id = base->head.ciphertext_id,
         .history_root = hroot,
         .head_object_id = base->head_object_id,
         .retention_id = g0->reference().retention_id,
         .retention_sequence = 0}));
    kasumi::test::write_text(local / "file.txt", "B-V2");
    const auto timestamp = std::filesystem::file_time_type::clock::now();
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(
        local / "file.txt", timestamp + std::chrono::hours{1}));
    auto remote_tree = *base_tree;
    auto* row = kasumi::find_row(remote_tree, "file.txt");
    ASSERT_NE(row, nullptr);
    row->mtime = canonical_mtime(timestamp + std::chrono::hours{2});
    const auto remote_hash = kasumi::hasher::hash_string("A-V2");
    if (directory) {
        remote_tree.rows.push_back({.path = "file.txt.kasumiconflict_remote",
                                    .hash = kasumi::hasher::hash_string("B-V2"),
                                    .size = 4,
                                    .mtime = row->mtime});
        row = kasumi::find_row(remote_tree, "file.txt");
        row->hash = {};
        row->size = 0;
        row->is_directory = true;
        remote_tree.rows.push_back(
            {.path = "file.txt/child.txt", .hash = remote_hash, .size = 4});
    } else {
        row->hash = remote_hash;
        row->size = 4;
        if (preceding_download) {
            remote_tree.rows.push_back({.path = "aaa-before-conflict.txt",
                                        .hash = remote_hash,
                                        .size = 4,
                                        .mtime = row->mtime});
        }
    }
    kasumi::finalize_snapshot(remote_tree);
    const auto remote_commit = sync::publication::prepare_commit(
        remote_tree,
        true,
        hroot,
        base_commit->commit.height,
        std::vector<std::string>{base->head.commit_id},
        101,
        key);
    ASSERT_TRUE(remote_commit.has_value());
    ASSERT_TRUE(sync::publication::publish_commit(
        storage, key, *remote_commit, g0->state, profile));
    kasumi::test::write_text(root / "remote-source", "A-V2");
    add_storage_object(storage, root / "remote-source", remote_hash);
    if (directory) {
        kasumi::test::write_text(root / "remote-b", "B-V2");
        add_storage_object(
            storage, root / "remote-b", kasumi::hasher::hash_string("B-V2"));
    }
    const auto input =
        app_obs::collect_reconciliation_input(runtime, storage, key, false);
    ASSERT_TRUE(input.has_value()) << input.error().detail;
    const auto result = kasumi::reconciliation::reconcile(*input);
    ASSERT_TRUE(result.has_value());
    if (preceding_download) {
        ASSERT_GE(result->plan.operations.size(), 4U);
        EXPECT_EQ(result->plan.operations[0].action,
                  kasumi::Action::RenameLocal);
        EXPECT_EQ(result->plan.operations[1].action, kasumi::Action::Upload);
        EXPECT_EQ(result->plan.operations[2].action, kasumi::Action::Download);
        EXPECT_EQ(result->plan.operations[2].path, "aaa-before-conflict.txt");
        EXPECT_EQ(result->plan.operations[3].action, kasumi::Action::Download);
        EXPECT_EQ(result->plan.operations[3].path, "file.txt");
    }
    const auto rename = std::ranges::find(result->plan.operations,
                                          kasumi::Action::RenameLocal,
                                          &kasumi::Operation::action);
    ASSERT_NE(rename, result->plan.operations.end());
    ASSERT_EQ(rename->path, "file.txt");
    const auto conflict = rename->alt_path;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    bool intercepted = false;
    state->on_content_get = [&]() -> kasumi::transport::Result {
        intercepted = true;
        const auto pending = sync::journal::load(*paths, key);
        EXPECT_TRUE(pending.has_value() && *pending);
        if (pending && *pending) {
            EXPECT_EQ((*pending)->progress[0].state,
                      kasumi::transaction::OperationState::Applied);
        }
        EXPECT_EQ(kasumi::test::read_text(local / conflict), "B-V2");
        if (external_creation && !preceding_download)
            kasumi::test::write_text(local / "file.txt", "USER");
        if (interrupt_get)
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "interruption after confirmed rename"});
        return {};
    };
    if (preceding_download) {
        kasumi::application::sync::mutation_fault_test::set_hook(
            [&](std::string_view point, const std::filesystem::path& path) {
                if (point == "before_download_install" &&
                    path.filename() == "aaa-before-conflict.txt") {
                    kasumi::test::write_text(local / "file.txt", "USER");
                }
            });
    }
    const auto executed =
        sync::coordinator::execute(runtime, storage, key, *input, *result);
    if (preceding_download)
        kasumi::application::sync::mutation_fault_test::clear_hook();
    if (external_creation || interrupt_get) {
        ASSERT_FALSE(executed.has_value());
        EXPECT_TRUE(intercepted);
        state->on_content_get = {};
        if (retry) {
            const auto resumed = sync::coordinator::execute(
                runtime, storage, key, *input, *result);
            ASSERT_TRUE(resumed.has_value()) << resumed.error().detail;
            EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "A-V2");
            EXPECT_EQ(kasumi::test::read_text(local / conflict), "B-V2");
            EXPECT_FALSE(std::filesystem::exists(paths->final_path));
            return;
        }
        const auto recovered =
            sync::coordinator::recover_if_needed(runtime, storage, key);
        if (external_creation) {
            ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
            EXPECT_EQ(*recovered, sync::coordinator::RecoveryResult::NoJournal);
            EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "USER");
            if (preceding_download) {
                EXPECT_EQ(
                    kasumi::test::read_text(local / "aaa-before-conflict.txt"),
                    "A-V2");
                const auto persisted =
                    kasumi::state_storage::load_state(runtime.database_path);
                ASSERT_TRUE(persisted.has_value() && *persisted);
                EXPECT_EQ((**persisted).commit_id, base->head.commit_id);
                const auto remote_after = app_obs::collect_storage_state(
                    storage, key, profile, false);
                ASSERT_TRUE(remote_after.has_value()) << remote_after.error();
                ASSERT_EQ(remote_after->logical_heads.size(), 1U);
                EXPECT_EQ(remote_after->logical_heads.front(),
                          remote_commit->commit_id);
            }
            EXPECT_EQ(kasumi::test::read_text(local / conflict), "B-V2");
            EXPECT_FALSE(std::filesystem::exists(paths->final_path));
        } else {
            ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
            EXPECT_EQ(*recovered, sync::coordinator::RecoveryResult::NoJournal);
            EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "B-V2");
            EXPECT_FALSE(std::filesystem::exists(local / conflict));
            EXPECT_FALSE(std::filesystem::exists(paths->final_path));
        }
        return;
    }
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(kasumi::test::read_text(local / conflict), "B-V2");
    EXPECT_EQ(kasumi::test::read_text(
                  local / (directory ? "file.txt/child.txt" : "file.txt")),
              "A-V2");
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    const auto stored =
        kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(stored.has_value() && *stored);
    const auto* stored_conflict =
        kasumi::find_row((**stored).tree, conflict.generic_string());
    ASSERT_NE(stored_conflict, nullptr);
    EXPECT_EQ(stored_conflict->hash, kasumi::hasher::hash_string("B-V2"));
}

TEST(MutationPlanSequenceTest,
     ConfirmedRenameThenDownloadPreservesBothVersions) {
    check_mutation_plan_sequence(false, false, false);
}
TEST(MutationPlanSequenceTest, UserCreationAfterConfirmedRenameIsPreserved) {
    check_mutation_plan_sequence(false, true, false);
}
TEST(MutationPlanSequenceTest,
     CompletedDownloadAndRenameRemainAfterLaterDownloadConflict) {
    check_mutation_plan_sequence(false, true, false, false, true);
}
TEST(MutationPlanSequenceTest,
     InterruptedDownloadReversesConfirmedRenameSafely) {
    check_mutation_plan_sequence(false, false, true);
}
TEST(MutationPlanSequenceTest,
     FileDirectoryTransformationPreservesBothVersions) {
    check_mutation_plan_sequence(true, false, false);
}
TEST(MutationPlanSequenceTest,
     RetryUsesConfirmedRenameAndOriginalPreparedProgress) {
    check_mutation_plan_sequence(false, false, true, true);
}

TEST(MutationPlanSequenceTest,
     RepairReplayResumesAfterConfirmedRenameAndInterruptedDownload) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("repair-replay-sequence");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directory(profile));
    ASSERT_TRUE(std::filesystem::create_directory(local));
    kasumi::test::write_text(local / "file.txt", "B-V2");
    kasumi::test::write_text(local / "repair.txt", "REPAIR");
    kasumi::test::write_text(root / "remote-source", "REMOTE");
    const auto remote_hash = kasumi::hasher::hash_string("REMOTE");
    const auto repair_hash = kasumi::hasher::hash_string("REPAIR");
    const auto runtime = make_runtime(profile, local, root / "storage");
    const auto head = std::string(64, 'a');
    kasumi::Snapshot tree{
        {{.path = "", .is_directory = true},
         {.path = "conflict.txt",
          .hash = kasumi::hasher::hash_string("B-V2"),
          .size = 4},
         {.path = "file.txt", .hash = remote_hash, .size = 6},
         {.path = "repair.txt", .hash = repair_hash, .size = 6}}};
    kasumi::finalize_snapshot(tree);
    ASSERT_TRUE(init_and_save_state(runtime.database_path,
                                    {.tree = tree,
                                     .height = 0,
                                     .commit_id = head,
                                     .ciphertext_id = std::string(64, 'c')}));
    auto record = sync::journal::create_record(
        0,
        0,
        kasumi::make_sync_plan({{.action = kasumi::Action::RenameLocal,
                                 .path = "file.txt",
                                 .alt_path = "conflict.txt"},
                                {.action = kasumi::Action::Upload,
                                 .path = "repair.txt",
                                 .hash = kasumi::hash_hex(repair_hash),
                                 .size = 6},
                                {.action = kasumi::Action::Download,
                                 .path = "file.txt",
                                 .hash = kasumi::hash_hex(remote_hash),
                                 .size = 6}},
                               0),
        false,
        head);
    ASSERT_TRUE(record) << record.error();
    record->observed_base_id = head;
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction = sync::coordinator::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction) << transaction.error().detail;
    for (std::size_t i = 0; i < record->plan.operations.size(); ++i) {
        auto prepared =
            sync::mutation::prepare_operation(record->plan.operations[i],
                                              i,
                                              local,
                                              *transaction,
                                              record->progress[i],
                                              record->plan.operations);
        ASSERT_TRUE(prepared) << prepared.error().detail;
        record->progress[i] = *prepared;
    }
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths);
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    add_storage_object(storage, root / "remote-source", remote_hash);
    bool interrupted = false;
    state->on_content_get = [&]() -> kasumi::transport::Result {
        const auto pending = sync::journal::load(*paths, key);
        EXPECT_TRUE(pending && *pending);
        if (pending && *pending &&
            (*pending)->progress[1].state ==
                kasumi::transaction::OperationState::Applied) {
            interrupted = true;
            EXPECT_EQ((*pending)->progress[0].state,
                      kasumi::transaction::OperationState::Applied);
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "download interrupted after confirmed rename"});
        }
        return {};
    };
    const auto first =
        sync::coordinator::recover_if_needed(runtime, storage, key);
    ASSERT_FALSE(first);
    ASSERT_TRUE(interrupted) << first.error().detail;
    EXPECT_EQ(kasumi::test::read_text(local / "conflict.txt"), "B-V2");
    EXPECT_FALSE(std::filesystem::exists(local / "file.txt"));
    const auto pending = sync::journal::load(*paths, key);
    ASSERT_TRUE(pending && *pending);
    EXPECT_EQ((*pending)->progress[0].state,
              kasumi::transaction::OperationState::Applied);
    EXPECT_EQ((*pending)->progress[1].state,
              kasumi::transaction::OperationState::Applied);
    EXPECT_NE((*pending)->progress[2].state,
              kasumi::transaction::OperationState::Applied);
    state->on_content_get = {};
    const auto recovered =
        sync::coordinator::recover_if_needed(runtime, storage, key);
    ASSERT_TRUE(recovered) << recovered.error().detail;
    EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "REMOTE");
    EXPECT_EQ(kasumi::test::read_text(local / "conflict.txt"), "B-V2");
    EXPECT_EQ(kasumi::test::read_text(local / "repair.txt"), "REPAIR");
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    const auto repeated =
        sync::coordinator::recover_if_needed(runtime, storage, key);
    ASSERT_TRUE(repeated) << repeated.error().detail;
    EXPECT_EQ(*repeated, sync::coordinator::RecoveryResult::NoJournal);
}

void check_mutation_sequence_recovery(bool rename_confirmed,
                                      bool download_installed,
                                      bool download_confirmed) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("mutation-sequence-recovery");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directory(profile));
    ASSERT_TRUE(std::filesystem::create_directory(local));
    kasumi::test::write_text(local / "file.txt", "B-V2");
    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{
             .action = kasumi::Action::RenameLocal,
             .path = "file.txt",
             .hash = kasumi::hash_hex(kasumi::hasher::hash_string("B-V2")),
             .alt_path = "conflict.txt",
             .size = 4,
             .exclusive_destination = true},
         kasumi::Operation{
             .action = kasumi::Action::Download,
             .path = "file.txt",
             .hash = kasumi::hash_hex(kasumi::hasher::hash_string("A-V2")),
             .size = 4}},
        0);
    auto record =
        sync::journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction = sync::coordinator::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction.has_value()) << transaction.error().detail;
    for (std::size_t i = 0; i < plan.operations.size(); ++i) {
        const auto prepared =
            sync::mutation::prepare_operation(plan.operations[i],
                                              i,
                                              local,
                                              *transaction,
                                              record->progress[i],
                                              plan.operations);
        ASSERT_TRUE(prepared.has_value());
        record->progress[i] = *prepared;
    }
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    record->phase = kasumi::transaction::Phase::FilesStaged;
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    kasumi::transport::Transport unavailable;
    ASSERT_TRUE(sync::mutation::apply_operation(plan.operations[0],
                                                0,
                                                local,
                                                unavailable,
                                                key,
                                                *transaction,
                                                record->progress[0]));
    if (rename_confirmed) {
        record->progress[0].state =
            kasumi::transaction::OperationState::Applied;
        ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    }
    if (download_installed) {
        // Reconstruct the post-effect boundary with a real conditional install.
        const auto candidate = local / "candidate";
        kasumi::test::write_text(candidate, "A-V2");
        ASSERT_TRUE(kasumi::crypto::content::verify_file(
            candidate, plan.operations[1].hash, 4));
        ASSERT_TRUE(kasumi::platform::durability::sync_file(candidate));
        ASSERT_TRUE(kasumi::platform::durability::install_without_overwrite(
            candidate, local / "file.txt"));
        ASSERT_TRUE(kasumi::platform::durability::sync_parent_directory(
            local / "file.txt"));
        if (download_confirmed) {
            record->progress[1].state =
                kasumi::transaction::OperationState::Applied;
            ASSERT_TRUE(sync::journal::save(*paths, *record, key));
        }
    }
    const auto recovered = sync::coordinator::recover_if_needed(
        make_runtime(profile, local, root / "storage"), unavailable, key);
    if (!rename_confirmed) {
        ASSERT_FALSE(recovered.has_value());
        EXPECT_EQ(recovered.error().code,
                  sync::coordinator::ErrorCode::RecoveryConflict);
        EXPECT_TRUE(std::filesystem::exists(paths->final_path));
        EXPECT_EQ(kasumi::test::read_text(local / "conflict.txt"), "B-V2");
        if (download_installed)
            EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "A-V2");
        else
            EXPECT_FALSE(std::filesystem::exists(local / "file.txt"));
        EXPECT_EQ(kasumi::test::read_text(transaction->root / "0.backup"),
                  "B-V2");
        EXPECT_EQ(kasumi::test::read_text(transaction->root / "1.backup"),
                  "B-V2");
    } else {
        ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
        EXPECT_EQ(*recovered, sync::coordinator::RecoveryResult::RolledBack);
        EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "B-V2");
        EXPECT_FALSE(std::filesystem::exists(local / "conflict.txt"));
        EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    }
}

TEST(MutationPlanSequenceTest, RecoveryReversesConfirmedRenameBeforeDownload) {
    check_mutation_sequence_recovery(true, false, false);
}
TEST(MutationPlanSequenceTest, RecoveryRetainsAmbiguousRename) {
    check_mutation_sequence_recovery(false, false, false);
}
TEST(MutationPlanSequenceTest,
     RecoveryRollsBackDownloadBeforeAppliedAfterRename) {
    check_mutation_sequence_recovery(true, true, false);
}
TEST(MutationPlanSequenceTest, RollbackReversesConfirmedDownloadThenRename) {
    check_mutation_sequence_recovery(true, true, true);
}

TEST(MutationPlanSequenceTest, PreparedRenameRejectsEditedSource) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace = kasumi::test::make_temp_workspace("rename-source-edit");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto local = root / "local";
    const kasumi::platform::Workspace transaction{root / "transaction"};
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(transaction.root));
    const kasumi::Operation operation{
        .action = kasumi::Action::RenameLocal,
        .path = "file.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string("B-V2")),
        .alt_path = "conflict.txt",
        .size = 4,
        .exclusive_destination = true};
    kasumi::test::write_text(local / "file.txt", "B-V2");
    const auto prepared = mutation::prepare_operation(
        operation, 0, local, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value());
    kasumi::test::write_text(local / "file.txt", "USER");
    kasumi::transport::Transport unavailable;
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto applied = mutation::apply_operation(
        operation, 0, local, unavailable, key, transaction, *prepared);
    ASSERT_FALSE(applied.has_value());
    EXPECT_EQ(applied.error().code,
              mutation::MutationErrorCode::DestinationConflict);
    EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "USER");
    EXPECT_FALSE(std::filesystem::exists(local / "conflict.txt"));
    EXPECT_EQ(kasumi::test::read_text(transaction.root / "0.backup"), "B-V2");
}

TEST(MutationPlanSequenceTest, UnconfirmedRenameCanBeReplayedAndRolledBack) {
    namespace mutation = kasumi::application::sync::mutation;
    auto workspace =
        kasumi::test::make_temp_workspace("ambiguous-rename-recovery");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto local = root / "local";
    const kasumi::platform::Workspace transaction{root / "transaction"};
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(transaction.root));
    const kasumi::Operation operation{
        .action = kasumi::Action::RenameLocal,
        .path = "file.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string("B-V2")),
        .alt_path = "conflict.txt",
        .size = 4,
        .exclusive_destination = true};
    kasumi::test::write_text(local / "file.txt", "B-V2");
    const auto prepared = mutation::prepare_operation(
        operation, 0, local, transaction, {.backup_slot = 0});
    ASSERT_TRUE(prepared.has_value());
    kasumi::transport::Transport unavailable;
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto first = mutation::apply_operation(
        operation, 0, local, unavailable, key, transaction, *prepared);
    ASSERT_TRUE(first.has_value()) << first.error().detail;
    const auto replayed = mutation::apply_operation(
        operation, 0, local, unavailable, key, transaction, *prepared);
    EXPECT_TRUE(replayed.has_value()) << replayed.error().detail;
    const auto rolled = mutation::rollback_operation(
        operation, 0, local, transaction, *prepared);
    ASSERT_TRUE(rolled.has_value()) << rolled.error().detail;
    EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "B-V2");
    EXPECT_FALSE(std::filesystem::exists(local / "conflict.txt"));
    EXPECT_EQ(kasumi::test::read_text(transaction.root / "0.backup"), "B-V2");
}

TEST(MutationPlanSequenceTest,
     CorruptedTransferredBackupNeverDeletesRenamedVersion) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("transferred-backup-validation");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto local = root / "local";
    const auto profile = root / "profile";
    ASSERT_TRUE(std::filesystem::create_directory(local));
    ASSERT_TRUE(std::filesystem::create_directory(profile));
    kasumi::test::write_text(local / "file.txt", "B-V2");
    const auto hash = kasumi::hash_hex(kasumi::hasher::hash_string("B-V2"));
    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{.action = kasumi::Action::RenameLocal,
                           .path = "file.txt",
                           .hash = hash,
                           .alt_path = "conflict.txt",
                           .size = 4,
                           .exclusive_destination = true},
         kasumi::Operation{.action = kasumi::Action::Download,
                           .path = "conflict.txt",
                           .hash = hash,
                           .size = 4}},
        0);
    auto record =
        sync::journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction = sync::coordinator::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction.has_value()) << transaction.error().detail;
    for (std::size_t i = 0; i < plan.operations.size(); ++i) {
        const auto prepared = sync::mutation::prepare_operation(
            plan.operations[i], i, local, *transaction, record->progress[i]);
        ASSERT_TRUE(prepared.has_value());
        record->progress[i] = *prepared;
    }
    kasumi::transport::Transport unavailable;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    record->phase = kasumi::transaction::Phase::FilesStaged;
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    ASSERT_TRUE(sync::mutation::apply_operation(plan.operations[0],
                                                0,
                                                local,
                                                unavailable,
                                                key,
                                                *transaction,
                                                record->progress[0]));
    record->progress[0].state = kasumi::transaction::OperationState::Applied;
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    const auto dependencies =
        sync::mutation::detail::destination_dependencies(plan.operations);
    const auto condition =
        sync::mutation::detail::effective_destination(*record, 1, dependencies);
    ASSERT_TRUE(condition.has_value() && *condition);
    ASSERT_TRUE(
        sync::mutation::apply_operation(plan.operations[1],
                                        1,
                                        local,
                                        unavailable,
                                        key,
                                        *transaction,
                                        record->progress[1],
                                        sync::mutation::DownloadCacheMode::None,
                                        &**condition));
    record->progress[1].state = kasumi::transaction::OperationState::Applied;
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    kasumi::test::write_text(transaction->root / "0.backup", "BROKEN");
    const auto recovered = sync::coordinator::recover_if_needed(
        make_runtime(profile, local, root / "storage"), unavailable, key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code,
              sync::coordinator::ErrorCode::RecoveryConflict);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_TRUE(std::filesystem::exists(local / "conflict.txt"));
    if (std::filesystem::exists(local / "conflict.txt")) {
        EXPECT_EQ(kasumi::test::read_text(local / "conflict.txt"), "B-V2");
    }
    EXPECT_FALSE(std::filesystem::exists(local / "file.txt"));
}

TEST(MutationSafetyTest, RecoveryDoesNotPrepareAnUnknownDestinationOnRetry) {
    namespace sync = kasumi::application::sync;
    auto workspace =
        kasumi::test::make_temp_workspace("pending-mutation-recovery");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto profile = root / "profile";
    const auto local = root / "local";
    ASSERT_TRUE(std::filesystem::create_directory(profile));
    ASSERT_TRUE(std::filesystem::create_directory(local));
    const auto runtime = make_runtime(profile, local, root / "storage");
    const auto repair_hash = kasumi::hasher::hash_string("REPAIR");
    const auto remote_hash = kasumi::hasher::hash_string("REMOTE");
    kasumi::test::write_text(local / "repair.txt", "REPAIR");
    auto tree = make_snapshot({file_row("file.txt", remote_hash, 6),
                               file_row("repair.txt", repair_hash, 6)});
    const std::string head(64, 'a');
    ASSERT_TRUE(init_and_save_state(runtime.database_path,
                                    {.tree = tree,
                                     .height = 0,
                                     .commit_id = head,
                                     .ciphertext_id = std::string(64, 'b')}));
    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{.action = kasumi::Action::Upload,
                           .path = "repair.txt",
                           .hash = kasumi::hash_hex(repair_hash),
                           .size = 6},
         kasumi::Operation{.action = kasumi::Action::Download,
                           .path = "file.txt",
                           .hash = kasumi::hash_hex(remote_hash),
                           .size = 6}},
        0);
    auto record = sync::journal::create_record(0, 0, plan, false, head);
    ASSERT_TRUE(record.has_value());
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction_workspace =
        sync::coordinator::detail::create_transaction_workspace(
            profile, record->operation_id, key);
    ASSERT_TRUE(transaction_workspace.has_value())
        << transaction_workspace.error().detail;
    const auto paths = sync::journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync::journal::save(*paths, *record, key));
    kasumi::test::write_text(local / "file.txt", "USER");
    auto storage =
        kasumi::transport::open_transport((root / "storage").string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const auto recovered =
        sync::coordinator::recover_if_needed(runtime, *storage, key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code,
              sync::coordinator::ErrorCode::RecoveryConflict);
    EXPECT_NE(recovered.error().detail.find("unprepared destination"),
              std::string::npos);
    EXPECT_EQ(kasumi::test::read_text(local / "file.txt"), "USER");
    const auto retained = sync::journal::load(*paths, key);
    ASSERT_TRUE(retained.has_value() && *retained);
    ASSERT_EQ((**retained).plan.operations.back().action,
              kasumi::Action::Download);
    EXPECT_EQ((**retained).progress.back().state,
              kasumi::transaction::OperationState::Pending);
    EXPECT_TRUE((**retained).progress.back().previous_hash.empty());
}

} // namespace
