#include "support.hpp"

#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/path.hpp"
#include "platform/workspace.hpp"
#include "platform/workspace_fault_test.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <gtest/gtest.h>
#include <map>
#include <mutex>
#include <span>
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

TEST(SyncCoordinatorTest, RecoveryWithoutJournalLeavesStateUntouched) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-no-journal");
    const auto transactions = profile / ".transactions";
    const auto orphan_id = std::string(32, 'a');
    auto orphan_workspace =
        coord::detail::create_transaction_workspace(profile, orphan_id, key);
    ASSERT_TRUE(orphan_workspace.has_value())
        << orphan_workspace.error().detail;
    const auto orphan = orphan_workspace->root;
    kasumi::test::write_text(orphan / "0.backup", "backup");
    ASSERT_TRUE(std::filesystem::create_directories(transactions / "invalid"));
    kasumi::test::write_text(transactions / "plain-file", "keep");
    std::error_code symlink_error;
    std::filesystem::create_symlink(
        orphan, transactions / "unrelated-link", symlink_error);

    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;

    const auto recovered = coord::recover_if_needed(runtime_data, storage, key);
    if (!recovered) {
        ADD_FAILURE() << recovered.error().detail;
        return;
    }
    EXPECT_EQ(*recovered, RecoveryResult::NoJournal);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(orphan));
    EXPECT_TRUE(std::filesystem::exists(transactions / "invalid"));
    EXPECT_TRUE(std::filesystem::exists(transactions / "plain-file"));
    if (!symlink_error) {
        EXPECT_TRUE(
            std::filesystem::is_symlink(transactions / "unrelated-link"));
    }
}

TEST(SyncCoordinatorTest, ReadOnlyOrphanWorkspaceIsCleanedOnRecovery) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-read-only-orphan");
    auto orphan_workspace = coord::detail::create_transaction_workspace(
        profile, std::string(32, 'd'), key);
    ASSERT_TRUE(orphan_workspace.has_value())
        << orphan_workspace.error().detail;
    const auto orphan = orphan_workspace->root;
    const auto staged = orphan / "0.upload.plain";
    kasumi::test::write_text(staged, "staged");
    std::error_code permission_error;
    std::filesystem::permissions(staged,
                                 std::filesystem::perms::owner_write |
                                     std::filesystem::perms::group_write |
                                     std::filesystem::perms::others_write,
                                 std::filesystem::perm_options::remove,
                                 permission_error);
    ASSERT_FALSE(permission_error);

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::NoJournal));
    EXPECT_FALSE(std::filesystem::exists(orphan));
}

TEST(SyncCoordinatorTest, SymlinkOrphanWorkspaceIsRejectedWithoutDeletion) {
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-symlink-orphan");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transactions = profile / ".transactions";
    const auto outside = kasumi::test::workspace_path(workspace, "outside");
    ASSERT_TRUE(std::filesystem::create_directories(transactions));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(outside));
    kasumi::test::write_text(outside / "keep.txt", "keep");
    const auto link = transactions / std::string(32, 'e');
    std::error_code symlink_error;
    std::filesystem::create_directory_symlink(outside, link, symlink_error);
    if (symlink_error) {
#ifdef _WIN32
        constexpr DWORD allow_unprivileged_create = 0x2;
        if (!CreateSymbolicLinkW(link.c_str(),
                                 outside.c_str(),
                                 SYMBOLIC_LINK_FLAG_DIRECTORY |
                                     allow_unprivileged_create)) {
            if (!create_test_junction(link, outside, symlink_error)) {
                GTEST_SKIP() << symlink_error.message();
            }
        }
#else
        GTEST_SKIP() << symlink_error.message();
#endif
    }

    const auto runtime_data = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "storage"));
    kasumi::transport::Transport unavailable{};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto recovered =
        coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::WorkspaceFailure);
    EXPECT_NE(recovered.error().detail.find(link.string()), std::string::npos);
#ifdef _WIN32
    EXPECT_NE(GetFileAttributesW(link.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT,
              0U);
#else
    EXPECT_TRUE(std::filesystem::is_symlink(link));
#endif
    EXPECT_EQ(kasumi::test::read_text(outside / "keep.txt"), "keep");
#ifdef _WIN32
    RemoveDirectoryW(link.c_str());
#else
    std::filesystem::remove(link);
#endif
}

TEST(SyncCoordinatorTest, NestedReparsePointCannotEscapeOrphanWorkspace) {
#ifndef _WIN32
    GTEST_SKIP() << "Windows reparse semantics only";
#else
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-nested-reparse");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto outside = kasumi::test::workspace_path(workspace, "outside");
    const auto orphan = profile / ".transactions" / std::string(32, '7');
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto owned = coord::detail::create_transaction_workspace(
        profile, std::string(32, '7'), key);
    ASSERT_TRUE(owned.has_value()) << owned.error().detail;
    ASSERT_TRUE(std::filesystem::create_directories(outside));
    kasumi::test::write_text(outside / "keep.txt", "keep");
    std::error_code junction_error;
    ASSERT_TRUE(
        create_test_junction(orphan / "outside", outside, junction_error))
        << junction_error.message();

    const auto runtime_data = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "storage"));
    kasumi::transport::Transport unavailable{};
    const auto recovered =
        coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::WorkspaceFailure);
    EXPECT_NE(recovered.error().detail.find("outside"), std::string::npos);
    EXPECT_EQ(kasumi::test::read_text(outside / "keep.txt"), "keep");
    RemoveDirectoryW((orphan / "outside").c_str());
#endif
}

TEST(SyncCoordinatorTest,
     CleanupCompletedRecoveryFinalizesWithoutRemoteObservation) {
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-markers-pruned");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction_id = std::string(32, 'c');
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction_workspace = coord::detail::create_transaction_workspace(
        profile, transaction_id, key);
    ASSERT_TRUE(transaction_workspace.has_value())
        << transaction_workspace.error().detail;
    const auto transaction_root = transaction_workspace->root;

    const kasumi::runtime::RuntimeData runtime_data{
        .local_dir = local,
        .database_path = profile / "state.db",
        .key_path = profile / "key.bin",
        .storage_location =
            kasumi::test::workspace_path(workspace, "storage").string(),
    };
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record =
        sync_journal::create_record(0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    record->operation_id = transaction_id;
    record->phase = kasumi::transaction::Phase::CleanupCompleted;
    record->commit_id = std::string(64, 'a');
    record->ciphertext_id = std::string(64, 'b');
    const auto verified = set_test_genesis_retention(*record, key);
    auto sealed = kasumi::application::history_storage::retention::seal_head(
        {.commit_id = record->commit_id,
         .ciphertext_id = record->ciphertext_id,
         .retention = verified.state},
        key);
    ASSERT_TRUE(sealed.has_value());
    record->head_object_id = kasumi::application::history_storage::head_object(
        kasumi::application::history_storage::derive_remote_layout(key),
        sealed->reference);
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
}

TEST(SyncCoordinatorTest,
     CleanupCompletedWithMissingWorkspaceClearsTerminalJournal) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-cleanup-missing", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CleanupCompleted, key);
    ASSERT_FALSE(id.empty());
    const auto transaction_root = profile / ".transactions" / id;
    ASSERT_GT(std::filesystem::remove_all(transaction_root), 0U);
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest, CleanupRecoveryAfterOwnerMarkerWasRemoved) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-cleanup-owner-marker", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CleanupCompleted, key);
    ASSERT_FALSE(id.empty());
    const auto transaction_root = profile / ".transactions" / id;
    kasumi::test::write_text(transaction_root / "partial.bin", "deleted first");
    kasumi::test::write_text(transaction_root / "residual.bin",
                             "retain until retry");
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::transport::Transport unavailable{};
    bool interrupted_after_partial_removal = false;
    kasumi::platform::workspace_fault_test::set_cleanup_interrupt_hook(
        [&](const std::filesystem::path& quarantine) {
            std::error_code error;
            const bool removed_payload =
                std::filesystem::remove(quarantine / "partial.bin", error);
            if (!error) {
                const bool removed_owner = std::filesystem::remove(
                    quarantine / ".kasumi-workspace-owner", error);
                interrupted_after_partial_removal =
                    removed_payload && removed_owner && !error;
            }
            return interrupted_after_partial_removal;
        });

    const auto first_recovery =
        coord::recover_if_needed(runtime_data, unavailable, key);
    kasumi::platform::workspace_fault_test::clear_cleanup_interrupt_hook();

    ASSERT_TRUE(interrupted_after_partial_removal);
    ASSERT_FALSE(first_recovery.has_value());
    EXPECT_NE(first_recovery.error().detail.find("test fault"),
              std::string::npos);
    std::filesystem::path quarantine;
    std::error_code error;
    for (std::filesystem::directory_iterator
             entry(profile / ".transactions", error),
         end;
         !error && entry != end;
         entry.increment(error)) {
        const auto name =
            kasumi::platform::path::to_utf8(entry->path().filename());
        if (name.starts_with(".kasumi-cleanup-" + id + "-")) {
            quarantine = entry->path();
        }
    }
    ASSERT_FALSE(error) << error.message();
    ASSERT_FALSE(quarantine.empty());
    EXPECT_FALSE(
        std::filesystem::exists(quarantine / ".kasumi-workspace-owner"));
    EXPECT_TRUE(std::filesystem::exists(quarantine / "residual.bin"));
    const auto owner_sidecar =
        profile / ".transactions" / (".kasumi-workspace-owner-" + id);
    ASSERT_TRUE(std::filesystem::is_regular_file(owner_sidecar));
    const auto owner_proof = kasumi::test::read_text(owner_sidecar);
    ASSERT_FALSE(owner_proof.empty());

    auto invalid_proof = owner_proof;
    invalid_proof[invalid_proof.size() - 2] =
        invalid_proof[invalid_proof.size() - 2] == '0' ? '1' : '0';
    kasumi::test::write_text(owner_sidecar, invalid_proof);
    const auto rejected =
        coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_FALSE(rejected.has_value());
    EXPECT_NE(rejected.error().detail.find("authentication mismatch"),
              std::string::npos)
        << rejected.error().detail;
    EXPECT_TRUE(std::filesystem::exists(quarantine / "residual.bin"));

    kasumi::test::write_text(owner_sidecar, owner_proof);
    const auto original_quarantine = quarantine.string() + ".saved";
    std::filesystem::rename(quarantine, original_quarantine);
    ASSERT_TRUE(std::filesystem::create_directory(quarantine));
    kasumi::test::write_text(quarantine / "foreign-sentinel", "preserve");
    const auto replacement =
        coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_FALSE(replacement.has_value());
    EXPECT_TRUE(std::filesystem::exists(quarantine / "foreign-sentinel"));
    EXPECT_TRUE(std::filesystem::exists(
        std::filesystem::path{original_quarantine} / "residual.bin"));
    ASSERT_EQ(std::filesystem::remove_all(quarantine), 2U);
    std::filesystem::rename(original_quarantine, quarantine);

    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
    EXPECT_FALSE(std::filesystem::exists(quarantine));
    EXPECT_FALSE(std::filesystem::exists(owner_sidecar));
}

TEST(SyncCoordinatorTest,
     CleanupCompletedRecoveryRetiresOwnerProofAfterTreeRemoval) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-cleanup-proof-residual", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CleanupCompleted, key);
    ASSERT_FALSE(id.empty());
    const auto transactions = profile / ".transactions";
    const auto root = transactions / id;
    const auto owner_proof =
        kasumi::test::read_text(root / ".kasumi-workspace-owner");
    ASSERT_FALSE(owner_proof.empty());
    const auto owner_sidecar = transactions / (".kasumi-workspace-owner-" + id);
    kasumi::test::write_text(owner_sidecar, owner_proof);
    ASSERT_GT(std::filesystem::remove_all(root), 0U);
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::transport::Transport unavailable{};

    const auto recovered = coord::recover_if_needed(
        make_runtime(
            profile, local, kasumi::test::workspace_path(workspace, "storage")),
        unavailable,
        key);

    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, RecoveryResult::RolledForward);
    EXPECT_FALSE(std::filesystem::exists(root));
    EXPECT_FALSE(std::filesystem::exists(owner_sidecar));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest,
     CleanupCompletedRecoveryRemovesAuthenticatedInterruptedQuarantine) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-cleanup-quarantine", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CleanupCompleted, key);
    ASSERT_FALSE(id.empty());
    const auto transaction_root = profile / ".transactions" / id;
    kasumi::test::write_text(transaction_root / "partial.bin", "partial");
    const auto quarantine =
        profile / ".transactions" / (".kasumi-cleanup-" + id + "-simulated");
    std::filesystem::rename(transaction_root, quarantine);
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::transport::Transport unavailable{};

    const auto recovered = coord::recover_if_needed(
        make_runtime(
            profile, local, kasumi::test::workspace_path(workspace, "storage")),
        unavailable,
        key);

    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, RecoveryResult::RolledForward);
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
    EXPECT_FALSE(std::filesystem::exists(quarantine));
}

TEST(SyncCoordinatorTest,
     LegacyUnmarkedWorkspaceIsPreservedAfterCompletedRecovery) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-legacy-workspace");
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CleanupCompleted, key);
    ASSERT_FALSE(id.empty());
    const auto root = profile / ".transactions" / id;
    ASSERT_TRUE(std::filesystem::remove(root / ".kasumi-workspace-owner"));
    kasumi::test::write_text(root / "legacy-data.bin", "preserve");
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::transport::Transport unavailable{};

    const auto recovered = coord::recover_if_needed(
        make_runtime(
            profile, local, kasumi::test::workspace_path(workspace, "storage")),
        unavailable,
        key);

    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::WorkspaceFailure);
    EXPECT_NE(recovered.error().detail.find("ownership proof is unavailable"),
              std::string::npos);
    EXPECT_TRUE(std::filesystem::exists(root));
    EXPECT_EQ(kasumi::test::read_text(root / "legacy-data.bin"), "preserve");
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest,
     LockedTerminalWorkspacePreservesJournalAndReportsPhysicalPath) {
#ifndef _WIN32
    GTEST_SKIP() << "Windows sharing semantics only";
#else
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-locked-terminal", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CleanupCompleted, key);
    ASSERT_FALSE(id.empty());
    const auto transaction_root = profile / ".transactions" / id;
    const auto staged = transaction_root / "0.upload.plain";
    kasumi::test::write_text(staged, "locked");
    const auto handle = CreateFileW(staged.c_str(),
                                    GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    ASSERT_NE(handle, INVALID_HANDLE_VALUE);
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::transport::Transport unavailable{};

    const auto first = coord::recover_if_needed(runtime_data, unavailable, key);
    EXPECT_FALSE(first.has_value());
    if (!first) {
        EXPECT_EQ(first.error().code, CoordErrorCode::WorkspaceFailure);
        EXPECT_NE(
            first.error().detail.find("failed to remove transaction workspace"),
            std::string::npos);
        EXPECT_NE(first.error().detail.find(transaction_root.string()),
                  std::string::npos);
    }
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_TRUE(std::filesystem::exists(transaction_root));
    EXPECT_TRUE(CloseHandle(handle));

    const auto second =
        coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_TRUE(second.has_value()) << second.error().detail;
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
#endif
}

TEST(SyncCoordinatorTest,
     LockedRollbackPersistsResetCheckpointBeforeWorkspaceCleanup) {
#ifndef _WIN32
    GTEST_SKIP() << "Windows sharing semantics only";
#else
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-locked-rollback", false);
    const auto id =
        save_recovery_record(profile, kasumi::transaction::Phase::Started, key);
    ASSERT_FALSE(id.empty());
    const auto transaction_root = profile / ".transactions" / id;
    const auto staged = transaction_root / "0.upload.plain";
    kasumi::test::write_text(staged, "locked");
    const auto handle = CreateFileW(staged.c_str(),
                                    GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    ASSERT_NE(handle, INVALID_HANDLE_VALUE);
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::transport::Transport unavailable{};

    const auto first = coord::recover_if_needed(runtime_data, unavailable, key);
    EXPECT_FALSE(first.has_value());
    auto checkpoint = sync_journal::load(*paths, key);
    ASSERT_TRUE(checkpoint.has_value() && *checkpoint);
    EXPECT_EQ((*checkpoint)->phase, kasumi::transaction::Phase::Started);
    EXPECT_TRUE(std::filesystem::exists(transaction_root));
    EXPECT_TRUE(CloseHandle(handle));

    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
#endif
}

TEST(SyncCoordinatorTest, TransientOrphanSharingViolationIsRetried) {
#ifndef _WIN32
    GTEST_SKIP() << "Windows sharing semantics only";
#else
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-transient-lock");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto orphan = profile / ".transactions" / std::string(32, 'f');
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto owned = coord::detail::create_transaction_workspace(
        profile, std::string(32, 'f'), key);
    ASSERT_TRUE(owned.has_value()) << owned.error().detail;
    const auto staged = orphan / "0.upload.plain";
    kasumi::test::write_text(staged, "locked");
    const auto handle = CreateFileW(staged.c_str(),
                                    GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    ASSERT_NE(handle, INVALID_HANDLE_VALUE);
    std::size_t retries = 0;
    std::error_code first_retry_error;
    HANDLE held_handle = handle;
    bool released = false;
    kasumi::platform::workspace_fault_test::set_retry_hook(
        [&](const std::filesystem::path&,
            std::size_t attempt,
            std::error_code error) {
            ++retries;
            first_retry_error = error;
            if (attempt == 0) {
                released = CloseHandle(held_handle) != 0;
                held_handle = INVALID_HANDLE_VALUE;
            }
        });
    const auto runtime_data = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "storage"));
    kasumi::transport::Transport unavailable{};
    const auto recovered =
        coord::recover_if_needed(runtime_data, unavailable, key);
    kasumi::platform::workspace_fault_test::clear_retry_hook();
    if (held_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(held_handle);
    }

    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(retries, 1U);
    EXPECT_TRUE(first_retry_error.value() == ERROR_SHARING_VIOLATION ||
                first_retry_error.value() == ERROR_ACCESS_DENIED);
    EXPECT_TRUE(released);
    EXPECT_FALSE(std::filesystem::exists(orphan));
#endif
}

TEST(SyncCoordinatorTest, LockedOrphanFailsExplicitlyAndNextRecoverySucceeds) {
#ifndef _WIN32
    GTEST_SKIP() << "Windows sharing semantics only";
#else
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-locked-orphan");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto orphan = profile / ".transactions" / std::string(32, '9');
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto owned = coord::detail::create_transaction_workspace(
        profile, std::string(32, '9'), key);
    ASSERT_TRUE(owned.has_value()) << owned.error().detail;
    const auto staged = orphan / "0.upload.plain";
    kasumi::test::write_text(staged, "locked");
    const auto handle = CreateFileW(staged.c_str(),
                                    GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    ASSERT_NE(handle, INVALID_HANDLE_VALUE);
    const auto runtime_data = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "storage"));
    kasumi::transport::Transport unavailable{};
    const auto first = coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_FALSE(first.has_value());
    EXPECT_EQ(first.error().code, CoordErrorCode::WorkspaceFailure);
    EXPECT_NE(first.error().detail.find(orphan.string()), std::string::npos);
    EXPECT_TRUE(std::filesystem::exists(orphan));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(CloseHandle(handle));

    const auto second =
        coord::recover_if_needed(runtime_data, unavailable, key);
    ASSERT_TRUE(second.has_value()) << second.error().detail;
    EXPECT_FALSE(std::filesystem::exists(orphan));
#endif
}

TEST(SyncCoordinatorTest, InvalidJournalIsRejectedBeforeMutation) {
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-invalid-journal");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    const kasumi::runtime::RuntimeData runtime_data{
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .database_path = profile / "state.db",
        .key_path = profile / "key.bin",
        .storage_location =
            kasumi::test::workspace_path(workspace, "storage").string(),
    };
    ASSERT_TRUE(std::filesystem::create_directories(runtime_data.local_dir));
    kasumi::test::write_text(runtime_data.local_dir / "important.txt",
                             "UNCHANGED");
    const auto evidence =
        profile / ".transactions" / std::string(32, 'a') / "evidence";
    ASSERT_TRUE(std::filesystem::create_directories(evidence.parent_path()));
    kasumi::test::write_text(evidence, "KEEP");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(storage));
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    kasumi::test::write_binary(paths->final_path, {std::byte{0x01}});

    ASSERT_TRUE(recover_error_expect(
        runtime_data, storage, key, CoordErrorCode::JournalFailure));
    EXPECT_EQ(kasumi::test::read_text(runtime_data.local_dir / "important.txt"),
              "UNCHANGED");
    EXPECT_TRUE(std::filesystem::exists(evidence));
    EXPECT_EQ(kasumi::test::read_text(evidence), "KEEP");
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_EQ(kasumi::test::read_binary(paths->final_path),
              std::vector<std::byte>{std::byte{0x01}});
    EXPECT_FALSE(std::filesystem::exists(runtime_data.database_path));
}

TEST(SyncCoordinatorTest,
     MissingWorkspacePreservesAppliedLocalMutationForRecovery) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-missing-workspace");
    const std::string payload = "only-surviving-user-payload";
    const auto operation = kasumi::Operation{
        .action = kasumi::Action::DeleteLocal,
        .path = "document.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string(payload)),
        .size = payload.size()};
    kasumi::test::write_text(local / operation.path, payload);

    auto record = sync_journal::create_record(
        0, 0, kasumi::make_sync_plan({operation}, 0), true);
    ASSERT_TRUE(record.has_value());
    ASSERT_EQ(record->plan.operations.size(), 1U);
    ASSERT_TRUE(std::filesystem::create_directories(profile / ".transactions" /
                                                    record->operation_id));
    const kasumi::platform::Workspace transaction_workspace{
        .root = profile / ".transactions" / record->operation_id};

    auto prepared = kasumi::application::sync::mutation::prepare_operation(
        operation, 0, local, transaction_workspace, record->progress[0]);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    record->progress[0] = *prepared;
    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        operation,
        0,
        local,
        unavailable,
        key,
        transaction_workspace,
        record->progress[0]));
    record->progress[0].state = kasumi::transaction::OperationState::Applied;
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto expected_progress = record->progress[0];

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));
    ASSERT_FALSE(std::filesystem::exists(local / operation.path));
    ASSERT_TRUE(std::filesystem::remove_all(transaction_workspace.root));

    ASSERT_TRUE(recover_unavailable_error_expect(
        runtime_data, key, CoordErrorCode::RecoveryConflict));
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(local / operation.path));
    EXPECT_FALSE(std::filesystem::exists(runtime_data.database_path));

    const auto preserved = sync_journal::load(*paths, key);
    ASSERT_TRUE(preserved.has_value() && *preserved);
    EXPECT_EQ((*preserved)->phase, kasumi::transaction::Phase::FilesStaged);
    ASSERT_EQ((*preserved)->plan.operations.size(), 1U);
    EXPECT_EQ((*preserved)->plan.operations[0].action,
              kasumi::Action::DeleteLocal);
    EXPECT_EQ((*preserved)->plan.operations[0].path, operation.path);
    ASSERT_EQ((*preserved)->progress.size(), 1U);
    EXPECT_EQ((*preserved)->progress[0].state,
              kasumi::transaction::OperationState::Applied);
    EXPECT_EQ((*preserved)->progress[0].previous_hash,
              expected_progress.previous_hash);
    EXPECT_EQ((*preserved)->progress[0].backup_slot,
              expected_progress.backup_slot);
    EXPECT_EQ((*preserved)->progress[0].had_original,
              expected_progress.had_original);

    ASSERT_TRUE(recover_unavailable_error_expect(
        runtime_data, key, CoordErrorCode::RecoveryConflict));
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(local / operation.path));
}

TEST(SyncCoordinatorTest,
     ConcurrentLocalChangeDuringDeleteRecoveryFailsClosed) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-concurrent-recovery");
    const auto operation =
        kasumi::Operation{.action = kasumi::Action::DeleteLocal,
                          .path = "document.txt",
                          .hash = kasumi::hash_hex(
                              kasumi::hasher::hash_string("ORIGINAL-PAYLOAD")),
                          .size = 16};
    kasumi::test::write_text(local / operation.path, "ORIGINAL-PAYLOAD");

    auto record = sync_journal::create_record(
        0, 0, kasumi::make_sync_plan({operation}, 0), true);
    ASSERT_TRUE(record.has_value());
    ASSERT_TRUE(std::filesystem::create_directories(profile / ".transactions" /
                                                    record->operation_id));
    const kasumi::platform::Workspace transaction_workspace{
        .root = profile / ".transactions" / record->operation_id};
    auto prepared = kasumi::application::sync::mutation::prepare_operation(
        operation, 0, local, transaction_workspace, record->progress[0]);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    record->progress[0] = *prepared;
    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        operation,
        0,
        local,
        unavailable,
        key,
        transaction_workspace,
        record->progress[0]));
    record->progress[0].state = kasumi::transaction::OperationState::Applied;
    record->phase = kasumi::transaction::Phase::FilesStaged;

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));
    ASSERT_TRUE(
        std::filesystem::exists(transaction_workspace.root / "0.backup"));

    kasumi::test::write_text(local / operation.path, "NEW-USER-PAYLOAD");
    ASSERT_TRUE(recover_unavailable_error_expect(
        runtime_data, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_text(local / operation.path),
              "NEW-USER-PAYLOAD");
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_TRUE(std::filesystem::exists(transaction_workspace.root));
    EXPECT_EQ(kasumi::test::read_text(transaction_workspace.root / "0.backup"),
              "ORIGINAL-PAYLOAD");
    EXPECT_FALSE(std::filesystem::exists(runtime_data.database_path));

    ASSERT_TRUE(recover_unavailable_error_expect(
        runtime_data, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_text(local / operation.path),
              "NEW-USER-PAYLOAD");
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_TRUE(
        std::filesystem::exists(transaction_workspace.root / "0.backup"));
}

} // namespace
