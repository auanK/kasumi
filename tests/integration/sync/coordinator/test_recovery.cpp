#include "support.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "application/sync/publication.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <limits>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using namespace kasumi::test::coordinator;

std::string save_local_only_recovery_record(
    const std::filesystem::path& profile,
    kasumi::transaction::Phase phase,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    std::string observed_head_id = std::string(64, 'a'),
    std::uint64_t generation = 0) {
    std::filesystem::create_directories(profile / ".transactions");
    auto record = kasumi::application::sync::journal::create_record(
        generation,
        generation,
        kasumi::make_sync_plan({}, generation),
        false,
        std::move(observed_head_id));
    EXPECT_TRUE(record.has_value());
    if (!record)
        return {};
    record->phase = phase;
    const auto paths = kasumi::application::sync::journal::make_paths(profile);
    EXPECT_TRUE(paths.has_value());
    if (!paths)
        return {};
    EXPECT_TRUE(kasumi::application::sync::journal::save(*paths, *record, key));
    auto workspace = kasumi::application::sync::coordinator::detail::
        create_transaction_workspace(profile, record->operation_id, key);
    EXPECT_TRUE(workspace.has_value())
        << (workspace ? "" : workspace.error().detail);
    return record->operation_id;
}

TEST(SyncCoordinatorTest, MismatchedHeadMarkerRejectedDuringRecovery) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("mismatched-head-marker-recovery");

    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());

    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());

    // Upload commit object so commit exists remotely.
    auto object = kasumi::application::sync::publication::publish_commit_object(
        *opened, key, *prepared, local);
    ASSERT_TRUE(object.has_value());

    // Publish a head object, then overwrite it with corrupted bytes.
    const auto& layout = test_remote_layout();
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto sealed = kasumi::application::history_storage::retention::seal_head(
        {.commit_id = object->head.commit_id,
         .ciphertext_id = object->head.ciphertext_id,
         .retention = g0->state},
        key);
    ASSERT_TRUE(sealed.has_value());
    auto marker = kasumi::application::sync::publication::publish_head(
        *opened, layout, key, *sealed, local);
    ASSERT_TRUE(marker.has_value());

    // Corrupt the head contents so it fails validation against object->head.
    const auto marker_file =
        storage_path / std::filesystem::path{marker->head_object_id};
    kasumi::test::write_text(marker_file, "corrupted-or-wrong-marker-data");

    // Save recovery record claiming HeadPublished.
    const auto id =
        save_recovery_record(profile,
                             kasumi::transaction::Phase::HeadPublished,
                             key,
                             prepared->commit_id,
                             object->head.ciphertext_id);
    ASSERT_FALSE(id.empty());

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *opened, key, CoordErrorCode::RecoveryConflict));

    // State database must NOT be advanced.
    EXPECT_FALSE(std::filesystem::exists(runtime_data.database_path));
}

TEST(SyncCoordinatorTest, AmbiguousPublicationWithReachableCommitRollsForward) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("execute-ambiguous-reachable");
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    state->fail_marker_put = true;
    state->persist_marker_on_failure = true;
    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value());

    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_TRUE(executed.has_value());
    const auto state_db =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state_db.has_value() && *state_db);
    EXPECT_TRUE(kasumi::history::valid_commit_id((*state_db)->commit_id));
    EXPECT_EQ(state->objects.size(), 2U);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
}

TEST(SyncCoordinatorTest,
     AmbiguousHeadPutWithUnknownInspectionPreservesRecoveryTransaction) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("ambiguous-head-unknown");
    const auto runtime = make_runtime(profile, local, storage_path);

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    state->fail_marker_put = true;
    state->persist_marker_on_failure = true;
    state->fail_marker_get = true;
    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value());

    const auto executed = coord::execute(runtime, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::RecoveryIndeterminate);
    EXPECT_FALSE(std::filesystem::exists(runtime.database_path));

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::CommitVerified);
    EXPECT_TRUE(std::filesystem::exists(profile / ".transactions" /
                                        (*pending)->operation_id));
    const auto marker =
        kasumi::transport::presence(storage, (*pending)->head_object_id);
    ASSERT_TRUE(marker.has_value());
    EXPECT_EQ(*marker, kasumi::transport::Presence::Present);
    state->fail_marker_put = false;
    state->fail_marker_get = false;
    ASSERT_TRUE(
        recover_expect(runtime, storage, key, RecoveryResult::RolledForward));
    const auto stored =
        kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(stored.has_value() && *stored);
    EXPECT_EQ((*stored)->commit_id, (*pending)->commit_id);
    const auto visible_after_recovery =
        kasumi::transport::presence(storage, (*pending)->head_object_id);
    ASSERT_TRUE(visible_after_recovery.has_value());
    EXPECT_EQ(*visible_after_recovery, kasumi::transport::Presence::Present);
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));

    ASSERT_TRUE(
        recover_expect(runtime, storage, key, RecoveryResult::NoJournal));
}

TEST(SyncCoordinatorTest, AmbiguousPublicationWithoutCommitRollsBack) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("execute-ambiguous-absent");
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    state->fail_marker_put = true;
    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value());

    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(executed.error().code, CoordErrorCode::PublicationFailure);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
}

TEST(SyncCoordinatorTest, LocalOnlyRecoveryRollsForwardWithoutStorage) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env(
            "local-only-recovery-forward", true, "unavailable");
    const auto transaction_id = save_local_only_recovery_record(
        profile, kasumi::transaction::Phase::LocalChangesApplied, key);
    ASSERT_FALSE(transaction_id.empty());
    auto root = make_snapshot({});
    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = root,
                                .height = 0,
                                .commit_id = std::string(64, 'a'),
                                .ciphertext_id = std::string(64, 'c')}));

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(
        std::filesystem::exists(profile / ".transactions" / transaction_id));
}

TEST(SyncCoordinatorTest, LocalOnlyRecoveryRecognizesExactPendingTargetState) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("local-pending-target", true, "unavailable");
    const auto id = save_local_only_recovery_record(
        profile, kasumi::transaction::Phase::LocalChangesApplied, key);
    ASSERT_FALSE(id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record = sync_journal::load(*paths, key);
    ASSERT_TRUE(record.has_value() && *record);
    (*record)->pending_paths = {"pending.txt"};
    ASSERT_TRUE(sync_journal::save(*paths, **record, key));

    auto tree = make_snapshot(
        {file_row("pending.txt", kasumi::hasher::hash_string("pending"), 7)});
    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = tree,
                                .height = 0,
                                .commit_id = std::string(64, 'a'),
                                .ciphertext_id = std::string(64, 'c'),
                                .pending_materializations = {
                                    *kasumi::find_row(tree, "pending.txt")}}));

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledForward));
    const auto state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    ASSERT_EQ((*state)->pending_materializations.size(), 1U);
    EXPECT_EQ((*state)->pending_materializations.front().path, "pending.txt");
}

TEST(SyncCoordinatorTest, LocalOnlyRecoveryRejectsSameHeadWithThirdPendingSet) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("local-pending-conflict", true, "unavailable");
    const auto id = save_local_only_recovery_record(
        profile, kasumi::transaction::Phase::LocalChangesApplied, key);
    ASSERT_FALSE(id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record = sync_journal::load(*paths, key);
    ASSERT_TRUE(record.has_value() && *record);
    (*record)->pending_paths = {"target.txt"};
    ASSERT_TRUE(sync_journal::save(*paths, **record, key));

    auto tree = make_snapshot(
        {file_row("other.txt", kasumi::hasher::hash_string("other"), 5),
         file_row("target.txt", kasumi::hasher::hash_string("target"), 6)});
    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = tree,
                                .height = 0,
                                .commit_id = std::string(64, 'a'),
                                .ciphertext_id = std::string(64, 'c'),
                                .pending_materializations = {
                                    *kasumi::find_row(tree, "other.txt")}}));
    const auto before = kasumi::test::read_binary(runtime_data.database_path);

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_error_expect(
        runtime_data, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_binary(runtime_data.database_path), before);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest, LocalOnlyRecoveryRollsBackWithoutStorage) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("local-only-recovery-back", true, "unavailable");
    const auto transaction_id = save_local_only_recovery_record(
        profile, kasumi::transaction::Phase::LocalChangesApplied, key);
    ASSERT_FALSE(transaction_id.empty());

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(
        std::filesystem::exists(profile / ".transactions" / transaction_id));
}

TEST(SyncCoordinatorTest, FailedRepairRollsBackRenameAndNextRecoveryCompletes) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("repair-rollback-rename");
    const auto head_id = std::string(64, 'a');
    const auto original_hash =
        kasumi::hash_hex(kasumi::hasher::hash_string("original"));
    const auto repair_hash =
        kasumi::hash_hex(kasumi::hasher::hash_string("repair"));
    kasumi::test::write_text(local / "source.txt", "original");

    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{.action = kasumi::Action::RenameLocal,
                           .path = "source.txt",
                           .hash = original_hash,
                           .alt_path = "destination.txt",
                           .size = 8,
                           .exclusive_destination = true},
         kasumi::Operation{.action = kasumi::Action::Upload,
                           .path = "repair.txt",
                           .hash = repair_hash,
                           .alt_path = {},
                           .size = 6}},
        0);
    auto record = sync_journal::create_record(0, 0, plan, false, head_id);
    ASSERT_TRUE(record.has_value());
    ASSERT_EQ(record->plan.operations[0].action, kasumi::Action::RenameLocal);
    ASSERT_EQ(record->plan.operations[1].action, kasumi::Action::Upload);
    auto transaction = coord::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction.has_value()) << transaction.error().detail;
    const auto transaction_root = transaction->root;

    const auto prepared =
        kasumi::application::sync::mutation::prepare_operation(
            record->plan.operations[0],
            0,
            local,
            *transaction,
            record->progress[0]);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    record->progress[0] = *prepared;
    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        record->plan.operations[0],
        0,
        local,
        unavailable,
        key,
        *transaction,
        record->progress[0]));
    record->progress[0].state = kasumi::transaction::OperationState::Applied;
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));

    auto target = make_snapshot(
        {file_row(
             "destination.txt", kasumi::hasher::hash_string("original"), 8),
         file_row("repair.txt", kasumi::hasher::hash_string("repair"), 6)});
    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = target,
                                .height = 0,
                                .commit_id = head_id,
                                .ciphertext_id = std::string(64, 'c')}));
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *storage, key, CoordErrorCode::MutationFailure));
    EXPECT_EQ(kasumi::test::read_text(local / "source.txt"), "original");
    EXPECT_FALSE(std::filesystem::exists(local / "destination.txt"));
    auto checkpoint = sync_journal::load(*paths, key);
    ASSERT_TRUE(checkpoint.has_value() && *checkpoint);
    EXPECT_EQ((*checkpoint)->phase, kasumi::transaction::Phase::FilesStaged);
    EXPECT_EQ((*checkpoint)->progress[0].state,
              kasumi::transaction::OperationState::Prepared);
    EXPECT_EQ((*checkpoint)->progress[1].state,
              kasumi::transaction::OperationState::Pending);

    kasumi::test::write_text(local / "repair.txt", "repair");
    ASSERT_TRUE(recover_expect(
        runtime_data, *storage, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(local / "source.txt"));
    EXPECT_EQ(kasumi::test::read_text(local / "destination.txt"), "original");
    EXPECT_EQ(kasumi::transport::presence(*storage,
                                          remote_content_id(key, repair_hash))
                  .value(),
              kasumi::transport::Presence::Present);
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
}

TEST(SyncCoordinatorTest, LocalOnlyRecoveryVerifiesPresentRepairBeforeApplied) {
    auto workspace =
        kasumi::test::make_temp_workspace("local-only-pending-repair");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    ASSERT_TRUE(std::filesystem::create_directories(profile / ".transactions"));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    const auto runtime_data = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "unavailable"));
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::test::write_text(local / "repair.txt", "repair");

    const auto content_hash =
        kasumi::hash_hex(kasumi::hasher::hash_string("repair"));
    const auto plan = kasumi::make_sync_plan(
        {kasumi::Operation{.action = kasumi::Action::Upload,
                           .path = "repair.txt",
                           .hash = content_hash,
                           .alt_path = {},
                           .size = 6}},
        0);
    auto record =
        sync_journal::create_record(0, 0, plan, false, std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));
    auto transaction_workspace = coord::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction_workspace.has_value())
        << transaction_workspace.error().detail;
    const auto transaction_root = transaction_workspace->root;

    auto tree = make_snapshot(
        {file_row("repair.txt", kasumi::hasher::hash_string("repair"), 6)});
    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = tree,
                                .height = 0,
                                .commit_id = std::string(64, 'a'),
                                .ciphertext_id = std::string(64, 'c')}));

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    const auto encrypted =
        kasumi::test::workspace_path(workspace, "repair.enc");
    ASSERT_TRUE(
        kasumi::crypto::encrypt_file(local / "repair.txt", encrypted, key));
    ASSERT_TRUE(kasumi::transport::put(
        storage, encrypted, remote_content_id(key, content_hash)));
    std::error_code remove_error;
    std::filesystem::remove(encrypted, remove_error);
    ASSERT_FALSE(remove_error);
    bool content_readback_verified = false;
    state->on_content_get = [&]() -> kasumi::transport::Result {
        content_readback_verified = true;
        return {};
    };
    ASSERT_TRUE(recover_expect(
        runtime_data, storage, key, RecoveryResult::RolledForward));
    EXPECT_EQ(state->content_put_count, 1U);
    EXPECT_TRUE(content_readback_verified);
    EXPECT_EQ(kasumi::transport::presence(storage,
                                          remote_content_id(key, content_hash))
                  .value(),
              kasumi::transport::Presence::Present);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
}

TEST(SyncCoordinatorTest, FailedRepairRemainsDurableAcrossRecoveryAttempts) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("durable-repair-recovery");
    kasumi::test::write_text(local / "alpha.txt", "alpha");

    const auto head_id = std::string(64, 'a');
    const auto content_hash = kasumi::hasher::hash_string("alpha");
    const auto content_id = kasumi::hash_hex(content_hash);
    auto tree = make_snapshot({file_row("alpha.txt", content_hash, 5)});

    auto input = empty_publication_input();
    input.local_tree = tree;
    input.base_tree = tree;
    input.storage.tree = tree;
    add_reachable_head(input, head_id);
    input.storage.generation = 0;
    input.storage.retention_anchors = {{.commit_id = head_id, .height = 0}};
    input.audit_storage_objects = true;

    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = tree,
                                .height = 0,
                                .commit_id = head_id,
                                .ciphertext_id = std::string(64, 'c')}));

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto count_commits = [&] {
        return std::ranges::count_if(state->objects, [&](const auto& entry) {
            return kasumi::application::history_storage::parse_commit_object(
                       layout, entry.first)
                .has_value();
        });
    };
    const auto count_markers = [&] {
        return std::ranges::count_if(state->objects, [&](const auto& entry) {
            return entry.first.find("/heads/") != std::string::npos;
        });
    };
    const auto commits_before = count_commits();
    const auto markers_before = count_markers();
    state->upload_corruption =
        AmbiguousPublicationState::UploadCorruption::Truncated;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_storage_repair);
    ASSERT_FALSE(result->requires_publication);

    const auto first =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_FALSE(first.has_value());
    EXPECT_EQ(first.error().code, CoordErrorCode::MutationFailure);

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record = sync_journal::load(*paths, key);
    ASSERT_TRUE(record.has_value());
    ASSERT_TRUE(record->has_value());
    const auto transaction_id = (*record)->operation_id;
    const auto transaction_root = profile / ".transactions" / transaction_id;
    EXPECT_TRUE(std::filesystem::exists(transaction_root));
    EXPECT_TRUE(
        std::ranges::any_of((*record)->progress, [](const auto& progress) {
            return progress.state <
                   kasumi::transaction::OperationState::Applied;
        }));
    EXPECT_EQ(
        kasumi::transport::presence(storage, remote_content_id(key, content_id))
            .value(),
        kasumi::transport::Presence::Present);

    ASSERT_TRUE(recover_error_expect(
        runtime_data, storage, key, CoordErrorCode::MutationFailure));
    EXPECT_TRUE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::exists(transaction_root));
    EXPECT_EQ(
        kasumi::transport::presence(storage, remote_content_id(key, content_id))
            .value(),
        kasumi::transport::Presence::Present);

    state->upload_corruption =
        AmbiguousPublicationState::UploadCorruption::None;
    ASSERT_TRUE(recover_expect(
        runtime_data, storage, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
    const auto k2_layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    EXPECT_TRUE(std::ranges::none_of(state->objects, [&](const auto& entry) {
        return kasumi::application::history_storage::is_history_object(
            k2_layout, entry.first);
    }));
    EXPECT_EQ(count_commits(), commits_before);
    EXPECT_EQ(count_markers(), markers_before);
    EXPECT_EQ(input.storage.logical_heads, std::vector<std::string>{head_id});
    auto final_state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(final_state.has_value());
    ASSERT_TRUE(final_state->has_value());
    EXPECT_EQ((*final_state)->commit_id, head_id);
    EXPECT_EQ((*final_state)->height, 0U);
}

TEST(SyncCoordinatorTest, DurableRepairKeepsARealHistoryHead) {
    auto workspace =
        kasumi::test::make_temp_workspace("real-history-durable-repair");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto real_storage_path =
        kasumi::test::workspace_path(workspace, "real-storage");
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local));
    kasumi::test::write_text(local / "alpha.txt", "alpha");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    auto tree = make_snapshot(
        {file_row("alpha.txt", kasumi::hasher::hash_string("alpha"), 5)});
    auto real_storage =
        kasumi::transport::open_transport(real_storage_path.string());
    ASSERT_TRUE(real_storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*real_storage));
    const auto content_id =
        kasumi::hash_hex(kasumi::hasher::hash_string("alpha"));
    const auto encrypted = kasumi::test::workspace_path(workspace, "alpha.enc");
    ASSERT_TRUE(
        kasumi::crypto::encrypt_file(local / "alpha.txt", encrypted, key));
    ASSERT_TRUE(kasumi::transport::put(
        *real_storage, encrypted, remote_content_id(key, content_id)));
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto published = kasumi::application::sync::publication::publish_commit(
        *real_storage, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value());

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    const auto copied = kasumi::test::workspace_path(workspace, "copied");
    ASSERT_TRUE(std::filesystem::create_directories(copied));
    auto listing = kasumi::transport::list(*real_storage);
    ASSERT_TRUE(listing.has_value());
    for (std::size_t index = 0; index < listing->size(); ++index) {
        const auto object = copied / std::to_string(index);
        ASSERT_TRUE(
            kasumi::transport::get(*real_storage, (*listing)[index], object));
        std::ifstream input(object, std::ios::binary | std::ios::ate);
        ASSERT_TRUE(input);
        const auto size = input.tellg();
        ASSERT_GE(size, std::streampos{0});
        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
        input.seekg(0, std::ios::beg);
        input.read(reinterpret_cast<char*>(bytes.data()),
                   static_cast<std::streamsize>(bytes.size()));
        ASSERT_TRUE(input || bytes.empty());
        state->objects[(*listing)[index]] = std::move(bytes);
    }
    const auto remote_id = remote_content_id(key, content_id);
    ASSERT_TRUE(state->objects.contains(remote_id));
    state->objects.erase(remote_id);

    ASSERT_TRUE(std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "real-history")));
    const auto real_history =
        kasumi::application::history_storage::load_history(
            *real_storage,
            key,
            kasumi::test::workspace_path(workspace, "real-history"));
    ASSERT_TRUE(real_history.has_value()) << real_history.error().detail;
    ASSERT_EQ(real_history->marked_heads,
              std::vector<std::string>{prepared->commit_id});
    const auto before = kasumi::transport::list(storage);
    ASSERT_TRUE(before.has_value());

    auto input = empty_publication_input();
    input.local_tree = tree;
    input.base_tree = tree;
    input.storage.tree = tree;
    for (const auto& [identifier, bytes] : state->objects) {
        static_cast<void>(bytes);
        input.storage.object_identifiers.insert(identifier);
    }
    input.storage.object_identifiers.erase(content_id);
    input.storage.reachable_commits = {kasumi::history::LoadedCommit{
        .id = prepared->commit_id, .commit = prepared->commit}};
    input.storage.reachable_commit_ids = {prepared->commit_id};
    input.storage.marked_heads = {prepared->commit_id};
    input.storage.logical_heads = {prepared->commit_id};
    input.storage.history_root = hroot;
    input.storage.retention_id = g0->reference().retention_id;
    input.storage.retention_sequence = 0;
    input.storage.retention_policy = kasumi::reconciliation::RetentionPolicy{
        .min_history_depth = g0->state.policy.min_history_depth,
        .min_history_age_hours = g0->state.policy.min_history_age_hours};
    input.storage.retention_anchors = {
        {.commit_id = prepared->commit_id, .height = 0}};
    input.storage.generation = 0;
    input.storage.history_present = true;
    input.audit_storage_objects = true;
    ASSERT_TRUE(kasumi::state_storage::initialize(profile / "state.db"));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        profile / "state.db",
        kasumi::state_storage::StoredState{
            .tree = tree,
            .height = 0,
            .commit_id = prepared->commit_id,
            .ciphertext_id = std::string(64, 'c'),
            .history_root = hroot,
            .head_object_id = published->head_object_id,
            .retention_id = g0->reference().retention_id,
            .retention_sequence = 0}));

    state->upload_corruption =
        AmbiguousPublicationState::UploadCorruption::Truncated;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_FALSE(result->requires_publication);
    const auto runtime_data = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "unused"));
    ASSERT_FALSE(
        coord::execute(runtime_data, storage, key, input, *result).has_value());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto pending = sync_journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && *pending);
    const auto transaction_root =
        profile / ".transactions" / (*pending)->operation_id;
    EXPECT_TRUE(std::filesystem::exists(transaction_root));

    ASSERT_FALSE(
        coord::recover_if_needed(runtime_data, storage, key).has_value());
    state->upload_corruption =
        AmbiguousPublicationState::UploadCorruption::None;
    const auto recovered = coord::recover_if_needed(runtime_data, storage, key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;

    auto after = kasumi::transport::list(storage);
    ASSERT_TRUE(after.has_value());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto count_commits = [&](const auto& values) {
        return std::ranges::count_if(values, [&](const auto& value) {
            return kasumi::application::history_storage::parse_commit_object(
                       layout, value)
                .has_value();
        });
    };
    const auto count_markers = [&](const auto& values) {
        return std::ranges::count_if(values, [&](const auto& value) {
            return kasumi::application::history_storage::parse_head_object(
                       layout, value)
                .has_value();
        });
    };
    EXPECT_EQ(count_commits(*before), count_commits(*after));
    EXPECT_EQ(count_markers(*before), count_markers(*after));
    ASSERT_TRUE(std::filesystem::create_directories(
        kasumi::test::workspace_path(workspace, "after-history")));
    const auto after_history =
        kasumi::application::history_storage::load_history(
            storage,
            key,
            kasumi::test::workspace_path(workspace, "after-history"));
    ASSERT_TRUE(after_history.has_value()) << after_history.error().detail;
    EXPECT_EQ(after_history->marked_heads, real_history->marked_heads);
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
}

TEST(SyncCoordinatorTest,
     LogicalCheckpointCrashStatesRollbackWithoutPublicationOrLocalChange) {
    const std::array cases{
        std::pair{kasumi::transaction::Phase::Started,
                  kasumi::transaction::OperationState::Pending},
        std::pair{kasumi::transaction::Phase::FilesStaged,
                  kasumi::transaction::OperationState::Prepared},
        std::pair{kasumi::transaction::Phase::LocalChangesApplied,
                  kasumi::transaction::OperationState::Applied},
    };
    for (const auto& [phase, operation_state] : cases) {
        SCOPED_TRACE(static_cast<int>(phase));
        auto workspace = kasumi::test::make_temp_workspace(
            "logical-checkpoint-crash-" +
            std::to_string(static_cast<int>(phase)));
        const auto profile = kasumi::test::workspace_path(workspace, "profile");
        const auto local = kasumi::test::workspace_path(workspace, "local");
        const auto storage_path =
            kasumi::test::workspace_path(workspace, "storage");
        ASSERT_TRUE(std::filesystem::create_directories(profile));
        ASSERT_TRUE(std::filesystem::create_directories(local));
        kasumi::test::write_text(local / "untouched.txt", "untouched");
        auto storage = kasumi::transport::open_transport(storage_path.string());
        ASSERT_TRUE(storage.has_value());
        ASSERT_TRUE(kasumi::transport::initialize(*storage));
        const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

        std::vector<kasumi::Operation> operations;
        for (std::size_t index = 0; index < 100; ++index) {
            operations.push_back(
                {.action = kasumi::Action::DeleteRemote,
                 .path = "remote-" + std::to_string(index) + ".bin",
                 .hash = {},
                 .alt_path = {},
                 .size = 0,
                 .exclusive_destination = false});
        }
        auto record = sync_journal::create_record(
            0, 0, kasumi::make_sync_plan(std::move(operations), 1));
        ASSERT_TRUE(record.has_value()) << record.error();
        record->phase = phase;
        for (auto& progress : record->progress) {
            progress.state = operation_state;
        }
        const auto paths = sync_journal::make_paths(profile);
        ASSERT_TRUE(paths.has_value()) << paths.error();
        ASSERT_TRUE(sync_journal::save(*paths, *record, key));
        auto transaction_workspace =
            coord::detail::create_transaction_workspace(
                profile, record->operation_id, key);
        ASSERT_TRUE(transaction_workspace.has_value())
            << transaction_workspace.error().detail;
        const auto transaction_root = transaction_workspace->root;

        const auto recovered = coord::recover_if_needed(
            make_runtime(profile, local, storage_path), *storage, key);
        ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
        EXPECT_EQ(*recovered, RecoveryResult::RolledBack);
        EXPECT_TRUE(std::filesystem::is_regular_file(local / "untouched.txt"));
        EXPECT_EQ(std::filesystem::file_size(local / "untouched.txt"), 9U);
        EXPECT_FALSE(std::filesystem::exists(paths->final_path));
        EXPECT_FALSE(std::filesystem::exists(transaction_root));
        const auto remote_objects = kasumi::transport::list(*storage);
        ASSERT_TRUE(remote_objects.has_value());
        EXPECT_TRUE(remote_objects->empty());
    }
}

TEST(SyncCoordinatorTest,
     MissingWorkspaceWithoutLocalRollbackWorkCanRollbackSafely) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-missing-workspace-safe");
    const auto transaction_id = save_recovery_record(
        profile, kasumi::transaction::Phase::FilesStaged, key);
    ASSERT_FALSE(transaction_id.empty());
    const auto transaction_root = profile / ".transactions" / transaction_id;
    ASSERT_GT(std::filesystem::remove_all(transaction_root), 0U);

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
}

TEST(SyncCoordinatorTest,
     LocalOnlyRecoveryMissingWorkspacePreservesRollbackEvidence) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("local-only-missing-workspace");
    const std::string payload = "local-only-payload";
    const kasumi::Operation delete_operation{
        .action = kasumi::Action::DeleteLocal,
        .path = "document.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string(payload)),
        .size = payload.size()};
    const kasumi::Operation upload_operation{
        .action = kasumi::Action::Upload,
        .path = "repair.txt",
        .hash = kasumi::hash_hex(kasumi::hasher::hash_string("repair")),
        .size = 6};
    kasumi::test::write_text(local / delete_operation.path, payload);

    auto record = sync_journal::create_record(
        0,
        0,
        kasumi::make_sync_plan({delete_operation, upload_operation}, 0),
        false,
        std::string(64, 'a'));
    ASSERT_TRUE(record.has_value());
    ASSERT_EQ(record->plan.operations[0].action, kasumi::Action::Upload);
    ASSERT_EQ(record->plan.operations[1].action, kasumi::Action::DeleteLocal);
    ASSERT_TRUE(std::filesystem::create_directories(profile / ".transactions" /
                                                    record->operation_id));
    const kasumi::platform::Workspace transaction_workspace{
        .root = profile / ".transactions" / record->operation_id};
    auto prepared = kasumi::application::sync::mutation::prepare_operation(
        record->plan.operations[1],
        1,
        local,
        transaction_workspace,
        record->progress[1]);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    record->progress[1] = *prepared;
    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(kasumi::application::sync::mutation::apply_operation(
        record->plan.operations[1],
        1,
        local,
        unavailable,
        key,
        transaction_workspace,
        record->progress[1]));
    record->progress[1].state = kasumi::transaction::OperationState::Applied;
    record->phase = kasumi::transaction::Phase::FilesStaged;
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));
    ASSERT_TRUE(std::filesystem::remove_all(transaction_workspace.root) > 0);

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto recovered =
        coord::recover_if_needed(runtime_data, *storage, key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict);
    EXPECT_NE(recovered.error().detail.find(
                  "workspace missing while local rollback is required"),
              std::string::npos)
        << recovered.error().detail;
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(local / delete_operation.path));
    EXPECT_FALSE(std::filesystem::exists(runtime_data.database_path));
    const auto preserved = sync_journal::load(*paths, key);
    ASSERT_TRUE(preserved.has_value() && *preserved);
    EXPECT_EQ((*preserved)->phase, kasumi::transaction::Phase::FilesStaged);
    EXPECT_EQ((*preserved)->progress[1].state,
              kasumi::transaction::OperationState::Applied);
}

TEST(SyncCoordinatorTest, StartedTransactionRollsBackBeforePublication) {
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-before-publication");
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
    const auto document = runtime_data.local_dir / "document.txt";
    kasumi::test::write_text(document, "before-transaction");

    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(storage));
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const kasumi::Operation operation{
        .action = kasumi::Action::DeleteLocal,
        .path = "document.txt",
        .hash = {},
        .alt_path = {},
        .size = 0,
        .exclusive_destination = false,
    };
    auto record = sync_journal::create_record(
        0, 0, kasumi::make_sync_plan({operation}, 1));
    ASSERT_TRUE(record.has_value());
    ASSERT_EQ(record->plan.operations.size(), 1U);
    ASSERT_EQ(record->progress.size(), 1U);
    EXPECT_NE(record->progress[0].backup_slot,
              std::numeric_limits<std::uint32_t>::max());

    auto transaction_workspace = coord::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(transaction_workspace.has_value())
        << transaction_workspace.error().detail;
    const auto transaction_root = transaction_workspace->root;

    auto prepared = kasumi::application::sync::mutation::prepare_operation(
        record->plan.operations[0],
        0,
        runtime_data.local_dir,
        *transaction_workspace,
        record->progress[0]);
    ASSERT_TRUE(prepared.has_value());
    record->progress[0] = *prepared;
    EXPECT_TRUE(record->progress[0].had_original);
    EXPECT_FALSE(record->progress[0].previous_hash.empty());
    EXPECT_EQ(record->progress[0].state,
              kasumi::transaction::OperationState::BackupCreated);

    auto applied = kasumi::application::sync::mutation::apply_operation(
        record->plan.operations[0],
        0,
        runtime_data.local_dir,
        storage,
        key,
        *transaction_workspace,
        record->progress[0]);
    ASSERT_TRUE(applied.has_value());
    record->progress[0].state = kasumi::transaction::OperationState::Applied;
    record->phase = kasumi::transaction::Phase::LocalChangesApplied;
    EXPECT_FALSE(std::filesystem::exists(document));
    EXPECT_TRUE(
        std::filesystem::exists(transaction_workspace->root / "0.backup"));

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));
    ASSERT_TRUE(
        recover_expect(runtime_data, storage, key, RecoveryResult::RolledBack));
    EXPECT_TRUE(std::filesystem::exists(document));
    EXPECT_EQ(kasumi::test::read_text(document), "before-transaction");
    const auto loaded = sync_journal::load(*paths, key);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_FALSE(*loaded);
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
}

TEST(SyncCoordinatorTest, StartedPhaseRollsBackWithoutRemoteAccess) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-started-phase", false);
    const auto id =
        save_recovery_record(profile, kasumi::transaction::Phase::Started, key);
    ASSERT_FALSE(id.empty());

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" / id));
}

TEST(SyncCoordinatorTest, FilesStagedPhaseRollsBackWithoutRemoteAccess) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-files-staged-phase", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::FilesStaged, key);
    ASSERT_FALSE(id.empty());

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" / id));
}

TEST(SyncCoordinatorTest, CommitPreparedInspectionFailurePreservesTransaction) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-prepared-unknown", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CommitPrepared, key);
    ASSERT_FALSE(id.empty());

    kasumi::transport::Transport unavailable{};
    ASSERT_TRUE(recover_unavailable_expect(
        runtime_data, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" / id));
}

TEST(SyncCoordinatorTest, CommitUploadedAbsenceRollsBack) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-published-absent", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::CommitUploaded, key);
    ASSERT_FALSE(id.empty());
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());

    ASSERT_TRUE(
        recover_expect(runtime_data, *opened, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" / id));
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
}

TEST(SyncCoordinatorTest, DatabaseCommittedAbsencePreservesTransaction) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-database-absent", false);
    const auto id = save_recovery_record(
        profile, kasumi::transaction::Phase::DatabaseCommitted, key);
    ASSERT_FALSE(id.empty());
    ASSERT_TRUE(kasumi::state_storage::initialize(runtime_data.database_path));
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *opened, key, CoordErrorCode::RecoveryConflict));
    EXPECT_TRUE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::exists(profile / ".transactions" / id));
    const auto loaded =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_FALSE(*loaded);
}

TEST(SyncCoordinatorTest, CommitPreparedReachabilityPersistsPublishedPhase) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-prepared-published", false);
    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto published = kasumi::application::sync::publication::publish_commit(
        *opened, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value());
    const auto id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::CommitVerified,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(id.empty());
    std::filesystem::create_directory(profile / "state.db");

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *opened, key, CoordErrorCode::DatabaseFailure));
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto loaded = sync_journal::load(*paths, key);
    ASSERT_TRUE(loaded.has_value() && *loaded);
    EXPECT_EQ((*loaded)->phase, kasumi::transaction::Phase::HeadVerified);
    EXPECT_TRUE(std::filesystem::exists(profile / ".transactions" / id));
}

TEST(SyncCoordinatorTest, DatabaseCommittedRecoveryKeepsStateDatabaseBytes) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-database-no-rewrite", false);
    auto tree = make_snapshot(
        {file_row("missing.txt", kasumi::hasher::hash_string("remote"), 6)});
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto published = kasumi::application::sync::publication::publish_commit(
        *opened, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value());
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        {.tree = tree,
         .height = prepared->commit.height,
         .commit_id = prepared->commit_id,
         .ciphertext_id = std::string(64, 'c'),
         .history_root = hroot,
         .head_object_id = published->head_object_id,
         .retention_id = g0->reference().retention_id,
         .retention_sequence = 0,
         .pending_materializations = {
             *kasumi::find_row(tree, "missing.txt")}}));
    const auto before = kasumi::test::read_binary(runtime_data.database_path);
    const auto id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::DatabaseCommitted,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record = sync_journal::load(*paths, key);
    ASSERT_TRUE(record.has_value() && *record);
    (*record)->pending_paths = {"missing.txt"};
    ASSERT_TRUE(sync_journal::save(*paths, **record, key));

    ASSERT_TRUE(recover_expect(
        runtime_data, *opened, key, RecoveryResult::RolledForward));
    EXPECT_EQ(kasumi::test::read_binary(runtime_data.database_path), before);
}

TEST(SyncCoordinatorTest,
     PublishedPartialCommitRollsForwardWhenDatabaseWasNotCommitted) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("published-pending-rollforward");
    auto tree = make_snapshot(
        {file_row("missing.txt", kasumi::hasher::hash_string("remote"), 6)});
    const auto hroot = test_history_root(key);
    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto published =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value()) << published.error().detail;

    const auto id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::HeadVerified,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record = sync_journal::load(*paths, key);
    ASSERT_TRUE(record.has_value() && *record);
    (*record)->pending_paths = {"missing.txt"};
    ASSERT_TRUE(sync_journal::save(*paths, **record, key));

    ASSERT_TRUE(recover_expect(
        runtime_data, *storage, key, RecoveryResult::RolledForward));
    const auto state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    ASSERT_EQ((*state)->pending_materializations.size(), 1U);
    EXPECT_EQ((*state)->pending_materializations.front().path, "missing.txt");
}

TEST(SyncCoordinatorTest, DatabaseCommittedRecoveryRejectsDifferentPendingSet) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("committed-pending-conflict");
    auto tree = make_snapshot(
        {file_row("missing.txt", kasumi::hasher::hash_string("remote"), 6)});
    const auto hroot = test_history_root(key);
    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto published =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value()) << published.error().detail;
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        {.tree = tree,
         .height = prepared->commit.height,
         .commit_id = prepared->commit_id,
         .ciphertext_id = published->head.ciphertext_id,
         .history_root = hroot,
         .head_object_id = published->head_object_id,
         .retention_id = g0->reference().retention_id,
         .retention_sequence = 0}));
    const auto before = kasumi::test::read_binary(runtime_data.database_path);

    const auto id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::DatabaseCommitted,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    auto record = sync_journal::load(*paths, key);
    ASSERT_TRUE(record.has_value() && *record);
    (*record)->pending_paths = {"missing.txt"};
    ASSERT_TRUE(sync_journal::save(*paths, **record, key));

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *storage, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_binary(runtime_data.database_path), before);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest,
     ConflictingStateDatabasePreservesPendingRecoveryTransaction) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-conflicting-state");

    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto hroot = test_history_root(key);
    auto parent = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(parent.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, parent->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto parent_published =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *parent, g0->state, local);
    ASSERT_TRUE(parent_published.has_value());

    auto candidate = kasumi::application::sync::publication::prepare_commit(
        tree,
        true,
        hroot,
        0,
        std::vector<std::string>{parent->commit_id},
        200,
        key);
    ASSERT_TRUE(candidate.has_value());
    auto candidate_published =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *candidate, g0->state, local);
    ASSERT_TRUE(candidate_published.has_value());
    const auto parent_marker = parent_published->head_object_id;
    const auto candidate_marker = candidate_published->head_object_id;
    const auto parent_visible =
        kasumi::transport::presence(*storage, parent_marker);
    ASSERT_TRUE(parent_visible.has_value());
    EXPECT_EQ(*parent_visible, kasumi::transport::Presence::Present);

    auto third_tree = make_snapshot(
        {file_row("third.txt", kasumi::hasher::hash_string("third"), 5)});
    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = third_tree,
                                .height = 42,
                                .commit_id = std::string(64, 'd'),
                                .ciphertext_id = std::string(64, 'e')}));
    const auto third_before =
        kasumi::test::read_binary(runtime_data.database_path);

    const auto transaction_id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::CommitVerified,
        key,
        candidate->commit_id,
        candidate_published->head.ciphertext_id,
        {parent->commit_id},
        candidate_marker,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(transaction_id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *storage, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_binary(runtime_data.database_path),
              third_before);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_TRUE(
        std::filesystem::exists(profile / ".transactions" / transaction_id));
    const auto pending = sync_journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_TRUE((*pending)->observed_head_id.empty());
    EXPECT_NE((*pending)->phase, kasumi::transaction::Phase::CleanupCompleted);
    const auto candidate_visible =
        kasumi::transport::presence(*storage, candidate_marker);
    ASSERT_TRUE(candidate_visible.has_value());
    EXPECT_EQ(*candidate_visible, kasumi::transport::Presence::Present);
    const auto parent_after =
        kasumi::transport::presence(*storage, parent_marker);
    ASSERT_TRUE(parent_after.has_value());
    EXPECT_EQ(*parent_after, kasumi::transport::Presence::Present);

    ASSERT_TRUE(kasumi::state_storage::save_state(
        runtime_data.database_path,
        kasumi::state_storage::StoredState{
            .tree = third_tree,
            .height = (*pending)->local_generation,
            .commit_id = std::string(64, 'd'),
            .ciphertext_id = std::string(64, 'e')}));
    const auto same_height_before =
        kasumi::test::read_binary(runtime_data.database_path);
    ASSERT_TRUE(recover_error_expect(
        runtime_data, *storage, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_binary(runtime_data.database_path),
              same_height_before);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    const auto candidate_after_same_height =
        kasumi::transport::presence(*storage, candidate_marker);
    ASSERT_TRUE(candidate_after_same_height.has_value());
    EXPECT_EQ(*candidate_after_same_height,
              kasumi::transport::Presence::Present);
    const auto parent_after_same_height =
        kasumi::transport::presence(*storage, parent_marker);
    ASSERT_TRUE(parent_after_same_height.has_value());
    EXPECT_EQ(*parent_after_same_height, kasumi::transport::Presence::Present);

    ASSERT_TRUE(recover_error_expect(
        runtime_data, *storage, key, CoordErrorCode::RecoveryConflict));
    EXPECT_EQ(kasumi::test::read_binary(runtime_data.database_path),
              same_height_before);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest,
     LegitimatePreviousStateRollsForwardAfterRemotePublication) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-previous-state");
    kasumi::test::write_text(local / "before.txt", "before");
    const auto runtime = make_runtime(profile, local, storage_path);

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    auto initial_input = empty_publication_input();
    auto initial_local = app_obs::collect_local_tree(local);
    ASSERT_TRUE(initial_local.has_value());
    initial_input.local_tree = *initial_local;
    auto initial_result = kasumi::reconciliation::reconcile(initial_input);
    ASSERT_TRUE(initial_result.has_value()) << initial_result.error().detail;
    ASSERT_TRUE(initial_result->requires_publication);
    ASSERT_TRUE(
        coord::execute(runtime, *storage, key, initial_input, *initial_result));

    const auto previous =
        kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(previous.has_value() && *previous);
    const auto previous_bytes =
        kasumi::test::read_binary(runtime.database_path);

    kasumi::test::write_text(local / "after.txt", "after");
    app_obs::LocalObservationSession session;
    const auto observed = app_obs::collect_reconciliation_input(
        runtime, *storage, key, false, {}, &session);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    const auto next = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(next.has_value()) << next.error().detail;
    ASSERT_TRUE(next->requires_publication);

    ReobserveTransportState transport_state{};
    transport_state.base = &*storage;
    transport_state.storage_root = storage_path;
    transport_state.fail_head_verification_unknown = true;
    auto recovering_storage = make_reobserve_transport(transport_state);
    const auto interrupted = coord::execute(
        runtime, recovering_storage, key, *observed, *next, &session);
    ASSERT_FALSE(interrupted.has_value());
    EXPECT_EQ(interrupted.error().code, CoordErrorCode::RecoveryIndeterminate);
    EXPECT_EQ(kasumi::test::read_binary(runtime.database_path), previous_bytes);

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && *pending);
    ASSERT_FALSE((*pending)->observed_head_id.empty());
    EXPECT_EQ((*pending)->observed_head_id, (*previous)->commit_id);
    EXPECT_EQ((*pending)->local_generation, (*previous)->height);
    const auto candidate_id = (*pending)->commit_id;
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));

    transport_state.fail_head_verification_unknown = false;
    ASSERT_TRUE(recover_expect(
        runtime, recovering_storage, key, RecoveryResult::RolledForward));
    const auto current =
        kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(current.has_value() && *current);
    EXPECT_EQ((*current)->commit_id, candidate_id);
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
}

TEST(SyncCoordinatorTest,
     CrashBetweenEveryPublicationCheckpointRecoversDeterministically) {
    const std::array phases{
        kasumi::transaction::Phase::CommitPrepared,
        kasumi::transaction::Phase::CommitUploaded,
        kasumi::transaction::Phase::CommitVerified,
        kasumi::transaction::Phase::HeadPublished,
        kasumi::transaction::Phase::HeadVerified,
        kasumi::transaction::Phase::DatabaseCommitted,
        kasumi::transaction::Phase::CleanupCompleted,
    };
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto hroot = test_history_root(key);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);

    for (const auto phase : phases) {
        auto workspace =
            kasumi::test::make_temp_workspace("publication-checkpoint-crash");
        const auto profile = kasumi::test::workspace_path(workspace, "profile");
        const auto local = kasumi::test::workspace_path(workspace, "local");
        ASSERT_TRUE(std::filesystem::create_directories(profile));
        ASSERT_TRUE(std::filesystem::create_directories(local));
        const auto runtime_data = make_runtime(
            profile, local, kasumi::test::workspace_path(workspace, "storage"));
        const kasumi::Snapshot tree{.rows = {dir_row("")}};
        auto prepared = kasumi::application::sync::publication::prepare_commit(
            tree, false, hroot, 0, {}, 100, key);
        ASSERT_TRUE(prepared.has_value());
        const auto g0 = kasumi::application::history_storage::retention::
            make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
        ASSERT_TRUE(g0.has_value());

        AmbiguousPublicationState* remote = nullptr;
        auto storage = make_initialized_ambiguous_storage(remote);
        std::string ciphertext_id;
        std::string head_object_id;
        if (phase >= kasumi::transaction::Phase::CommitUploaded) {
            auto object =
                kasumi::application::sync::publication::publish_commit_object(
                    storage, key, *prepared, local);
            ASSERT_TRUE(object.has_value()) << object.error().detail;
            ciphertext_id = object->head.ciphertext_id;
            if (phase >= kasumi::transaction::Phase::CommitVerified) {
                ASSERT_TRUE(
                    kasumi::application::sync::publication::
                        verify_commit_object(
                            storage, key, *prepared, object->head, local));
            }
            if (phase >= kasumi::transaction::Phase::HeadPublished) {
                const kasumi::application::history_storage::retention::
                    HeadCertificate cert{.commit_id = object->head.commit_id,
                                         .ciphertext_id =
                                             object->head.ciphertext_id,
                                         .retention = g0->state};
                auto sealed = kasumi::application::history_storage::retention::
                    seal_head(cert, key);
                ASSERT_TRUE(sealed.has_value());
                head_object_id = kasumi::application::history_storage::
                    head_object(layout, sealed->reference);
                auto marker = kasumi::application::sync::publication::publish_head(
                    storage, layout, key, *sealed, local);
                ASSERT_TRUE(marker.has_value()) << marker.error().detail;
                if (phase >= kasumi::transaction::Phase::HeadVerified) {
                    ASSERT_TRUE(kasumi::application::sync::publication::verify_head(
                        storage, layout, key, cert, sealed->reference, local));
                }
            }
        }
        if (phase >= kasumi::transaction::Phase::DatabaseCommitted) {
            ASSERT_TRUE(
                kasumi::state_storage::initialize(runtime_data.database_path));
            ASSERT_TRUE(kasumi::state_storage::save_state(
                runtime_data.database_path,
                {.tree = prepared->commit.tree,
                 .height = prepared->commit.height,
                 .commit_id = prepared->commit_id,
                 .ciphertext_id = ciphertext_id,
                 .history_root = hroot,
                 .head_object_id = head_object_id,
                 .retention_id = g0->reference().retention_id,
                 .retention_sequence = 0}));
        }
        const auto transaction_id = save_recovery_record(
            profile,
            phase,
            key,
            prepared->commit_id,
            ciphertext_id,
            {},
            head_object_id,
            hroot,
            g0->reference().retention_id,
            0);
        ASSERT_FALSE(transaction_id.empty());

        const auto recovered =
            coord::recover_if_needed(runtime_data, storage, key);

        ASSERT_TRUE(recovered.has_value())
            << static_cast<int>(phase) << ": " << recovered.error().detail;
        const bool visible = phase >= kasumi::transaction::Phase::HeadPublished;
        EXPECT_EQ(*recovered,
                  visible ? coord::RecoveryResult::RolledForward
                          : coord::RecoveryResult::RolledBack)
            << static_cast<int>(phase);
        EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
        EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" /
                                             transaction_id));
        const auto listing = kasumi::transport::list(storage);
        ASSERT_TRUE(listing.has_value());
        EXPECT_EQ(std::ranges::count_if(
                      *listing,
                      [&](const auto& id) {
                          return id.starts_with(layout.heads_prefix);
                      }),
                  visible ? 1 : 0)
            << static_cast<int>(phase);
        EXPECT_EQ(std::ranges::count_if(
                      *listing,
                      [&](const auto& id) {
                          return id.starts_with(layout.commits_prefix);
                      }),
                  phase >= kasumi::transaction::Phase::CommitUploaded ? 1 : 0)
            << static_cast<int>(phase);
        EXPECT_EQ(std::filesystem::exists(runtime_data.database_path), visible)
            << static_cast<int>(phase);
    }
}

TEST(SyncCoordinatorTest,
     CommitVerifiedRecoveryRollsForwardWhenHeadIsAlreadyVisible) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("commit-verified-visible-head");
    const auto runtime = make_runtime(profile, local, storage_path);
    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    auto object = kasumi::application::sync::publication::publish_commit_object(
        *storage, key, *prepared, local);
    ASSERT_TRUE(object.has_value());
    const auto& layout = test_remote_layout();
    auto sealed = kasumi::application::history_storage::retention::seal_head(
        {.commit_id = object->head.commit_id,
         .ciphertext_id = object->head.ciphertext_id,
         .retention = g0->state},
        key);
    ASSERT_TRUE(sealed.has_value());
    auto marker = kasumi::application::sync::publication::publish_head(
        *storage, layout, key, *sealed, local);
    ASSERT_TRUE(marker.has_value());
    const auto transaction_id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::CommitVerified,
        key,
        prepared->commit_id,
        object->head.ciphertext_id,
        {},
        marker->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(transaction_id.empty());

    ASSERT_TRUE(
        recover_expect(runtime, *storage, key, RecoveryResult::RolledForward));
    const auto state = kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->commit_id, prepared->commit_id);
    const auto visible =
        kasumi::transport::presence(*storage, marker->head_object_id);
    ASSERT_TRUE(visible.has_value());
    EXPECT_EQ(*visible, kasumi::transport::Presence::Present);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));

    ASSERT_TRUE(
        recover_expect(runtime, *storage, key, RecoveryResult::NoJournal));
}

TEST(SyncCoordinatorTest,
     GenesisRecoveryUsesThePreparedPolicyAfterConfigChange) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("genesis-policy-recovery");
    auto runtime = make_runtime(
        profile, local, kasumi::test::workspace_path(workspace, "storage"));
    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(
            hroot,
            {.min_history_depth = kasumi::application::history_storage::
                 retention::default_min_history_depth,
             .min_history_age_hours = kasumi::application::history_storage::
                 retention::default_min_history_age_hours},
            prepared->commit_id,
            0,
            key);
    ASSERT_TRUE(g0.has_value());

    AmbiguousPublicationState* remote = nullptr;
    auto storage = make_initialized_ambiguous_storage(remote);
    const auto published =
        kasumi::application::sync::publication::publish_commit(
            storage, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value()) << published.error().detail;
    const auto transaction_id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::HeadPublished,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(transaction_id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto journal = sync_journal::load(*paths, key);
    ASSERT_TRUE(journal.has_value() && *journal);
    const auto prepared_retention_id = (*journal)->retention_id;

    runtime.min_history_depth =
        kasumi::application::history_storage::retention::
            default_min_history_depth +
        1;
    runtime.min_history_age_hours =
        kasumi::application::history_storage::retention::
            default_min_history_age_hours +
        1;
    ASSERT_TRUE(
        recover_expect(runtime, storage, key, RecoveryResult::RolledForward));
    const auto state = kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id, prepared_retention_id);
    const auto loaded_history =
        kasumi::application::history_storage::load_history(
            storage, key, profile);
    ASSERT_TRUE(loaded_history.has_value());
    ASSERT_TRUE(loaded_history->retention.has_value());
    EXPECT_EQ(loaded_history->retention->reference().retention_id,
              prepared_retention_id);
    EXPECT_EQ(loaded_history->retention->state.policy.min_history_depth,
              kasumi::application::history_storage::retention::
                  default_min_history_depth);
    EXPECT_EQ(loaded_history->retention->state.policy.min_history_age_hours,
              kasumi::application::history_storage::retention::
                  default_min_history_age_hours);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
}

TEST(SyncCoordinatorTest,
     LateRecoveryNeverReuploadsAnApplied975MiBContentObject) {
    constexpr std::uint64_t logical_size = 975ULL * 1024ULL * 1024ULL;
    const std::array phases{
        kasumi::transaction::Phase::CommitVerified,
        kasumi::transaction::Phase::HeadPublished,
        kasumi::transaction::Phase::HeadVerified,
        kasumi::transaction::Phase::DatabaseCommitted,
    };

    for (const auto phase : phases) {
        auto workspace =
            kasumi::test::make_temp_workspace("late-large-recovery");
        const auto profile = kasumi::test::workspace_path(workspace, "profile");
        const auto local = kasumi::test::workspace_path(workspace, "local");
        ASSERT_TRUE(std::filesystem::create_directories(profile));
        ASSERT_TRUE(std::filesystem::create_directories(local));
        const auto runtime_data = make_runtime(
            profile, local, kasumi::test::workspace_path(workspace, "storage"));
        const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
        const auto content_id = kasumi::hash_hex(
            kasumi::hasher::hash_string("logical 975 MiB content"));
        auto tree = make_snapshot({
            kasumi::NodeRow{.path = "large.bin",
                            .hash = kasumi::hash_from_hex(content_id).value(),
                            .size = logical_size,
                            .is_directory = false},
        });

        AmbiguousPublicationState* state = nullptr;
        auto storage = make_initialized_ambiguous_storage(state);
        const auto seeded =
            kasumi::test::workspace_path(workspace, "already-uploaded.enc");
        kasumi::test::write_text(seeded, "opaque uploaded object");
        ASSERT_TRUE(kasumi::transport::put(
            storage, seeded, remote_content_id(key, content_id)));

        const auto hroot = test_history_root(key);
        auto prepared = kasumi::application::sync::publication::prepare_commit(
            tree, false, hroot, 0, {}, 100, key);
        ASSERT_TRUE(prepared.has_value());
        const auto g0 = kasumi::application::history_storage::retention::
            make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
        ASSERT_TRUE(g0.has_value());
        auto published = kasumi::application::sync::publication::publish_commit(
            storage, key, *prepared, g0->state, local);
        ASSERT_TRUE(published.has_value()) << published.error().detail;

        const auto plan = kasumi::make_sync_plan(
            {kasumi::Operation{.action = kasumi::Action::Upload,
                               .path = "large.bin",
                               .hash = content_id,
                               .size = logical_size}},
            0);
        auto record = sync_journal::create_record(0, 0, plan, true);
        ASSERT_TRUE(record.has_value());
        record->phase = phase;
        record->progress.front().state =
            kasumi::transaction::OperationState::Applied;
        record->commit_id = prepared->commit_id;
        record->ciphertext_id = published->head.ciphertext_id;
        record->parent_ids = prepared->commit.parents;
        const auto ret = set_test_genesis_retention(*record, key);
        if (phase >= kasumi::transaction::Phase::CommitVerified) {
            record->head_object_id = published->head_object_id;
        }
        (void)ret;
        const auto paths = sync_journal::make_paths(profile);
        ASSERT_TRUE(paths.has_value());
        auto transaction_workspace =
            coord::detail::create_transaction_workspace(
                profile, record->operation_id, key);
        ASSERT_TRUE(transaction_workspace.has_value())
            << transaction_workspace.error().detail;
        ASSERT_TRUE(sync_journal::save(*paths, *record, key));
        if (phase == kasumi::transaction::Phase::DatabaseCommitted) {
            ASSERT_TRUE(
                kasumi::state_storage::initialize(runtime_data.database_path));
            ASSERT_TRUE(kasumi::state_storage::save_state(
                runtime_data.database_path,
                {.tree = tree,
                 .height = prepared->commit.height,
                 .commit_id = prepared->commit_id,
                 .ciphertext_id = published->head.ciphertext_id,
                 .history_root = hroot,
                 .head_object_id = published->head_object_id,
                 .retention_id = g0->reference().retention_id,
                 .retention_sequence = 0}));
        }
        state->content_put_count = 0;

        const auto recovered =
            coord::recover_if_needed(runtime_data, storage, key);

        ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
        EXPECT_EQ(*recovered, RecoveryResult::RolledForward);
        EXPECT_EQ(state->content_put_count, 0U) << static_cast<int>(phase);
    }
}

TEST(SyncCoordinatorTest, PublishedTransactionRollsForwardAfterRecovery) {
    auto workspace =
        kasumi::test::make_temp_workspace("transaction-after-publication");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto transaction_id = std::string(32, '1');
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    const kasumi::runtime::RuntimeData runtime_data{
        .local_dir = kasumi::test::workspace_path(workspace, "local"),
        .database_path = profile / "state.db",
        .key_path = profile / "key.bin",
        .storage_location =
            kasumi::test::workspace_path(workspace, "storage").string(),
    };
    ASSERT_TRUE(std::filesystem::create_directories(runtime_data.local_dir));
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(storage));
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto transaction_workspace = coord::detail::create_transaction_workspace(
        profile, transaction_id, key);
    ASSERT_TRUE(transaction_workspace.has_value())
        << transaction_workspace.error().detail;
    const auto transaction_root = transaction_workspace->root;
    kasumi::Snapshot history_tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        history_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto published = kasumi::application::sync::publication::publish_commit(
        storage, key, *prepared, g0->state, runtime_data.local_dir);
    ASSERT_TRUE(published.has_value());
    auto record =
        sync_journal::create_record(0, 0, kasumi::make_sync_plan({}, 0));
    ASSERT_TRUE(record.has_value());
    record->operation_id = transaction_id;
    record->phase = kasumi::transaction::Phase::HeadPublished;
    record->commit_id = prepared->commit_id;
    record->ciphertext_id = published->head.ciphertext_id;
    record->parent_ids = prepared->commit.parents;
    record->head_object_id = published->head_object_id;
    record->history_root = hroot;
    record->retention_id = g0->reference().retention_id;
    record->retention_sequence = 0;
    record->retention_min_history_depth = g0->state.policy.min_history_depth;
    record->retention_min_history_age_hours =
        g0->state.policy.min_history_age_hours;
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));

    const auto recovered = coord::recover_if_needed(runtime_data, storage, key);
    if (!recovered) {
        ADD_FAILURE() << recovered.error().detail;
        return;
    }
    EXPECT_EQ(*recovered, RecoveryResult::RolledForward);
    const auto loaded = sync_journal::load(*paths, key);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_FALSE(*loaded);
    EXPECT_FALSE(std::filesystem::exists(transaction_root));
    EXPECT_TRUE(std::filesystem::exists(runtime_data.database_path));
}

TEST(SyncCoordinatorTest, PublishedRecoveryRollsForwardWithoutWorkspace) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-published-no-workspace", false);
    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto published = kasumi::application::sync::publication::publish_commit(
        *opened, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value());
    const auto id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::HeadPublished,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(id.empty());
    ASSERT_GT(std::filesystem::remove_all(profile / ".transactions" / id), 0U);

    ASSERT_TRUE(recover_expect(
        runtime_data, *opened, key, RecoveryResult::RolledForward));
    const auto state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->commit_id, prepared->commit_id);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" / id));
}

TEST(SyncCoordinatorTest, PruningFailurePreservesDatabaseCommittedPhase) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("recovery-pruning-retry", false);
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto published = kasumi::application::sync::publication::publish_commit(
        storage, key, *prepared, g0->state, local);
    ASSERT_TRUE(published.has_value());
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        {.tree = prepared->commit.tree,
         .height = prepared->commit.height,
         .commit_id = prepared->commit_id,
         .ciphertext_id = std::string(64, 'c'),
         .history_root = hroot,
         .head_object_id = published->head_object_id,
         .retention_id = g0->reference().retention_id,
         .retention_sequence = 0}));
    const auto id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::DatabaseCommitted,
        key,
        prepared->commit_id,
        published->head.ciphertext_id,
        {},
        published->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(id.empty());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    for (int attempt = 0; attempt < 2; ++attempt) {
        state->fail_list_at = state->list_count + 4;
        const auto failed =
            coord::recover_if_needed(runtime_data, storage, key);
        ASSERT_FALSE(failed.has_value());
        EXPECT_EQ(failed.error().code, CoordErrorCode::RecoveryIndeterminate);
        const auto pending = sync_journal::load(*paths, key);
        ASSERT_TRUE(pending.has_value() && *pending);
        EXPECT_EQ((*pending)->phase,
                  kasumi::transaction::Phase::DatabaseCommitted);
        EXPECT_TRUE(std::filesystem::exists(profile / ".transactions" / id));
    }
    state->fail_list_at = 0;
    ASSERT_TRUE(recover_expect(
        runtime_data, storage, key, RecoveryResult::RolledForward));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(profile / ".transactions" / id));
    ASSERT_TRUE(
        recover_expect(runtime_data, storage, key, RecoveryResult::NoJournal));
}

TEST(SyncCoordinatorTest,
     CommitPreparedRecoveryPersistsCommitAuthorshipInAcceptedCommitMeta) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("recovery-persists-authorship");

    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;

    ASSERT_TRUE(kasumi::state_storage::initialize(runtime_data.database_path));

    const kasumi::Snapshot tree{.rows = {dir_row("")}};
    const std::array<std::uint8_t, 16> author_id{0x10,
                                                 0x20,
                                                 0x30,
                                                 0x40,
                                                 0x50,
                                                 0x60,
                                                 0x70,
                                                 0x80,
                                                 0x90,
                                                 0xa0,
                                                 0xb0,
                                                 0xc0,
                                                 0xd0,
                                                 0xe0,
                                                 0xf0,
                                                 0x01};
    const kasumi::history::CommitAuthorship authorship{
        .operation = kasumi::history::CommitOriginOperation::Sync,
        .machine_id = author_id,
        .machine_name = "RecoverPC",
    };
    const auto hroot = test_history_root(key);
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        tree, false, hroot, 0, {}, 1700000444, key, {}, authorship);
    ASSERT_TRUE(prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto object = kasumi::application::sync::publication::publish_commit_object(
        storage, key, *prepared, local);
    ASSERT_TRUE(object.has_value());
    const auto& layout = test_remote_layout();
    auto sealed = kasumi::application::history_storage::retention::seal_head(
        {.commit_id = object->head.commit_id,
         .ciphertext_id = object->head.ciphertext_id,
         .retention = g0->state},
        key);
    ASSERT_TRUE(sealed.has_value());
    auto marker = kasumi::application::sync::publication::publish_head(
        storage, layout, key, *sealed, local);
    ASSERT_TRUE(marker.has_value());

    const auto transaction_id = save_recovery_record(
        profile,
        kasumi::transaction::Phase::CommitVerified,
        key,
        prepared->commit_id,
        object->head.ciphertext_id,
        {},
        marker->head_object_id,
        hroot,
        g0->reference().retention_id,
        0);
    ASSERT_FALSE(transaction_id.empty());

    ASSERT_TRUE(recover_expect(
        runtime_data, storage, key, RecoveryResult::RolledForward));

    const auto activity =
        kasumi::state_storage::load_local_activity(runtime_data.database_path);
    ASSERT_TRUE(activity.has_value()) << activity.error();
    ASSERT_TRUE(activity->accepted_commit.has_value());
    EXPECT_EQ(activity->accepted_commit->commit_id, prepared->commit_id);
    EXPECT_EQ(activity->accepted_commit->created_at, 1700000444);
    EXPECT_EQ(activity->accepted_commit->origin_operation,
              kasumi::history::CommitOriginOperation::Sync);
    EXPECT_EQ(activity->accepted_commit->machine_id_hex,
              "102030405060708090a0b0c0d0e0f001");
    EXPECT_EQ(activity->accepted_commit->machine_name, "RecoverPC");
}

TEST(SyncCoordinatorTest,
     DatabaseCommittedRecoversWhenPeerPrunesAncestralHeadMarker) {
    for (const bool with_pending_path : {false, true}) {
        SCOPED_TRACE(with_pending_path);
        auto workspace = kasumi::test::make_temp_workspace(
            "database-committed-pruned-ancestor");
        const auto root = kasumi::test::workspace_root(workspace);
        const auto storage_path = root / "remote";
        const auto profile_a = root / "profile-a";
        const auto local_a = root / "local-a";
        const auto profile_b = root / "profile-b";
        const auto local_b = root / "local-b";
        for (const auto& dir :
             {storage_path, profile_a, local_a, profile_b, local_b}) {
            ASSERT_TRUE(std::filesystem::create_directories(dir));
        }

        auto storage = open_initialized_storage(storage_path);
        ASSERT_TRUE(storage.has_value());
        std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
        key.fill(0x24U);
        const auto layout =
            kasumi::application::history_storage::derive_remote_layout(key);

        auto runtime_a = make_runtime(profile_a, local_a, storage_path);
        auto runtime_b = make_runtime(profile_b, local_b, storage_path);

        // Device A publishes commit C (plus optional pending materialization).
        kasumi::test::write_text(local_a / "from-a.txt", "content from A");
        auto obs_a1 =
            kasumi::application::observation::collect_reconciliation_input(
                runtime_a, *storage, key, false);
        ASSERT_TRUE(obs_a1.has_value());
        auto rec_a1 = kasumi::reconciliation::reconcile(*obs_a1);
        ASSERT_TRUE(rec_a1.has_value());
        ASSERT_TRUE(coord::execute(runtime_a, *storage, key, *obs_a1, *rec_a1));

        auto state_a_after_c =
            kasumi::state_storage::load_state(runtime_a.database_path);
        ASSERT_TRUE(state_a_after_c.has_value() && *state_a_after_c);
        const auto commit_c_id = (*state_a_after_c)->commit_id;
        const auto commit_c_ciphertext = (*state_a_after_c)->ciphertext_id;
        const kasumi::application::history_storage::HeadReference commit_c_ref{
            .commit_id = commit_c_id, .ciphertext_id = commit_c_ciphertext};

        // Recreate Device A interrupted at DatabaseCommitted before
        // CleanupCompleted.
        auto tree_c = (*state_a_after_c)->tree;
        std::vector<std::string> pending_paths;
        if (with_pending_path) {
            pending_paths = {"from-a.txt"};
            const auto* row = kasumi::find_row(tree_c, "from-a.txt");
            ASSERT_NE(row, nullptr);
            auto updated_state = **state_a_after_c;
            updated_state.pending_materializations = {*row};
            ASSERT_TRUE(kasumi::state_storage::save_state(
                runtime_a.database_path, updated_state));
        }
        const auto db_bytes_before =
            kasumi::test::read_binary(runtime_a.database_path);

        const auto tx_id =
            save_recovery_record(profile_a,
                                 kasumi::transaction::Phase::DatabaseCommitted,
                                 key,
                                 commit_c_id,
                                 commit_c_ciphertext);
        ASSERT_FALSE(tx_id.empty());
        const auto paths_a = sync_journal::make_paths(profile_a);
        ASSERT_TRUE(paths_a.has_value());
        auto record_a = sync_journal::load(*paths_a, key);
        ASSERT_TRUE(record_a.has_value() && *record_a);
        (*record_a)->history_root = (*state_a_after_c)->history_root;
        (*record_a)->head_object_id = (*state_a_after_c)->head_object_id;
        (*record_a)->retention_id = (*state_a_after_c)->retention_id;
        (*record_a)->retention_sequence = (*state_a_after_c)->retention_sequence;
        (*record_a)->pending_paths = pending_paths;
        ASSERT_TRUE(sync_journal::save(*paths_a, **record_a, key));

        // Device B observes C, downloads it, then publishes child D which
        // prunes C's head object.
        auto obs_b1 =
            kasumi::application::observation::collect_reconciliation_input(
                runtime_b, *storage, key, false);
        ASSERT_TRUE(obs_b1.has_value());
        auto rec_b1 = kasumi::reconciliation::reconcile(*obs_b1);
        ASSERT_TRUE(rec_b1.has_value());
        ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b1, *rec_b1));
        ASSERT_TRUE(std::filesystem::is_regular_file(local_b / "from-a.txt"));

        kasumi::test::write_text(local_b / "from-b.txt", "content from B");
        auto obs_b2 =
            kasumi::application::observation::collect_reconciliation_input(
                runtime_b, *storage, key, false);
        ASSERT_TRUE(obs_b2.has_value());
        auto rec_b2 = kasumi::reconciliation::reconcile(*obs_b2);
        ASSERT_TRUE(rec_b2.has_value());
        ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b2, *rec_b2));

        // Verify B pruned C's head object while C remains reachable as parent
        // of D.
        auto marker_presence = kasumi::transport::presence(
            *storage, (*state_a_after_c)->head_object_id);
        ASSERT_TRUE(marker_presence.has_value());
        ASSERT_EQ(*marker_presence, kasumi::transport::Presence::Absent);

        // Device A recovers cleanly without blocking.
        ASSERT_TRUE(recover_expect(
            runtime_a, *storage, key, RecoveryResult::RolledForward));
        EXPECT_FALSE(std::filesystem::exists(paths_a->final_path));
        EXPECT_FALSE(
            std::filesystem::exists(profile_a / ".transactions" / tx_id));
        EXPECT_EQ(kasumi::test::read_binary(runtime_a.database_path),
                  db_bytes_before);

        // Device A syncs again and converges with B's child D.
        auto obs_a2 =
            kasumi::application::observation::collect_reconciliation_input(
                runtime_a, *storage, key, false);
        ASSERT_TRUE(obs_a2.has_value()) << obs_a2.error().detail;
        auto rec_a2 = kasumi::reconciliation::reconcile(*obs_a2);
        ASSERT_TRUE(rec_a2.has_value());
        ASSERT_TRUE(coord::execute(runtime_a, *storage, key, *obs_a2, *rec_a2));
        EXPECT_EQ(kasumi::test::read_text(local_a / "from-b.txt"),
                  "content from B");
    }
}

TEST(
    SyncCoordinatorTest,
    DatabaseCommittedPrunedAncestorRejectsTamperedMarkerDivergentDbAndMissingDescendant) {
    auto make_two_commit_env = [&](std::string_view name, bool create_child_d) {
        auto workspace = kasumi::test::make_temp_workspace(name);
        const auto root = kasumi::test::workspace_root(workspace);
        const auto storage_path = root / "remote";
        const auto profile_a = root / "profile-a";
        const auto local_a = root / "local-a";
        const auto profile_b = root / "profile-b";
        const auto local_b = root / "local-b";
        for (const auto& dir :
             {storage_path, profile_a, local_a, profile_b, local_b}) {
            std::filesystem::create_directories(dir);
        }
        auto storage = open_initialized_storage(storage_path);
        std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
        key.fill(0x31U);
        const auto layout =
            kasumi::application::history_storage::derive_remote_layout(key);

        auto runtime_a = make_runtime(profile_a, local_a, storage_path);
        auto runtime_b = make_runtime(profile_b, local_b, storage_path);

        kasumi::test::write_text(local_a / "from-a.txt", "content from A");
        auto obs_a =
            kasumi::application::observation::collect_reconciliation_input(
                runtime_a, *storage, key, false);
        auto rec_a = kasumi::reconciliation::reconcile(*obs_a);
        EXPECT_TRUE(coord::execute(runtime_a, *storage, key, *obs_a, *rec_a));

        auto state_a =
            kasumi::state_storage::load_state(runtime_a.database_path);
        const kasumi::application::history_storage::HeadReference commit_c_ref{
            .commit_id = (*state_a)->commit_id,
            .ciphertext_id = (*state_a)->ciphertext_id};

        if (create_child_d) {
            auto obs_b1 =
                kasumi::application::observation::collect_reconciliation_input(
                    runtime_b, *storage, key, false);
            auto rec_b1 = kasumi::reconciliation::reconcile(*obs_b1);
            EXPECT_TRUE(
                coord::execute(runtime_b, *storage, key, *obs_b1, *rec_b1));
            kasumi::test::write_text(local_b / "from-b.txt", "content from B");
            auto obs_b2 =
                kasumi::application::observation::collect_reconciliation_input(
                    runtime_b, *storage, key, false);
            auto rec_b2 = kasumi::reconciliation::reconcile(*obs_b2);
            EXPECT_TRUE(
                coord::execute(runtime_b, *storage, key, *obs_b2, *rec_b2));
        } else {
            EXPECT_TRUE(kasumi::transport::remove(
                *storage, (*state_a)->head_object_id));
        }

        const auto tx_id =
            save_recovery_record(profile_a,
                                 kasumi::transaction::Phase::DatabaseCommitted,
                                 key,
                                 (*state_a)->commit_id,
                                 (*state_a)->ciphertext_id);
        const auto paths_a = sync_journal::make_paths(profile_a);
        auto record_a = sync_journal::load(*paths_a, key);
        (*record_a)->history_root = (*state_a)->history_root;
        (*record_a)->head_object_id = (*state_a)->head_object_id;
        (*record_a)->retention_id = (*state_a)->retention_id;
        (*record_a)->retention_sequence = (*state_a)->retention_sequence;
        EXPECT_TRUE(sync_journal::save(*paths_a, **record_a, key));

        return std::tuple{std::move(workspace),
                          storage_path,
                          profile_a,
                          runtime_a,
                          key,
                          layout,
                          commit_c_ref,
                          (*state_a)->head_object_id};
    };

    // Subcase 1: Corrupt head bytes -> RecoveryConflict even with child D.
    {
        auto [ws, storage_path, profile_a, runtime_a, key, layout, c_ref,
              c_head_id] =
            make_two_commit_env("pruned-ancestor-tampered-marker", true);
        auto storage = open_initialized_storage(storage_path);
        ASSERT_TRUE(storage.has_value());
        const auto bad_file =
            kasumi::test::workspace_path(ws, "corrupt-marker.bin");
        kasumi::test::write_text(bad_file, "tampered-marker-bytes");
        ASSERT_TRUE(kasumi::transport::put(*storage, bad_file, c_head_id));

        ASSERT_TRUE(recover_error_expect(
            runtime_a, *storage, key, CoordErrorCode::RecoveryConflict));
        const auto paths_a = sync_journal::make_paths(profile_a);
        ASSERT_TRUE(paths_a.has_value());
        EXPECT_TRUE(std::filesystem::exists(paths_a->final_path));
    }

    // Subcase 2: Marker absent and child D exists, but state.db diverges ->
    // RecoveryConflict and state.db untouched.
    {
        auto [ws, storage_path, profile_a, runtime_a, key, layout, c_ref,
              c_head_id] =
            make_two_commit_env("pruned-ancestor-divergent-db", true);
        auto storage = open_initialized_storage(storage_path);
        ASSERT_TRUE(storage.has_value());
        auto state_a =
            kasumi::state_storage::load_state(runtime_a.database_path);
        ASSERT_TRUE(state_a.has_value() && *state_a);
        auto diverged = **state_a;
        diverged.tree.rows.push_back(
            file_row("rogue.txt", kasumi::hasher::hash_string("rogue"), 5));
        kasumi::finalize_snapshot(diverged.tree);
        ASSERT_TRUE(kasumi::state_storage::save_state(runtime_a.database_path,
                                                      diverged));
        const auto db_before =
            kasumi::test::read_binary(runtime_a.database_path);

        ASSERT_TRUE(recover_error_expect(
            runtime_a, *storage, key, CoordErrorCode::RecoveryConflict));
        EXPECT_EQ(kasumi::test::read_binary(runtime_a.database_path),
                  db_before);
        const auto paths_a = sync_journal::make_paths(profile_a);
        ASSERT_TRUE(paths_a.has_value());
        EXPECT_TRUE(std::filesystem::exists(paths_a->final_path));
    }

    // Subcase 3: Marker absent, state.db matches C, commit object exists, but
    // NO descendant D exists -> RecoveryConflict.
    {
        auto [ws, storage_path, profile_a, runtime_a, key, layout, c_ref,
              c_head_id] =
            make_two_commit_env("pruned-ancestor-no-descendant", false);
        auto storage = open_initialized_storage(storage_path);
        ASSERT_TRUE(storage.has_value());

        ASSERT_TRUE(recover_error_expect(
            runtime_a, *storage, key, CoordErrorCode::RecoveryConflict));
        const auto paths_a = sync_journal::make_paths(profile_a);
        ASSERT_TRUE(paths_a.has_value());
        EXPECT_TRUE(std::filesystem::exists(paths_a->final_path));
    }
}

} // namespace
