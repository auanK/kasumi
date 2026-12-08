#include "support.hpp"

#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/journal.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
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

namespace {

using namespace kasumi::test::coordinator;

TEST(SyncCoordinatorTest, UploadSubBatchChunkingAndSafeResumption) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("sub-batch-resumption");

    // Create 260 files: 256 in first sub-batch, 4 in second sub-batch
    constexpr std::size_t file_count = 260;
    auto input = empty_publication_input();
    for (std::size_t i = 0; i < file_count; ++i) {
        const auto filename = "file_" + std::to_string(i) + ".txt";
        const auto content = "payload_" + std::to_string(i);
        kasumi::test::write_text(local / filename, content);
        input.local_tree.rows.push_back(
            text_row(filename, content, canonical_mtime(local / filename)));
    }
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.storage.tree;

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(result->plan.operations.size(), file_count);

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);

    // Fail content put at item 257 (the first upload in the second sub-batch)
    state->fail_content_put_at = 257;

    const auto first_exec =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_FALSE(first_exec.has_value());

    // Check that journal exists and sub-batch 1 (items 0..255) is checkpointed
    // as Applied
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto journal_rec = sync_journal::load(*paths, key);
    ASSERT_TRUE(journal_rec.has_value() && *journal_rec);

    std::size_t applied_count = 0;
    for (const auto& op_progress : (*journal_rec)->progress) {
        if (op_progress.state == kasumi::transaction::OperationState::Applied) {
            ++applied_count;
        }
    }
    EXPECT_EQ(applied_count, 256);

    // Call recover_if_needed: should recognize progress and declare
    // ResumableTransaction
    const auto recovered = coord::recover_if_needed(runtime_data, storage, key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, RecoveryResult::ResumableTransaction);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));

    // Reset failure and reset content put counter
    state->fail_content_put_at = 0;
    state->content_put_count = 0;

    // Second execution: must resume, elide the 256 already-applied uploads, and
    // upload only 4 files!
    const auto second_exec =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_TRUE(second_exec.has_value()) << second_exec.error().detail;

    // Exactly 4 files uploaded in the second execution!
    EXPECT_EQ(state->content_put_count, 4);

    // After successful execution, the journal is removed
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));

    // Subsequent recovery returns NoJournal
    ASSERT_TRUE(
        recover_expect(runtime_data, storage, key, RecoveryResult::NoJournal));
}

TEST(SyncCoordinatorTest, NonGenesisUploadSubBatchResumesSafely) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("non-genesis-sub-batch-resumption");
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);

    // Publish initial seed commit so subsequent sync is non-genesis
    kasumi::test::write_text(local / "seed.txt", "seed");
    auto seed_input = empty_publication_input();
    auto seed_local = app_obs::collect_local_tree(local);
    ASSERT_TRUE(seed_local.has_value());
    seed_input.local_tree = *seed_local;
    const auto seed_plan = kasumi::reconciliation::reconcile(seed_input);
    ASSERT_TRUE(seed_plan.has_value()) << seed_plan.error().detail;
    ASSERT_TRUE(
        coord::execute(runtime_data, storage, key, seed_input, *seed_plan));

    // Create 260 new files in non-genesis repository and fail at item 257
    constexpr std::size_t file_count = 260;
    for (std::size_t i = 0; i < file_count; ++i) {
        kasumi::test::write_text(local / ("file_" + std::to_string(i) + ".txt"),
                                 "payload_" + std::to_string(i));
    }
    const auto observed =
        app_obs::collect_reconciliation_input(runtime_data, storage, key, true);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    ASSERT_TRUE(observed->storage.history_present);
    ASSERT_FALSE(observed->storage.logical_heads.empty());
    ASSERT_TRUE(observed->base_state_present);
    const auto plan = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(plan.has_value()) << plan.error().detail;
    ASSERT_EQ(plan->plan.operations.size(), file_count);

    state->content_put_count = 0;
    state->fail_content_put_at = 257;
    std::size_t upload_ops = 0;
    for (const auto& op : plan->plan.operations) {
        if (op.action == kasumi::Action::Upload) {
            ++upload_ops;
        }
    }
    ASSERT_EQ(upload_ops, file_count);
    const auto first_exec =
        coord::execute(runtime_data, storage, key, *observed, *plan);
    ASSERT_FALSE(first_exec.has_value())
        << "puts=" << state->content_put_count
        << " fail_at=" << state->fail_content_put_at;

    const auto recovered = coord::recover_if_needed(runtime_data, storage, key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, RecoveryResult::ResumableTransaction);

    const auto identifier = [&](std::size_t index) {
        return kasumi::application::history_storage::content_object(
            kasumi::application::history_storage::derive_remote_layout(key),
            kasumi::crypto::content_identifier(
                key, kasumi::hash_from_hex(plan->plan.operations[index].hash)
                         .value()));
    };
    const auto missing = identifier(0);
    const auto corrupt = identifier(1);
    ASSERT_EQ(state->objects.erase(missing), 1U);
    ASSERT_TRUE(state->objects.contains(corrupt));
    const auto expected = state->objects.at(corrupt);
    state->objects.at(corrupt) = {0};

    state->fail_content_put_at = 0;
    state->content_put_count = 0;

    const auto second_exec =
        coord::execute(runtime_data, storage, key, *observed, *plan);
    ASSERT_TRUE(second_exec.has_value()) << second_exec.error().detail;
    EXPECT_EQ(state->content_put_count, 6U);
    EXPECT_TRUE(state->objects.contains(missing));
    EXPECT_EQ(state->objects.at(corrupt).size(), expected.size());
    ASSERT_TRUE(
        recover_expect(runtime_data, storage, key, RecoveryResult::NoJournal));
}

TEST(SyncCoordinatorTest, EditedUploadReplacesAnUnpublishedCheckpoint) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("stale-upload-checkpoint");
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    kasumi::test::write_text(local / "file", "original");
    auto input = empty_publication_input();
    const auto original = app_obs::collect_local_tree(local);
    ASSERT_TRUE(original);
    input.local_tree = *original;
    const auto before = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(before);
    auto record = sync_journal::create_record(0, 0, before->plan);
    ASSERT_TRUE(record);
    ASSERT_EQ(record->progress.size(), 1U);
    const auto staged = coord::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(staged);
    record->phase = kasumi::transaction::Phase::FilesStaged;
    record->progress.front().state =
        kasumi::transaction::OperationState::Applied;
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths);
    ASSERT_TRUE(sync_journal::save(*paths, *record, key));

    // A same-size edit passes the cheap resume probe but changes the plan.
    kasumi::test::write_text(local / "file", "modified");
    ASSERT_TRUE(recover_expect(
        runtime_data, storage, key, RecoveryResult::ResumableTransaction));
    const auto edited = app_obs::collect_local_tree(local);
    ASSERT_TRUE(edited);
    input.local_tree = *edited;
    const auto after = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(after);
    const auto synced =
        coord::execute(runtime_data, storage, key, input, *after);
    ASSERT_TRUE(synced) << synced.error().detail;
    EXPECT_FALSE(std::filesystem::exists(staged->root));
    ASSERT_TRUE(
        recover_expect(runtime_data, storage, key, RecoveryResult::NoJournal));
}

} // namespace
