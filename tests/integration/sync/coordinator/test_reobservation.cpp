#include "support.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/publication.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"
#include "application/sync/reobservation.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/sync.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/physical_hash.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/metadata.hpp"
#include "platform/path.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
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

std::string authenticated_commit_id(
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    const kasumi::history::Commit& commit) {
    return kasumi::crypto::commit_identifier(
        key, kasumi::history::serialize(commit).value());
}

TEST(ReobservationTest, NormalizesLogicalHeadsAndReachableCommitIds) {
    auto left = empty_publication_input();
    auto right = left;
    left.storage.logical_heads = {"b", "a", "a"};
    right.storage.logical_heads = {"a", "b"};
    left.storage.reachable_commit_ids = {"c", "a", "c"};
    right.storage.reachable_commit_ids = {"a", "c"};

    EXPECT_TRUE(coord::reobservation::same_observation(left, right));
}

TEST(ReobservationTest, IgnoresDirectoryMetadataButDetectsFileMetadata) {
    auto directory_left = empty_publication_input();
    auto directory_right = directory_left;
    directory_right.local_tree.rows.front().mtime +=
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::seconds{1})
            .count();
    EXPECT_TRUE(coord::reobservation::same_observation(directory_left,
                                                       directory_right));

    directory_right.local_tree.rows.push_back(kasumi::NodeRow{
        .path = "file.txt",
        .mtime = canonical_mtime(std::filesystem::file_time_type::clock::now()),
        .is_directory = false});
    kasumi::finalize_snapshot(directory_right.local_tree);
    EXPECT_FALSE(coord::reobservation::same_observation(directory_left,
                                                        directory_right));
}

TEST(ReobservationTest, DetectsRemoteHeadChanges) {
    auto left = empty_publication_input();
    auto right = left;
    left.storage.logical_heads = {std::string(64, 'a')};
    right.storage.logical_heads = {std::string(64, 'b')};

    EXPECT_FALSE(coord::reobservation::same_observation(left, right));
}

TEST(ReobservationTest, DetectsNewCiphertextVariantForTheSameLogicalHead) {
    auto left = empty_publication_input();
    auto right = left;
    left.storage.logical_heads = {std::string(64, 'a')};
    right.storage.logical_heads = left.storage.logical_heads;
    const auto& layout = test_remote_layout();
    left.storage.marked_head_identifiers = {
        kasumi::application::history_storage::head_object(
            layout,
            {.head_id = std::string(64, 'a'),
             .ciphertext_tag = std::string(
                 kasumi::application::history_storage::retention::
                     ciphertext_tag_hex_size,
                 'b')})};
    right.storage.marked_head_identifiers = {
        kasumi::application::history_storage::head_object(
            layout,
            {.head_id = std::string(64, 'a'),
             .ciphertext_tag = std::string(
                 kasumi::application::history_storage::retention::
                     ciphertext_tag_hex_size,
                 'c')})};

    EXPECT_FALSE(coord::reobservation::same_observation(left, right));
}

TEST(ReobservationTest, DetectsAuthenticatedRetentionPolicyChanges) {
    auto left = empty_publication_input();
    auto right = left;
    left.storage.history_root = std::string(64, 'v');
    left.storage.retention_id = std::string(64, 'e');
    left.storage.retention_sequence = 3;
    left.storage.retention_policy = kasumi::reconciliation::RetentionPolicy{
        .min_history_depth = 1, .min_history_age_hours = 6};
    right.storage.history_root = left.storage.history_root;
    right.storage.retention_id = left.storage.retention_id;
    right.storage.retention_sequence = left.storage.retention_sequence;
    right.storage.retention_policy = kasumi::reconciliation::RetentionPolicy{
        .min_history_depth = 5, .min_history_age_hours = 24};

    EXPECT_FALSE(coord::reobservation::same_observation(left, right));
}

TEST(ReobservationTest, MissingKnownBaseHistoryFailsClosed) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("missing-known-base-history");
    kasumi::test::write_text(local / "base.txt", "base");
    const auto tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(tree.has_value()) << tree.error();
    const auto hroot = test_history_root(key);
    const auto commit = kasumi::history::make_bootstrap(hroot, *tree, 0);
    ASSERT_TRUE(commit.has_value()) << commit.error().detail;
    const auto id = authenticated_commit_id(key, *commit);
    ASSERT_TRUE(init_and_save_state(runtime_data.database_path,
                                    {.tree = *tree,
                                     .height = 0,
                                     .commit_id = id,
                                     .ciphertext_id = std::string(64, 'c'),
                                     .history_root = hroot}));
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto observed = app_obs::collect_reconciliation_input(
        runtime_data, *storage, key, true);

    ASSERT_FALSE(observed.has_value());
    EXPECT_EQ(observed.error().code,
              kasumi::reconciliation::ErrorCode::MissingStorageHistory);
}

TEST(ReobservationTest, AuditStorageObjectsDisablesTrustedMarkerShortcut) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("audit-revalidates-marker");
    kasumi::test::write_text(local / "base.txt", "base");

    const auto tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(tree.has_value()) << tree.error();
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    const auto hroot = test_history_root(key);
    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            *tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value()) << g0.error().detail;
    const auto published =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared, g0->state, profile);
    ASSERT_TRUE(published.has_value()) << published.error().detail;
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        {.tree = *tree,
         .height = prepared->commit.height,
         .commit_id = published->head.commit_id,
         .ciphertext_id = published->head.ciphertext_id,
         .history_root = hroot,
         .head_object_id = published->head_object_id,
         .retention_id = g0->reference().retention_id,
         .retention_sequence = 0}));

    kasumi::test::write_text(storage_path / published->head_object_id,
                             "corrupt marker bytes");

    const auto observed = app_obs::collect_reconciliation_input(
        runtime_data, *storage, key, true);
    ASSERT_FALSE(observed.has_value());
    EXPECT_EQ(observed.error().code,
              kasumi::reconciliation::ErrorCode::InvalidStorageTree);
}

TEST(ReobservationTest, ObservationOverlapPreservesBranchErrorPrecedence) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("observation-overlap-errors");
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    auto missing_local =
        make_runtime(profile,
                     kasumi::test::workspace_path(workspace, "missing-local"),
                     storage_path);
    const auto local_failure = app_obs::collect_reconciliation_input(
        missing_local, *storage, key, false);
    ASSERT_FALSE(local_failure.has_value());
    EXPECT_EQ(local_failure.error().code,
              kasumi::reconciliation::ErrorCode::InvalidLocalTree);

    kasumi::transport::Transport unavailable{};
    const auto remote_failure = app_obs::collect_reconciliation_input(
        runtime_data, unavailable, key, false);
    ASSERT_FALSE(remote_failure.has_value());
    EXPECT_EQ(remote_failure.error().code,
              kasumi::reconciliation::ErrorCode::InvalidStorageTree);

    const auto both_fail = app_obs::collect_reconciliation_input(
        missing_local, unavailable, key, false);
    ASSERT_FALSE(both_fail.has_value());
    EXPECT_EQ(both_fail.error().code,
              kasumi::reconciliation::ErrorCode::InvalidLocalTree);
}

TEST(ReobservationTest, KnownBaseNoLongerReachableFailsClosed) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("unreachable-known-base");
    kasumi::test::write_text(local / "base.txt", "base");
    const auto tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(tree.has_value()) << tree.error();
    const auto hroot = test_history_root(key);
    const auto base = kasumi::history::make_bootstrap(hroot, *tree, 0);
    ASSERT_TRUE(base.has_value()) << base.error().detail;
    const auto base_id = authenticated_commit_id(key, *base);
    const auto unrelated = kasumi::history::make_empty_bootstrap(hroot);
    ASSERT_TRUE(unrelated.has_value()) << unrelated.error().detail;
    const auto unrelated_id = authenticated_commit_id(key, *unrelated);
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, base_id, 0, key);
    const auto g_unrelated = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, unrelated_id, 0, key);
    ASSERT_TRUE(g0.has_value() && g_unrelated.has_value());
    ASSERT_TRUE(init_and_save_state(runtime_data.database_path,
                                    {.tree = *tree,
                                     .height = 0,
                                     .commit_id = base_id,
                                     .ciphertext_id = std::string(64, 'c'),
                                     .history_root = hroot}));
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto pub_base = kasumi::application::history_storage::publish_commit(
        *storage, key, *base, g0->state, profile);
    ASSERT_TRUE(pub_base.has_value());
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        *storage, key, *unrelated, g_unrelated->state, profile));
    ASSERT_TRUE(
        kasumi::transport::remove(*storage, pub_base->head_object_id));

    const auto observed = app_obs::collect_reconciliation_input(
        runtime_data, *storage, key, true);

    ASSERT_FALSE(observed.has_value());
    EXPECT_EQ(observed.error().code,
              kasumi::reconciliation::ErrorCode::StorageHistoryRegression);
}

TEST(ReobservationTest, StableFirstAttemptDoesNotCreateJournal) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("reobservation-stable");
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;

    const auto input = empty_publication_input();
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    const auto stable = coord::reobservation::stabilize(
        runtime_data, storage, key, input, *result);
    ASSERT_TRUE(stable.has_value()) << stable.error().detail;
    EXPECT_EQ(stable->input.storage.logical_heads, input.storage.logical_heads);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(!std::filesystem::exists(profile / ".transactions") ||
                std::filesystem::is_empty(profile / ".transactions"));
}

TEST(ReobservationTest,
     PersistedPendingSurvivesFreshObservationWithoutFalseDeletion) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("pending-restart");

    auto tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(tree.has_value()) << tree.error();
    const auto missing_hash = kasumi::hasher::hash_string("remote-only");
    tree->rows.push_back(file_row("missing.txt", missing_hash, 11));
    kasumi::finalize_snapshot(*tree);
    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            *tree, false, {}, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(prepared->commit.history_root,
                               {},
                               prepared->commit_id,
                               0,
                               key);
    ASSERT_TRUE(g0.has_value());
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto published =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared, g0->state, profile);
    ASSERT_TRUE(published.has_value()) << published.error().detail;

    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            kasumi::state_storage::StoredState{
                                .tree = *tree,
                                .height = prepared->commit.height,
                                .commit_id = published->head.commit_id,
                                .ciphertext_id = published->head.ciphertext_id,
                                .pending_materializations = {
                                    *kasumi::find_row(*tree, "missing.txt")}}));

    auto observed = app_obs::collect_reconciliation_input(
        runtime_data, *storage, key, false);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    EXPECT_EQ(kasumi::find_row(observed->local_tree, "missing.txt"), nullptr);
    ASSERT_EQ(observed->pending_materializations.size(), 1U);
    EXPECT_EQ(observed->pending_materializations.front().path, "missing.txt");

    const auto reconciled = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(reconciled.has_value()) << reconciled.error().detail;
    EXPECT_TRUE(reconciled->pending_materializations.empty());
    EXPECT_TRUE(std::ranges::none_of(
        reconciled->plan.operations, [](const kasumi::Operation& operation) {
            return operation.path == "missing.txt" &&
                   operation.action == kasumi::Action::DeleteRemote;
        }));

    const auto content_id =
        kasumi::crypto::content_identifier(key, missing_hash);
    const auto physical_object =
        storage_path / kasumi::platform::path::from_utf8(content_id);
    std::filesystem::create_directories(physical_object.parent_path());
    kasumi::test::write_text(physical_object, "unverified presence only");
    const auto present = kasumi::transport::presence(*storage, content_id);
    ASSERT_TRUE(present.has_value());
    ASSERT_EQ(*present, kasumi::transport::Presence::Present);

    const std::array<kasumi::Hash, 1> confirmed_missing{missing_hash};
    auto materialization = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(materialization.has_value()) << materialization.error().detail;
    EXPECT_TRUE(std::ranges::any_of(materialization->plan.operations,
                                    [](const kasumi::Operation& operation) {
                                        return operation.action ==
                                               kasumi::Action::Download;
                                    }));
    const auto stabilized = coord::reobservation::stabilize(runtime_data,
                                                            *storage,
                                                            key,
                                                            *observed,
                                                            *materialization,
                                                            nullptr,
                                                            confirmed_missing);
    ASSERT_TRUE(stabilized.has_value()) << stabilized.error().detail;
    EXPECT_EQ(stabilized->result.pending_materializations.size(), 1U);
    EXPECT_TRUE(std::ranges::none_of(stabilized->result.plan.operations,
                                     [](const kasumi::Operation& operation) {
                                         return operation.action ==
                                                kasumi::Action::Download;
                                     }));
}

TEST(ReobservationTest,
     LateObjectNotFoundReplansAndPublishesUnrelatedLocalWork) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("late-missing-replan");

    const auto missing_hash = kasumi::hasher::hash_string("unavailable");
    const auto hroot = test_history_root(key);
    auto remote_tree =
        make_snapshot({file_row("missing.txt", missing_hash, 11)});
    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            remote_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    const auto* prepared_missing =
        kasumi::find_row(prepared->commit.tree, "missing.txt");
    ASSERT_NE(prepared_missing, nullptr);
    EXPECT_EQ(prepared_missing->mtime, 0);
    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value()) << g0.error().detail;
    const auto published =
        kasumi::application::sync::publication::publish_commit(
            *base, key, *prepared, g0->state, profile);
    ASSERT_TRUE(published.has_value()) << published.error().detail;

    kasumi::test::write_text(local / "independent.txt", "independent work");
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    state.missing_get_identifier =
        remote_content_id(key, kasumi::hash_hex(missing_hash));
    state.forced_present_identifier = state.missing_get_identifier;
    auto storage = make_reobserve_transport(state);

    kasumi::application::detail::OperationContext context{};
    context.operation = kasumi::application::Operation::Sync;
    context.runtime = runtime_data;
    context.summary = {.local_dir = local,
                       .remote_dir =
                           kasumi::platform::path::to_utf8(storage_path)};
    context.key = key;
    context.storage = std::move(storage);

    const auto result =
        kasumi::application::detail::run_sync(context, {}).response;
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto* summary =
        std::get_if<kasumi::application::SyncCompleted>(&result->data);
    ASSERT_NE(summary, nullptr);
    EXPECT_TRUE(summary->partial);
    ASSERT_EQ(summary->pending_paths.size(), 1U);
    EXPECT_EQ(summary->pending_paths.front(), "missing.txt");
    EXPECT_EQ(state.missing_content_get_count, 1U);

    const auto accepted =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(accepted.has_value() && *accepted);
    EXPECT_EQ(kasumi::find_row((*accepted)->tree, "missing.txt")->hash,
              missing_hash);
    EXPECT_EQ(kasumi::find_row((*accepted)->tree, "independent.txt")->hash,
              kasumi::hasher::hash_string("independent work"));
    ASSERT_EQ((*accepted)->pending_materializations.size(), 1U);
    EXPECT_EQ((*accepted)->pending_materializations.front().path,
              "missing.txt");

    const auto remote = app_obs::collect_reconciliation_input(
        runtime_data, context.storage, key, false);
    ASSERT_TRUE(remote.has_value()) << remote.error().detail;
    EXPECT_EQ(kasumi::find_row(remote->storage.tree, "missing.txt")->hash,
              missing_hash);
    EXPECT_EQ(kasumi::find_row(remote->storage.tree, "independent.txt")->hash,
              kasumi::hasher::hash_string("independent work"));

    const auto restored_plaintext =
        kasumi::test::workspace_path(workspace, "restored.txt");
    const auto restored_ciphertext =
        kasumi::test::workspace_path(workspace, "restored.enc");
    kasumi::test::write_text(restored_plaintext, "unavailable");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        restored_plaintext, restored_ciphertext, key));
    ASSERT_TRUE(kasumi::transport::put(
        context.storage, restored_ciphertext, state.forced_present_identifier));
    state.missing_get_identifier.clear();

    const auto restored_sync =
        kasumi::application::detail::run_sync(context, {}).response;
    ASSERT_TRUE(restored_sync.has_value()) << restored_sync.error().detail;
    const auto* restored_summary =
        std::get_if<kasumi::application::SyncCompleted>(&restored_sync->data);
    ASSERT_NE(restored_summary, nullptr);
    EXPECT_FALSE(restored_summary->partial);
    EXPECT_TRUE(restored_summary->pending_paths.empty());
    EXPECT_EQ(kasumi::test::read_text(local / "missing.txt"), "unavailable");
    const auto restored_state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(restored_state.has_value() && *restored_state);
    EXPECT_TRUE((*restored_state)->pending_materializations.empty());
    std::error_code restored_mtime_error;
    const auto restored_mtime = std::filesystem::last_write_time(
        local / "missing.txt", restored_mtime_error);
    ASSERT_FALSE(restored_mtime_error);
    EXPECT_NE(restored_mtime, std::filesystem::file_time_type{});

    const auto accepted_commit = (*restored_state)->commit_id;
    const auto timeout_hash = kasumi::hasher::hash_string("timeout");
    auto timeout_tree = (*restored_state)->tree;
    timeout_tree.rows.push_back(file_row("timeout.txt", timeout_hash, 7));
    kasumi::finalize_snapshot(timeout_tree);
    const std::array parent_ids{accepted_commit};
    const auto timeout_commit =
        kasumi::application::sync::publication::prepare_commit(
            timeout_tree,
            true,
            hroot,
            (*restored_state)->height,
            parent_ids,
            1234,
            key);
    ASSERT_TRUE(timeout_commit.has_value()) << timeout_commit.error().detail;
    const auto timeout_published =
        kasumi::application::sync::publication::publish_commit(
            context.storage, key, *timeout_commit, g0->state, local);
    ASSERT_TRUE(timeout_published.has_value())
        << timeout_published.error().detail;
    const auto timeout_identifier =
        remote_content_id(key, kasumi::hash_hex(timeout_hash));
    state.missing_get_identifier = timeout_identifier;
    state.missing_content_error = kasumi::transport::ErrorCode::Timeout;
    state.forced_present_identifier = timeout_identifier;

    const auto timeout_sync =
        kasumi::application::detail::run_sync(context, {}).response;
    ASSERT_FALSE(timeout_sync.has_value());
    EXPECT_EQ(timeout_sync.error().code,
              kasumi::application::ErrorCode::SynchronizationFailure);
    const auto after_timeout =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(after_timeout.has_value() && *after_timeout);
    EXPECT_EQ((*after_timeout)->commit_id, accepted_commit);
    EXPECT_TRUE((*after_timeout)->pending_materializations.empty());
    EXPECT_FALSE(std::filesystem::exists(local / "timeout.txt"));
}

TEST(ReobservationTest,
     NormalSyncRequestsStayConstantAcrossTrustedContentCounts) {
    std::optional<std::size_t> no_op_requests;
    for (const std::size_t content_count : {1U, 10U, 100U, 2048U}) {
        SCOPED_TRACE(content_count);
        auto workspace = kasumi::test::make_temp_workspace(
            "trusted-content-count-" + std::to_string(content_count));
        const auto profile = kasumi::test::workspace_path(workspace, "profile");
        const auto local = kasumi::test::workspace_path(workspace, "local");
        const auto storage_path =
            kasumi::test::workspace_path(workspace, "storage");
        ASSERT_TRUE(std::filesystem::create_directories(profile));
        ASSERT_TRUE(std::filesystem::create_directories(local));
        for (std::size_t index = 0; index < content_count; ++index) {
            kasumi::test::write_text(
                local / ("file-" + std::to_string(index) + ".txt"),
                std::to_string(index));
        }

        const auto tree = app_obs::collect_local_tree(local);
        ASSERT_TRUE(tree.has_value()) << tree.error();
        const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
        auto base = kasumi::transport::open_transport(storage_path.string());
        ASSERT_TRUE(base.has_value());
        ASSERT_TRUE(kasumi::transport::initialize(*base));
        const auto encrypted_content =
            kasumi::test::workspace_path(workspace, "seed-content.enc");
        for (const auto& row : tree->rows) {
            if (row.is_directory) {
                continue;
            }
            const auto source =
                local / kasumi::platform::path::from_utf8(row.path);
            ASSERT_TRUE(
                kasumi::crypto::encrypt_file(source, encrypted_content, key));
            ASSERT_TRUE(kasumi::transport::put(
                *base,
                encrypted_content,
                remote_content_id(key, kasumi::hash_hex(row.hash))));
        }
        const auto hroot = test_history_root(key);
        const auto bootstrap_commit = kasumi::history::make_bootstrap(hroot, *tree, 0);
        ASSERT_TRUE(bootstrap_commit.has_value());
        const auto bootstrap_commit_id = authenticated_commit_id(key, *bootstrap_commit);
        const auto g0 = kasumi::application::history_storage::retention::
            make_genesis_retention(hroot, {}, bootstrap_commit_id, 0, key);
        ASSERT_TRUE(g0.has_value());
        const auto published =
            kasumi::application::history_storage::publish_commit(
                *base, key, *bootstrap_commit, g0->state, profile);
        ASSERT_TRUE(published.has_value()) << published.error().detail;
        const auto runtime_data = make_runtime(profile, local, storage_path);
        ASSERT_TRUE(
            kasumi::state_storage::initialize(runtime_data.database_path));
        ASSERT_TRUE(kasumi::state_storage::save_state(
            runtime_data.database_path,
            {.tree = *tree,
             .height = 0,
             .commit_id = bootstrap_commit_id,
             .ciphertext_id = published->head.ciphertext_id,
             .history_root = hroot,
             .head_object_id = published->head_object_id,
             .retention_id = g0->reference().retention_id,
             .retention_sequence = 0}));

        ReobserveTransportState state{};
        state.base = &*base;
        state.storage_root = storage_path;
        auto storage = make_reobserve_transport(state);
        const auto request_count = [&] {
            return state.initialize_count + state.put_count + state.get_count +
                   state.presence_count + state.presence_batch_count +
                   state.list_count + state.physical_hash_count +
                   state.remove_count;
        };
        const auto reset_counts = [&] {
            state.initialize_count = 0;
            state.put_count = 0;
            state.get_count = 0;
            state.presence_count = 0;
            state.presence_batch_count = 0;
            state.list_count = 0;
            state.full_list_count = 0;
            state.prefix_list_count = 0;
            state.physical_hash_count = 0;
            state.remove_count = 0;
            state.marker_get_count = 0;
            state.commit_get_count = 0;
            state.listed_prefixes.clear();
            state.events.clear();
            state.request_events.clear();
            state.local_change_observed = false;
            state.local_change_overlap_timed_out = false;
        };

        bool local_change_observed = false;
        auto observed = app_obs::collect_reconciliation_input(
            runtime_data, storage, key, false, {}, nullptr, [&] {
                local_change_observed = true;
            });
        ASSERT_TRUE(observed.has_value()) << observed.error().detail;
        EXPECT_FALSE(local_change_observed);
        auto result = kasumi::reconciliation::reconcile(*observed);
        ASSERT_TRUE(result.has_value()) << result.error().detail;
        auto stable = coord::reobservation::stabilize(
            runtime_data, storage, key, *observed, *result);
        ASSERT_TRUE(stable.has_value()) << stable.error().detail;
        const auto test_layout =
            kasumi::application::history_storage::derive_remote_layout(key);
        const std::string heads_dir =
            test_layout.heads_prefix.ends_with('/')
                ? test_layout.heads_prefix.substr(
                      0, test_layout.heads_prefix.size() - 1)
                : test_layout.heads_prefix;

        EXPECT_EQ(state.presence_count, 1U);
        EXPECT_EQ(state.presence_batch_count, 0U);
        EXPECT_EQ(state.full_list_count, 0U);
        EXPECT_EQ(state.list_count, 1U);
        EXPECT_EQ(state.prefix_list_count, 1U);
        EXPECT_EQ(state.get_count, 1U);
        EXPECT_EQ(state.put_count, 0U);
        EXPECT_EQ(state.physical_hash_count, 0U);
        EXPECT_EQ(state.remove_count, 0U);
        RecordProperty("noop_" + std::to_string(content_count) + "_requests",
                       request_count());
        if (no_op_requests) {
            EXPECT_EQ(request_count(), *no_op_requests);
        } else {
            no_op_requests = request_count();
        }

        if (content_count != 2048U) {
            continue;
        }

        reset_counts();
        kasumi::test::write_text(local / "new.txt", "new");
        state.require_local_change_overlap = true;
        app_obs::LocalObservationSession session;
        observed = app_obs::collect_reconciliation_input(
            runtime_data, storage, key, false, {}, &session, [&] {
                std::lock_guard lock(state.mutex);
                state.local_change_observed = true;
                state.condition.notify_all();
            });
        ASSERT_TRUE(observed.has_value()) << observed.error().detail;
        EXPECT_TRUE(state.local_change_observed);
        EXPECT_FALSE(state.local_change_overlap_timed_out);
        result = kasumi::reconciliation::reconcile(*observed);
        ASSERT_TRUE(result.has_value()) << result.error().detail;
        ASSERT_TRUE(result->requires_publication);
        stable = coord::reobservation::stabilize(
            runtime_data, storage, key, *observed, *result);
        ASSERT_TRUE(stable.has_value()) << stable.error().detail;
        ASSERT_TRUE(coord::execute(runtime_data,
                                   storage,
                                   key,
                                   stable->input,
                                   stable->result,
                                   &session));
        EXPECT_EQ(state.presence_count, 2U);
        EXPECT_EQ(state.presence_batch_count, 0U);
        EXPECT_EQ(state.full_list_count, 0U);
        EXPECT_EQ(state.initialize_count, 0U);
        EXPECT_EQ(state.prefix_list_count, 2U);
        EXPECT_EQ(state.listed_prefixes,
                  (std::vector<std::string>{heads_dir, heads_dir}));
        EXPECT_EQ(state.get_count, 2U);
        EXPECT_EQ(state.marker_get_count, 2U);
        EXPECT_EQ(state.commit_get_count, 0U);
        EXPECT_EQ(state.put_count, 3U);
        EXPECT_EQ(state.physical_hash_count, 3U);
        EXPECT_EQ(state.remove_count, 1U);
        for (const auto event : {"content PUT",
                                 "content verified",
                                 "commit PUT",
                                 "commit verified",
                                 "head PUT",
                                 "head verified",
                                 "parent marker DELETE"}) {
            EXPECT_EQ(std::ranges::count(state.events, event), 1) << event;
        }
        const auto request_index = [&](const auto& predicate) {
            const auto found =
                std::ranges::find_if(state.request_events, predicate);
            EXPECT_NE(found, state.request_events.end());
            return static_cast<std::size_t>(
                std::ranges::distance(state.request_events.begin(), found));
        };
        const auto content_put = request_index([&](std::string_view event) {
            return event.starts_with("PUT ") &&
                   kasumi::application::history_storage::is_content_object(
                       test_layout, event.substr(4));
        });
        const auto content_hash = request_index([&](std::string_view event) {
            return event.starts_with("HASH ") &&
                   kasumi::application::history_storage::is_content_object(
                       test_layout, event.substr(5));
        });
        const auto commit_put = request_index([&](std::string_view event) {
            return event.starts_with("PUT ") &&
                   kasumi::application::history_storage::parse_commit_object(
                       test_layout, event.substr(4))
                       .has_value();
        });
        const auto commit_hash = request_index([&](std::string_view event) {
            return event.starts_with("HASH ") &&
                   kasumi::application::history_storage::parse_commit_object(
                       test_layout, event.substr(5))
                       .has_value();
        });
        const auto head_put = request_index([&](std::string_view event) {
            return event.starts_with("PUT ") &&
                   kasumi::application::history_storage::parse_head_object(
                       test_layout, event.substr(4))
                       .has_value();
        });
        const auto head_hash = request_index([&](std::string_view event) {
            return event.starts_with("HASH ") &&
                   kasumi::application::history_storage::parse_head_object(
                       test_layout, event.substr(5))
                       .has_value();
        });
        const auto cleanup = request_index([&](std::string_view event) {
            return event.starts_with("DELETE ") &&
                   kasumi::application::history_storage::parse_head_object(
                       test_layout, event.substr(7))
                       .has_value();
        });
        EXPECT_LT(content_put, content_hash);
        EXPECT_LT(commit_put, commit_hash);
        EXPECT_LT(content_hash, head_put);
        EXPECT_LT(commit_hash, head_put);
        EXPECT_LT(head_put, head_hash);
        EXPECT_LT(head_hash, cleanup);
        RecordProperty("incremental_2048_plus_1_requests", request_count());

        reset_counts();
        state.require_local_change_overlap = false;
        for (std::size_t index = 0; index < 3U; ++index) {
            const auto path = "batch-" + std::to_string(index) + ".txt";
            kasumi::test::write_text(
                local / path,
                std::string(257U * 1024U, static_cast<char>('a' + index)));
        }
        app_obs::LocalObservationSession batch_session;
        observed = app_obs::collect_reconciliation_input(
            runtime_data, storage, key, false, {}, &batch_session);
        ASSERT_TRUE(observed.has_value()) << observed.error().detail;
        result = kasumi::reconciliation::reconcile(*observed);
        ASSERT_TRUE(result.has_value()) << result.error().detail;
        ASSERT_TRUE(result->requires_publication);
        stable = coord::reobservation::stabilize(
            runtime_data, storage, key, *observed, *result);
        ASSERT_TRUE(stable.has_value()) << stable.error().detail;
        EXPECT_EQ(std::ranges::count_if(stable->result.plan.operations,
                                        [](const auto& operation) {
                                            return operation.action ==
                                                   kasumi::Action::Upload;
                                        }),
                  3U);
        ASSERT_TRUE(coord::execute(runtime_data,
                                   storage,
                                   key,
                                   stable->input,
                                   stable->result,
                                   &batch_session));
        EXPECT_EQ(state.presence_count, 2U);
        EXPECT_EQ(state.presence_batch_count, 0U);
        EXPECT_EQ(state.full_list_count, 0U);
        EXPECT_EQ(state.prefix_list_count, 2U);
        EXPECT_EQ(state.put_count, 5U);
        EXPECT_EQ(state.physical_hash_count, 5U);
        EXPECT_EQ(state.remove_count, 1U);
    }
}

TEST(ReobservationTest, LocalChangeRetriesAndUsesTheStableObservation) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("reobservation-retry");
    const auto local_file = local / "file.txt";
    kasumi::test::write_text(local_file, "0");

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.local_file = local_file;
    auto storage = make_reobserve_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(storage));

    auto observed = app_obs::collect_reconciliation_input(
        runtime_data, storage, key, false);
    ASSERT_TRUE(observed.has_value());
    auto result = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(result.has_value() && result->requires_publication);

    state.remaining_mutations = 1;
    const auto stable = coord::reobservation::stabilize(
        runtime_data, storage, key, *observed, *result);
    ASSERT_TRUE(stable.has_value()) << stable.error().detail;
    EXPECT_EQ(stable->input.local_tree.rows.back().hash,
              kasumi::hasher::hash_string("1"));
    EXPECT_TRUE(stable->result.requires_publication);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    const auto listing = kasumi::transport::list(storage);
    ASSERT_TRUE(listing.has_value());
    EXPECT_TRUE(listing->empty());
}

TEST(ReobservationTest, RepeatedLocalChangesExhaustThreeAttempts) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("reobservation-unstable");
    const auto local_file = local / "file.txt";
    kasumi::test::write_text(local_file, "0");

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.local_file = local_file;
    auto storage = make_reobserve_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(storage));

    auto observed = app_obs::collect_reconciliation_input(
        runtime_data, storage, key, false);
    ASSERT_TRUE(observed.has_value());
    auto result = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(result.has_value() && result->requires_publication);

    state.remaining_mutations = 6;
    const auto stable = coord::reobservation::stabilize(
        runtime_data, storage, key, *observed, *result);
    ASSERT_FALSE(stable.has_value());
    EXPECT_EQ(stable.error().code, CoordErrorCode::ConcurrentModification);
    EXPECT_NE(stable.error().detail.find("repeatedly"), std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    const auto listing = kasumi::transport::list(storage);
    ASSERT_TRUE(listing.has_value());
    EXPECT_TRUE(listing->empty());
}

TEST(ReobservationTest,
     DestructiveDownloadSafeguardDetectsHiddenLocalModificationAsConflict) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("safeguard-download");
    const auto local_file = local / "file.txt";

    // File initially has "AAAA" (4 bytes). Scan it to get real metadata and
    // cache.
    kasumi::test::write_text(local_file, "AAAA");
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(
        local_file,
        std::filesystem::file_time_type::clock::now() -
            std::chrono::seconds{1}));
    const auto initial_scan = app_obs::scanner::scan_result(
        local, {}, app_obs::scanner::ScanPolicy::ReuseStrongFingerprint);
    ASSERT_TRUE(initial_scan.has_value());
    ASSERT_EQ(initial_scan->cache.size(), 1U);
    const auto old_mtime =
        kasumi::platform::metadata::last_write_time(local_file);
    ASSERT_TRUE(old_mtime.has_value());

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    const auto hash_a = kasumi::hasher::hash_string("AAAA");
    const auto hash_b = kasumi::hasher::hash_string("BBBB");
    const auto hash_c = kasumi::hasher::hash_string("CCCC");

    const kasumi::Snapshot base_tree{
        .rows = {dir_row(""), file_row("file.txt", hash_a, 4)}};

    const auto hroot = test_history_root(key);
    // Prepare and publish base commit
    const auto prepared_base =
        kasumi::application::sync::publication::prepare_commit(
            base_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared_base.has_value()) << prepared_base.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared_base->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value()) << g0.error().detail;
    const auto published_base =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared_base, g0->state, profile);
    ASSERT_TRUE(published_base.has_value()) << published_base.error().detail;

    // Save base state to DB
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        kasumi::state_storage::StoredState{
            .tree = base_tree,
            .height = prepared_base->commit.height,
            .commit_id = published_base->head.commit_id,
            .ciphertext_id = published_base->head.ciphertext_id,
            .history_root = hroot,
            .head_object_id = published_base->head_object_id,
            .retention_id = g0->reference().retention_id,
            .retention_sequence = 0,
        }));

    // Prepare and publish remote commit updating file.txt to "CCCC"
    kasumi::Snapshot remote_tree = base_tree;
    kasumi::find_row(remote_tree, "file.txt")->hash = hash_c;
    const std::array base_parents{published_base->head.commit_id};
    const auto prepared_remote =
        kasumi::application::sync::publication::prepare_commit(
            remote_tree,
            true,
            hroot,
            prepared_base->commit.height,
            base_parents,
            101,
            key);
    ASSERT_TRUE(prepared_remote.has_value()) << prepared_remote.error().detail;
    const auto published_remote =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared_remote, g0->state, profile);
    ASSERT_TRUE(published_remote.has_value())
        << published_remote.error().detail;

    // Add remote content object for hash_c to storage so Download can be
    // satisfied
    const auto remote_payload =
        kasumi::test::workspace_path(workspace, "remote_payload.bin");
    kasumi::test::write_text(remote_payload, "CCCC");
    add_storage_object(*storage, remote_payload, hash_c);

    // File on disk is modified to "BBBB" (same length 4 bytes), with restored
    // mtime:
    kasumi::test::write_text(local_file, "BBBB");
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(local_file,
                                                                *old_mtime));

    // Collect observation with stale session cache (which still has hash_a):
    app_obs::LocalObservationSession session{};
    session.cache = initial_scan->cache;

    auto observed = app_obs::collect_reconciliation_input(
        runtime_data, *storage, key, false, {}, &session);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    // With stale cache, scanner reused hash_a:
    EXPECT_EQ(kasumi::find_row(observed->local_tree, "file.txt")->hash, hash_a);

    // Initial reconciliation thinks local == base, so it plans a regular
    // Download for "CCCC"
    auto result = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_local_mutation);
    ASSERT_EQ(result->plan.operations.size(), 1U);
    EXPECT_EQ(result->plan.operations.front().action, kasumi::Action::Download);
    EXPECT_FALSE(result->plan.operations.front().exclusive_destination);

    // Stabilize must run targeted FullHash on file.txt before allowing
    // destructive Download! It must detect that actual on-disk hash is hash_b
    // ("BBBB"), update local_tree to hash_b, evict stale cache entry, and
    // re-reconcile as a CONFLICT (exclusive_destination = true)!
    const auto stable = coord::reobservation::stabilize(
        runtime_data, *storage, key, *observed, *result, &session);
    ASSERT_TRUE(stable.has_value()) << stable.error().detail;

    // Local tree must have been corrected to hash_b:
    const auto* local_node =
        kasumi::find_row(stable->input.local_tree, "file.txt");
    ASSERT_NE(local_node, nullptr);
    EXPECT_EQ(local_node->hash, hash_b);

    // Stale cache entry with hash_a was evicted and updated with fresh hash_b:
    ASSERT_EQ(session.cache.size(), 1U);
    EXPECT_EQ(session.cache.front().hash, hash_b);

    EXPECT_TRUE(stable->result.has_conflicts);
    // Remote modification is diverted to conflict path with
    // exclusive_destination, preserving local file:
    EXPECT_TRUE(
        std::ranges::any_of(stable->result.plan.operations, [](const auto& op) {
            return op.action == kasumi::Action::Download &&
                   op.exclusive_destination;
        }));

    // Local file on disk must NOT have been silently overwritten!
    EXPECT_EQ(kasumi::test::read_text(local_file), "BBBB");
}

TEST(ReobservationTest,
     DestructiveDeleteSafeguardDetectsHiddenLocalModification) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("safeguard-delete");
    const auto local_file = local / "file.txt";

    // File initially has "AAAA" (4 bytes). Scan it to get real metadata and
    // cache.
    kasumi::test::write_text(local_file, "AAAA");
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(
        local_file,
        std::filesystem::file_time_type::clock::now() -
            std::chrono::seconds{1}));
    const auto initial_scan = app_obs::scanner::scan_result(
        local, {}, app_obs::scanner::ScanPolicy::ReuseStrongFingerprint);
    ASSERT_TRUE(initial_scan.has_value());
    ASSERT_EQ(initial_scan->cache.size(), 1U);
    const auto old_mtime =
        kasumi::platform::metadata::last_write_time(local_file);
    ASSERT_TRUE(old_mtime.has_value());

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    const auto hash_a = kasumi::hasher::hash_string("AAAA");
    const auto hash_b = kasumi::hasher::hash_string("BBBB");

    const kasumi::Snapshot base_tree{
        .rows = {dir_row(""), file_row("file.txt", hash_a, 4)}};

    const auto hroot = test_history_root(key);
    // Prepare and publish base commit
    const auto prepared_base =
        kasumi::application::sync::publication::prepare_commit(
            base_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(prepared_base.has_value()) << prepared_base.error().detail;
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, prepared_base->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value()) << g0.error().detail;
    const auto published_base =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared_base, g0->state, profile);
    ASSERT_TRUE(published_base.has_value()) << published_base.error().detail;

    // Save base state to DB
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        kasumi::state_storage::StoredState{
            .tree = base_tree,
            .height = prepared_base->commit.height,
            .commit_id = published_base->head.commit_id,
            .ciphertext_id = published_base->head.ciphertext_id,
            .history_root = hroot,
            .head_object_id = published_base->head_object_id,
            .retention_id = g0->reference().retention_id,
            .retention_sequence = 0,
        }));

    // Prepare and publish remote commit deleting file.txt
    const kasumi::Snapshot remote_tree{.rows = {dir_row("")}};
    const std::array base_parents{published_base->head.commit_id};
    const auto prepared_remote =
        kasumi::application::sync::publication::prepare_commit(
            remote_tree,
            true,
            hroot,
            prepared_base->commit.height,
            base_parents,
            101,
            key);
    ASSERT_TRUE(prepared_remote.has_value()) << prepared_remote.error().detail;
    const auto published_remote =
        kasumi::application::sync::publication::publish_commit(
            *storage, key, *prepared_remote, g0->state, profile);
    ASSERT_TRUE(published_remote.has_value())
        << published_remote.error().detail;

    // File on disk is modified to "BBBB", preserving size and mtime:
    kasumi::test::write_text(local_file, "BBBB");
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(local_file,
                                                                *old_mtime));

    app_obs::LocalObservationSession session{};
    session.cache = initial_scan->cache;

    auto observed = app_obs::collect_reconciliation_input(
        runtime_data, *storage, key, false, {}, &session);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    // With stale cache, scanner reused hash_a:
    EXPECT_EQ(kasumi::find_row(observed->local_tree, "file.txt")->hash, hash_a);

    // Initial reconciliation plans DeleteLocal because it thinks local is
    // unmodified "AAAA"
    auto result = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->requires_local_mutation);
    ASSERT_EQ(result->plan.operations.size(), 1U);
    EXPECT_EQ(result->plan.operations.front().action,
              kasumi::Action::DeleteLocal);

    const auto stable = coord::reobservation::stabilize(
        runtime_data, *storage, key, *observed, *result, &session);
    ASSERT_TRUE(stable.has_value()) << stable.error().detail;

    // Local tree must have been corrected to hash_b:
    const auto* local_node =
        kasumi::find_row(stable->input.local_tree, "file.txt");
    ASSERT_NE(local_node, nullptr);
    EXPECT_EQ(local_node->hash, hash_b);

    // Stale cache entry with hash_a must have been evicted and replaced by
    // fresh hash_b:
    ASSERT_EQ(session.cache.size(), 1U);
    EXPECT_EQ(session.cache.front().hash, hash_b);

    // The plan must NOT delete file.txt!
    EXPECT_TRUE(std::ranges::none_of(
        stable->result.plan.operations, [](const auto& op) {
            return op.action == kasumi::Action::DeleteLocal;
        }));

    // Local file on disk must still exist and be "BBBB"!
    EXPECT_TRUE(std::filesystem::exists(local_file));
    EXPECT_EQ(kasumi::test::read_text(local_file), "BBBB");
}

TEST(ReobservationTest,
     ResolveMissingPreservesOriginalAuthorityAcrossReobservationAttempts) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("reobserve-authority-preserve");
    const auto local_file = local / "file.txt";
    kasumi::test::write_text(local_file, "0");

    const auto missing_hash = kasumi::hasher::hash_string("missing-payload");
    const kasumi::NodeRow auth_row{.path = "lost.txt",
                                   .hash = missing_hash,
                                   .size = 15,
                                   .is_directory = false};
    auto base_tree = make_snapshot({
        auth_row,
    });
    const auto hroot = test_history_root(key);
    const auto commit = kasumi::history::make_bootstrap(hroot, base_tree, 0);
    ASSERT_TRUE(commit.has_value());
    const auto commit_id = authenticated_commit_id(key, *commit);
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    const auto published = kasumi::application::history_storage::publish_commit(
        *base, key, *commit, g0->state, profile);
    ASSERT_TRUE(published.has_value());

    ASSERT_TRUE(
        init_and_save_state(runtime_data.database_path,
                            {.tree = base_tree,
                             .height = 0,
                             .commit_id = commit_id,
                             .ciphertext_id = published->head.ciphertext_id,
                             .history_root = hroot,
                             .head_object_id = published->head_object_id,
                             .retention_id = g0->reference().retention_id,
                             .retention_sequence = 0,
                             .pending_materializations = {auth_row}}));

    ReobserveTransportState state{};
    state.base = &*base;
    state.local_file = local_file;
    auto storage = make_reobserve_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(storage));

    auto observed = app_obs::collect_reconciliation_input(
        runtime_data, storage, key, false);
    ASSERT_TRUE(observed.has_value());
    observed->known_missing_content_objects.insert(missing_hash);
    observed->pending_deletion_authority = {auth_row};

    auto result = kasumi::reconciliation::reconcile(*observed);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    state.remaining_mutations = 1;
    const auto stable = coord::reobservation::stabilize(
        runtime_data, storage, key, *observed, *result);
    ASSERT_TRUE(stable.has_value()) << stable.error().detail;
    EXPECT_EQ(stable->input.pending_deletion_authority.size(), 1U);
    EXPECT_EQ(stable->input.pending_deletion_authority.front().path,
              "lost.txt");
    EXPECT_EQ(stable->input.pending_deletion_authority.front().hash,
              missing_hash);
}

} // namespace
