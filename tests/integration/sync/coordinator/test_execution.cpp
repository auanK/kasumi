#include "support.hpp"

#include "history_storage/epoch.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/mutation/mutation.hpp"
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
#include "platform/metadata.hpp"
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
#include <sqlite3.h>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using namespace kasumi::test::coordinator;

TEST(SyncCoordinatorTest, RenameReusesContentReferencedByRemoteHistory) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("rename-reuses-remote-content");
    const auto source = local / "renamed.txt";
    kasumi::test::write_text(source, "same-content");

    const auto local_tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(local_tree.has_value()) << local_tree.error();
    auto input = empty_publication_input();
    input.local_tree = *local_tree;
    input.storage.tree = *local_tree;
    auto* previous = kasumi::find_row(input.storage.tree, "renamed.txt");
    ASSERT_NE(previous, nullptr);
    previous->path = "original.txt";
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.storage.tree;
    add_reachable_head(input);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    const auto content_hash = kasumi::hasher::hash_string("same-content");
    const auto remote_source =
        kasumi::test::workspace_path(workspace, "remote-source.txt");
    kasumi::test::write_text(remote_source, "same-content");
    add_storage_object(*base, remote_source, content_hash);
    ReobserveTransportState state{};
    state.base = &*base;
    auto storage = make_reobserve_transport(state);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(std::ranges::count(result->plan.operations,
                                 kasumi::Action::Upload,
                                 &kasumi::Operation::action),
              1);
    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(std::ranges::count(state.events, "content PUT"), 0);
    EXPECT_EQ(state.put_count, 2U);
    EXPECT_EQ(
        kasumi::transport::presence(
            storage, kasumi::crypto::content_identifier(key, content_hash)),
        kasumi::transport::Presence::Present);
}

TEST(SyncCoordinatorTest, DuplicateRepairUploadsTransferContentOnce) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("duplicate-uploads-transfer-once");
    kasumi::test::write_text(local / "alpha.txt", "duplicate");
    kasumi::test::write_text(local / "beta.txt", "duplicate");

    const auto local_tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(local_tree.has_value()) << local_tree.error();
    auto input = empty_publication_input();
    input.local_tree = *local_tree;
    input.storage.tree = input.local_tree;
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.storage.tree;
    input.audit_storage_objects = true;
    add_reachable_head(input);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    auto storage = make_reobserve_transport(state);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(std::ranges::count(result->plan.operations,
                                 kasumi::Action::Upload,
                                 &kasumi::Operation::action),
              2);

    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(std::ranges::count(state.events, "content PUT"), 1);
    EXPECT_EQ(state.put_count, 1U);
    const auto content_hash = kasumi::hasher::hash_string("duplicate");
    EXPECT_EQ(
        kasumi::transport::presence(
            storage, kasumi::crypto::content_identifier(key, content_hash)),
        kasumi::transport::Presence::Present);
}

TEST(SyncCoordinatorTest, DuplicateDownloadsFetchContentOnce) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("duplicate-downloads-fetch-once");

    const auto local_tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(local_tree.has_value()) << local_tree.error();
    const auto content_hash = kasumi::hasher::hash_string("duplicate");
    const auto source = kasumi::test::workspace_path(workspace, "source.txt");
    kasumi::test::write_text(source, "duplicate");
    std::error_code mtime_error;
    const auto source_mtime =
        std::filesystem::last_write_time(source, mtime_error);
    ASSERT_FALSE(mtime_error);

    auto input = empty_publication_input();
    input.local_tree = *local_tree;
    input.base_tree = *local_tree;
    input.storage.tree = *local_tree;
    input.storage.tree.rows.push_back(
        kasumi::NodeRow{.path = "alpha.txt",
                        .hash = content_hash,
                        .size = 9,
                        .mtime = canonical_mtime(source_mtime),
                        .is_directory = false});
    input.storage.tree.rows.push_back(
        kasumi::NodeRow{.path = "beta.txt",
                        .hash = content_hash,
                        .size = 9,
                        .mtime = canonical_mtime(source_mtime),
                        .is_directory = false});
    kasumi::finalize_snapshot(input.storage.tree);
    add_reachable_head(input);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    add_storage_object(*base, source, content_hash);
    ReobserveTransportState state{};
    state.base = &*base;
    auto storage = make_reobserve_transport(state);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(std::ranges::count(result->plan.operations,
                                 kasumi::Action::Download,
                                 &kasumi::Operation::action),
              2);
    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(state.get_count, 1U);
    EXPECT_EQ(kasumi::test::read_text(local / "alpha.txt"), "duplicate");
    EXPECT_EQ(kasumi::test::read_text(local / "beta.txt"), "duplicate");
}

TEST(SyncCoordinatorTest,
     LargeDuplicateDownloadCacheRevalidatesAndReusesPlaintext) {
    auto workspace =
        kasumi::test::make_temp_workspace("large-duplicate-plaintext-cache");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    const auto storage_path =
        kasumi::test::workspace_path(workspace, "storage");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));

    const std::string payload(kasumi::crypto::CHUNK_SIZE, 'x');
    const auto source = kasumi::test::workspace_path(workspace, "source.bin");
    kasumi::test::write_text(source, payload);
    const auto content_hash = kasumi::hasher::hash_string(payload);
    const auto content_id = kasumi::hash_hex(content_hash);
    auto base = kasumi::transport::open_transport(storage_path.string());
    ASSERT_TRUE(base.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*base));
    add_storage_object(*base, source, content_hash);
    ReobserveTransportState state{};
    state.base = &*base;
    auto storage = make_reobserve_transport(state);
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const kasumi::platform::Workspace tx{.root = transaction};

    const auto download =
        [&](std::string path,
            std::size_t index,
            kasumi::application::sync::mutation::DownloadCacheMode mode) {
            const kasumi::Operation operation{.action =
                                                  kasumi::Action::Download,
                                              .path = std::move(path),
                                              .hash = content_id,
                                              .alt_path = {},
                                              .size = payload.size()};
            const auto prepared =
                kasumi::application::sync::mutation::prepare_operation(
                    operation,
                    index,
                    local,
                    tx,
                    {.backup_slot = static_cast<std::uint32_t>(index)});
            if (!prepared)
                return kasumi::application::sync::mutation::MutationResult{
                    std::unexpected(prepared.error())};
            return kasumi::application::sync::mutation::apply_operation(
                operation, index, local, storage, key, tx, *prepared, mode);
        };

    ASSERT_TRUE(download(
        "alpha.bin",
        0,
        kasumi::application::sync::mutation::DownloadCacheMode::Populate));
    EXPECT_EQ(state.get_count, 1U);
    const auto plaintext = transaction / ("download-" + content_id + ".plain");
    const auto encrypted = transaction / ("download-" + content_id + ".enc");
    ASSERT_TRUE(std::filesystem::is_regular_file(plaintext));
    ASSERT_TRUE(std::filesystem::is_regular_file(encrypted));

    kasumi::test::write_text(plaintext, "corrupt");
    ASSERT_TRUE(download(
        "beta.bin",
        1,
        kasumi::application::sync::mutation::DownloadCacheMode::Reuse));
    EXPECT_EQ(state.get_count, 1U);
    kasumi::test::write_text(encrypted, "corrupt");
    ASSERT_TRUE(download(
        "gamma.bin",
        2,
        kasumi::application::sync::mutation::DownloadCacheMode::Reuse));
    EXPECT_EQ(state.get_count, 1U);
    EXPECT_EQ(kasumi::test::read_text(local / "alpha.bin"), payload);
    EXPECT_EQ(kasumi::test::read_text(local / "beta.bin"), payload);
    EXPECT_EQ(kasumi::test::read_text(local / "gamma.bin"), payload);
}

TEST(SyncCoordinatorTest, ChangedUploadSourceIsRejectedBeforePut) {
    auto workspace = kasumi::test::make_temp_workspace("changed-upload-source");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto transaction =
        kasumi::test::workspace_path(workspace, "transaction");
    const auto storage_path =
        kasumi::test::workspace_path(workspace, "storage");
    ASSERT_TRUE(std::filesystem::create_directories(local));
    ASSERT_TRUE(std::filesystem::create_directories(transaction));
    kasumi::test::write_text(local / "alpha.txt", "bravo");

    auto storage = kasumi::transport::open_transport(storage_path.string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const auto expected_hash =
        kasumi::hash_hex(kasumi::hasher::hash_string("alpha"));
    const kasumi::Operation operation{.action = kasumi::Action::Upload,
                                      .path = "alpha.txt",
                                      .hash = expected_hash,
                                      .alt_path = {},
                                      .size = 5};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const kasumi::platform::Workspace tx{.root = transaction};

    const auto applied = kasumi::application::sync::mutation::apply_operation(
        operation, 0, local, *storage, key, tx, {});

    EXPECT_FALSE(applied.has_value());
    const auto uploaded = kasumi::transport::presence(
        *storage, remote_content_id(key, expected_hash));
    ASSERT_TRUE(uploaded.has_value());
    EXPECT_EQ(*uploaded, kasumi::transport::Presence::Absent);
    EXPECT_FALSE(std::filesystem::exists(transaction / "0.upload.enc"));
    EXPECT_FALSE(std::filesystem::exists(transaction / "0.upload.plain"));
}

TEST(SyncCoordinatorTest, ConcurrentUntouchedFileMtimeChangeIsNotMasked) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("concurrent-untouched-file-mtime");
    kasumi::test::write_text(local / "tracked.txt", "old");
    kasumi::test::write_text(local / "untouched.txt", "same");

    const auto old_hash = kasumi::hasher::hash_string("old");
    const auto new_hash = kasumi::hasher::hash_string("new");
    const auto same_hash = kasumi::hasher::hash_string("same");
    const auto base_mtime = std::filesystem::file_time_type::clock::now();
    const auto tracked_mtime = base_mtime + std::chrono::seconds{1};
    const auto untouched_mtime = base_mtime + std::chrono::seconds{2};
    std::error_code error;
    std::filesystem::last_write_time(
        local / "tracked.txt", tracked_mtime, error);
    ASSERT_FALSE(error);
    std::filesystem::last_write_time(
        local / "untouched.txt", untouched_mtime, error);
    ASSERT_FALSE(error);
    const auto actual_tracked_mtime =
        std::filesystem::last_write_time(local / "tracked.txt", error);
    ASSERT_FALSE(error);
    const auto actual_untouched_mtime =
        std::filesystem::last_write_time(local / "untouched.txt", error);
    ASSERT_FALSE(error);
    const auto root_mtime = std::filesystem::last_write_time(local, error);
    ASSERT_FALSE(error);

    auto input = empty_publication_input();
    input.local_tree = kasumi::Snapshot{
        .rows = {
            dir_row("", canonical_mtime(root_mtime)),
            kasumi::NodeRow{.path = "tracked.txt",
                            .hash = old_hash,
                            .size = 3,
                            .mtime = canonical_mtime(actual_tracked_mtime),
                            .is_directory = false},
            kasumi::NodeRow{.path = "untouched.txt",
                            .hash = same_hash,
                            .size = 4,
                            .mtime = canonical_mtime(actual_untouched_mtime),
                            .is_directory = false}}};
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.local_tree;
    input.storage.tree = kasumi::Snapshot{
        .rows = {
            dir_row("", canonical_mtime(root_mtime)),
            kasumi::NodeRow{.path = "tracked.txt",
                            .hash = new_hash,
                            .size = 3,
                            .mtime = canonical_mtime(actual_tracked_mtime),
                            .is_directory = false},
            kasumi::NodeRow{.path = "untouched.txt",
                            .hash = same_hash,
                            .size = 4,
                            .mtime = canonical_mtime(actual_untouched_mtime),
                            .is_directory = false}}};
    kasumi::finalize_snapshot(input.storage.tree);
    input.storage.object_identifiers.insert(kasumi::hash_hex(new_hash));
    add_reachable_head(input);

    const auto source = kasumi::test::workspace_path(workspace, "new.txt");
    kasumi::test::write_text(source, "new");
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    add_storage_object(*storage, source, new_hash);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::Download &&
                   operation.path == "tracked.txt";
        }));

    const auto requested_concurrent_mtime =
        base_mtime + std::chrono::seconds{10};
    std::filesystem::last_write_time(
        local / "untouched.txt", requested_concurrent_mtime, error);
    ASSERT_FALSE(error);
    const auto concurrent_mtime =
        std::filesystem::last_write_time(local / "untouched.txt", error);
    ASSERT_FALSE(error);
    const auto executed =
        execute_at(profile, local, storage_path, *storage, key, input, *result);
    ASSERT_FALSE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(executed.error().code, CoordErrorCode::CompositionMismatch);
    EXPECT_EQ(std::filesystem::last_write_time(local / "untouched.txt"),
              concurrent_mtime);
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
}

TEST(SyncCoordinatorTest,
     PreExistingEquivalentFileMtimeDriftSucceedsWithoutPublication) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("pre-existing-mtime-drift");
    kasumi::test::write_text(local / ".kasumiignore", "ignored.txt\n");

    const auto ignore_hash = kasumi::hasher::hash_string("ignored.txt\n");
    const auto base_mtime = std::filesystem::file_time_type::clock::now();
    const auto remote_mtime = base_mtime;
    using FileDuration = std::filesystem::file_time_type::duration;
    const auto local_mtime = std::filesystem::file_time_type{
        FileDuration{base_mtime.time_since_epoch().count() +
                     std::chrono::duration_cast<FileDuration>(
                         std::chrono::nanoseconds{685272100})
                         .count()}};

    const auto written = kasumi::platform::metadata::set_last_write_time(
        local / ".kasumiignore", local_mtime);
    ASSERT_TRUE(written.has_value()) << written.error();
    const auto actual_local_mtime = canonical_mtime(local / ".kasumiignore");
    const auto root_mtime = canonical_mtime(local);

    auto input = empty_publication_input();
    input.local_tree = kasumi::Snapshot{
        .rows = {kasumi::NodeRow{
                     .path = "", .mtime = root_mtime, .is_directory = true},
                 kasumi::NodeRow{.path = ".kasumiignore",
                                 .hash = ignore_hash,
                                 .size = 12,
                                 .mtime = actual_local_mtime,
                                 .is_directory = false}}};
    kasumi::finalize_snapshot(input.local_tree);
    input.storage.tree = kasumi::Snapshot{
        .rows = {kasumi::NodeRow{
                     .path = "", .mtime = root_mtime, .is_directory = true},
                 kasumi::NodeRow{.path = ".kasumiignore",
                                 .hash = ignore_hash,
                                 .size = 12,
                                 .mtime = canonical_mtime(remote_mtime),
                                 .is_directory = false}}};
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.storage.tree;
    add_reachable_head(input);

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->plan.operations.empty());
    EXPECT_FALSE(result->requires_publication);

    const auto executed =
        execute_at(profile, local, storage_path, *storage, key, input, *result);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
}

TEST(SyncCoordinatorTest, ConcurrentUntouchedDirectoryMtimeChangeIsNotMasked) {
    auto workspace = kasumi::test::make_temp_workspace(
        "concurrent-untouched-directory-mtime");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto storage_path =
        kasumi::test::workspace_path(workspace, "storage");
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local / "modified"));
    ASSERT_TRUE(std::filesystem::create_directories(local / "untouched"));
    kasumi::test::write_text(local / "modified" / "tracked.txt", "old");
    kasumi::test::write_text(local / "untouched" / "other.txt", "same");

    const auto old_hash = kasumi::hasher::hash_string("old");
    const auto new_hash = kasumi::hasher::hash_string("new");
    const auto same_hash = kasumi::hasher::hash_string("same");
    const auto base_mtime = std::filesystem::file_time_type::clock::now();
    const auto tracked_mtime = base_mtime + std::chrono::seconds{3};
    const auto other_mtime = base_mtime + std::chrono::seconds{4};
    std::error_code error;
    std::filesystem::last_write_time(
        local / "modified" / "tracked.txt", tracked_mtime, error);
    ASSERT_FALSE(error);
    std::filesystem::last_write_time(
        local / "untouched" / "other.txt", other_mtime, error);
    ASSERT_FALSE(error);
    const auto root_mtime = std::filesystem::last_write_time(local, error);
    ASSERT_FALSE(error);
    const auto actual_modified_mtime =
        std::filesystem::last_write_time(local / "modified", error);
    ASSERT_FALSE(error);
    const auto actual_untouched_mtime =
        std::filesystem::last_write_time(local / "untouched", error);
    ASSERT_FALSE(error);
    const auto actual_tracked_mtime = std::filesystem::last_write_time(
        local / "modified" / "tracked.txt", error);
    ASSERT_FALSE(error);
    const auto actual_other_mtime = std::filesystem::last_write_time(
        local / "untouched" / "other.txt", error);
    ASSERT_FALSE(error);

    auto input = empty_publication_input();
    input.local_tree = kasumi::Snapshot{
        .rows = {dir_row("", canonical_mtime(root_mtime)),
                 dir_row("modified", canonical_mtime(actual_modified_mtime)),
                 kasumi::NodeRow{.path = "modified/tracked.txt",
                                 .hash = old_hash,
                                 .size = 3,
                                 .mtime = canonical_mtime(actual_tracked_mtime),
                                 .is_directory = false},
                 dir_row("untouched", canonical_mtime(actual_untouched_mtime)),
                 kasumi::NodeRow{.path = "untouched/other.txt",
                                 .hash = same_hash,
                                 .size = 4,
                                 .mtime = canonical_mtime(actual_other_mtime),
                                 .is_directory = false}}};
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.local_tree;
    input.storage.tree = input.local_tree;
    kasumi::find_row(input.storage.tree, "modified/tracked.txt")->hash =
        new_hash;
    kasumi::finalize_snapshot(input.storage.tree);
    input.storage.object_identifiers.insert(kasumi::hash_hex(new_hash));
    add_reachable_head(input);

    const auto source = kasumi::test::workspace_path(workspace, "new.txt");
    kasumi::test::write_text(source, "new");
    auto storage = kasumi::transport::open_transport(storage_path.string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    add_storage_object(*storage, source, new_hash);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto requested_concurrent_mtime =
        std::filesystem::file_time_type::clock::now() +
        std::chrono::seconds{10};
    const auto written = kasumi::platform::metadata::set_last_write_time(
        local / "untouched", requested_concurrent_mtime);
    ASSERT_TRUE(written.has_value()) << written.error();
    const auto concurrent_mtime =
        std::filesystem::last_write_time(local / "untouched", error);
    ASSERT_FALSE(error);
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto executed =
        execute_at(profile, local, storage_path, *storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::CompositionMismatch);
    EXPECT_EQ(std::filesystem::last_write_time(local / "untouched"),
              concurrent_mtime);
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
}

TEST(SyncCoordinatorTest, AffectedParentMetadataIsRestoredAfterDownload) {
    auto workspace =
        kasumi::test::make_temp_workspace("affected-parent-metadata");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto storage_path =
        kasumi::test::workspace_path(workspace, "storage");
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local / "docs"));

    const auto hash = kasumi::hasher::hash_string("alpha");
    const auto file_mtime = std::chrono::time_point_cast<std::chrono::seconds>(
        std::filesystem::file_time_type::clock::now() +
        std::chrono::seconds{2});
    std::error_code error;
    const auto actual_root_mtime =
        std::filesystem::last_write_time(local, error);
    ASSERT_FALSE(error);
    const auto actual_docs_mtime =
        std::filesystem::last_write_time(local / "docs", error);
    ASSERT_FALSE(error);

    auto input = empty_publication_input();
    input.local_tree = kasumi::Snapshot{
        .rows = {dir_row("", canonical_mtime(actual_root_mtime)),
                 dir_row("docs", canonical_mtime(actual_docs_mtime))}};
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.local_tree;
    input.storage.tree = kasumi::Snapshot{
        .rows = {dir_row("", canonical_mtime(actual_root_mtime)),
                 dir_row("docs", canonical_mtime(actual_docs_mtime)),
                 kasumi::NodeRow{.path = "docs/alpha.txt",
                                 .hash = hash,
                                 .size = 5,
                                 .mtime = canonical_mtime(file_mtime),
                                 .is_directory = false}}};
    kasumi::finalize_snapshot(input.storage.tree);
    input.storage.object_identifiers.insert(kasumi::hash_hex(hash));
    add_reachable_head(input);

    const auto source = kasumi::test::workspace_path(workspace, "alpha.txt");
    kasumi::test::write_text(source, "alpha");
    auto storage = kasumi::transport::open_transport(storage_path.string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    add_storage_object(*storage, source, hash);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto executed =
        execute_at(profile, local, storage_path, *storage, key, input, *result);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(std::filesystem::last_write_time(local), actual_root_mtime);
    EXPECT_EQ(std::filesystem::last_write_time(local / "docs"),
              actual_docs_mtime);
    EXPECT_EQ(std::filesystem::last_write_time(local / "docs" / "alpha.txt"),
              file_mtime);
}

TEST(SyncCoordinatorTest, RejectsInvalidCompositionRootInput) {
    kasumi::runtime::RuntimeData runtime_data{};
    kasumi::transport::Transport transport{};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::reconciliation::Input input{};
    kasumi::reconciliation::Result result{
        .plan = kasumi::make_sync_plan({}, 1),
        .missing_objects = kasumi::HashSet{0, kasumi::hash_key},
        .pending_storage_rows = {},
        .missing_content_paths_without_local_source = {},
        .observed_storage_generation = 0,
        .target_generation = 1,
        .recovering_missing_history = false,
        .has_conflicts = false,
        .requires_local_mutation = false,
        .requires_storage_repair = false,
        .candidate_shared_tree = {},
        .shared_tree_changed = false,
        .requires_publication = false,
        .requires_state_commit = false,
    };

    const auto execution =
        coord::execute(runtime_data, transport, key, input, result);
    ASSERT_FALSE(execution.has_value());
    EXPECT_EQ(execution.error().code, CoordErrorCode::InvalidInput);
}

TEST(SyncCoordinatorTest, StateOnlyPlanDoesNotPublishOrPrune) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.tree = input.local_tree;
    input.storage.generation = 7;
    input.storage.logical_heads = {std::string(64, 'a')};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->plan.operations.empty());
    EXPECT_FALSE(result->requires_publication);
    EXPECT_TRUE(result->requires_state_commit);
}

TEST(SyncCoordinatorTest, StateOnlyPlanRestoresObservedRemoteRootMtime) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("state-only-root-mtime");
    const auto remote_mtime =
        std::chrono::time_point_cast<std::chrono::seconds>(
            std::filesystem::file_time_type::clock::now() -
            std::chrono::hours{1});

    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.front().mtime = canonical_mtime(remote_mtime);
    add_reachable_head(input);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->plan.operations.empty());
    ASSERT_FALSE(result->requires_publication);
    ASSERT_TRUE(result->requires_state_commit);

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto executed =
        execute_at(profile, local, storage_path, *storage, key, input, *result);

    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    std::error_code error;
    EXPECT_EQ(std::filesystem::last_write_time(local, error), remote_mtime);
    EXPECT_FALSE(error);
}

TEST(SyncCoordinatorTest,
     StateOnlyPlanDoesNotMaskDirectoryChangeAfterObservation) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("state-only-concurrent-mtime");
    std::error_code error;
    const auto local_mtime = std::filesystem::last_write_time(local, error);
    ASSERT_FALSE(error);

    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local_mtime);
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.front().mtime =
        canonical_mtime(local_mtime - std::chrono::hours{1});
    add_reachable_head(input);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_FALSE(result->requires_publication);
    ASSERT_TRUE(result->requires_state_commit);

    const auto changed = kasumi::platform::metadata::set_last_write_time(
        local, local_mtime + std::chrono::hours{1});
    ASSERT_TRUE(changed.has_value()) << changed.error();
    const auto changed_mtime = std::filesystem::last_write_time(local, error);
    ASSERT_FALSE(error);
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto executed =
        execute_at(profile, local, storage_path, *storage, key, input, *result);

    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::ConcurrentModification);
    EXPECT_EQ(std::filesystem::last_write_time(local, error), changed_mtime);
    EXPECT_FALSE(error);
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
}

TEST(SyncCoordinatorTest, LocalOnlyDatabaseFailureRollsBackAppliedDownload) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("local-only-database-failure");
    ASSERT_TRUE(
        std::filesystem::create_directories(runtime_data.database_path));
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    auto input = empty_publication_input();
    const auto directory_mtime =
        std::chrono::time_point_cast<std::chrono::seconds>(
            std::filesystem::file_time_type::clock::now() -
            std::chrono::hours{1});
    input.local_tree.rows.front().mtime = canonical_mtime(directory_mtime);
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(
        dir_row("remote-dir", canonical_mtime(directory_mtime)));
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.local_tree;
    input.storage.reachable_commits = {kasumi::history::LoadedCommit{
        .id = std::string(64, 'a'),
        .commit = kasumi::history::Commit{
            .height = 0, .parents = {}, .tree = input.storage.tree}}};
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_FALSE(result->requires_publication);
    ASSERT_TRUE(result->requires_local_mutation);

    const auto executed =
        coord::execute(runtime_data,
                       *storage,
                       key,
                       input,
                       *result,
                       nullptr,
                       nullptr,
                       false,
                       {},
                       nullptr,
                       false,
                       coord::EpochAdvancementPolicy::ExclusivePublisher);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::DatabaseFailure)
        << executed.error().detail;
    EXPECT_FALSE(std::filesystem::exists(local / "remote-dir"));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
    const auto listing = kasumi::transport::list(*storage);
    ASSERT_TRUE(listing.has_value());
    EXPECT_EQ(std::ranges::count_if(*listing,
                                    [](const auto& id) {
                                        return id.find('/') !=
                                               std::string_view::npos;
                                    }),
              0);
}

TEST(SyncCoordinatorTest,
     SaveStateFailureRollsBackAbsentAndExistingDownloadedFiles) {
    for (const bool originally_exists : {false, true}) {
        SCOPED_TRACE(originally_exists ? "existing" : "absent");
        auto workspace =
            kasumi::test::make_temp_workspace("local-only-file-rollback");
        const auto profile = kasumi::test::workspace_path(workspace, "profile");
        const auto local = kasumi::test::workspace_path(workspace, "local");
        const auto storage_path =
            kasumi::test::workspace_path(workspace, "storage");
        ASSERT_TRUE(std::filesystem::create_directories(profile));
        ASSERT_TRUE(std::filesystem::create_directories(local));
        const auto remote_directory = local / "remote";
        const auto local_file = remote_directory / "alpha.txt";
        const auto runtime_data = make_runtime(profile, local, storage_path);
        const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

        auto old_mtime = std::filesystem::file_time_type::clock::now() -
                         std::chrono::hours{2};
        const auto remote_mtime =
            std::chrono::time_point_cast<std::chrono::seconds>(
                std::filesystem::file_time_type::clock::now() -
                std::chrono::hours{1});
        if (originally_exists) {
            ASSERT_TRUE(std::filesystem::create_directories(remote_directory));
            kasumi::test::write_text(local_file, "old");
            std::error_code mtime_error;
            std::filesystem::last_write_time(
                local_file, old_mtime, mtime_error);
            ASSERT_FALSE(mtime_error);
            old_mtime =
                std::filesystem::last_write_time(local_file, mtime_error);
            ASSERT_FALSE(mtime_error);
        }

        auto storage = kasumi::transport::open_transport(storage_path.string());
        ASSERT_TRUE(storage.has_value());
        ASSERT_TRUE(kasumi::transport::initialize(*storage));
        const auto content_id =
            kasumi::hash_hex(kasumi::hasher::hash_string("remote"));
        const auto source =
            kasumi::test::workspace_path(workspace, "remote-source");
        const auto encrypted =
            kasumi::test::workspace_path(workspace, "remote-source.enc");
        kasumi::test::write_text(source, "remote");
        ASSERT_TRUE(kasumi::crypto::encrypt_file(source, encrypted, key));
        ASSERT_TRUE(kasumi::transport::put(
            *storage, encrypted, remote_content_id(key, content_id)));

        const auto directory_mtime =
            std::chrono::time_point_cast<std::chrono::seconds>(
                std::filesystem::file_time_type::clock::now() -
                std::chrono::hours{3});
        kasumi::Snapshot local_tree{
            .rows = {dir_row("", canonical_mtime(directory_mtime))}};
        if (originally_exists) {
            local_tree.rows.push_back(
                dir_row("remote", canonical_mtime(directory_mtime)));
            local_tree.rows.push_back(text_row(
                "remote/alpha.txt", "old", canonical_mtime(old_mtime)));
        }
        kasumi::finalize_snapshot(local_tree);

        auto remote_tree = make_snapshot(
            {dir_row("", canonical_mtime(directory_mtime)),
             dir_row("remote", canonical_mtime(directory_mtime)),
             text_row(
                 "remote/alpha.txt", "remote", canonical_mtime(remote_mtime))});

        auto input = empty_publication_input();
        input.local_tree = local_tree;
        input.base_tree = local_tree;
        input.storage.history_present = true;
        input.storage.tree = remote_tree;
        input.storage.logical_heads = {std::string(64, 'a')};
        input.storage.reachable_commits = {kasumi::history::LoadedCommit{
            .id = std::string(64, 'a'),
            .commit = kasumi::history::Commit{
                .height = 0, .parents = {}, .tree = remote_tree}}};
        const auto result = kasumi::reconciliation::reconcile(input);
        ASSERT_TRUE(result.has_value()) << result.error().detail;
        ASSERT_FALSE(result->requires_publication);

        ASSERT_TRUE(
            kasumi::state_storage::initialize(runtime_data.database_path));
        sqlite3* database = nullptr;
        ASSERT_EQ(sqlite3_open(runtime_data.database_path.string().c_str(),
                               &database),
                  SQLITE_OK);
        char* sqlite_error = nullptr;
        ASSERT_EQ(
            sqlite3_exec(
                database,
                "CREATE TRIGGER fail_state_write BEFORE INSERT ON nodes "
                "BEGIN SELECT RAISE(ABORT, 'injected state failure'); END;",
                nullptr,
                nullptr,
                &sqlite_error),
            SQLITE_OK)
            << (sqlite_error == nullptr ? "" : sqlite_error);
        sqlite3_free(sqlite_error);
        ASSERT_EQ(sqlite3_close(database), SQLITE_OK);

        const auto executed =
            coord::execute(runtime_data, *storage, key, input, *result);
        ASSERT_FALSE(executed.has_value());
        EXPECT_EQ(executed.error().code, CoordErrorCode::DatabaseFailure)
            << executed.error().detail;
        if (originally_exists) {
            EXPECT_TRUE(std::filesystem::is_regular_file(local_file));
            EXPECT_EQ(kasumi::test::read_text(local_file), "old");
            std::error_code mtime_error;
            const auto restored_mtime =
                std::filesystem::last_write_time(local_file, mtime_error);
            ASSERT_FALSE(mtime_error);
            EXPECT_EQ(restored_mtime, old_mtime);
        } else {
            EXPECT_FALSE(std::filesystem::exists(local_file));
            EXPECT_FALSE(std::filesystem::exists(remote_directory));
        }
        auto state =
            kasumi::state_storage::load_state(runtime_data.database_path);
        ASSERT_TRUE(state.has_value());
        EXPECT_FALSE(state->has_value());
        EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
        EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
        const auto listing = kasumi::transport::list(*storage);
        ASSERT_TRUE(listing.has_value());
        EXPECT_EQ(std::ranges::count_if(*listing,
                                        [](const auto& id) {
                                            return id.find('/') !=
                                                   std::string_view::npos;
                                        }),
                  0);
    }
}

TEST(SyncCoordinatorTest, CompositionMismatchMatrixHasNoSideEffects) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-composition-matrix");
    AmbiguousPublicationState* state = nullptr;
    auto opened = make_initialized_ambiguous_storage(state);
    kasumi::test::write_text(local / "file.txt", "file");
    auto input = empty_publication_input();
    input.local_tree.rows.push_back(
        file_row("file.txt", kasumi::hasher::hash_string("file"), 4));
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = kasumi::Snapshot{.rows = {dir_row("")}};
    kasumi::finalize_snapshot(input.base_tree);
    input.storage.tree = input.base_tree;
    const auto expected = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(expected.has_value());
    ASSERT_FALSE(expected->plan.operations.empty());
    const auto local_before = kasumi::test::snapshot_tree(local);

    using Mutation = std::function<void(kasumi::reconciliation::Result&)>;
    const std::vector<std::pair<std::string, Mutation>> mutations{
        {"plan target",
         [](auto& value) {
             ++value.plan.target_generation;
         }},
        {"result target",
         [](auto& value) {
             ++value.target_generation;
         }},
        {"observed generation",
         [](auto& value) {
             ++value.observed_storage_generation;
         }},
        {"recovering",
         [](auto& value) {
             value.recovering_missing_history = false;
         }},
        {"conflicts",
         [](auto& value) {
             value.has_conflicts = true;
         }},
        {"state commit",
         [](auto& value) {
             value.requires_state_commit = !value.requires_state_commit;
         }},
        {"candidate tree",
         [](auto& value) {
             value.candidate_shared_tree.rows.front().mtime +=
                 std::chrono::duration_cast<std::chrono::nanoseconds>(
                     std::chrono::seconds{1})
                     .count();
         }},
        {"missing objects",
         [](auto& value) {
             value.missing_objects.insert(
                 kasumi::hasher::hash_string("missing"));
         }},
        {"pending rows",
         [](auto& value) {
             value.pending_storage_rows.push_back(
                 kasumi::NodeRow{.path = "pending", .is_directory = false});
         }},
        {"pending paths without local source",
         [](auto& value) {
             value.missing_content_paths_without_local_source.emplace_back(
                 "pending");
         }},
        {"offsets",
         [](auto& value) {
             ++value.plan.offsets[0];
         }},
        {"operation action",
         [](auto& value) {
             value.plan.operations.front().action = kasumi::Action::Download;
         }},
        {"operation path",
         [](auto& value) {
             value.plan.operations.front().path = "other.txt";
         }},
        {"operation hash",
         [](auto& value) {
             value.plan.operations.front().hash = "bad";
         }},
        {"operation size",
         [](auto& value) {
             ++value.plan.operations.front().size;
         }},
        {"operation alternate path",
         [](auto& value) {
             value.plan.operations.front().alt_path = "alternate.txt";
         }},
        {"operation exclusive destination",
         [](auto& value) {
             value.plan.operations.front().exclusive_destination =
                 !value.plan.operations.front().exclusive_destination;
         }},
    };
    for (const auto& [name, mutate] : mutations) {
        auto result = *expected;
        mutate(result);
        const auto execution =
            coord::execute(runtime_data, opened, key, input, result);
        ASSERT_FALSE(execution.has_value()) << name;
        EXPECT_EQ(execution.error().code, CoordErrorCode::CompositionMismatch)
            << name;
        EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
        EXPECT_FALSE(std::filesystem::exists(runtime_data.database_path))
            << name;
        EXPECT_EQ(kasumi::test::snapshot_tree(local), local_before) << name;
        EXPECT_EQ(state->list_count, 0U) << name;
        EXPECT_EQ(state->get_count, 0U) << name;
        EXPECT_EQ(state->put_count, 0U) << name;
        EXPECT_EQ(state->remove_count, 0U) << name;
    }
}

TEST(SyncCoordinatorTest, ConcurrentAddedFileDoesNotAbortSyncAndIsPreserved) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("concurrent-added-file");
    AmbiguousPublicationState* state = nullptr;
    auto opened = make_initialized_ambiguous_storage(state);
    kasumi::test::write_text(local / "file.txt", "file");
    auto input = empty_publication_input();
    input.local_tree.rows.push_back(
        text_row("file.txt", "file", canonical_mtime(local / "file.txt")));
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = kasumi::Snapshot{.rows = {dir_row("")}};
    const auto expected = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(expected.has_value());

    // New paths on either side of the observed file in canonical order.
    std::filesystem::create_directory(local / "assets");
    kasumi::test::write_text(local / "assets" / "new.txt", "new asset");
    kasumi::test::write_text(local / "screenshot.png", "image-bytes");

    const auto execution =
        coord::execute(runtime_data, opened, key, input, *expected);
    // Não deve abortar o sync!
    ASSERT_TRUE(execution.has_value()) << execution.error().detail;
    // O arquivo novo deve continuar intacto no disco para ser sincronizado na
    // próxima execução
    EXPECT_TRUE(std::filesystem::exists(local / "screenshot.png"));
    EXPECT_EQ(kasumi::test::read_text(local / "screenshot.png"), "image-bytes");
    EXPECT_EQ(kasumi::test::read_text(local / "assets" / "new.txt"), "new asset");
}

TEST(SyncCoordinatorTest, ConcurrentModifiedFileFailsSync) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("concurrent-modified-file");
    AmbiguousPublicationState* state = nullptr;
    auto opened = make_initialized_ambiguous_storage(state);
    kasumi::test::write_text(local / "file.txt", "file");
    auto input = empty_publication_input();
    input.local_tree.rows.push_back(
        text_row("file.txt", "file", canonical_mtime(local / "file.txt")));
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = kasumi::Snapshot{.rows = {dir_row("")}};
    const auto expected = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(expected.has_value());

    // Modifica o conteúdo de um arquivo existente sendo publicado
    kasumi::test::write_text(local / "file.txt", "tampered-content");

    const auto execution =
        coord::execute(runtime_data, opened, key, input, *expected);
    ASSERT_FALSE(execution.has_value());
    EXPECT_EQ(execution.error().code, CoordErrorCode::MutationFailure);
    EXPECT_NE(execution.error().detail.find("file.txt"), std::string::npos)
        << "Detail should mention the modified file: "
        << execution.error().detail;
}

} // namespace
