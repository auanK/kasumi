#include "support.hpp"

#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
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

kasumi::TimestampNs timestamp_ns(std::chrono::nanoseconds ns) {
    return ns.count();
}

TEST(ReconciliationTest, RejectsMaximumStorageGeneration) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.tree = input.local_tree;
    input.storage.generation = std::numeric_limits<std::uint64_t>::max();

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::reconciliation::ErrorCode::StorageGenerationOverflow);
}

TEST(ReconciliationTest, DownloadDoesNotChangeSharedTree) {
    auto input = empty_publication_input();
    const auto content = kasumi::hasher::hash_string("remote");
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(file_row("remote.txt", content, 6));
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.local_tree;

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_FALSE(result->shared_tree_changed);
    EXPECT_FALSE(result->requires_storage_repair);
    EXPECT_FALSE(result->requires_publication);
    EXPECT_EQ(result->target_generation, input.storage.generation);
}

TEST(ReconciliationTest, LocalUploadChangesSharedTree) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.base_tree = input.local_tree;
    input.local_tree.rows.push_back(
        file_row("local.txt", kasumi::hasher::hash_string("local"), 5));
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->shared_tree_changed);
    EXPECT_FALSE(result->requires_storage_repair);
    EXPECT_TRUE(result->requires_publication);
    EXPECT_EQ(result->target_generation, input.storage.generation + 1);
}

TEST(ReconciliationTest,
     UnexpectedSymlinkEvidenceDoesNotSuppressDirectoryRemoval) {
    auto input = empty_publication_input();
    const auto managed_hash = kasumi::hasher::hash_string("managed");
    input.local_tree.rows.push_back(dir_row("Projects"));
    input.local_tree.rows.push_back(
        file_row("Projects/main.cpp", managed_hash, 7));
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.local_tree;
    input.storage.tree =
        kasumi::Snapshot{.rows = {{.path = "", .is_directory = true}}};
    kasumi::finalize_snapshot(input.storage.tree);
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.local_physical_evidence.directories = {
        {.path = "",
         .has_ignored_descendants = true,
         .has_managed_descendants = true,
         .has_unexpected_descendants = true},
        {.path = "Projects",
         .has_ignored_descendants = true,
         .has_managed_descendants = true,
         .has_unexpected_descendants = true},
    };
    input.local_physical_evidence.ignored_entries = {
        {.path = "Projects/local.cache",
         .kind = kasumi::reconciliation::PhysicalEntryKind::RegularFile,
         .disposition = kasumi::ignore::IgnoreDisposition::IgnoredProtected}};

    const auto result = kasumi::reconciliation::reconcile(input);

    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "Projects"),
              nullptr);
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::DeleteLocalDirectory &&
                   operation.path == "Projects";
        }));
    EXPECT_FALSE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::CreateRemoteDirectory &&
                   operation.path == "Projects";
        }));
}

TEST(ReconciliationTest,
     UnrelatedUploadCanonicalizesEquivalentFileToObservedLocalMtime) {
    const auto remote_mtime =
        timestamp_ns(std::chrono::nanoseconds{1788563567000000000});
    const auto local_mtime =
        timestamp_ns(std::chrono::nanoseconds{1788563567915178000});
    const auto same_hash = kasumi::hasher::hash_string("same");

    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(
        kasumi::NodeRow{.path = "A.txt",
                        .hash = same_hash,
                        .size = 4,
                        .mtime = canonical_mtime(remote_mtime),
                        .is_directory = false});
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.storage.tree;
    input.local_tree = input.storage.tree;
    kasumi::find_row(input.local_tree, "A.txt")->mtime =
        canonical_mtime(local_mtime);
    input.local_tree.rows.push_back(
        text_row("B.txt", "new", canonical_mtime(local_mtime)));
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(result->plan.operations.size(), 1U);
    EXPECT_EQ(result->plan.operations.front().action, kasumi::Action::Upload);
    EXPECT_EQ(result->plan.operations.front().path, "B.txt");
    EXPECT_FALSE(result->has_conflicts);
    EXPECT_TRUE(result->requires_publication);

    const auto* candidate_a =
        kasumi::find_row(result->candidate_shared_tree, "A.txt");
    ASSERT_NE(candidate_a, nullptr);
    EXPECT_EQ(candidate_a->hash, same_hash);
    EXPECT_EQ(candidate_a->size, 4U);
    EXPECT_EQ(candidate_a->mtime, canonical_mtime(local_mtime));

    auto remote_metadata_change = input;
    kasumi::find_row(remote_metadata_change.base_tree, "A.txt")->mtime =
        canonical_mtime(local_mtime);
    const auto remote_result =
        kasumi::reconciliation::reconcile(remote_metadata_change);
    ASSERT_TRUE(remote_result.has_value()) << remote_result.error().detail;
    EXPECT_EQ(
        kasumi::find_row(remote_result->candidate_shared_tree, "A.txt")->mtime,
        local_mtime);

    const auto publication = kasumi::reconciliation::build_publication_tree(
        input.local_tree, {}, result->candidate_shared_tree);
    ASSERT_TRUE(publication.has_value()) << publication.error().detail;
    EXPECT_EQ(*publication, result->candidate_shared_tree);

    auto converged = input;
    converged.base_tree = result->candidate_shared_tree;
    converged.local_tree = result->candidate_shared_tree;
    converged.storage.tree = result->candidate_shared_tree;
    const auto second = kasumi::reconciliation::reconcile(converged);
    ASSERT_TRUE(second.has_value()) << second.error().detail;
    EXPECT_TRUE(second->plan.operations.empty());
    EXPECT_FALSE(second->has_conflicts);
    EXPECT_FALSE(second->requires_publication);
}

TEST(ReconciliationTest, MissingReferencedObjectIsRepairOnly) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(
        file_row("repair.txt", kasumi::hasher::hash_string("repair"), 6));
    input.storage.tree.rows.push_back(
        file_row("repair-alias.txt", kasumi::hasher::hash_string("repair"), 6));
    kasumi::finalize_snapshot(input.storage.tree);
    input.local_tree = input.storage.tree;
    input.base_tree = input.storage.tree;
    input.base_state_present = true;
    input.base_commit_id = std::string(64, 'a');
    input.local_generation = 1;
    add_reachable_head(input);
    input.audit_storage_objects = true;

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_storage_repair);
    EXPECT_FALSE(result->shared_tree_changed);
    EXPECT_FALSE(result->requires_publication);
    EXPECT_EQ(result->target_generation, input.storage.generation);
    const auto repair_hash =
        kasumi::hash_hex(kasumi::hasher::hash_string("repair"));
    EXPECT_EQ(std::ranges::count_if(result->plan.operations,
                                    [&](const kasumi::Operation& operation) {
                                        return operation.action ==
                                                   kasumi::Action::Upload &&
                                               operation.hash == repair_hash;
                                    }),
              2U);
}

TEST(ReconciliationTest, PersistedPendingDoesNotBecomeRepairSourceOrDeletion) {
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    const auto existing_hash = kasumi::hasher::hash_string("existing");
    const auto new_hash = kasumi::hasher::hash_string("new");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/missing.txt", missing_hash, 7),
        file_row("docs/existing.txt", existing_hash, 8),
    });

    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    input.local_tree.rows.push_back(
        file_row("docs/existing.txt", existing_hash, 8));
    input.local_tree.rows.push_back(file_row("new.txt", new_hash, 3));
    kasumi::finalize_snapshot(input.local_tree);
    input.pending_materializations = {
        *kasumi::find_row(base, "docs/missing.txt")};
    input.known_missing_content_objects.insert(missing_hash);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_publication);
    EXPECT_FALSE(result->requires_storage_repair);
    ASSERT_EQ(result->pending_materializations.size(), 1U);
    EXPECT_EQ(result->pending_materializations.front().path,
              "docs/missing.txt");
    EXPECT_EQ(
        kasumi::find_row(result->candidate_shared_tree, "docs/missing.txt")
            ->hash,
        missing_hash);
    EXPECT_TRUE(std::ranges::none_of(
        result->plan.operations, [](const kasumi::Operation& operation) {
            return operation.path == "docs/missing.txt" &&
                   (operation.action == kasumi::Action::Upload ||
                    operation.action == kasumi::Action::Download);
        }));
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::Upload &&
                   operation.path == "new.txt";
        }));

    const auto publication = kasumi::reconciliation::build_publication_tree(
        input.local_tree,
        result->pending_storage_rows,
        result->candidate_shared_tree);
    ASSERT_TRUE(publication.has_value()) << publication.error().detail;
    EXPECT_EQ(*publication, result->candidate_shared_tree);
    EXPECT_EQ(kasumi::find_row(*publication, "docs/missing.txt")->hash,
              missing_hash);
}

TEST(ReconciliationTest, PendingObjectReturningSchedulesVerifiedDownload) {
    const auto hash = kasumi::hasher::hash_string("pending");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/pending.txt", hash, 7),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    input.pending_materializations = {
        *kasumi::find_row(base, "docs/pending.txt")};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto downloads =
        kasumi::sync_plan_phase(result->plan, kasumi::Action::Download);
    ASSERT_EQ(downloads.size(), 1U);
    EXPECT_EQ(downloads.front().path, "docs/pending.txt");
    EXPECT_EQ(downloads.front().hash, kasumi::hash_hex(hash));
    EXPECT_TRUE(result->pending_materializations.empty());
    EXPECT_TRUE(result->requires_state_commit);
}

TEST(ReconciliationTest, RemoteReplacementAndDeletionResolvePendingRows) {
    const auto old_hash = kasumi::hasher::hash_string("old");
    const auto new_hash = kasumi::hasher::hash_string("replacement");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/pending.txt", old_hash, 3),
    });
    const auto make_input = [&] {
        auto input = make_base_input(base);
        input.local_tree.rows.push_back(dir_row("docs"));
        kasumi::finalize_snapshot(input.local_tree);
        input.pending_materializations = {
            *kasumi::find_row(base, "docs/pending.txt")};
        return input;
    };

    auto replacement = make_input();
    auto replaced_tree = base;
    auto* replaced = kasumi::find_row(replaced_tree, "docs/pending.txt");
    ASSERT_NE(replaced, nullptr);
    replaced->hash = new_hash;
    replaced->size = 11;
    kasumi::finalize_snapshot(replaced_tree);
    replacement.storage.tree = replaced_tree;
    replacement.storage.generation = 8;
    replacement.storage.logical_heads = {std::string(64, 'b')};
    replacement.known_missing_content_objects.insert(new_hash);
    const auto replacement_result =
        kasumi::reconciliation::reconcile(replacement);
    ASSERT_TRUE(replacement_result.has_value())
        << replacement_result.error().detail;
    ASSERT_EQ(replacement_result->pending_materializations.size(), 1U);
    EXPECT_EQ(replacement_result->pending_materializations.front().hash,
              new_hash);
    EXPECT_EQ(replacement_result->pending_materializations.front().size, 11U);

    auto deletion = make_input();
    deletion.storage.tree = kasumi::Snapshot{.rows = {
                                                 dir_row(""),
                                                 dir_row("docs"),
                                             }};
    kasumi::finalize_snapshot(deletion.storage.tree);
    deletion.storage.generation = 8;
    deletion.storage.logical_heads = {std::string(64, 'c')};
    const auto deletion_result = kasumi::reconciliation::reconcile(deletion);
    ASSERT_TRUE(deletion_result.has_value()) << deletion_result.error().detail;
    EXPECT_TRUE(deletion_result->pending_materializations.empty());
    EXPECT_EQ(kasumi::find_row(deletion_result->candidate_shared_tree,
                               "docs/pending.txt"),
              nullptr);
}

TEST(ReconciliationTest, RejectsNonCanonicalRows) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(
        file_row("same.txt", kasumi::hasher::hash_string("same"), 4));
    kasumi::finalize_snapshot(input.storage.tree);
    input.local_tree = input.storage.tree;
    input.base_tree = input.storage.tree;
    std::ranges::reverse(input.local_tree.rows);
    std::ranges::reverse(input.base_tree.rows);
    std::ranges::reverse(input.storage.tree.rows);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::reconciliation::ErrorCode::InvalidLocalTree);
}

TEST(ReconciliationTest, NewRemoteDirectoryPreservesLocalMtime) {
    auto input = empty_publication_input();
    const auto directory_mtime =
        std::filesystem::file_time_type::clock::now() - std::chrono::hours{3};
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.base_tree = input.local_tree;
    input.local_tree.rows.push_back(
        dir_row("docs", canonical_mtime(directory_mtime)));
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto* candidate =
        kasumi::find_row(result->candidate_shared_tree, "docs");
    ASSERT_NE(candidate, nullptr);
    EXPECT_TRUE(candidate->is_directory);
    EXPECT_EQ(candidate->mtime, canonical_mtime(directory_mtime));
    EXPECT_TRUE(result->shared_tree_changed);
    EXPECT_TRUE(result->requires_publication);
}

TEST(ReconciliationTest, ExistingAncestorsUseLocalMetadata) {
    auto input = empty_publication_input();
    const auto root_mtime = timestamp_ns(std::chrono::nanoseconds{101});
    const auto storage_directory_mtime =
        timestamp_ns(std::chrono::nanoseconds{102});
    const auto local_directory_mtime =
        timestamp_ns(std::chrono::nanoseconds{202});
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(
        dir_row("docs", canonical_mtime(storage_directory_mtime)));
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.storage.tree;
    input.local_tree = input.storage.tree;
    input.local_tree.rows.front().mtime = canonical_mtime(root_mtime);
    kasumi::find_row(input.local_tree, "docs")->mtime =
        canonical_mtime(local_directory_mtime);
    input.local_tree.rows.push_back(
        file_row("docs/new.txt", kasumi::hasher::hash_string("new"), 3));
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "")->mtime,
              root_mtime);
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs")->mtime,
              local_directory_mtime);
    EXPECT_NE(kasumi::find_row(result->candidate_shared_tree, "docs/new.txt"),
              nullptr);
    EXPECT_TRUE(result->shared_tree_changed);
    EXPECT_TRUE(result->requires_publication);
}

TEST(ReconciliationTest, DeletedAncestorsUseSurvivingLocalMetadata) {
    auto input = empty_publication_input();
    const auto root_mtime = timestamp_ns(std::chrono::nanoseconds{301});
    const auto directory_mtime = timestamp_ns(std::chrono::nanoseconds{302});
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(dir_row("docs"));
    input.storage.tree.rows.push_back(
        file_row("docs/alpha.txt", kasumi::hasher::hash_string("alpha"), 5));
    kasumi::finalize_snapshot(input.storage.tree);
    input.base_tree = input.storage.tree;
    input.local_tree = kasumi::Snapshot{
        .rows = {dir_row("", canonical_mtime(root_mtime)),
                 dir_row("docs", canonical_mtime(directory_mtime))}};
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "")->mtime,
              root_mtime);
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs")->mtime,
              canonical_mtime(directory_mtime));
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs/alpha.txt"),
              nullptr);
    EXPECT_TRUE(result->requires_publication);

    input.local_tree.rows.pop_back();
    kasumi::finalize_snapshot(input.local_tree);
    const auto removed_directory = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(removed_directory.has_value())
        << removed_directory.error().detail;
    EXPECT_EQ(
        kasumi::find_row(removed_directory->candidate_shared_tree, "docs"),
        nullptr);
    EXPECT_EQ(
        kasumi::find_row(removed_directory->candidate_shared_tree, "")->mtime,
        root_mtime);
}

TEST(ReconciliationTest, OrdersNestedLocalSubtreeDeletionSafely) {
    auto shared = make_snapshot({{.path = "", .is_directory = true},
                                 {.path = "a", .is_directory = true},
                                 {.path = "a/b", .is_directory = true},
                                 {.path = "a/b/c.txt",
                                  .hash = kasumi::hasher::hash_string("c"),
                                  .size = 1},
                                 {.path = "a/d.txt",
                                  .hash = kasumi::hasher::hash_string("d"),
                                  .size = 1}});
    auto remote = make_snapshot({{.path = "", .is_directory = true}});
    const auto base_id = std::string(64, 'a');
    const auto head_id = std::string(64, 'b');
    auto input = empty_publication_input();
    input.local_tree = shared;
    input.base_tree = shared;
    input.base_commit_id = base_id;
    input.base_state_present = true;
    input.storage.tree = remote;
    input.storage.reachable_commits = {
        {.id = base_id, .commit = {.height = 0, .tree = shared}},
        {.id = head_id,
         .commit = {.height = 1, .parents = {base_id}, .tree = remote}}};
    input.storage.reachable_commit_ids = {base_id, head_id};
    input.storage.marked_heads = {head_id};
    input.storage.logical_heads = {head_id};
    input.storage.generation = 1;
    input.storage.history_present = true;

    const auto result = kasumi::reconciliation::reconcile(input);

    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(result->plan.operations.size(), 4U);
    EXPECT_EQ(result->plan.operations[0].action, kasumi::Action::DeleteLocal);
    EXPECT_EQ(result->plan.operations[0].path, "a/b/c.txt");
    EXPECT_EQ(result->plan.operations[1].action, kasumi::Action::DeleteLocal);
    EXPECT_EQ(result->plan.operations[1].path, "a/d.txt");
    EXPECT_EQ(result->plan.operations[2].action,
              kasumi::Action::DeleteLocalDirectory);
    EXPECT_EQ(result->plan.operations[2].path, "a/b");
    EXPECT_EQ(result->plan.operations[3].action,
              kasumi::Action::DeleteLocalDirectory);
    EXPECT_EQ(result->plan.operations[3].path, "a");
    EXPECT_TRUE(result->requires_local_mutation);
    EXPECT_FALSE(result->requires_publication);
    EXPECT_TRUE(result->requires_state_commit);
}

TEST(ReconciliationTest, MissingObservedParentRejectsCandidateConstruction) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.base_tree = input.local_tree;
    input.local_tree.rows.push_back(
        file_row("docs/alpha.txt", kasumi::hasher::hash_string("alpha"), 5));
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::reconciliation::ErrorCode::InvalidLocalTree);
}

TEST(ReconciliationTest, FileObservedAsParentRejectsCandidateConstruction) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.base_tree = input.local_tree;
    input.local_tree.rows.push_back(
        file_row("docs", kasumi::hasher::hash_string("file"), 4));
    input.local_tree.rows.push_back(
        file_row("docs/alpha.txt", kasumi::hasher::hash_string("alpha"), 5));
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::reconciliation::ErrorCode::InvalidLocalTree);
}

TEST(ReconciliationTest, RepairDoesNotChangeDirectoryMetadata) {
    auto input = empty_publication_input();
    const auto directory_mtime =
        std::filesystem::file_time_type::clock::now() - std::chrono::hours{4};
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.storage.tree = input.local_tree;
    input.storage.tree.rows.push_back(
        dir_row("docs", canonical_mtime(directory_mtime)));
    input.storage.tree.rows.push_back(
        file_row("docs/alpha.txt", kasumi::hasher::hash_string("alpha"), 5));
    kasumi::finalize_snapshot(input.storage.tree);
    input.local_tree = input.storage.tree;
    input.base_tree = input.storage.tree;
    input.audit_storage_objects = true;

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_storage_repair);
    EXPECT_FALSE(result->shared_tree_changed);
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs")->mtime,
              canonical_mtime(directory_mtime));
}

TEST(ReconciliationTest, PendingReferencesUseTrustedAncestorMetadata) {
    const auto root_mtime = timestamp_ns(std::chrono::nanoseconds{401});
    const auto directory_mtime = timestamp_ns(std::chrono::nanoseconds{402});
    auto local_tree =
        make_snapshot({dir_row("", canonical_mtime(root_mtime)),
                       dir_row("docs", canonical_mtime(directory_mtime))});
    const auto candidate = local_tree;
    const kasumi::NodeRow pending{.path = "docs/remote.txt",
                                  .hash = kasumi::hasher::hash_string("remote"),
                                  .size = 6,
                                  .is_directory = false};

    const auto result = kasumi::reconciliation::build_publication_tree(
        local_tree, std::span<const kasumi::NodeRow>{&pending, 1}, candidate);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(kasumi::find_row(*result, "")->mtime, root_mtime);
    EXPECT_EQ(kasumi::find_row(*result, "docs")->mtime, directory_mtime);
    EXPECT_NE(kasumi::find_row(*result, "docs/remote.txt"), nullptr);
}

TEST(ReconciliationTest, ResolveMissingAuthorityEmptyLeavesPendingProtected) {
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/missing.txt", missing_hash, 7),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    input.pending_materializations = {
        *kasumi::find_row(base, "docs/missing.txt")};
    input.known_missing_content_objects.insert(missing_hash);
    input.pending_deletion_authority.clear();

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_FALSE(result->requires_publication);
    ASSERT_EQ(result->pending_materializations.size(), 1U);
    EXPECT_EQ(result->pending_materializations.front().path,
              "docs/missing.txt");
    EXPECT_NE(
        kasumi::find_row(result->candidate_shared_tree, "docs/missing.txt"),
        nullptr);
    EXPECT_TRUE(std::ranges::none_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/missing.txt";
        }));
}

TEST(ReconciliationTest, ResolveMissingExactAuthorityPublishesLogicalDeletion) {
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/missing.txt", missing_hash, 7),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    const auto pending_row = *kasumi::find_row(base, "docs/missing.txt");
    input.pending_materializations = {pending_row};
    input.known_missing_content_objects.insert(missing_hash);
    input.pending_deletion_authority = {pending_row};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_publication);
    EXPECT_TRUE(result->pending_materializations.empty());
    EXPECT_EQ(
        kasumi::find_row(result->candidate_shared_tree, "docs/missing.txt"),
        nullptr);
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/missing.txt";
        }));
}

TEST(ReconciliationTest, ResolveMissingAuthorityMismatchPreservesPath) {
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    const auto other_hash = kasumi::hasher::hash_string("other");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/missing.txt", missing_hash, 7),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    const auto pending_row = *kasumi::find_row(base, "docs/missing.txt");
    input.pending_materializations = {pending_row};
    input.known_missing_content_objects.insert(missing_hash);
    input.pending_deletion_authority = {
        file_row("docs/missing.txt", other_hash, 7)};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_FALSE(result->requires_publication);
    ASSERT_EQ(result->pending_materializations.size(), 1U);
    EXPECT_NE(
        kasumi::find_row(result->candidate_shared_tree, "docs/missing.txt"),
        nullptr);
    EXPECT_TRUE(std::ranges::none_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/missing.txt";
        }));
}

TEST(ReconciliationTest, ResolveMissingAuthorityPayloadAvailablePreservesPath) {
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/missing.txt", missing_hash, 7),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    const auto pending_row = *kasumi::find_row(base, "docs/missing.txt");
    input.pending_materializations = {pending_row};
    input.pending_deletion_authority = {pending_row};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_NE(
        kasumi::find_row(result->candidate_shared_tree, "docs/missing.txt"),
        nullptr);
    EXPECT_TRUE(std::ranges::none_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote;
        }));
    EXPECT_TRUE(result->plan.operations.empty());
    ASSERT_EQ(result->pending_materializations.size(), 1U);
    EXPECT_EQ(result->pending_materializations.front().path,
              "docs/missing.txt");
}

TEST(ReconciliationTest,
     ResolveMissingAuthorityCompatibleLocalSourcePreservesPath) {
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/missing.txt", missing_hash, 7),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    input.local_tree.rows.push_back(file_row("spare.txt", missing_hash, 7));
    kasumi::finalize_snapshot(input.local_tree);
    const auto pending_row = *kasumi::find_row(base, "docs/missing.txt");
    input.pending_materializations = {pending_row};
    input.known_missing_content_objects.insert(missing_hash);
    input.pending_deletion_authority = {pending_row};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_NE(
        kasumi::find_row(result->candidate_shared_tree, "docs/missing.txt"),
        nullptr);
    EXPECT_TRUE(std::ranges::none_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote;
        }));
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Upload &&
                   op.path == "spare.txt";
        }));
}

TEST(ReconciliationTest,
     ResolveMissingTwoEligibleAuthoritiesRemovesBothInSinglePlan) {
    const auto hash_a = kasumi::hasher::hash_string("missing-a");
    const auto hash_b = kasumi::hasher::hash_string("missing-b");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/a.txt", hash_a, 7),
        file_row("docs/b.txt", hash_b, 8),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    const auto row_a = *kasumi::find_row(base, "docs/a.txt");
    const auto row_b = *kasumi::find_row(base, "docs/b.txt");
    input.pending_materializations = {row_a, row_b};
    input.known_missing_content_objects.insert(hash_a);
    input.known_missing_content_objects.insert(hash_b);
    input.pending_deletion_authority = {row_a, row_b};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_publication);
    EXPECT_TRUE(result->pending_materializations.empty());
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs/a.txt"),
              nullptr);
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs/b.txt"),
              nullptr);
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/a.txt";
        }));
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/b.txt";
        }));
}

TEST(ReconciliationTest, ResolveMissingNewPendingRowNotAuthorizedIsPreserved) {
    const auto hash_old = kasumi::hasher::hash_string("missing-old");
    const auto hash_new = kasumi::hasher::hash_string("missing-new");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/old.txt", hash_old, 7),
        file_row("docs/new.txt", hash_new, 8),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    const auto row_old = *kasumi::find_row(base, "docs/old.txt");
    const auto row_new = *kasumi::find_row(base, "docs/new.txt");
    input.pending_materializations = {row_new, row_old};
    input.known_missing_content_objects.insert(hash_old);
    input.known_missing_content_objects.insert(hash_new);
    input.pending_deletion_authority = {row_old};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_publication);
    ASSERT_EQ(result->pending_materializations.size(), 1U);
    EXPECT_EQ(result->pending_materializations.front().path, "docs/new.txt");
    EXPECT_EQ(kasumi::find_row(result->candidate_shared_tree, "docs/old.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(result->candidate_shared_tree, "docs/new.txt"),
              nullptr);
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/old.txt";
        }));
    EXPECT_TRUE(std::ranges::none_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/new.txt";
        }));
}

TEST(ReconciliationTest,
     SharedHashPreservesMissingContentProtectionForUnauthorizedPath) {
    const auto shared_hash = kasumi::hasher::hash_string("shared-payload");
    auto base = make_snapshot({
        dir_row("docs"),
        file_row("docs/a.txt", shared_hash, 14),
        file_row("docs/b.txt", shared_hash, 14),
    });
    auto input = make_base_input(base);
    input.local_tree.rows.push_back(dir_row("docs"));
    kasumi::finalize_snapshot(input.local_tree);
    const auto row_a = *kasumi::find_row(base, "docs/a.txt");
    input.pending_materializations = {row_a};
    input.known_missing_content_objects.insert(shared_hash);
    input.pending_deletion_authority = {row_a};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->requires_publication);
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::DeleteRemote &&
                   op.path == "docs/a.txt";
        }));
    // docs/b.txt is NOT authorized. Even though it shares shared_hash with
    // docs/a.txt, its missing content protection MUST NOT be stripped! It must
    // NOT be deleted remotely!
    EXPECT_TRUE(std::ranges::none_of(result->plan.operations,
                                     [](const kasumi::Operation& op) {
                                         return op.path == "docs/b.txt";
                                     }));
}

TEST(ReconciliationTest,
     ConflictReservationFoldsAsciiCaseAndAvoidsFalseCollisions) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};

    const auto now = std::filesystem::file_time_type::clock::now();
    const auto remote_time = now - std::chrono::hours{1};
    const auto local_time = now + std::chrono::hours{1};

    const auto base_file_hash = kasumi::hasher::hash_string("base_file");
    const auto remote_file_hash = kasumi::hasher::hash_string("remote_file");
    const auto local_file_hash = kasumi::hasher::hash_string("local_file");

    const auto base_foo_hash = kasumi::hasher::hash_string("base_foo");
    const auto remote_foo_hash = kasumi::hasher::hash_string("remote_foo");
    const auto local_foo_hash = kasumi::hasher::hash_string("local_foo");

    const auto base_foobar_hash = kasumi::hasher::hash_string("base_foobar");
    const auto remote_foobar_hash =
        kasumi::hasher::hash_string("remote_foobar");
    const auto local_foobar_hash = kasumi::hasher::hash_string("local_foobar");

    const auto dummy_hash = kasumi::hasher::hash_string("dummy");

    input.base_tree = kasumi::Snapshot{
        .rows = {
            dir_row(""),
            kasumi::NodeRow{.path = "FooBar",
                            .hash = base_foobar_hash,
                            .size = 11,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
            kasumi::NodeRow{.path = "file.txt",
                            .hash = base_file_hash,
                            .size = 9,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
            kasumi::NodeRow{.path = "foo",
                            .hash = base_foo_hash,
                            .size = 8,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
        }};
    kasumi::finalize_snapshot(input.base_tree);

    input.storage.tree = kasumi::Snapshot{
        .rows = {
            dir_row(""),
            kasumi::NodeRow{.path = "FooBar",
                            .hash = remote_foobar_hash,
                            .size = 13,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
            kasumi::NodeRow{.path = "file.txt",
                            .hash = remote_file_hash,
                            .size = 11,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
            kasumi::NodeRow{.path = "foo",
                            .hash = remote_foo_hash,
                            .size = 10,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
        }};
    kasumi::finalize_snapshot(input.storage.tree);

    // local_tree has:
    // - "FILE.txt.kasumiconflict_remote": pre-existing reserved path in local
    // tree
    // - "FooBar": locally modified (newer than remote) -> preferred
    // "FooBar.kasumiconflict_remote"
    // - "file.txt": locally modified (newer than remote) -> preferred
    // "file.txt.kasumiconflict_remote"
    // - "foo": locally modified (newer than remote) -> preferred
    // "foo.kasumiconflict_remote"
    input.local_tree = kasumi::Snapshot{
        .rows = {
            dir_row(""),
            kasumi::NodeRow{.path = "FILE.txt.kasumiconflict_remote",
                            .hash = dummy_hash,
                            .size = 5,
                            .mtime = canonical_mtime(now),
                            .is_directory = false},
            kasumi::NodeRow{.path = "FooBar",
                            .hash = local_foobar_hash,
                            .size = 12,
                            .mtime = canonical_mtime(local_time),
                            .is_directory = false},
            kasumi::NodeRow{.path = "file.txt",
                            .hash = local_file_hash,
                            .size = 10,
                            .mtime = canonical_mtime(local_time),
                            .is_directory = false},
            kasumi::NodeRow{.path = "foo",
                            .hash = local_foo_hash,
                            .size = 9,
                            .mtime = canonical_mtime(local_time),
                            .is_directory = false},
        }};
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    // "FILE.txt.kasumiconflict_remote" in reserved causes preferred
    // "file.txt.kasumiconflict_remote" to be assigned ".1" via ASCII-fold
    // matching.
    const bool has_numbered_conflict = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == "file.txt.kasumiconflict_remote.1";
        });
    EXPECT_TRUE(has_numbered_conflict);

    const bool has_unfolded_collision = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == "file.txt.kasumiconflict_remote";
        });
    EXPECT_FALSE(has_unfolded_collision);

    // "foo" and "FooBar" do not falsely collide with each other:
    // preferred "foo.kasumiconflict_remote" does not collide with "FooBar" or
    // "FooBar.kasumiconflict_remote", and "FooBar.kasumiconflict_remote" does
    // not collide with "foo" or "foo.kasumiconflict_remote".
    const bool has_foo_conflict = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == "foo.kasumiconflict_remote";
        });
    EXPECT_TRUE(has_foo_conflict);

    const bool has_foo_numbered = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == "foo.kasumiconflict_remote.1";
        });
    EXPECT_FALSE(has_foo_numbered);

    const bool has_foobar_conflict = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == "FooBar.kasumiconflict_remote";
        });
    EXPECT_TRUE(has_foobar_conflict);

    const bool has_foobar_numbered = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == "FooBar.kasumiconflict_remote.1";
        });
    EXPECT_FALSE(has_foobar_numbered);
}

TEST(ReconciliationTest, ConflictReservationAvoidsUnicodeCaseCollisions) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};

    const auto now = std::filesystem::file_time_type::clock::now();
    const auto remote_time = now - std::chrono::hours{1};
    const auto local_time = now + std::chrono::hours{1};

    const auto base_hash = kasumi::hasher::hash_string("base");
    const auto remote_hash = kasumi::hasher::hash_string("remote");
    const auto local_hash = kasumi::hasher::hash_string("local");
    const auto dummy_hash = kasumi::hasher::hash_string("dummy");

    input.base_tree = kasumi::Snapshot{
        .rows = {
            dir_row(""),
            kasumi::NodeRow{.path = "ä.txt",
                            .hash = base_hash,
                            .size = 4,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
        }};
    kasumi::finalize_snapshot(input.base_tree);

    input.storage.tree = kasumi::Snapshot{
        .rows = {
            dir_row(""),
            kasumi::NodeRow{.path = "ä.txt",
                            .hash = remote_hash,
                            .size = 6,
                            .mtime = canonical_mtime(remote_time),
                            .is_directory = false},
        }};
    kasumi::finalize_snapshot(input.storage.tree);

    input.local_tree = kasumi::Snapshot{
        .rows = {
            dir_row(""),
            kasumi::NodeRow{.path = "Ä.txt.kasumiconflict_remote",
                            .hash = dummy_hash,
                            .size = 5,
                            .mtime = canonical_mtime(now),
                            .is_directory = false},
            kasumi::NodeRow{.path = "ä.txt",
                            .hash = local_hash,
                            .size = 5,
                            .mtime = canonical_mtime(local_time),
                            .is_directory = false},
        }};
    kasumi::finalize_snapshot(input.local_tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    const bool has_numbered_conflict = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == kasumi::platform::path::from_utf8(
                                  "ä.txt.kasumiconflict_remote.1");
        });
    EXPECT_TRUE(has_numbered_conflict);

    const bool has_unfolded_collision = std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& op) {
            return op.action == kasumi::Action::Download &&
                   op.path == kasumi::platform::path::from_utf8(
                                  "ä.txt.kasumiconflict_remote");
        });
    EXPECT_FALSE(has_unfolded_collision);
}

TEST(ReconciliationTest, UnicodeLocalConflictReservationUpdatesRelatedUpload) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    const auto now = std::filesystem::file_time_type::clock::now();
    const std::string logical_path = "高松灯/ä🌸.txt";
    const std::string reserved_path = "高松灯/Ä🌸.txt.kasumiconflict_local";
    const auto local_hash = kasumi::hasher::hash_string("local");
    input.base_tree = input.local_tree;
    input.base_tree.rows.push_back({.path = "高松灯", .is_directory = true});
    input.base_tree.rows.push_back({.path = logical_path,
                                    .hash = kasumi::hasher::hash_string("base"),
                                    .size = 4,
                                    .mtime = canonical_mtime(now)});
    kasumi::finalize_snapshot(input.base_tree);
    input.local_tree = input.base_tree;
    input.local_tree.rows.back().hash = local_hash;
    input.local_tree.rows.back().size = 5;
    input.local_tree.rows.push_back(
        {.path = reserved_path,
         .hash = kasumi::hasher::hash_string("reserved"),
         .size = 8,
         .mtime = canonical_mtime(now)});
    kasumi::finalize_snapshot(input.local_tree);
    input.storage.tree = input.base_tree;
    input.storage.tree.rows.back().hash = kasumi::hasher::hash_string("remote");
    input.storage.tree.rows.back().size = 6;
    input.storage.tree.rows.back().mtime =
        canonical_mtime(now + std::chrono::hours{1});
    kasumi::finalize_snapshot(input.storage.tree);

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->has_conflicts);
    const auto selected = kasumi::platform::path::from_utf8(
        logical_path + ".kasumiconflict_local.1");
    const auto renames =
        kasumi::sync_plan_phase(result->plan, kasumi::Action::RenameLocal);
    ASSERT_EQ(renames.size(), 1U);
    EXPECT_EQ(renames.front().path,
              kasumi::platform::path::from_utf8(logical_path));
    EXPECT_EQ(renames.front().alt_path, selected);
    EXPECT_TRUE(std::ranges::any_of(
        result->plan.operations, [&](const auto& operation) {
            return operation.action == kasumi::Action::Upload &&
                   operation.hash == kasumi::hash_hex(local_hash) &&
                   operation.path == selected;
        }));
    EXPECT_NE(kasumi::find_row(result->candidate_shared_tree,
                               logical_path + ".kasumiconflict_local.1"),
              nullptr);
    EXPECT_NE(kasumi::find_row(result->candidate_shared_tree, reserved_path),
              nullptr);
    EXPECT_TRUE(kasumi::valid_snapshot(result->candidate_shared_tree, false));
}

TEST(ReconciliationTest, UnicodeMissingObjectPathsPreserveRecoverySources) {
    auto input = empty_publication_input();
    input.storage.history_present = true;
    input.storage.logical_heads = {std::string(64, 'a')};
    input.audit_storage_objects = true;
    const std::string source_path = "千早愛音/𝑬𝒎𝒊𝒍𝒊𝒂.txt";
    const std::string missing_path = "高松灯/カード💝.png";
    const auto missing_hash = kasumi::hasher::hash_string("missing");
    const auto remote_hash = kasumi::hasher::hash_string("remote");
    input.local_tree.rows.push_back({.path = "千早愛音", .is_directory = true});
    input.local_tree.rows.push_back({.path = "高松灯", .is_directory = true});
    input.local_tree.rows.push_back(
        {.path = source_path, .hash = missing_hash, .size = 7});
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.local_tree;
    input.storage.tree = input.local_tree;
    auto source = std::ranges::find(
        input.storage.tree.rows, source_path, &kasumi::NodeRow::path);
    ASSERT_NE(source, input.storage.tree.rows.end());
    source->hash = remote_hash;
    source->size = 6;
    input.storage.tree.rows.push_back(
        {.path = missing_path, .hash = missing_hash, .size = 7});
    input.storage.object_identifiers.insert(kasumi::hash_hex(remote_hash));
    kasumi::finalize_snapshot(input.storage.tree);

    const auto repaired = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(repaired.has_value()) << repaired.error().detail;
    EXPECT_TRUE(repaired->requires_storage_repair);
    EXPECT_TRUE(repaired->missing_content_paths_without_local_source.empty());
    const auto uploads =
        kasumi::sync_plan_phase(repaired->plan, kasumi::Action::Upload);
    ASSERT_EQ(uploads.size(), 1U);
    EXPECT_EQ(uploads.front().path,
              kasumi::platform::path::from_utf8(source_path));
    EXPECT_EQ(uploads.front().hash, kasumi::hash_hex(missing_hash));
    EXPECT_FALSE(repaired->shared_tree_changed);

    std::erase_if(input.local_tree.rows, [&](const auto& row) {
        return row.path == source_path;
    });
    kasumi::finalize_snapshot(input.local_tree);
    const auto pending = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(pending.has_value()) << pending.error().detail;
    ASSERT_EQ(pending->missing_content_paths_without_local_source.size(), 1U);
    EXPECT_EQ(pending->missing_content_paths_without_local_source.front(),
              kasumi::platform::path::from_utf8(missing_path));
    ASSERT_EQ(pending->pending_storage_rows.size(), 1U);
    EXPECT_EQ(pending->pending_storage_rows.front().path, missing_path);
}

TEST(ReconciliationTest, LogicalHeadOrderDoesNotChangeReconciliationResult) {
    auto tree = make_snapshot({});

    const auto hroot = std::string(64, 'e');
    const auto commit_r = kasumi::history::make_commit(hroot, 0, {}, tree, 1);
    ASSERT_TRUE(commit_r.has_value()) << commit_r.error().detail;
    const auto id_r = kasumi::history::compute_id(*commit_r);
    ASSERT_TRUE(id_r.has_value()) << id_r.error().detail;

    const auto commit_a =
        kasumi::history::make_commit(hroot, 1, {*id_r}, tree, 2);
    ASSERT_TRUE(commit_a.has_value()) << commit_a.error().detail;
    const auto id_a = kasumi::history::compute_id(*commit_a);
    ASSERT_TRUE(id_a.has_value()) << id_a.error().detail;

    const auto commit_b =
        kasumi::history::make_commit(hroot, 1, {*id_r}, tree, 3);
    ASSERT_TRUE(commit_b.has_value()) << commit_b.error().detail;
    const auto id_b = kasumi::history::compute_id(*commit_b);
    ASSERT_TRUE(id_b.has_value()) << id_b.error().detail;

    ASSERT_NE(*id_a, *id_b);

    const kasumi::history::LoadedCommit loaded_r{.id = *id_r,
                                                 .commit = *commit_r};
    const kasumi::history::LoadedCommit loaded_a{.id = *id_a,
                                                 .commit = *commit_a};
    const kasumi::history::LoadedCommit loaded_b{.id = *id_b,
                                                 .commit = *commit_b};

    const std::vector<kasumi::history::LoadedCommit> loaded_commits{
        loaded_r, loaded_a, loaded_b};
    const std::vector<std::string> marked_heads{*id_a, *id_b};
    const auto resolution =
        kasumi::history::resolve(loaded_commits, marked_heads);
    ASSERT_TRUE(resolution.has_value()) << resolution.error().detail;
    ASSERT_EQ(resolution->heads.size(), 2U);

    auto input = empty_publication_input();
    input.local_tree = tree;
    input.base_tree = tree;
    input.storage.tree = tree;

    input.base_state_present = true;
    input.base_commit_id = *id_a;
    input.local_generation = 1;

    input.storage.history_present = true;
    input.storage.generation = 1;
    input.storage.reachable_commits = {loaded_r, loaded_a, loaded_b};
    input.storage.reachable_commit_ids = {*id_r, *id_a, *id_b};
    input.storage.marked_heads = {*id_a, *id_b};
    input.storage.logical_heads = {*id_a, *id_b};

    auto first = input;
    auto second = input;

    first.storage.logical_heads = {*id_a, *id_b};
    second.storage.logical_heads = {*id_b, *id_a};

    const auto first_result = kasumi::reconciliation::reconcile(first);
    ASSERT_TRUE(first_result.has_value()) << first_result.error().detail;

    const auto second_result = kasumi::reconciliation::reconcile(second);
    ASSERT_TRUE(second_result.has_value()) << second_result.error().detail;

    EXPECT_TRUE(first_result->plan.operations.empty());
    EXPECT_TRUE(second_result->plan.operations.empty());

    EXPECT_TRUE(first_result->requires_publication);
    EXPECT_TRUE(second_result->requires_publication);

    EXPECT_EQ(first_result->candidate_shared_tree,
              second_result->candidate_shared_tree);
    EXPECT_EQ(first_result->target_generation,
              second_result->target_generation);

    EXPECT_EQ(first_result->shared_tree_changed,
              second_result->shared_tree_changed);
    EXPECT_EQ(first_result->requires_local_mutation,
              second_result->requires_local_mutation);
    EXPECT_EQ(first_result->requires_storage_repair,
              second_result->requires_storage_repair);
    EXPECT_EQ(first_result->has_conflicts, second_result->has_conflicts);
    EXPECT_EQ(first_result->recovering_missing_history,
              second_result->recovering_missing_history);

    EXPECT_EQ(first_result->requires_state_commit,
              second_result->requires_state_commit);
}

TEST(ReconciliationTest, LocalNewerModifyModifyPreservesRemoteInSharedTree) {
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto t1 = now;
    const auto t2 = now + std::chrono::hours{1};

    const auto base_hash = kasumi::hasher::hash_string("BASE");
    const auto local_hash = kasumi::hasher::hash_string("LOCAL");
    const auto remote_hash = kasumi::hasher::hash_string("REMOTE");

    const auto make_tree = [&](std::string_view content,
                               std::filesystem::file_time_type mtime) {
        auto tree = make_snapshot(
            {text_row("file.txt", content, canonical_mtime(mtime))});
        return tree;
    };

    const auto base_tree = make_tree("BASE", t1);
    const std::vector<kasumi::Hash> expected_hashes{
        std::min(local_hash, remote_hash), std::max(local_hash, remote_hash)};

    // Symmetry control: remote wins (local mtime = T1, remote mtime = T2)
    {
        auto input_remote_wins = empty_publication_input();
        input_remote_wins.local_tree = make_tree("LOCAL", t1);
        input_remote_wins.base_tree = base_tree;
        input_remote_wins.storage.tree = make_tree("REMOTE", t2);
        input_remote_wins.storage.history_present = true;
        input_remote_wins.storage.generation = 1;
        input_remote_wins.storage.logical_heads = {std::string(64, 'a')};

        const auto result =
            kasumi::reconciliation::reconcile(input_remote_wins);
        ASSERT_TRUE(result.has_value()) << result.error().detail;
        EXPECT_TRUE(result->has_conflicts);
        EXPECT_TRUE(result->requires_publication);

        std::vector<kasumi::Hash> file_hashes;
        for (const auto& row : result->candidate_shared_tree.rows) {
            if (!row.is_directory) {
                file_hashes.push_back(row.hash);
                EXPECT_NE(row.hash, base_hash);
            }
        }
        std::ranges::sort(file_hashes);
        EXPECT_EQ(file_hashes.size(), 2U);
        EXPECT_EQ(file_hashes, expected_hashes);

        auto pub_tree = kasumi::reconciliation::build_publication_tree(
            result->candidate_shared_tree,
            result->pending_storage_rows,
            result->candidate_shared_tree);
        ASSERT_TRUE(pub_tree.has_value()) << pub_tree.error().detail;
        std::vector<kasumi::Hash> pub_hashes;
        for (const auto& row : pub_tree->rows) {
            if (!row.is_directory) {
                pub_hashes.push_back(row.hash);
            }
        }
        std::ranges::sort(pub_hashes);
        EXPECT_EQ(pub_hashes, expected_hashes);
    }

    // Target scenario: local wins (local mtime = T2, remote mtime = T1)
    {
        auto input_local_wins = empty_publication_input();
        input_local_wins.local_tree = make_tree("LOCAL", t2);
        input_local_wins.base_tree = base_tree;
        input_local_wins.storage.tree = make_tree("REMOTE", t1);
        input_local_wins.storage.history_present = true;
        input_local_wins.storage.generation = 1;
        input_local_wins.storage.logical_heads = {std::string(64, 'a')};

        const auto result = kasumi::reconciliation::reconcile(input_local_wins);
        ASSERT_TRUE(result.has_value()) << result.error().detail;
        EXPECT_TRUE(result->has_conflicts);
        EXPECT_TRUE(result->requires_publication);

        std::vector<kasumi::Hash> file_hashes;
        for (const auto& row : result->candidate_shared_tree.rows) {
            if (!row.is_directory) {
                file_hashes.push_back(row.hash);
                EXPECT_NE(row.hash, base_hash);
            }
        }
        std::ranges::sort(file_hashes);
        EXPECT_EQ(file_hashes.size(), 2U)
            << "candidate_shared_tree failed to preserve both versions when "
               "local wins";
        EXPECT_EQ(file_hashes, expected_hashes);

        auto pub_tree = kasumi::reconciliation::build_publication_tree(
            result->candidate_shared_tree,
            result->pending_storage_rows,
            result->candidate_shared_tree);
        ASSERT_TRUE(pub_tree.has_value()) << pub_tree.error().detail;
        std::vector<kasumi::Hash> pub_hashes;
        for (const auto& row : pub_tree->rows) {
            if (!row.is_directory) {
                pub_hashes.push_back(row.hash);
            }
        }
        std::ranges::sort(pub_hashes);
        EXPECT_EQ(pub_hashes, expected_hashes);
    }
}

TEST(ReconciliationTest,
     LocalWinsConflictReservationPreservesExistingArtifact) {
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto t0 = now - std::chrono::hours{1};
    const auto t1 = now;
    const auto t2 = now + std::chrono::hours{1};

    const auto base_hash = kasumi::hasher::hash_string("BASE");
    const auto local_hash = kasumi::hasher::hash_string("LOCAL");
    const auto remote_hash = kasumi::hasher::hash_string("REMOTE");
    const auto existing_hash = kasumi::hasher::hash_string("PRE_EXISTING");

    auto base_tree =
        kasumi::Snapshot{.rows = {dir_row(""),
                                  kasumi::NodeRow{.path = "file.txt",
                                                  .hash = base_hash,
                                                  .size = 4,
                                                  .mtime = canonical_mtime(t1),
                                                  .is_directory = false}}};
    kasumi::finalize_snapshot(base_tree);

    auto storage_tree =
        kasumi::Snapshot{.rows = {dir_row(""),
                                  kasumi::NodeRow{.path = "file.txt",
                                                  .hash = remote_hash,
                                                  .size = 6,
                                                  .mtime = canonical_mtime(t1),
                                                  .is_directory = false}}};
    kasumi::finalize_snapshot(storage_tree);

    auto local_tree = kasumi::Snapshot{
        .rows = {dir_row(""),
                 kasumi::NodeRow{.path = "file.txt",
                                 .hash = local_hash,
                                 .size = 5,
                                 .mtime = canonical_mtime(t2),
                                 .is_directory = false},
                 kasumi::NodeRow{.path = "file.txt.kasumiconflict_remote",
                                 .hash = existing_hash,
                                 .size = 12,
                                 .mtime = canonical_mtime(t0),
                                 .is_directory = false}}};
    kasumi::finalize_snapshot(local_tree);

    auto input = empty_publication_input();
    input.local_tree = local_tree;
    input.base_tree = base_tree;
    input.storage.tree = storage_tree;
    input.storage.history_present = true;
    input.storage.generation = 1;
    input.storage.logical_heads = {std::string(64, 'a')};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->has_conflicts);
    EXPECT_TRUE(result->requires_publication);

    const auto* local_row =
        kasumi::find_row(result->candidate_shared_tree, "file.txt");
    ASSERT_NE(local_row, nullptr);
    EXPECT_EQ(local_row->hash, local_hash);

    const auto* existing_row = kasumi::find_row(
        result->candidate_shared_tree, "file.txt.kasumiconflict_remote");
    ASSERT_NE(existing_row, nullptr);
    EXPECT_EQ(existing_row->hash, existing_hash);

    const auto* numbered_row = kasumi::find_row(
        result->candidate_shared_tree, "file.txt.kasumiconflict_remote.1");
    ASSERT_NE(numbered_row, nullptr);
    EXPECT_EQ(numbered_row->hash, remote_hash);
    EXPECT_EQ(numbered_row->size, 6U);
    EXPECT_EQ(numbered_row->mtime, canonical_mtime(t1));
}
void verify_candidate_tree_preserves_file_and_directory(
    const kasumi::Snapshot& tree,
    kasumi::Hash file_hash,
    kasumi::Hash child_hash,
    kasumi::Hash deep_hash) {
    EXPECT_TRUE(kasumi::valid_snapshot(tree, false));

    std::string file_path;
    std::string child_path;
    std::string deep_path;
    std::size_t file_count = 0;
    std::size_t child_count = 0;
    std::size_t deep_count = 0;

    for (const auto& row : tree.rows) {
        if (!row.is_directory) {
            if (row.hash == file_hash) {
                file_path = row.path;
                ++file_count;
            } else if (row.hash == child_hash) {
                child_path = row.path;
                ++child_count;
            } else if (row.hash == deep_hash) {
                deep_path = row.path;
                ++deep_count;
            }
        }
    }

    EXPECT_EQ(file_count, 1U) << "FILE-PAYLOAD does not appear exactly once";
    EXPECT_EQ(child_count, 1U) << "CHILD-PAYLOAD does not appear exactly once";
    EXPECT_EQ(deep_count, 1U) << "DEEP-PAYLOAD does not appear exactly once";

    EXPECT_FALSE(file_path.empty());
    EXPECT_FALSE(child_path.empty());
    EXPECT_FALSE(deep_path.empty());

    // File and directory branches occupy non-overlapping logical paths
    EXPECT_NE(file_path, child_path);
    EXPECT_NE(file_path, deep_path);
    EXPECT_FALSE(child_path.starts_with(file_path + "/"));
    EXPECT_FALSE(deep_path.starts_with(file_path + "/"));

    // Descendants remain under the same relocated or canonical subtree
    const auto child_parent =
        std::filesystem::path(child_path).parent_path().lexically_normal();
    const auto deep_parent = std::filesystem::path(deep_path)
                                 .parent_path()
                                 .parent_path()
                                 .lexically_normal();
    EXPECT_EQ(child_parent, deep_parent);

    // No path occupied by both a file and directory
    std::unordered_set<std::string> files;
    std::unordered_set<std::string> dirs;
    for (const auto& row : tree.rows) {
        if (row.is_directory) {
            dirs.insert(row.path);
        } else {
            files.insert(row.path);
        }
    }
    for (const auto& f : files) {
        EXPECT_FALSE(dirs.contains(f))
            << "Path " << f << " is occupied by both a file and a directory";
    }
}

TEST(ReconciliationTest,
     ConcurrentFileDirectoryCreationPreservesBothBranchesDirectionA) {
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto t1 = now;
    const auto t2 = now + std::chrono::hours{1};

    const auto file_hash = kasumi::hasher::hash_string("FILE-PAYLOAD");
    const auto child_hash = kasumi::hasher::hash_string("CHILD-PAYLOAD");
    const auto deep_hash = kasumi::hasher::hash_string("DEEP-PAYLOAD");

    const auto make_file_tree = [&](std::filesystem::file_time_type mtime) {
        auto tree =
            make_snapshot({dir_row("", canonical_mtime(t1)),
                           kasumi::NodeRow{.path = "node",
                                           .hash = file_hash,
                                           .size = 12,
                                           .mtime = canonical_mtime(mtime),
                                           .is_directory = false}});
        return tree;
    };

    const auto make_dir_tree = [&](std::filesystem::file_time_type mtime) {
        auto tree =
            make_snapshot({dir_row("", canonical_mtime(t1)),
                           dir_row("node", canonical_mtime(mtime)),
                           kasumi::NodeRow{.path = "node/child.txt",
                                           .hash = child_hash,
                                           .size = 13,
                                           .mtime = canonical_mtime(mtime),
                                           .is_directory = false},
                           dir_row("node/nested", canonical_mtime(mtime)),
                           kasumi::NodeRow{.path = "node/nested/deep.txt",
                                           .hash = deep_hash,
                                           .size = 12,
                                           .mtime = canonical_mtime(mtime),
                                           .is_directory = false}});
        return tree;
    };

    auto base_tree = kasumi::Snapshot{
        .rows = {kasumi::NodeRow{
            .path = "", .mtime = canonical_mtime(t1), .is_directory = true}}};
    kasumi::finalize_snapshot(base_tree);

    // Subcase A1: Local directory mtime <= Remote file mtime (Local T1, Remote
    // T2)
    {
        auto input = empty_publication_input();
        input.local_tree = make_dir_tree(t1);
        input.base_tree = base_tree;
        input.storage.tree = make_file_tree(t2);
        input.storage.history_present = true;
        input.storage.generation = 1;
        input.storage.logical_heads = {std::string(64, 'a')};

        const auto result = kasumi::reconciliation::reconcile(input);
        EXPECT_TRUE(result.has_value())
            << "Reconciliation failed for Direction A (local dir older): "
            << (result ? "" : result.error().detail);
        if (result) {
            EXPECT_TRUE(result->requires_publication);
            verify_candidate_tree_preserves_file_and_directory(
                result->candidate_shared_tree,
                file_hash,
                child_hash,
                deep_hash);
        }
    }

    // Subcase A2: Local directory mtime > Remote file mtime (Local T2, Remote
    // T1)
    {
        auto input = empty_publication_input();
        input.local_tree = make_dir_tree(t2);
        input.base_tree = base_tree;
        input.storage.tree = make_file_tree(t1);
        input.storage.history_present = true;
        input.storage.generation = 1;
        input.storage.logical_heads = {std::string(64, 'a')};

        const auto result = kasumi::reconciliation::reconcile(input);
        EXPECT_TRUE(result.has_value())
            << "Reconciliation failed for Direction A (local dir newer): "
            << (result ? "" : result.error().detail);
        if (result) {
            EXPECT_TRUE(result->requires_publication);
            verify_candidate_tree_preserves_file_and_directory(
                result->candidate_shared_tree,
                file_hash,
                child_hash,
                deep_hash);
        }
    }
}

TEST(ReconciliationTest,
     ConcurrentFileDirectoryCreationPreservesBothBranchesDirectionB) {
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto t1 = now;
    const auto t2 = now + std::chrono::hours{1};

    const auto file_hash = kasumi::hasher::hash_string("FILE-PAYLOAD");
    const auto child_hash = kasumi::hasher::hash_string("CHILD-PAYLOAD");
    const auto deep_hash = kasumi::hasher::hash_string("DEEP-PAYLOAD");

    const auto make_file_tree = [&](std::filesystem::file_time_type mtime) {
        auto tree =
            make_snapshot({dir_row("", canonical_mtime(t1)),
                           kasumi::NodeRow{.path = "node",
                                           .hash = file_hash,
                                           .size = 12,
                                           .mtime = canonical_mtime(mtime),
                                           .is_directory = false}});
        return tree;
    };

    const auto make_dir_tree = [&](std::filesystem::file_time_type mtime) {
        auto tree =
            make_snapshot({dir_row("", canonical_mtime(t1)),
                           dir_row("node", canonical_mtime(mtime)),
                           kasumi::NodeRow{.path = "node/child.txt",
                                           .hash = child_hash,
                                           .size = 13,
                                           .mtime = canonical_mtime(mtime),
                                           .is_directory = false},
                           dir_row("node/nested", canonical_mtime(mtime)),
                           kasumi::NodeRow{.path = "node/nested/deep.txt",
                                           .hash = deep_hash,
                                           .size = 12,
                                           .mtime = canonical_mtime(mtime),
                                           .is_directory = false}});
        return tree;
    };

    auto base_tree = kasumi::Snapshot{
        .rows = {kasumi::NodeRow{
            .path = "", .mtime = canonical_mtime(t1), .is_directory = true}}};
    kasumi::finalize_snapshot(base_tree);

    // Subcase B1: Local file mtime <= Remote directory mtime (Local T1, Remote
    // T2)
    {
        auto input = empty_publication_input();
        input.local_tree = make_file_tree(t1);
        input.base_tree = base_tree;
        input.storage.tree = make_dir_tree(t2);
        input.storage.history_present = true;
        input.storage.generation = 1;
        input.storage.logical_heads = {std::string(64, 'a')};

        const auto result = kasumi::reconciliation::reconcile(input);
        EXPECT_TRUE(result.has_value())
            << "Reconciliation failed for Direction B (local file older): "
            << (result ? "" : result.error().detail);
        if (result) {
            EXPECT_TRUE(result->requires_publication);
            verify_candidate_tree_preserves_file_and_directory(
                result->candidate_shared_tree,
                file_hash,
                child_hash,
                deep_hash);
        }
    }

    // Subcase B2: Local file mtime > Remote directory mtime (Local T2, Remote
    // T1)
    {
        auto input = empty_publication_input();
        input.local_tree = make_file_tree(t2);
        input.base_tree = base_tree;
        input.storage.tree = make_dir_tree(t1);
        input.storage.history_present = true;
        input.storage.generation = 1;
        input.storage.logical_heads = {std::string(64, 'a')};

        const auto result = kasumi::reconciliation::reconcile(input);
        EXPECT_TRUE(result.has_value())
            << "Reconciliation failed for Direction B (local file newer): "
            << (result ? "" : result.error().detail);
        if (result) {
            EXPECT_TRUE(result->requires_publication);
            verify_candidate_tree_preserves_file_and_directory(
                result->candidate_shared_tree,
                file_hash,
                child_hash,
                deep_hash);
        }
    }
}

TEST(ReconciliationTest,
     ConcurrentFileDirectoryConflictReservationPreservesExistingArtifact) {
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto t1 = now;
    const auto t2 = now + std::chrono::hours{1};

    const auto file_hash = kasumi::hasher::hash_string("FILE-PAYLOAD");
    const auto child_hash = kasumi::hasher::hash_string("CHILD-PAYLOAD");
    const auto deep_hash = kasumi::hasher::hash_string("DEEP-PAYLOAD");
    const auto existing_hash = kasumi::hasher::hash_string("PRE_EXISTING");

    // Local directory subtree + existing conflict file artifact
    auto local_tree =
        make_snapshot({dir_row("", canonical_mtime(t1)),
                       dir_row("node", canonical_mtime(t1)),
                       kasumi::NodeRow{.path = "node/child.txt",
                                       .hash = child_hash,
                                       .size = 13,
                                       .mtime = canonical_mtime(t1),
                                       .is_directory = false},
                       dir_row("node/nested", canonical_mtime(t1)),
                       kasumi::NodeRow{.path = "node/nested/deep.txt",
                                       .hash = deep_hash,
                                       .size = 12,
                                       .mtime = canonical_mtime(t1),
                                       .is_directory = false},
                       kasumi::NodeRow{.path = "node.kasumiconflict_remote",
                                       .hash = existing_hash,
                                       .size = 12,
                                       .mtime = canonical_mtime(t1),
                                       .is_directory = false}});

    auto storage_tree =
        make_snapshot({dir_row("", canonical_mtime(t1)),
                       kasumi::NodeRow{.path = "node",
                                       .hash = file_hash,
                                       .size = 12,
                                       .mtime = canonical_mtime(t2),
                                       .is_directory = false}});

    auto base_tree = kasumi::Snapshot{
        .rows = {kasumi::NodeRow{
            .path = "", .mtime = canonical_mtime(t1), .is_directory = true}}};
    kasumi::finalize_snapshot(base_tree);

    auto input = empty_publication_input();
    input.local_tree = local_tree;
    input.base_tree = base_tree;
    input.storage.tree = storage_tree;
    input.storage.history_present = true;
    input.storage.generation = 1;
    input.storage.logical_heads = {std::string(64, 'a')};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    // The pre-existing artifact must survive with its original content
    const auto* existing_row = kasumi::find_row(result->candidate_shared_tree,
                                                "node.kasumiconflict_remote");
    ASSERT_NE(existing_row, nullptr)
        << "Pre-existing conflict artifact was dropped during reconciliation";
    EXPECT_EQ(existing_row->hash, existing_hash);

    verify_candidate_tree_preserves_file_and_directory(
        result->candidate_shared_tree, file_hash, child_hash, deep_hash);
}

} // namespace
