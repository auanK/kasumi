#include "crypto/pack.hpp"
#include "history_storage/content_reachability.hpp"
#include "history_storage/publication.hpp"
#include "history_storage/remote_layout.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/history_storage.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <span>

namespace {

using kasumi::NodeRow;
using kasumi::Snapshot;
using kasumi::application::history_storage::ContentEntry;
using kasumi::application::history_storage::ContentObjectState;
using kasumi::application::history_storage::ContentReachabilityInventory;
using kasumi::application::history_storage::ReachabilityInventory;

Commit make_tree_commit(std::uint64_t height,
                        std::vector<std::string> parents,
                        std::vector<NodeRow> rows) {
    Snapshot tree{.rows = std::move(rows)};
    kasumi::finalize_snapshot(tree);
    return kasumi::history::make_commit(
               default_test_history_root(), height, std::move(parents), tree)
        .value();
}

NodeRow file_row(std::string path,
                 std::string_view contents,
                 std::optional<std::uint64_t> size = std::nullopt) {
    return NodeRow{.path = std::move(path),
                   .hash = kasumi::hasher::hash_string(contents),
                   .size = size.value_or(contents.size()),
                   .is_directory = false};
}

std::string content_id(std::string_view contents) {
    return content_identifier(contents);
}

void put_encrypted_payload(kasumi::transport::Transport& transport,
                           TempWorkspace& workspace,
                           std::string_view identifier,
                           std::string_view contents,
                           std::string_view suffix) {
    const auto plain =
        kasumi::test::workspace_path(workspace, std::string{suffix} + ".plain");
    const auto encrypted =
        kasumi::test::workspace_path(workspace, std::string{suffix} + ".enc");
    kasumi::test::write_text(plain, contents);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, encrypted, test_key()));
    ASSERT_TRUE(kasumi::transport::put(transport, encrypted, identifier));
}

HeadReference add_fake_commit(kasumi::transport::Transport& transport,
                              TempWorkspace& workspace,
                              const Commit& commit,
                              std::string_view suffix) {
    return publish_object(transport, workspace, commit, suffix);
}

ReachabilityInventory history_inventory(kasumi::transport::Transport& transport,
                                        const std::filesystem::path& root) {
    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), root);
    EXPECT_TRUE(result.has_value()) << result.error().detail;
    return result ? *result : ReachabilityInventory{};
}

ContentReachabilityInventory
content_inventory(kasumi::transport::Transport& transport,
                  const std::filesystem::path& root,
                  bool audit_payloads = true) {
    const auto history = history_inventory(transport, root);
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            transport, test_key(), history, root, audit_payloads);
    EXPECT_TRUE(result.has_value()) << result.error().detail;
    return result ? *result : ContentReachabilityInventory{};
}

const ContentEntry* find_content(const ContentReachabilityInventory& inventory,
                                 std::string_view identifier) {
    const auto found = std::ranges::find_if(
        inventory.contents, [identifier](const auto& entry) {
            return entry.content_id == identifier;
        });
    return found == inventory.contents.end() ? nullptr : &*found;
}

TEST(ContentReachabilityTest, EmptyHistoryProducesEmptyContentInventory) {
    static_cast<void>(&add_variant);
    static_cast<void>(&load);
    static_cast<void>(&make_commit);
    auto storage = make_local_storage();
    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.reachable_content_ids.empty());
    EXPECT_TRUE(result.missing_content_ids.empty());
    EXPECT_TRUE(result.corrupt_content_ids.empty());
    EXPECT_TRUE(result.orphan_content_ids.empty());
}

TEST(ContentReachabilityTest, BootstrapWithoutFilesHasNoReachableContent) {
    auto storage = make_local_storage();
    publish(storage,
            kasumi::history::make_empty_bootstrap(default_test_history_root())
                .value());
    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.reachable_content_ids.empty());
    EXPECT_TRUE(result.contents.empty());
}

TEST(ContentReachabilityTest, SingleReachableFileIsPresent) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha.txt", "alpha")});
    publish(storage, commit);
    const auto identifier = content_id("alpha");
    put_encrypted_payload(
        storage.transport, storage.workspace, identifier, "alpha", "present");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.reachable_content_ids,
              std::vector<std::string>{identifier});
    EXPECT_TRUE(result.missing_content_ids.empty());
    EXPECT_TRUE(result.corrupt_content_ids.empty());
    ASSERT_EQ(result.contents.size(), 1U);
    EXPECT_EQ(result.contents.front().state, ContentObjectState::Present);
    EXPECT_TRUE(result.contents.front().reachable);
}

TEST(ContentReachabilityTest, DuplicateContentInOneCommitIsDeduplicated) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("a.txt", "same"),
                          file_row("b.txt", "same")});
    publish(storage, commit);
    const auto identifier = content_id("same");
    put_encrypted_payload(storage.transport,
                          storage.workspace,
                          identifier,
                          "same",
                          "duplicate-tree");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    ASSERT_EQ(result.contents.size(), 1U);
    ASSERT_EQ(result.contents.front().references.size(), 2U);
    EXPECT_EQ(result.contents.front().references[0].path, "a.txt");
    EXPECT_EQ(result.contents.front().references[1].path, "b.txt");
}

TEST(ContentReachabilityTest, DuplicateContentAcrossCommitsIsDeduplicated) {
    auto storage = make_local_storage();
    const auto first = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("a", "same")});
    const auto second = make_tree_commit(
        1,
        {commit_id(first)},
        {NodeRow{.path = "", .is_directory = true}, file_row("b", "same")});
    const auto r0 = make_test_retention_state(
        first.history_root, commit_id(first), first.height);
    const auto first_published =
        kasumi::application::history_storage::publish_commit(
            storage.transport,
            test_key(),
            first,
            r0,
            kasumi::test::workspace_root(storage.workspace))
            .value();
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport,
        test_key(),
        second,
        r0,
        kasumi::test::workspace_root(storage.workspace)));
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        first_published.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    const auto identifier = content_id("same");
    put_encrypted_payload(storage.transport,
                          storage.workspace,
                          identifier,
                          "same",
                          "duplicate-commits");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    ASSERT_EQ(result.contents.size(), 1U);
    EXPECT_EQ(result.contents.front().references.size(), 2U);
}

TEST(ContentReachabilityTest, DirectoriesDoNotCreateContentReferences) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          NodeRow{.path = "docs", .is_directory = true},
                          file_row("docs/a.txt", "file")});
    publish(storage, commit);
    const auto identifier = content_id("file");
    put_encrypted_payload(
        storage.transport, storage.workspace, identifier, "file", "directory");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.reachable_content_ids,
              std::vector<std::string>{identifier});
}

TEST(ContentReachabilityTest, MissingReachableContentIsReported) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("missing", "missing")});
    publish(storage, commit);
    const auto identifier = content_id("missing");
    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.reachable_content_ids,
              std::vector<std::string>{identifier});
    EXPECT_EQ(result.missing_content_ids, std::vector<std::string>{identifier});
    EXPECT_TRUE(result.corrupt_content_ids.empty());
    EXPECT_EQ(find_content(result, identifier)->state,
              ContentObjectState::Missing);
}

TEST(ContentReachabilityTest, CorruptReachableCiphertextIsReported) {
    auto storage = make_local_storage();
    const auto commit = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("bad", "bad")});
    publish(storage, commit);
    const auto identifier = content_id("bad");
    const auto corrupt =
        kasumi::test::workspace_path(storage.workspace, "corrupt");
    kasumi::test::write_binary(corrupt,
                               {std::byte{0}, std::byte{1}, std::byte{2}});
    ASSERT_TRUE(kasumi::transport::put(storage.transport, corrupt, identifier));

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
    EXPECT_TRUE(result.missing_content_ids.empty());
    EXPECT_EQ(find_content(result, identifier)->state,
              ContentObjectState::Corrupt);
}

TEST(ContentReachabilityTest, ReachableContentHashMismatchIsCorrupt) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("bad", "expected")});
    publish(storage, commit);
    const auto identifier = content_id("expected");
    put_encrypted_payload(storage.transport,
                          storage.workspace,
                          identifier,
                          "changed",
                          "hash-mismatch");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
}

TEST(ContentReachabilityTest, ReachableContentSizeMismatchIsCorrupt) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("bad", "sized", std::uint64_t{99})});
    publish(storage, commit);
    const auto identifier = content_id("sized");
    put_encrypted_payload(storage.transport,
                          storage.workspace,
                          identifier,
                          "sized",
                          "size-mismatch");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
}

TEST(ContentReachabilityTest, ConflictingSizesForSameContentAreRejected) {
    auto storage = make_local_storage();
    const auto first =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("a", "same", std::uint64_t{4})});
    const auto second =
        make_tree_commit(1,
                         {commit_id(first)},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("b", "same", std::uint64_t{9})});
    const auto r0 = make_test_retention_state(
        first.history_root, commit_id(first), first.height);
    const auto first_published =
        kasumi::application::history_storage::publish_commit(
            storage.transport,
            test_key(),
            first,
            r0,
            kasumi::test::workspace_root(storage.workspace))
            .value();
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport,
        test_key(),
        second,
        r0,
        kasumi::test::workspace_root(storage.workspace)));
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        first_published.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);

    const auto history = history_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            storage.transport,
            test_key(),
            history,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::VerificationFailure);
}

TEST(ContentReachabilityTest, ContentReferencedOnlyByOrphanCommitIsOrphan) {
    auto storage = make_local_storage();
    const auto reachable =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto orphan = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("old", "old")});
    publish(storage, reachable);
    const auto orphan_published = publish(storage, orphan);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        orphan_published.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    const auto identifier = content_id("old");
    put_encrypted_payload(
        storage.transport, storage.workspace, identifier, "old", "orphan");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.reachable_content_ids.empty());
    EXPECT_EQ(result.orphan_content_ids, std::vector<std::string>{identifier});
    EXPECT_FALSE(find_content(result, identifier)->reachable);
}

TEST(ContentReachabilityTest, ContentSharedByReachableAndOrphanIsReachable) {
    auto storage = make_local_storage();
    const auto reachable =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("live", "shared")});
    const auto orphan = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("old", "shared")});
    const auto reachable_published = publish(storage, reachable);
    const auto orphan_published = publish(storage, orphan);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        orphan_published.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    const auto identifier = content_id("shared");
    put_encrypted_payload(
        storage.transport, storage.workspace, identifier, "shared", "shared");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.reachable_content_ids,
              std::vector<std::string>{identifier});
    EXPECT_TRUE(result.orphan_content_ids.empty());
    EXPECT_TRUE(find_content(result, identifier)->reachable);
    static_cast<void>(reachable_published);
}

TEST(ContentReachabilityTest, UnreferencedValidContentObjectIsOrphan) {
    auto storage = make_local_storage();
    const auto identifier = content_id("unreferenced");
    put_encrypted_payload(storage.transport,
                          storage.workspace,
                          identifier,
                          "unreferenced",
                          "unreferenced");

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_EQ(result.orphan_content_ids, std::vector<std::string>{identifier});
}

TEST(ContentReachabilityTest, CorruptUnreferencedContentIsStillOrphan) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-corrupt-orphan");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto identifier =
        kasumi::application::history_storage::content_object(
            test_layout(), std::string(64, 'a'));
    state->objects[identifier] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(result.orphan_content_ids, std::vector<std::string>{identifier});
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
    const auto* entry = find_content(result, identifier);
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->reachable);
    EXPECT_EQ(entry->state, ContentObjectState::Corrupt);
}

TEST(ContentReachabilityTest,
     CorruptContentReferencedOnlyByOrphanCommitIsOrphan) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-corrupt-orphan-commit");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto orphan = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("old", "old")});
    const auto reference =
        add_fake_commit(transport, workspace, orphan, "orphan");
    const auto orphan_heads =
        kasumi::application::history_storage::list_remote_head_identifiers(
            transport, test_layout())
            .value();
    ASSERT_EQ(orphan_heads.size(), 1U);
    ASSERT_EQ(kasumi::transport::remove(transport, orphan_heads.front()).value(),
              kasumi::transport::Removal::Removed);
    static_cast<void>(reference);
    const auto identifier = content_id("old");
    state->objects[identifier] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_TRUE(result.reachable_content_ids.empty());
    EXPECT_EQ(result.orphan_content_ids, std::vector<std::string>{identifier});
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
}

TEST(ContentReachabilityTest, ReachableCorruptContentIsNotOrphan) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-reachable-corrupt");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto reachable = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("live", "live")});
    add_fake_commit(transport, workspace, reachable, "reachable");
    const auto identifier = content_id("live");
    state->objects[identifier] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(result.reachable_content_ids,
              std::vector<std::string>{identifier});
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
    EXPECT_TRUE(result.orphan_content_ids.empty());
}

TEST(ContentReachabilityTest,
     SharedReachableAndOrphanCorruptContentIsReachable) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-shared-corrupt");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto reachable =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("live", "shared")});
    const auto orphan = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("old", "shared")});
    add_fake_commit(transport, workspace, reachable, "reachable");
    const auto orphan_reference =
        publish(transport, workspace, orphan);
    ASSERT_EQ(kasumi::transport::remove(transport,
                                        orphan_reference.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    const auto identifier = content_id("shared");
    state->objects[identifier] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(result.reachable_content_ids,
              std::vector<std::string>{identifier});
    EXPECT_EQ(result.corrupt_content_ids, std::vector<std::string>{identifier});
    EXPECT_TRUE(result.orphan_content_ids.empty());
}

TEST(ContentReachabilityTest, OrphanReachabilityDoesNotDependOnPhysicalHealth) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-health-independent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto identifier = content_id("health");
    put_encrypted_payload(
        transport, workspace, identifier, "health", "healthy");

    const auto healthy =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    state->objects[identifier] = {0};
    const auto corrupt =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_TRUE(healthy.reachable_content_ids.empty());
    EXPECT_TRUE(corrupt.reachable_content_ids.empty());
    EXPECT_EQ(healthy.orphan_content_ids, corrupt.orphan_content_ids);
    EXPECT_EQ(healthy.orphan_content_ids, std::vector<std::string>{identifier});
    EXPECT_EQ(find_content(healthy, identifier)->state,
              ContentObjectState::Present);
    EXPECT_EQ(find_content(corrupt, identifier)->state,
              ContentObjectState::Corrupt);
}

TEST(ContentReachabilityTest,
     OrphanContentDisappearingAfterListingRemainsObservedAsOrphan) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-orphan-disappearing");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto identifier =
        kasumi::application::history_storage::content_object(
            test_layout(), std::string(64, 'c'));
    state->objects[identifier] = {0};
    state->disappear_on_get = identifier;

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(result.orphan_content_ids, std::vector<std::string>{identifier});
    EXPECT_TRUE(result.missing_content_ids.empty());
    const auto* entry = find_content(result, identifier);
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->reachable);
    EXPECT_EQ(entry->state, ContentObjectState::Missing);
}

TEST(ContentReachabilityTest,
     CorruptContentAggregateIncludesReachableAndOrphan) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-corrupt-aggregate");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto reachable = make_tree_commit(
        0,
        {},
        {NodeRow{.path = "", .is_directory = true}, file_row("live", "live")});
    add_fake_commit(transport, workspace, reachable, "reachable");
    const auto reachable_id = content_id("live");
    const auto orphan_id = content_id("orphan");
    state->objects[reachable_id] = {0};
    state->objects[orphan_id] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    auto expected_corrupt = std::vector<std::string>{reachable_id, orphan_id};
    std::ranges::sort(expected_corrupt);
    EXPECT_EQ(result.corrupt_content_ids, expected_corrupt);
    EXPECT_EQ(result.orphan_content_ids, std::vector<std::string>{orphan_id});
}

TEST(ContentReachabilityTest, InvalidRootStorageObjectIsUnknown) {
    auto workspace = kasumi::test::make_temp_workspace("content-unknown");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    state->objects["not-a-content-object"] = {0};
    state->objects["foreign/object"] = {0};
    state->objects["tmp/object"] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(result.unknown_storage_objects,
              (std::vector<std::string>{
                  "foreign/object", "not-a-content-object", "tmp/object"}));
    EXPECT_TRUE(result.orphan_content_ids.empty());
}

TEST(ContentReachabilityTest, HistoryObjectsAreExcludedFromContentInventory) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-history-excluded");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    state->objects[layout.commits_prefix + "garbage"] = {0};
    state->objects[layout.heads_prefix + "garbage"] = {0};

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_TRUE(result.unknown_storage_objects.empty());
    EXPECT_TRUE(result.contents.empty());
}

TEST(ContentReachabilityTest,
     ReachableContentDisappearingAfterListingIsMissing) {
    auto workspace = kasumi::test::make_temp_workspace("content-disappearing");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    const auto commit_ref =
        add_fake_commit(transport, workspace, commit, "commit");
    const auto identifier = content_id("alpha");
    state->objects[identifier] = {0};
    state->disappear_on_get = identifier;
    static_cast<void>(commit_ref);

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(result.missing_content_ids, std::vector<std::string>{identifier});
    EXPECT_TRUE(result.corrupt_content_ids.empty());
}

TEST(ContentReachabilityTest, TransportFailureIsNotReportedAsMissing) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-transport-failure");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    add_fake_commit(transport, workspace, commit, "commit");
    state->objects[content_id("alpha")] = {0};
    state->fail_content_get = true;

    const auto history =
        history_inventory(transport, kasumi::test::workspace_root(workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            transport,
            test_key(),
            history,
            kasumi::test::workspace_root(workspace),
            true);
    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(result.error().code == ErrorCode::TransportFailure);
}

TEST(ContentReachabilityTest, ContentInventoryIsReadOnly) {
    auto workspace = kasumi::test::make_temp_workspace("content-read-only");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    add_fake_commit(transport, workspace, commit, "commit");
    const auto identifier = content_id("alpha");
    put_encrypted_payload(transport, workspace, identifier, "alpha", "content");
    state->put_count = 0;
    state->remove_count = 0;
    const auto before = state->objects;

    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.contents.empty());
    EXPECT_EQ(state->objects, before);
    EXPECT_EQ(state->put_count, 0U);
    EXPECT_EQ(state->remove_count, 0U);
}

TEST(ContentReachabilityTest,
     ContentInventoryIsDeterministicAcrossListingOrder) {
    auto workspace = kasumi::test::make_temp_workspace("content-order");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("a", "a"),
                          file_row("b", "b")});
    add_fake_commit(transport, workspace, commit, "commit");
    put_encrypted_payload(transport, workspace, content_id("a"), "a", "a");
    put_encrypted_payload(transport, workspace, content_id("b"), "b", "b");

    const auto first =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    state->reverse_listing = true;
    const auto second =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    EXPECT_EQ(first.reachable_content_ids, second.reachable_content_ids);
    EXPECT_EQ(first.missing_content_ids, second.missing_content_ids);
    EXPECT_EQ(first.corrupt_content_ids, second.corrupt_content_ids);
    EXPECT_EQ(first.orphan_content_ids, second.orphan_content_ids);
    EXPECT_EQ(first.unknown_storage_objects, second.unknown_storage_objects);
    ASSERT_EQ(first.contents.size(), second.contents.size());
    for (std::size_t index = 0; index < first.contents.size(); ++index) {
        EXPECT_EQ(first.contents[index].content_id,
                  second.contents[index].content_id);
        EXPECT_EQ(first.contents[index].state, second.contents[index].state);
        EXPECT_EQ(first.contents[index].references,
                  second.contents[index].references);
    }
}

TEST(ContentReachabilityTest,
     ObservedIdentifiersExcludeObjectsPublishedAfterTheSnapshot) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-observed-identifiers");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    add_fake_commit(transport, workspace, commit, "commit");
    put_encrypted_payload(
        transport, workspace, content_id("alpha"), "alpha", "alpha");
    const auto identifiers = kasumi::transport::list(transport);
    ASSERT_TRUE(identifiers.has_value());

    const auto late_content = content_id("late");
    put_encrypted_payload(transport, workspace, late_content, "late", "late");
    state->full_list_count = 0;
    state->prefix_list_count = 0;

    const auto history =
        kasumi::application::history_storage::inventory_reachability(
            transport,
            test_key(),
            *identifiers,
            kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(history.has_value()) << history.error().detail;
    const auto contents =
        kasumi::application::history_storage::inventory_content_reachability(
            transport,
            test_key(),
            *identifiers,
            *history,
            kasumi::test::workspace_root(workspace));

    ASSERT_TRUE(contents.has_value()) << contents.error().detail;
    EXPECT_EQ(find_content(*contents, late_content), nullptr);
    EXPECT_EQ(state->full_list_count, 0U);
    EXPECT_EQ(state->prefix_list_count, 0U);
}

TEST(ContentReachabilityTest, ContentInventoryCleansWorkspaceAfterSuccess) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-cleanup-success");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    add_fake_commit(transport, workspace, commit, "commit");
    put_encrypted_payload(
        transport, workspace, content_id("alpha"), "alpha", "alpha");
    const auto result =
        content_inventory(transport, kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.contents.empty());
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

TEST(ContentReachabilityTest, ContentInventoryCleansWorkspaceAfterFailure) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-cleanup-failure");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    add_fake_commit(transport, workspace, commit, "commit");
    state->objects[content_id("alpha")] = {0};
    state->fail_content_get = true;
    const auto history =
        history_inventory(transport, kasumi::test::workspace_root(workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            transport,
            test_key(),
            history,
            kasumi::test::workspace_root(workspace),
            true);
    EXPECT_FALSE(result.has_value());
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

TEST(ContentReachabilityTest,
     ContentInventoryWithoutPayloadAuditSkipsPayloadDownloads) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-no-audit-downloads");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("alpha", "alpha")});
    add_fake_commit(transport, workspace, commit, "commit");
    state->objects[content_id("alpha")] = {0};
    state->fail_content_get = true;

    const auto history =
        history_inventory(transport, kasumi::test::workspace_root(workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            transport,
            test_key(),
            history,
            kasumi::test::workspace_root(workspace),
            false);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->reachable_content_ids,
              std::vector<std::string>{content_id("alpha")});
    EXPECT_TRUE(result->missing_content_ids.empty());
    EXPECT_TRUE(result->corrupt_content_ids.empty());
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

TEST(ContentReachabilityTest,
     EquivalenceDuplicateIdentifiersInPhysicalListing) {
    auto storage = make_local_storage();
    const auto commit =
        make_tree_commit(0,
                         {},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("a.txt", "content_a")});
    publish(storage, commit);

    const auto id_a = content_id("content_a");
    const auto id_o = content_id("orphan_x");

    std::vector<std::string> identifiers = {id_a, id_o, id_a, id_o, id_a};
    const auto history = history_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            storage.transport,
            test_key(),
            identifiers,
            history,
            kasumi::test::workspace_root(storage.workspace),
            false);
    ASSERT_TRUE(result.has_value());

    EXPECT_EQ(result->reachable_content_ids, std::vector<std::string>{id_a});
    EXPECT_EQ(result->orphan_content_ids, std::vector<std::string>{id_o});
    ASSERT_EQ(result->contents.size(), 2U);
    EXPECT_EQ(result->contents[0].content_id, std::min(id_a, id_o));
    EXPECT_EQ(result->contents[1].content_id, std::max(id_a, id_o));
}

TEST(ContentReachabilityTest, EquivalenceSharedContentAcrossBranches) {
    auto storage = make_local_storage();
    const auto base =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto r0 = make_test_retention_state(
        base.history_root, commit_id(base), base.height);
    const auto commit_a =
        make_tree_commit(1,
                         {commit_id(base)},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("shared.txt", "common_payload")});
    const auto commit_b =
        make_tree_commit(1,
                         {commit_id(base)},
                         {NodeRow{.path = "", .is_directory = true},
                          file_row("shared_alias.txt", "common_payload")});
    const auto root = kasumi::test::workspace_root(storage.workspace);
    const auto base_pub =
        kasumi::application::history_storage::publish_commit(
            storage.transport, test_key(), base, r0, root)
            .value();
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), commit_a, r0, root));
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), commit_b, r0, root));
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        base_pub.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);

    const auto id_shared = content_id("common_payload");
    std::vector<std::string> identifiers = {id_shared};
    const auto history = history_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            storage.transport,
            test_key(),
            identifiers,
            history,
            kasumi::test::workspace_root(storage.workspace),
            false);
    ASSERT_TRUE(result.has_value());

    EXPECT_EQ(result->reachable_content_ids,
              std::vector<std::string>{id_shared});
    ASSERT_EQ(result->contents.size(), 1U);
    EXPECT_EQ(result->contents.front().references.size(), 2U);
}

TEST(ContentReachabilityTest, EquivalenceTransportListingFailureReported) {
    auto workspace = kasumi::test::make_temp_workspace("listing-fail");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto history =
        history_inventory(transport, kasumi::test::workspace_root(workspace));

    transport.storage.list = [](void*) -> kasumi::transport::ListingResult {
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "injected list error"});
    };

    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            transport,
            test_key(),
            history,
            kasumi::test::workspace_root(workspace),
            false);
    EXPECT_FALSE(result.has_value());
}

TEST(ContentReachabilityTest, EquivalenceInvalidReachableCommitTreeFails) {
    auto storage = make_local_storage();
    ReachabilityInventory history;
    kasumi::application::history_storage::ReachabilityCommit bad_commit{
        .commit_id =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .valid = true,
        .reachable = true,
        .parents = {},
        .tree = kasumi::history::Commit{
            .history_root = default_test_history_root(),
            .height = 0,
            .created_at = 0,
            .parents = {},
            .tree = Snapshot{.rows = {NodeRow{.path = "orphan_dir/file.txt",
                                              .is_directory = false}}}}};
    history.commits.push_back(std::move(bad_commit));

    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            storage.transport,
            test_key(),
            std::span<const std::string>{},
            history,
            kasumi::test::workspace_root(storage.workspace),
            false);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code,
              kasumi::application::history_storage::ErrorCode::InvalidCommit);
}

TEST(ContentReachabilityTest,
     EquivalenceLargeListingMaintainsOrderAndUniqueness) {
    auto storage = make_local_storage();
    std::vector<NodeRow> rows;
    rows.push_back(NodeRow{.path = "", .is_directory = true});
    for (std::size_t i = 0; i < 100; ++i) {
        rows.push_back(
            file_row("f" + std::to_string(i), "c" + std::to_string(i)));
    }
    const auto commit = make_tree_commit(0, {}, std::move(rows));
    publish(storage, commit);

    std::vector<std::string> identifiers;
    identifiers.reserve(300);
    for (std::size_t i = 0; i < 100; ++i) {
        identifiers.push_back(content_id("c" + std::to_string(i)));
    }
    for (std::size_t i = 0; i < 50; ++i) {
        identifiers.push_back(content_id("orph_" + std::to_string(i)));
    }
    for (std::size_t i = 0; i < 10; ++i) {
        identifiers.push_back("unknown_obj_" + std::to_string(i));
    }
    identifiers.insert(
        identifiers.end(), identifiers.begin(), identifiers.begin() + 30);
    std::ranges::reverse(identifiers);

    const auto history = history_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            storage.transport,
            test_key(),
            identifiers,
            history,
            kasumi::test::workspace_root(storage.workspace),
            false);
    ASSERT_TRUE(result.has_value());

    EXPECT_TRUE(std::ranges::is_sorted(result->reachable_content_ids));
    EXPECT_TRUE(std::ranges::is_sorted(result->orphan_content_ids));
    EXPECT_TRUE(std::ranges::is_sorted(result->unknown_storage_objects));
    EXPECT_TRUE(std::ranges::is_sorted(
        result->contents, {}, &ContentEntry::content_id));

    EXPECT_EQ(result->reachable_content_ids.size(), 100U);
    EXPECT_EQ(result->orphan_content_ids.size(), 50U);
    EXPECT_EQ(result->unknown_storage_objects.size(), 10U);
    EXPECT_EQ(result->contents.size(), 150U);
}

TEST(ContentReachabilityTest,
     RepeatedHistoryReferencesCountAsOnePhysicalObject) {
    constexpr std::size_t commit_count = 205;
    constexpr std::size_t chunks_per_file = 5000;
    static_assert(commit_count * chunks_per_file > 1'000'000);
    auto storage = make_local_storage();
    const auto chunk_hash = kasumi::hasher::hash_string("chunk");
    auto row = file_row("shared.bin", "logical file");
    row.size = 5U * chunks_per_file;
    auto commit = make_tree_commit(
        0, {}, {NodeRow{.path = "", .is_directory = true}, row});
    commit.storage.chunked_files.push_back({
        .file_hash = row.hash,
        .file_size = row.size,
        .chunks = std::vector(chunks_per_file,
                              kasumi::history::ChunkSlice{chunk_hash, 5}),
    });
    ReachabilityInventory history;
    for (std::size_t index = 0; index < commit_count; ++index) {
        commit.height = index;
        history.commits.push_back({.commit_id = commit_id(commit),
                                   .valid = true,
                                   .reachable = true,
                                   .tree = commit});
    }
    const std::string chunk_obj =
        kasumi::application::history_storage::content_object(
            test_layout(),
            kasumi::crypto::content_identifier(test_key(), chunk_hash));
    const std::string anchor_obj =
        kasumi::application::history_storage::content_object(
            test_layout(),
            kasumi::crypto::anchor_identifier(test_key(), row.hash));
    std::vector<std::string> expected{anchor_obj, chunk_obj};
    std::ranges::sort(expected);
    const std::vector<std::string> identifiers{anchor_obj, chunk_obj};
    const auto result =
        kasumi::application::history_storage::inventory_content_reachability(
            storage.transport,
            test_key(),
            identifiers,
            history,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(result) << result.error().detail;
    EXPECT_EQ(result->reachable_content_ids, expected);
    ASSERT_EQ(result->contents.size(), 2U);
    EXPECT_EQ(result->contents[0].references.size(), commit_count);
    EXPECT_EQ(result->contents[1].references.size(), commit_count);
    EXPECT_TRUE(result->missing_content_ids.empty());
}

TEST(ContentReachabilityTest, FastCdcAnchorAndChunksAuditWithK2PurposeSeparation) {
    auto storage = make_local_storage();
    const std::string chunk_a = "aaaaaa";
    const std::string chunk_b = "bb";
    const std::string full_file = chunk_a + chunk_b;
    const auto raw_path =
        kasumi::test::workspace_path(storage.workspace, "big.bin");
    kasumi::test::write_text(raw_path, full_file);

    const auto file_hash = kasumi::hasher::hash_string(full_file);
    const auto hash_a = kasumi::hasher::hash_string(chunk_a);
    const auto hash_b = kasumi::hasher::hash_string(chunk_b);
    const kasumi::crypto::pack::FastCdcResult fastcdc{
        .file_hash = file_hash,
        .file_size = full_file.size(),
        .chunks =
            {
                {.hash = hash_a,
                 .offset = 0,
                 .size = static_cast<std::uint32_t>(chunk_a.size())},
                {.hash = hash_b,
                 .offset = chunk_a.size(),
                 .size = static_cast<std::uint32_t>(chunk_b.size())},
            },
    };
    const auto anchor_enc =
        kasumi::test::workspace_path(storage.workspace, "anchor.enc");
    const auto anchor_res = kasumi::crypto::pack::write_encrypted_anchor(
        raw_path, fastcdc, "big.bin", anchor_enc, test_key());
    ASSERT_TRUE(anchor_res.has_value()) << anchor_res.error();
    // Smallest chunk is index 1 ("bb").
    EXPECT_EQ(anchor_res->anchor_index, 1U);

    const auto chunk_a_enc =
        kasumi::test::workspace_path(storage.workspace, "chunk_a.enc");
    ASSERT_TRUE(kasumi::crypto::pack::encrypt_file_slice_with_hashes(
        raw_path, 0, static_cast<std::uint32_t>(chunk_a.size()), hash_a,
        chunk_a_enc, test_key()));

    const auto anchor_id = kasumi::application::history_storage::content_object(
        test_layout(), kasumi::crypto::anchor_identifier(test_key(), file_hash));
    const auto chunk_a_id =
        kasumi::application::history_storage::content_object(
            test_layout(), kasumi::crypto::content_identifier(test_key(), hash_a));
    ASSERT_TRUE(
        kasumi::transport::put(storage.transport, anchor_enc, anchor_id));
    ASSERT_TRUE(
        kasumi::transport::put(storage.transport, chunk_a_enc, chunk_a_id));

    NodeRow row{.path = "big.bin",
                .hash = file_hash,
                .size = full_file.size(),
                .is_directory = false};
    auto commit = make_tree_commit(
        0, {}, {NodeRow{.path = "", .is_directory = true}, row});
    commit.storage.chunked_files.push_back({
        .file_hash = file_hash,
        .file_size = full_file.size(),
        .chunks = {{.hash = hash_a,
                    .size = static_cast<std::uint32_t>(chunk_a.size())},
                   {.hash = hash_b,
                    .size = static_cast<std::uint32_t>(chunk_b.size())}},
    });
    publish(storage, commit);

    const auto result = content_inventory(
        storage.transport, kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.missing_content_ids.empty());
    EXPECT_TRUE(result.corrupt_content_ids.empty());
    EXPECT_EQ(result.contents.size(), 2U);
    EXPECT_EQ(find_content(result, anchor_id)->state,
              ContentObjectState::Present);
    EXPECT_EQ(find_content(result, chunk_a_id)->state,
              ContentObjectState::Present);
}

} // namespace
