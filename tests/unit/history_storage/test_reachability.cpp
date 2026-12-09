#include "history_storage/commit_cache.hpp"
#include "history_storage/reachability.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/history_storage.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <span>

namespace {

using kasumi::application::history_storage::ReachabilityInventory;
using kasumi::application::history_storage::ReachabilityMarkerState;
using kasumi::application::history_storage::ReachabilityVariant;
using kasumi::application::history_storage::VariantState;
namespace retention = kasumi::application::history_storage::retention;

Commit make_bootstrap_commit() {
    return kasumi::history::make_empty_bootstrap(default_test_history_root())
        .value();
}

HeadReference add_fake_commit(kasumi::transport::Transport& transport,
                              TempWorkspace& workspace,
                              const Commit& commit,
                              std::string_view suffix,
                              bool add_head = true,
                              std::optional<retention::RetentionState> custom_ret =
                                  std::nullopt) {
    const auto key = test_key();
    const auto canonical = kasumi::history::serialize(commit).value();
    const auto prefix = std::string{suffix};
    const auto plaintext =
        kasumi::test::workspace_path(workspace, prefix + ".plain");
    const auto ciphertext =
        kasumi::test::workspace_path(workspace, prefix + ".cipher");
    kasumi::test::write_binary(plaintext, std::as_bytes(std::span{canonical}));
    EXPECT_TRUE(kasumi::crypto::encrypt_file(
        plaintext, ciphertext, key, kasumi::crypto::FilePurpose::History));
    const auto hash = kasumi::crypto::content::hash_file(ciphertext).value();
    HeadReference reference{
        .commit_id = kasumi::crypto::commit_identifier(key, canonical),
        .ciphertext_id = kasumi::hash_hex(hash)};
    EXPECT_TRUE(
        kasumi::transport::put(transport, ciphertext, object_path(reference)));
    if (add_head) {
        const auto ret = custom_ret.value_or(make_test_retention_state(
            commit.history_root, reference.commit_id, commit.height));
        const auto sealed = seal_test_head(reference, ret);
        const auto head_file =
            kasumi::test::workspace_path(workspace, prefix + ".head");
        kasumi::test::write_binary(head_file,
                                   std::as_bytes(std::span{sealed.bytes}));
        EXPECT_TRUE(kasumi::transport::put(
            transport,
            head_file,
            kasumi::application::history_storage::head_object(
                test_layout(), sealed.reference)));
    }
    return reference;
}

HeadReference add_fake_payload(
    kasumi::transport::Transport& transport,
    TempWorkspace& workspace,
    std::string_view commit_identifier,
    std::span<const std::uint8_t> payload,
    std::string_view suffix,
    bool add_head = true,
    std::optional<retention::RetentionState> custom_ret = std::nullopt) {
    const auto key = test_key();
    const auto prefix = std::string{suffix};
    const auto plaintext =
        kasumi::test::workspace_path(workspace, prefix + ".plain");
    const auto ciphertext =
        kasumi::test::workspace_path(workspace, prefix + ".cipher");
    kasumi::test::write_binary(plaintext, std::as_bytes(payload));
    EXPECT_TRUE(kasumi::crypto::encrypt_file(
        plaintext, ciphertext, key, kasumi::crypto::FilePurpose::History));
    const auto hash = kasumi::crypto::content::hash_file(ciphertext).value();
    HeadReference reference{
        .commit_id = std::string{commit_identifier},
        .ciphertext_id = kasumi::hash_hex(hash)};
    EXPECT_TRUE(
        kasumi::transport::put(transport, ciphertext, object_path(reference)));
    if (add_head) {
        const auto ret = custom_ret.value_or(make_test_retention_state(
            default_test_history_root(), reference.commit_id, 0));
        const auto sealed = seal_test_head(reference, ret);
        const auto head_file =
            kasumi::test::workspace_path(workspace, prefix + ".head");
        kasumi::test::write_binary(head_file,
                                   std::as_bytes(std::span{sealed.bytes}));
        EXPECT_TRUE(kasumi::transport::put(
            transport,
            head_file,
            kasumi::application::history_storage::head_object(
                test_layout(), sealed.reference)));
    }
    return reference;
}

std::string add_fake_head(FakeState& state,
                          const HeadReference& reference,
                          std::optional<retention::RetentionState> custom_ret =
                              std::nullopt) {
    const auto ret = custom_ret.value_or(make_test_retention_state(
        default_test_history_root(), reference.commit_id, 0));
    const auto sealed = seal_test_head(reference, ret);
    const auto id = kasumi::application::history_storage::head_object(
        test_layout(), sealed.reference);
    state.objects[id] = sealed.bytes;
    return id;
}

const kasumi::application::history_storage::ReachabilityCommit*
find_commit(const ReachabilityInventory& inventory, std::string_view id) {
    const auto found =
        std::ranges::find_if(inventory.commits, [id](const auto& commit) {
            return commit.commit_id == id;
        });
    return found == inventory.commits.end() ? nullptr : &*found;
}

const ReachabilityVariant* find_variant(
    const kasumi::application::history_storage::ReachabilityCommit& commit,
    const HeadReference& reference) {
    const auto found = std::ranges::find(
        commit.variants, reference, &ReachabilityVariant::reference);
    return found == commit.variants.end() ? nullptr : &*found;
}

ReachabilityInventory inventory(LocalStorage& storage) {
    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.has_value()) << result.error().detail;
    return result ? *result : ReachabilityInventory{};
}

ReachabilityInventory fake_inventory(kasumi::transport::Transport& transport,
                                     TempWorkspace& workspace) {
    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    EXPECT_TRUE(result.has_value()) << result.error().detail;
    return result ? *result : ReachabilityInventory{};
}

TEST(ReachabilityTest, EmptyHistoryProducesEmptyReachabilityInventory) {
    static_cast<void>(&load);
    auto storage = make_local_storage();
    const auto result = inventory(storage);
    EXPECT_TRUE(result.logical_heads.empty());
    EXPECT_TRUE(result.reachable_commits.empty());
    EXPECT_TRUE(result.orphan_commits.empty());
    EXPECT_TRUE(result.unknown_history_objects.empty());
}

TEST(ReachabilityTest, BootstrapCommitIsReachableFromSingleHead) {
    auto storage = make_local_storage();
    const auto commit = make_bootstrap_commit();
    const auto published = publish(storage, commit);
    const auto result = inventory(storage);
    ASSERT_EQ(result.logical_heads,
              std::vector<std::string>{published.head.commit_id});
    ASSERT_EQ(result.reachable_commits,
              std::vector<std::string>{published.head.commit_id});
    EXPECT_TRUE(result.orphan_commits.empty());
    EXPECT_EQ(result.history_root, default_test_history_root());
    EXPECT_TRUE(result.latest_retention.has_value());
    const auto* entry = find_commit(result, published.head.commit_id);
    ASSERT_NE(entry, nullptr);
    EXPECT_TRUE(entry->valid);
    EXPECT_TRUE(entry->reachable);
    ASSERT_EQ(entry->variants.size(), 1U);
    EXPECT_EQ(entry->variants.front().state, VariantState::Valid);
    EXPECT_EQ(result.markers.front().state, ReachabilityMarkerState::Valid);
}

TEST(ReachabilityTest, LinearHistoryMarksEveryAncestorReachable) {
    auto storage = make_local_storage();
    const auto base = make_bootstrap_commit();
    const auto child =
        make_commit(1, {commit_id(base)}, "child.txt", "child").value();
    const auto tip =
        make_commit(2, {commit_id(child)}, "tip.txt", "tip").value();
    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(base), 0);
    const auto first = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), base, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto second = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), child, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto third = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), tip, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    ASSERT_EQ(
        kasumi::transport::remove(storage.transport, first.head_object_id)
            .value(),
        kasumi::transport::Removal::Removed);
    ASSERT_EQ(
        kasumi::transport::remove(storage.transport, second.head_object_id)
            .value(),
        kasumi::transport::Removal::Removed);
    const auto result = inventory(storage);
    auto expected_reachable = std::vector<std::string>{
        commit_id(base), commit_id(child), commit_id(tip)};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.logical_heads,
              std::vector<std::string>{third.head.commit_id});
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_TRUE(result.orphan_commits.empty());
}

TEST(ReachabilityTest, MultiHeadSharesReachableAncestors) {
    auto storage = make_local_storage();
    const auto base = make_bootstrap_commit();
    const auto left =
        make_commit(1, {commit_id(base)}, "left.txt", "left").value();
    const auto right =
        make_commit(1, {commit_id(base)}, "right.txt", "right").value();
    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(base), 0);
    const auto base_ref = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), base, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto left_ref = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), left, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto right_ref = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), right, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    ASSERT_EQ(
        kasumi::transport::remove(storage.transport, base_ref.head_object_id)
            .value(),
        kasumi::transport::Removal::Removed);
    const auto result = inventory(storage);
    auto expected_heads = std::vector<std::string>{left_ref.head.commit_id,
                                                   right_ref.head.commit_id};
    auto expected_reachable = std::vector<std::string>{
        commit_id(base), commit_id(left), commit_id(right)};
    std::ranges::sort(expected_heads);
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.logical_heads, expected_heads);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(std::ranges::count(result.reachable_commits, commit_id(base)), 1);
}

TEST(ReachabilityTest, UnmarkedValidCommitIsOrphan) {
    auto storage = make_local_storage();
    const auto reachable = make_bootstrap_commit();
    const auto orphan = make_commit(0, {}, "orphan.txt", "orphan").value();
    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(reachable), 0);
    const auto reachable_ref =
        kasumi::application::history_storage::publish_commit(
            storage.transport, test_key(), reachable, r0,
            kasumi::test::workspace_root(storage.workspace)).value();
    const auto orphan_ref = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), orphan, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        orphan_ref.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    const auto result = inventory(storage);
    EXPECT_EQ(result.reachable_commits,
              std::vector<std::string>{reachable_ref.head.commit_id});
    EXPECT_EQ(result.orphan_commits,
              std::vector<std::string>{orphan_ref.head.commit_id});
}

TEST(ReachabilityTest, UnmarkedValidChainIsOrphan) {
    auto storage = make_local_storage();
    const auto first = make_bootstrap_commit();
    const auto second =
        make_commit(1, {commit_id(first)}, "second", "2").value();
    const auto first_ref = publish(storage, first);
    const auto second_ref = publish(storage, second);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        first_ref.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        second_ref.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);
    const auto result = inventory(storage);
    EXPECT_TRUE(result.reachable_commits.empty());
    std::vector<std::string> expected_orphans{commit_id(first),
                                              commit_id(second)};
    std::ranges::sort(expected_orphans);
    EXPECT_EQ(result.orphan_commits, expected_orphans);
}

TEST(ReachabilityTest, ReachableCommitReportsMissingParent) {
    auto storage = make_local_storage();
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport,
        test_key(),
        anchor,
        r0,
        kasumi::test::workspace_root(storage.workspace)));
    const auto missing = std::string(64, 'a');
    const auto child =
        make_commit(1, {anchor_id, missing}, "child.txt", "child").value();
    const auto child_pub =
        kasumi::application::history_storage::publish_commit(
            storage.transport,
            test_key(),
            child,
            r0,
            kasumi::test::workspace_root(storage.workspace))
            .value();
    const auto result = inventory(storage);
    std::vector<std::string> expected_reachable{anchor_id,
                                                child_pub.head.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.missing_parent_ids, std::vector<std::string>{missing});
    EXPECT_TRUE(result.invalid_parent_ids.empty());
}

TEST(ReachabilityTest, ParentWithOnlyMissingHeadVariantIsMissing) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-missing-head-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto parent =
        make_commit(1, {anchor_id}, "parent", "parent").value();
    const HeadReference missing{commit_id(parent), std::string(64, 'a')};
    const auto child =
        make_commit(2, {anchor_id, missing.commit_id}, "child", "child")
            .value();
    add_fake_head(*state, missing, r0);
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected_reachable{anchor_id, child_ref.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.missing_parent_ids,
              std::vector<std::string>{missing.commit_id});
    EXPECT_TRUE(result.invalid_parent_ids.empty());
    const auto* entry = find_commit(result, missing.commit_id);
    ASSERT_NE(entry, nullptr);
    ASSERT_NE(find_variant(*entry, missing), nullptr);
    EXPECT_EQ(find_variant(*entry, missing)->state, VariantState::Missing);
    const auto marker =
        std::ranges::find_if(result.markers, [&missing](const auto& value) {
            return value.reference.has_value() &&
                   value.reference->commit_id == missing.commit_id &&
                   value.reference->ciphertext_id == missing.ciphertext_id;
        });
    ASSERT_NE(marker, result.markers.end());
    EXPECT_EQ(marker->state, ReachabilityMarkerState::MissingCommit);
}

TEST(ReachabilityTest, MultipleMissingVariantsRemainMissingParent) {
    auto workspace = kasumi::test::make_temp_workspace(
        "reachability-multiple-missing-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto parent =
        make_commit(1, {anchor_id}, "parent", "parent").value();
    const HeadReference first{commit_id(parent), std::string(64, 'a')};
    const HeadReference second{commit_id(parent), std::string(64, 'b')};
    add_fake_head(*state, first, r0);
    add_fake_head(*state, second, r0);
    const auto child =
        make_commit(2, {anchor_id, first.commit_id}, "child", "child").value();
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected_reachable{anchor_id, child_ref.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.missing_parent_ids,
              std::vector<std::string>{first.commit_id});
    EXPECT_TRUE(result.invalid_parent_ids.empty());
    const auto* entry = find_commit(result, first.commit_id);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->variants.size(), 2U);
    EXPECT_EQ(find_variant(*entry, first)->state, VariantState::Missing);
    EXPECT_EQ(find_variant(*entry, second)->state, VariantState::Missing);
}

TEST(ReachabilityTest, InvalidCiphertextParentIsInvalid) {
    auto workspace = kasumi::test::make_temp_workspace(
        "reachability-invalid-ciphertext-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto parent =
        make_commit(1, {anchor_id}, "parent", "parent").value();
    const HeadReference invalid{commit_id(parent), std::string(64, 'a')};
    state->objects[object_path(invalid)] = {0};
    const auto child =
        make_commit(2, {anchor_id, invalid.commit_id}, "child", "child")
            .value();
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected_reachable{anchor_id, child_ref.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.invalid_parent_ids,
              std::vector<std::string>{invalid.commit_id});
    EXPECT_TRUE(result.missing_parent_ids.empty());
    EXPECT_EQ(
        find_variant(*find_commit(result, invalid.commit_id), invalid)->state,
        VariantState::InvalidCiphertext);
}

TEST(ReachabilityTest, InvalidCommitParentIsInvalid) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-invalid-commit-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto parent =
        make_commit(1, {anchor_id}, "parent", "parent").value();
    const std::array<std::uint8_t, 3> payload{1, 2, 3};
    const auto invalid = add_fake_payload(
        transport, workspace, commit_id(parent), payload, "invalid", false);
    const auto child =
        make_commit(2, {anchor_id, invalid.commit_id}, "child", "child")
            .value();
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected_reachable{anchor_id, child_ref.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.invalid_parent_ids,
              std::vector<std::string>{invalid.commit_id});
    EXPECT_TRUE(result.missing_parent_ids.empty());
    EXPECT_EQ(
        find_variant(*find_commit(result, invalid.commit_id), invalid)->state,
        VariantState::InvalidCommit);
}

TEST(ReachabilityTest, MissingAndInvalidVariantsProduceInvalidParent) {
    auto workspace = kasumi::test::make_temp_workspace(
        "reachability-missing-invalid-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto parent =
        make_commit(1, {anchor_id}, "parent", "parent").value();
    const HeadReference missing{commit_id(parent), std::string(64, 'a')};
    const HeadReference invalid{commit_id(parent), std::string(64, 'b')};
    state->objects[object_path(invalid)] = {0};
    const auto child =
        make_commit(2, {anchor_id, commit_id(parent)}, "child", "child")
            .value();
    add_fake_head(*state, missing, r0);
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected_reachable{anchor_id, child_ref.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.invalid_parent_ids,
              std::vector<std::string>{missing.commit_id});
    EXPECT_TRUE(result.missing_parent_ids.empty());
    static_cast<void>(invalid);
}

TEST(ReachabilityTest, MissingAndValidVariantsProduceValidParent) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-missing-valid-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto parent = make_bootstrap_commit();
    const HeadReference missing{commit_id(parent), std::string(64, 'a')};
    const auto r0 = make_test_retention_state(
        default_test_history_root(), missing.commit_id, 0);
    add_fake_head(*state, missing, r0);
    const auto valid =
        add_fake_commit(transport, workspace, parent, "valid", false);
    const auto child =
        make_commit(1, {valid.commit_id}, "child", "child").value();
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    auto expected_reachable =
        std::vector<std::string>{child_ref.commit_id, valid.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_TRUE(result.missing_parent_ids.empty());
    EXPECT_TRUE(result.invalid_parent_ids.empty());
    EXPECT_EQ(
        find_variant(*find_commit(result, valid.commit_id), missing)->state,
        VariantState::Missing);
    EXPECT_EQ(find_variant(*find_commit(result, valid.commit_id), valid)->state,
              VariantState::Valid);
}

TEST(ReachabilityTest, InvalidAndValidVariantsProduceValidParent) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-invalid-valid-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto parent = make_bootstrap_commit();
    const std::array<std::uint8_t, 3> payload{1, 2, 3};
    const auto invalid = add_fake_payload(
        transport, workspace, commit_id(parent), payload, "invalid", false);
    const auto valid =
        add_fake_commit(transport, workspace, parent, "valid", false);
    const auto r0 = make_test_retention_state(
        default_test_history_root(), valid.commit_id, 0);
    const auto child =
        make_commit(1, {valid.commit_id}, "child", "child").value();
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);

    const auto result = fake_inventory(transport, workspace);
    auto expected_reachable =
        std::vector<std::string>{child_ref.commit_id, valid.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_TRUE(result.missing_parent_ids.empty());
    EXPECT_TRUE(result.invalid_parent_ids.empty());
    EXPECT_EQ(
        find_variant(*find_commit(result, valid.commit_id), invalid)->state,
        VariantState::InvalidCommit);
    EXPECT_EQ(find_variant(*find_commit(result, valid.commit_id), valid)->state,
              VariantState::Valid);
}

TEST(ReachabilityTest, ParentDisappearingAfterListingIsMissing) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-disappearing-parent");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto parent =
        make_commit(1, {anchor_id}, "parent", "parent").value();
    const HeadReference disappearing{commit_id(parent), std::string(64, 'a')};
    state->objects[object_path(disappearing)] = {0};
    const auto child =
        make_commit(2, {anchor_id, disappearing.commit_id}, "child", "child")
            .value();
    const auto child_ref =
        add_fake_commit(transport, workspace, child, "child", true, r0);
    state->disappear_on_get = object_path(disappearing);

    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected_reachable{anchor_id, child_ref.commit_id};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result.reachable_commits, expected_reachable);
    EXPECT_EQ(result.missing_parent_ids,
              std::vector<std::string>{disappearing.commit_id});
    EXPECT_TRUE(result.invalid_parent_ids.empty());
    EXPECT_EQ(
        find_variant(*find_commit(result, disappearing.commit_id), disappearing)
            ->state,
        VariantState::Missing);
}

TEST(ReachabilityTest, MultipleCiphertextVariantsAreClassified) {
    auto storage = make_local_storage();
    const auto commit = make_bootstrap_commit();
    const auto first = add_variant(storage, commit);
    const auto second = add_variant(storage, commit);
    const auto result = inventory(storage);
    const auto* entry = find_commit(result, first.commit_id);
    ASSERT_NE(entry, nullptr);
    ASSERT_EQ(entry->variants.size(), 2U);
    EXPECT_EQ(find_variant(*entry, first)->state, VariantState::Valid);
    EXPECT_EQ(find_variant(*entry, second)->state, VariantState::Valid);
    EXPECT_EQ(result.logical_heads, std::vector<std::string>{first.commit_id});
}

TEST(ReachabilityTest, HeadReferencingInvalidVariantIsNotLogicalHead) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-invalid-variant");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto commit = make_commit(1, {anchor_id}, "branch", "branch").value();
    const auto valid =
        add_fake_commit(transport, workspace, commit, "valid", false);
    const auto invalid = HeadReference{valid.commit_id, std::string(64, 'b')};
    state->objects[object_path(invalid)] = {0};
    add_fake_head(*state, invalid, r0);
    state->put_count = 0;
    const auto result = fake_inventory(transport, workspace);
    EXPECT_EQ(result.logical_heads, std::vector<std::string>{anchor_id});
    const auto* entry = find_commit(result, valid.commit_id);
    ASSERT_NE(entry, nullptr);
    EXPECT_TRUE(entry->valid);
    EXPECT_EQ(find_variant(*entry, invalid)->state,
              VariantState::InvalidCiphertext);
    const auto bad_marker =
        std::ranges::find_if(result.markers, [&](const auto& m) {
            return m.reference && m.reference->commit_id == valid.commit_id;
        });
    ASSERT_NE(bad_marker, result.markers.end());
    EXPECT_EQ(bad_marker->state, ReachabilityMarkerState::InvalidCiphertext);
    EXPECT_EQ(result.orphan_commits, std::vector<std::string>{valid.commit_id});
}

TEST(ReachabilityTest, MultipleValidHeadsProduceOneLogicalHead) {
    auto storage = make_local_storage();
    const auto commit = make_bootstrap_commit();
    const auto first = add_variant(storage, commit);
    const auto second = add_variant(storage, commit);
    const auto result = inventory(storage);
    EXPECT_EQ(result.logical_heads, std::vector<std::string>{first.commit_id});
    EXPECT_EQ(std::ranges::count_if(result.markers,
                                    [](const auto& marker) {
                                        return marker.state ==
                                               ReachabilityMarkerState::Valid;
                                    }),
              2);
    static_cast<void>(second);
}

TEST(ReachabilityTest, UnknownHistoryObjectsAreReported) {
    auto workspace = kasumi::test::make_temp_workspace("reachability-unknown");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto layout = test_layout();
    state->objects[layout.commits_prefix + "x"] = {0};
    state->objects[layout.commits_prefix + "nested/object"] = {0};
    state->objects[layout.heads_prefix + "bad.head"] = {0};
    const auto result = fake_inventory(transport, workspace);
    std::vector<std::string> expected{
        layout.commits_prefix + "nested/object",
        layout.commits_prefix + "x",
        layout.heads_prefix + "bad.head",
    };
    std::ranges::sort(expected);
    EXPECT_EQ(result.unknown_history_objects, expected);
    ASSERT_EQ(result.markers.size(), 1U);
    EXPECT_EQ(result.markers.front().state,
              ReachabilityMarkerState::InvalidPath);
}

TEST(ReachabilityTest, InvalidCiphertextIsReported) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-invalid-ciphertext");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto commit = make_commit(1, {anchor_id}, "branch", "branch").value();
    const HeadReference reference{commit_id(commit), std::string(64, 'c')};
    state->objects[object_path(reference)] = {0};
    add_fake_head(*state, reference, r0);
    const auto result = fake_inventory(transport, workspace);
    const auto* entry = find_commit(result, reference.commit_id);
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->valid);
    EXPECT_EQ(entry->variants.front().state, VariantState::InvalidCiphertext);
    const auto marker =
        std::ranges::find_if(result.markers, [&](const auto& m) {
            return m.reference && m.reference->commit_id == reference.commit_id;
        });
    ASSERT_NE(marker, result.markers.end());
    EXPECT_EQ(marker->state, ReachabilityMarkerState::InvalidCiphertext);
    EXPECT_TRUE(result.orphan_commits.empty());
}

TEST(ReachabilityTest, HeadReferencingMissingCommitIsReported) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-missing-head-commit");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const HeadReference reference{std::string(64, 'd'), std::string(64, 'e')};
    add_fake_head(*state, reference, r0);
    const auto result = fake_inventory(transport, workspace);
    ASSERT_EQ(result.markers.size(), 2U);
    const auto marker =
        std::ranges::find_if(result.markers, [&](const auto& m) {
            return m.reference && m.reference->commit_id == reference.commit_id;
        });
    ASSERT_NE(marker, result.markers.end());
    EXPECT_EQ(marker->state, ReachabilityMarkerState::MissingCommit);
    EXPECT_EQ(result.logical_heads, std::vector<std::string>{anchor_id});
    const auto* entry = find_commit(result, reference.commit_id);
    ASSERT_NE(entry, nullptr);
    EXPECT_EQ(entry->variants.front().state, VariantState::Missing);
}

TEST(ReachabilityTest, TamperedHeadPayloadIsReportedAsInvalidMarker) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-invalid-head-bytes");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const retention::PhysicalHeadReference ref{
        .head_id = std::string(64, 'f'),
        .ciphertext_tag = std::string(16, '0'),
    };
    state->objects[kasumi::application::history_storage::head_object(
        test_layout(), ref)] = {1, 2, 3};
    const auto result = fake_inventory(transport, workspace);
    ASSERT_EQ(result.markers.size(), 1U);
    EXPECT_EQ(result.markers.front().state,
              ReachabilityMarkerState::InvalidMarker);
    EXPECT_TRUE(result.logical_heads.empty());
}

TEST(ReachabilityTest, InvalidCommitIsReported) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-invalid-commit");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto commit = make_commit(1, {anchor_id}, "branch", "branch").value();
    const std::array<std::uint8_t, 3> payload{1, 2, 3};
    const auto reference = add_fake_payload(
        transport, workspace, commit_id(commit), payload, "invalid", true, r0);
    const auto result = fake_inventory(transport, workspace);
    const auto* entry = find_commit(result, reference.commit_id);
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->valid);
    EXPECT_EQ(entry->variants.front().state, VariantState::InvalidCommit);
    const auto marker =
        std::ranges::find_if(result.markers, [&](const auto& m) {
            return m.reference && m.reference->commit_id == reference.commit_id;
        });
    ASSERT_NE(marker, result.markers.end());
    EXPECT_EQ(marker->state, ReachabilityMarkerState::InvalidCommit);
}

TEST(ReachabilityTest, RetentionAnchorMustBePresentAndMatchItsHeight) {
    const auto check_anchor = [](std::string_view suffix,
                                 const Commit& commit,
                                 const std::string& anchor_id,
                                 std::uint64_t anchor_height) {
        auto workspace = kasumi::test::make_temp_workspace(std::string{suffix});
        FakeState* state = nullptr;
        auto transport = make_fake_transport(state);
        ASSERT_TRUE(kasumi::transport::initialize(transport));
        const auto ret = make_test_retention_state(
            default_test_history_root(), anchor_id, anchor_height);
        add_fake_commit(transport, workspace, commit, "head", true, ret);

        const auto result =
            kasumi::application::history_storage::inventory_reachability(
                transport, test_key(), kasumi::test::workspace_root(workspace));
        EXPECT_FALSE(result.has_value());
    };

    const auto absent_anchor = std::string(64, 'f');
    check_anchor("reachability-missing-retention-anchor",
                 make_commit(1, {absent_anchor}, "head.txt", "head").value(),
                 absent_anchor,
                 0);

    const auto mismatched =
        make_commit(2, {}, "mismatched.txt", "mismatched").value();
    check_anchor("reachability-wrong-retention-anchor-height",
                 mismatched,
                 commit_id(mismatched),
                 1);
}

TEST(ReachabilityTest,
     PrunedParentsBeforeAuthenticatedRetentionDoNotBreakInventory) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-pruned-retention");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(storage));
    const auto anchor =
        make_commit(1, {std::string(64, 'b')}, "before", "base");
    ASSERT_TRUE(anchor);
    const auto anchor_id = commit_id(*anchor);
    const auto head = make_commit(2, {anchor_id}, "after", "new");
    ASSERT_TRUE(head);
    const auto ret = make_test_retention_state(
        default_test_history_root(), anchor_id, 1);
    add_fake_commit(storage, workspace, *anchor, "anchor", false);
    add_fake_commit(storage, workspace, *head, "head", true, ret);

    const auto result = fake_inventory(storage, workspace);
    EXPECT_EQ(result.reachable_commits.size(), 2U);
    EXPECT_TRUE(result.missing_parent_ids.empty());
    EXPECT_TRUE(result.invalid_parent_ids.empty());
}

TEST(ReachabilityTest, DivergentRetentionHeadsFailReachability) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-divergent-retention");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(storage));
    const auto c0 = make_bootstrap_commit();
    const auto c1 = make_commit(1, {commit_id(c0)}, "a.txt", "a").value();
    const auto c2 = make_commit(1, {commit_id(c0)}, "b.txt", "b").value();
    add_fake_commit(storage, workspace, c0, "c0", false);
    const auto r1 = make_test_retention_state(
        default_test_history_root(), commit_id(c1), 1);
    const auto r2 = make_test_retention_state(
        default_test_history_root(), commit_id(c2), 1);
    add_fake_commit(storage, workspace, c1, "c1", true, r1);
    add_fake_commit(storage, workspace, c2, "c2", true, r2);

    const auto res =
        kasumi::application::history_storage::inventory_reachability(
            storage, test_key(), kasumi::test::workspace_root(workspace));
    EXPECT_FALSE(res.has_value());
    EXPECT_EQ(res.error().code, ErrorCode::InconsistentInventory);
}

TEST(ReachabilityTest, InventoryIsReadOnly) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-read-only");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit = make_bootstrap_commit();
    add_fake_commit(transport, workspace, commit, "read-only");
    state->put_count = 0;
    state->remove_count = 0;
    const auto before = state->objects;
    const auto result = fake_inventory(transport, workspace);
    ASSERT_FALSE(result.commits.empty());
    EXPECT_EQ(state->objects, before);
    EXPECT_EQ(state->put_count, 0U);
    EXPECT_EQ(state->remove_count, 0U);
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

TEST(ReachabilityTest, InventoryIsDeterministicAcrossListingOrder) {
    auto workspace = kasumi::test::make_temp_workspace("reachability-order");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit = make_bootstrap_commit();
    add_fake_commit(transport, workspace, commit, "order");
    state->put_count = 0;
    const auto first = fake_inventory(transport, workspace);
    state->reverse_listing = true;
    const auto second = fake_inventory(transport, workspace);
    EXPECT_EQ(first.logical_heads, second.logical_heads);
    EXPECT_EQ(first.reachable_commits, second.reachable_commits);
    EXPECT_EQ(first.orphan_commits, second.orphan_commits);
    EXPECT_EQ(first.unknown_history_objects, second.unknown_history_objects);
    ASSERT_EQ(first.commits.size(), second.commits.size());
    EXPECT_EQ(first.commits.front().commit_id,
              second.commits.front().commit_id);
    EXPECT_EQ(first.commits.front().variants.front().reference,
              second.commits.front().variants.front().reference);
}

TEST(ReachabilityTest, InventoryCleansTemporaryWorkspaceAfterFailure) {
    auto workspace = kasumi::test::make_temp_workspace("reachability-cleanup");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit = make_bootstrap_commit();
    add_fake_commit(transport, workspace, commit, "failure");
    state->put_count = 0;
    state->fail_commit_get = true;
    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    EXPECT_FALSE(result.has_value());
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

namespace {
kasumi::transport::Result
fake_reachability_get_batch(void* context,
                            const kasumi::transport::GetBatch& batch) {
    ++fake_state(context)->get_batch_count;
    for (const auto& identifier : batch.identifiers) {
        const auto source = batch.source_prefix.empty()
                                ? identifier
                                : batch.source_prefix + "/" + identifier;
        auto result =
            fake_get(context, source, batch.destination_root / identifier);
        if (!result) {
            return result;
        }
        --fake_state(context)->get_count;
        if (source.starts_with(
                kasumi::application::history_storage::derive_remote_layout(
                    test_key())
                    .commits_prefix)) {
            --fake_state(context)->commit_get_count;
        } else if (source.starts_with(kasumi::application::history_storage::
                                          derive_remote_layout(test_key())
                                              .heads_prefix)) {
            --fake_state(context)->marker_get_count;
        }
        fake_state(context)->remote_events.pop_back();
    }
    return {};
}
} // namespace

TEST(ReachabilityTest, InventoryConsumesNativeCommitAndHeadBatchesWhenSupported) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-native-batch");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto parent = make_commit(0, {}, "file.txt", "zero").value();
    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(parent), 0);
    const auto published_parent =
        add_fake_commit(transport, workspace, parent, "parent", true, r0);
    const auto child =
        make_commit(1, {published_parent.commit_id}, "file.txt", "one").value();
    add_fake_commit(transport, workspace, child, "child", true, r0);

    transport.storage.get_batch = fake_reachability_get_batch;
    state->get_batch_count = 0;
    state->commit_get_count = 0;
    state->marker_get_count = 0;

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(result->commits.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 2U); // commits + heads
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(ReachabilityTest, SingleCommitVariantBypassesBatchAndUsesDirectDownload) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-single-direct");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit = make_bootstrap_commit();
    add_fake_commit(transport, workspace, commit, "bootstrap");

    transport.storage.get_batch = fake_reachability_get_batch;
    state->get_batch_count = 0;
    state->commit_get_count = 0;

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(result->commits.size(), 1U);
    EXPECT_EQ(result->reachable_commits.size(), 1U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 1U);
}

TEST(ReachabilityTest,
     TwoPhysicalVariantsForSameCommitPreserveBatchWhenSupported) {
    auto workspace = kasumi::test::make_temp_workspace(
        "reachability-two-variants-same-commit");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit = make_bootstrap_commit();
    const auto ref1 = add_fake_commit(transport, workspace, commit, "v1", true);
    const auto ref2 = add_fake_commit(transport, workspace, commit, "v2", true);
    ASSERT_NE(ref1.ciphertext_id, ref2.ciphertext_id);
    ASSERT_EQ(ref1.commit_id, ref2.commit_id);

    transport.storage.get_batch = fake_reachability_get_batch;
    state->get_batch_count = 0;
    state->commit_get_count = 0;

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(result->commits.size(), 1U);
    EXPECT_EQ(result->commits.front().variants.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 2U);
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(ReachabilityTest, ZeroCommitVariantsPerformZeroDownloads) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-zero-variants");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    transport.storage.get_batch = fake_reachability_get_batch;
    state->get_batch_count = 0;
    state->commit_get_count = 0;

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_TRUE(result->commits.empty());
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);
}

TEST(ReachabilityTest, SingleCommitVariantWithoutGetBatchUsesDirectDownload) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-single-no-batch");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto commit = make_bootstrap_commit();
    add_fake_commit(transport, workspace, commit, "bootstrap");

    transport.storage.get_batch = nullptr;
    state->get_batch_count = 0;
    state->commit_get_count = 0;

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    EXPECT_EQ(result->commits.size(), 1U);
    EXPECT_EQ(result->reachable_commits.size(), 1U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 1U);
}

TEST(ReachabilityTest,
     SingleCommitVariantTamperedCiphertextIsClassifiedAsInvalid) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-single-tampered");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    const auto anchor = make_bootstrap_commit();
    const auto anchor_id = commit_id(anchor);
    const auto r0 =
        make_test_retention_state(default_test_history_root(), anchor_id, 0);
    add_fake_commit(transport, workspace, anchor, "anchor", true, r0);
    const auto commit = make_commit(1, {anchor_id}, "branch", "branch").value();
    const auto ref =
        add_fake_commit(transport, workspace, commit, "branch", true, r0);

    transport.storage.get_batch = fake_reachability_get_batch;
    state->corrupt_get_identifier = object_path(ref);
    state->get_batch_count = 0;
    state->commit_get_count = 0;

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    const auto* branch_entry = find_commit(*result, ref.commit_id);
    ASSERT_NE(branch_entry, nullptr);
    ASSERT_EQ(branch_entry->variants.size(), 1U);
    EXPECT_EQ(branch_entry->variants.front().state,
              VariantState::InvalidCiphertext);
    EXPECT_FALSE(branch_entry->valid);
    EXPECT_EQ(result->reachable_commits, std::vector<std::string>{anchor_id});
    EXPECT_EQ(state->get_batch_count, 2U);
    EXPECT_EQ(state->commit_get_count, 0U);
}

TEST(ReachabilityTest,
     EquivalenceUnsortedAndDuplicateIdentifiersInHistoryListing) {
    auto storage = make_local_storage();
    const auto base = make_bootstrap_commit();
    const auto child =
        make_commit(1, {commit_id(base)}, "child.txt", "child").value();
    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(base), 0);
    const auto base_ref = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), base, r0,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto child_ref = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), child, r0,
        kasumi::test::workspace_root(storage.workspace)).value();

    const auto& layout = test_layout();
    const auto obj_base = object_path(base_ref.head);
    const auto obj_child = object_path(child_ref.head);
    const auto head_base = base_ref.head_object_id;
    const auto head_child = child_ref.head_object_id;

    std::vector<std::string> identifiers = {
        head_child,
        obj_child,
        layout.commits_prefix + "unknown_1.bin",
        head_base,
        obj_base,
        head_child,
        obj_child,
        layout.heads_prefix + "unknown_2.bin",
        head_base,
        obj_base};

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            storage.transport,
            test_key(),
            identifiers,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    EXPECT_TRUE(std::ranges::is_sorted(result->logical_heads));
    EXPECT_TRUE(std::ranges::is_sorted(result->reachable_commits));
    EXPECT_TRUE(std::ranges::is_sorted(
        result->commits,
        {},
        &kasumi::application::history_storage::ReachabilityCommit::commit_id));
    EXPECT_TRUE(std::ranges::is_sorted(result->unknown_history_objects));

    EXPECT_EQ(result->logical_heads.size(), 2U);
    EXPECT_EQ(result->reachable_commits.size(), 2U);
    EXPECT_EQ(result->commits.size(), 2U);
    EXPECT_EQ(result->unknown_history_objects.size(), 2U);
}

TEST(ReachabilityTest, EquivalenceBranchDivergenceAndMerge) {
    auto storage = make_local_storage();
    const auto base = make_bootstrap_commit();
    const auto left =
        make_commit(1, {commit_id(base)}, "left.txt", "left").value();
    const auto right =
        make_commit(1, {commit_id(base)}, "right.txt", "right").value();
    const auto merge =
        make_commit(
            2, {commit_id(left), commit_id(right)}, "merged.txt", "merged")
            .value();
    const auto orphan = make_commit(0, {}, "orphan.txt", "orphan").value();

    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(base), 0);
    const auto pub = [&](const Commit& c) {
        return kasumi::application::history_storage::publish_commit(
            storage.transport, test_key(), c, r0,
            kasumi::test::workspace_root(storage.workspace)).value();
    };
    const auto base_ref = pub(base);
    const auto left_ref = pub(left);
    const auto right_ref = pub(right);
    const auto merge_ref = pub(merge);
    const auto orphan_ref = pub(orphan);
    static_cast<void>(merge_ref);

    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        base_ref.head_object_id).value(),
              kasumi::transport::Removal::Removed);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        left_ref.head_object_id).value(),
              kasumi::transport::Removal::Removed);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        right_ref.head_object_id).value(),
              kasumi::transport::Removal::Removed);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        orphan_ref.head_object_id).value(),
              kasumi::transport::Removal::Removed);

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    EXPECT_EQ(result->logical_heads,
              std::vector<std::string>{commit_id(merge)});
    std::vector<std::string> expected_reachable = {
        commit_id(base), commit_id(left), commit_id(right), commit_id(merge)};
    std::ranges::sort(expected_reachable);
    EXPECT_EQ(result->reachable_commits, expected_reachable);
    EXPECT_EQ(result->orphan_commits,
              std::vector<std::string>{commit_id(orphan)});
}

TEST(ReachabilityTest, EquivalenceMultipleCiphertextVariantsPerCommit) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-multi-variants");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto commit = make_bootstrap_commit();
    add_fake_commit(transport, workspace, commit, "variant1", true);
    const auto canonical = kasumi::history::serialize(commit).value();
    add_fake_payload(
        transport, workspace, commit_id(commit), canonical, "variant2", false);

    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_EQ(result->commits.size(), 1U);
    EXPECT_EQ(result->commits.front().variants.size(), 2U);
    EXPECT_TRUE(std::ranges::is_sorted(
        result->commits.front().variants, {}, &ReachabilityVariant::reference));
    EXPECT_TRUE(result->commits.front().valid);
    EXPECT_EQ(result->reachable_commits.size(), 1U);
}

TEST(ReachabilityTest, ProgressCallbackReportsCommitAuthenticationProgress) {
    auto storage = make_local_storage();
    const auto c0 = make_bootstrap_commit();
    const auto c1 = make_commit(1, {commit_id(c0)}, "1.txt", "1").value();
    const auto c2 = make_commit(2, {commit_id(c1)}, "2.txt", "2").value();
    const auto r0 = make_test_retention_state(
        default_test_history_root(), commit_id(c0), 0);
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), c0, r0,
        kasumi::test::workspace_root(storage.workspace)));
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), c1, r0,
        kasumi::test::workspace_root(storage.workspace)));
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), c2, r0,
        kasumi::test::workspace_root(storage.workspace)));
    add_fake_commit(storage.transport, storage.workspace, c1, "c1-v2", true, r0);

    std::vector<std::pair<std::size_t, std::size_t>> events;
    const auto result =
        kasumi::application::history_storage::inventory_reachability(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace),
            [&](std::size_t done, std::size_t total) {
                events.emplace_back(done, total);
            });
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_FALSE(events.empty());
    EXPECT_EQ(events.front(), (std::pair<std::size_t, std::size_t>{0U, 4U}));
    EXPECT_EQ(events.back(), (std::pair<std::size_t, std::size_t>{4U, 4U}));
}

TEST(ReachabilityTest,
     LoadHistoryAndReachabilitySucceedAfterExpiredCommitsPruned) {
    auto storage = make_local_storage();
    const auto c0 = kasumi::history::make_commit(
                        default_test_history_root(), 0, {},
                        make_tree("old.txt", "old"), 100)
                        .value();
    const auto c1 = kasumi::history::make_commit(
                        default_test_history_root(), 1, {commit_id(c0)},
                        make_tree("mid.txt", "mid"), 200)
                        .value();
    const auto c2 = kasumi::history::make_commit(
                        default_test_history_root(), 2, {commit_id(c1)},
                        make_tree("new.txt", "new"), 300)
                        .value();
    const auto ret_anchor = make_test_retention_state(
        default_test_history_root(), commit_id(c1), 1);
    const auto r0 = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), c0, ret_anchor,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto r1 = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), c1, ret_anchor,
        kasumi::test::workspace_root(storage.workspace)).value();
    const auto r2 = kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), c2, ret_anchor,
        kasumi::test::workspace_root(storage.workspace)).value();
    ASSERT_TRUE(kasumi::transport::remove(storage.transport, r0.head_object_id));
    ASSERT_TRUE(kasumi::transport::remove(storage.transport, r1.head_object_id));

    // Simulate expired commit GC removing c0 strictly behind the retention anchor c1.
    ASSERT_TRUE(
        kasumi::transport::remove(storage.transport, object_path(r0.head)));

    const auto inv =
        kasumi::application::history_storage::inventory_reachability(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(inv.has_value()) << inv.error().detail;
    EXPECT_EQ(inv->logical_heads, std::vector<std::string>{r2.head.commit_id});
    EXPECT_TRUE(inv->missing_parent_ids.empty());
    EXPECT_TRUE(inv->orphan_commits.empty());

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    EXPECT_EQ(loaded->marked_heads,
              std::vector<std::string>{r2.head.commit_id});
    EXPECT_EQ(loaded->history_root, default_test_history_root());
    ASSERT_TRUE(loaded->retention.has_value());
}

TEST(ReachabilityTest,
     PrefetchReportsAsyncProgressAndCommitCacheSkipsRedownload) {
    auto workspace =
        kasumi::test::make_temp_workspace("reachability-prefetch-cache");
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto c0 = make_commit(0, {}, "a.txt", "a").value();
    const auto c1 = make_commit(1, {commit_id(c0)}, "b.txt", "b").value();
    const auto c2 = make_commit(2, {commit_id(c1)}, "c.txt", "c").value();
    const auto ret0 = make_test_retention_state(
        default_test_history_root(), commit_id(c0), 0);
    add_fake_commit(transport, workspace, c0, "c0", false);
    add_fake_commit(transport, workspace, c1, "c1", false);
    add_fake_commit(transport, workspace, c2, "c2", true, ret0);

    static std::size_t commit_batch_progress_callbacks = 0;
    commit_batch_progress_callbacks = 0;
    transport.storage.get_batch =
        +[](void* ctx, const kasumi::transport::GetBatch& batch)
        -> kasumi::transport::Result {
        const auto layout =
            kasumi::application::history_storage::derive_remote_layout(
                test_key());
        const bool is_commits =
            !batch.source_prefix.empty() &&
            layout.commits_prefix.starts_with(batch.source_prefix);
        if (is_commits && batch.on_progress) {
            ++commit_batch_progress_callbacks;
            kasumi::transport::TransferProgress tp;
            tp.objects_completed = 1;
            tp.total_objects = batch.identifiers.size();
            batch.on_progress(tp);
        }
        auto res = fake_reachability_get_batch(ctx, batch);
        if (is_commits && batch.on_progress) {
            kasumi::transport::TransferProgress tp;
            tp.objects_completed = batch.identifiers.size();
            tp.total_objects = batch.identifiers.size();
            batch.on_progress(tp);
        }
        return res;
    };

    auto listed = kasumi::transport::list(transport).value();
    kasumi::application::history_storage::CommitCache cache;
    cache.disk_cache_root = kasumi::test::workspace_path(workspace, "cache");

    std::vector<std::pair<std::size_t, std::size_t>> events;
    const auto first =
        kasumi::application::history_storage::inventory_reachability(
            transport,
            test_key(),
            listed,
            kasumi::test::workspace_root(workspace),
            [&](std::size_t done, std::size_t total) {
                events.emplace_back(done, total);
            },
            &cache);
    ASSERT_TRUE(first.has_value()) << first.error().detail;
    EXPECT_EQ(commit_batch_progress_callbacks, 1U);
    ASSERT_FALSE(events.empty());
    EXPECT_EQ(events.front(), (std::pair<std::size_t, std::size_t>{0U, 3U}));
    EXPECT_EQ(events.back(), (std::pair<std::size_t, std::size_t>{3U, 3U}));
    for (std::size_t i = 1; i < events.size(); ++i) {
        EXPECT_GE(events[i].first, events[i - 1].first);
    }

    state->get_batch_count = 0;
    state->commit_get_count = 0;
    commit_batch_progress_callbacks = 0;
    const auto second =
        kasumi::application::history_storage::inventory_reachability(
            transport,
            test_key(),
            listed,
            kasumi::test::workspace_root(workspace),
            {},
            &cache);
    ASSERT_TRUE(second.has_value()) << second.error().detail;
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(second->reachable_commits, first->reachable_commits);
}

} // namespace
