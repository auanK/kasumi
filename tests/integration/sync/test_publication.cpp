#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/sync/publication.hpp"
#include "kasumi/test/history_storage.hpp"

#include <algorithm>

namespace {

TEST(HistoryStorageTest, EmptyCurrentPruneOnlyObservesOnce) {
    auto storage = make_local_storage();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());

    const auto pruned =
        kasumi::application::sync::publication::prune_obsolete_heads(
            storage.transport,
            layout,
            {},
            make_test_retention_state(
                default_test_history_root(), std::string(64, 'a'), 0)
                    .history_root.empty()
                ? kasumi::application::history_storage::retention::
                      VerifiedRetention{}
                : kasumi::application::history_storage::retention::
                      make_genesis_retention(
                          default_test_history_root(), {}, std::string(64, 'a'), 0, test_key())
                          .value(),
            {},
            {});
    ASSERT_TRUE(pruned.has_value()) << pruned.error().detail;
    EXPECT_EQ(pruned->removed_heads, 0U);
}

TEST(HistoryStorageTest, PublicationFindsAncestralCommitByReachability) {
    auto storage = make_local_storage();
    const auto base = kasumi::history::make_empty_bootstrap(
                          default_test_history_root())
                          .value();
    const auto base_id = commit_id(base);
    ASSERT_TRUE(publish(storage, base).head.commit_id == base_id);
    const auto child = kasumi::history::make_commit(
                           default_test_history_root(),
                           1,
                           {base_id},
                           kasumi::history::make_empty_bootstrap(
                               default_test_history_root())
                               .value()
                               .tree)
                           .value();
    ASSERT_TRUE(publish(storage, child).head.commit_id == commit_id(child));

    const auto found =
        kasumi::application::sync::publication::find_reachable_commit(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace),
            base_id);
    ASSERT_TRUE(found.has_value());
    ASSERT_TRUE(*found);
    EXPECT_EQ(found->value().id, base_id);
}

TEST(HistoryStorageTest, RemovesAllPhysicalVariantsOfAncestralMarker) {
    auto storage = make_local_storage();
    const auto root = make_commit(0, {}, "root.txt", "root");
    ASSERT_TRUE(root.has_value());
    const auto root_published = publish(storage, *root);
    ASSERT_FALSE(root_published.head.commit_id.empty());
    const auto extra = add_variant(storage, *root);
    const auto child =
        make_commit(1, {root_published.head.commit_id}, "child.txt", "child");
    ASSERT_TRUE(child.has_value());
    const auto child_published = publish(storage, *child);
    ASSERT_FALSE(child_published.head.commit_id.empty());

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    ASSERT_TRUE(loaded->retention.has_value());
    const auto resolved = kasumi::history::resolve_authenticated(
        loaded->commits, loaded->marked_heads);
    ASSERT_TRUE(resolved.has_value()) << resolved.error().detail;

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    const auto pruned =
        kasumi::application::sync::publication::prune_obsolete_heads(
            storage.transport,
            layout,
            loaded->verified_heads,
            *loaded->retention,
            resolved->heads,
            loaded->commits);
    ASSERT_TRUE(pruned.has_value()) << pruned.error().detail;
    EXPECT_EQ(pruned->removed_heads, 2U);
    const auto listing = kasumi::transport::list(storage.transport);
    ASSERT_TRUE(listing.has_value());
    EXPECT_FALSE(std::ranges::any_of(*listing, [&](const auto& id) {
        return id == root_published.head_object_id;
    }));
    EXPECT_TRUE(std::ranges::any_of(*listing, [&](const auto& id) {
        return id == child_published.head_object_id;
    }));
    EXPECT_EQ(std::ranges::count_if(*listing,
                                    [&](const auto& id) {
                                        return id.starts_with(
                                            layout.heads_prefix);
                                    }),
              1);
    EXPECT_EQ(std::ranges::count_if(*listing,
                                    [&](const auto& id) {
                                        return id.starts_with(
                                            layout.commits_prefix);
                                    }),
              3);
    static_cast<void>(extra);
}

TEST(HistoryStorageTest, PrunesSixtyFourMarkedCommitsAndPreservesCommits) {
    auto storage = make_local_storage();
    std::vector<std::string> parents;
    std::vector<kasumi::application::history_storage::PublishedCommit>
        published;
    published.reserve(64);
    for (std::size_t index = 0; index < 64; ++index) {
        const auto commit =
            make_commit(index, parents, "file.txt", std::to_string(index));
        ASSERT_TRUE(commit.has_value());
        auto result = publish(storage, *commit);
        ASSERT_FALSE(result.head.commit_id.empty());
        parents = {result.head.commit_id};
        published.push_back(result);
    }

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    ASSERT_TRUE(loaded->retention.has_value());
    const auto resolved = kasumi::history::resolve_authenticated(
        loaded->commits, loaded->marked_heads);
    ASSERT_TRUE(resolved.has_value()) << resolved.error().detail;

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    const auto pruned =
        kasumi::application::sync::publication::prune_obsolete_heads(
            storage.transport,
            layout,
            loaded->verified_heads,
            *loaded->retention,
            resolved->heads,
            loaded->commits);
    ASSERT_TRUE(pruned.has_value()) << pruned.error().detail;
    EXPECT_EQ(pruned->removed_heads, 63U);
    const auto listing = kasumi::transport::list(storage.transport);
    ASSERT_TRUE(listing.has_value());
    EXPECT_EQ(std::ranges::count_if(*listing,
                                    [&](const auto& id) {
                                        return id.starts_with(
                                            layout.commits_prefix);
                                    }),
              64);
    EXPECT_EQ(std::ranges::count_if(*listing,
                                    [&](const auto& id) {
                                        return id.starts_with(
                                            layout.heads_prefix);
                                    }),
              1);
    EXPECT_TRUE(std::ranges::any_of(*listing, [&](const auto& id) {
        return id == published.back().head_object_id;
    }));
    const auto observed = load(storage);
    ASSERT_EQ(observed.marked_heads.size(), 1U);
    EXPECT_EQ(observed.marked_heads.front(), published.back().head.commit_id);
}

} // namespace
