#include "support.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/integrity/maintenance/maintenance.hpp"
#include "application/observation/history.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/coordinator/retention.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/clock.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <gtest/gtest.h>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <sqlite3.h>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using namespace kasumi::test::coordinator;

std::string save_pruning_recovery_record(
    const std::filesystem::path& profile,
    kasumi::transaction::Phase phase,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    const kasumi::application::history_storage::HeadReference& head,
    const std::vector<std::string>& parents,
    const kasumi::application::history_storage::retention::VerifiedRetention&
        retention,
    const kasumi::application::history_storage::retention::PhysicalHeadReference&
        physical_head) {
    std::filesystem::create_directories(profile / ".transactions");
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    EXPECT_TRUE(record.has_value());
    if (!record) {
        return {};
    }
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto ref = retention.reference();
    record->phase = phase;
    record->commit_id = head.commit_id;
    record->ciphertext_id = head.ciphertext_id;
    record->parent_ids = parents;
    record->history_root = retention.state.history_root;
    record->retention_id = ref.retention_id;
    record->retention_sequence = ref.sequence;
    record->retention_min_history_depth =
        retention.state.policy.min_history_depth;
    record->retention_min_history_age_hours =
        retention.state.policy.min_history_age_hours;
    record->head_object_id =
        kasumi::application::history_storage::head_object(layout, physical_head);
    const auto paths = kasumi::application::sync::journal::make_paths(profile);
    EXPECT_TRUE(paths.has_value());
    if (!paths ||
        !kasumi::application::sync::journal::save(*paths, *record, key)) {
        return {};
    }
    auto workspace = kasumi::application::sync::coordinator::detail::
        create_transaction_workspace(profile, record->operation_id, key);
    EXPECT_TRUE(workspace.has_value())
        << (workspace ? "" : workspace.error().detail);
    return record->operation_id;
}

void erase_head_objects(
    AmbiguousPublicationState& state,
    const kasumi::application::history_storage::RemoteLayout& layout) {
    std::lock_guard lock(state.mutex);
    for (auto it = state.objects.begin(); it != state.objects.end();) {
        if (kasumi::application::history_storage::parse_head_object(layout,
                                                                   it->first)
                .has_value()) {
            it = state.objects.erase(it);
        } else {
            ++it;
        }
    }
}

struct PruningFixture {
    kasumi::test::TempWorkspace workspace{nullptr,
                                          kasumi::test::remove_temp_workspace};
    std::filesystem::path profile;
    std::filesystem::path local;
    std::filesystem::path storage_path;
    kasumi::runtime::RuntimeData runtime;
    kasumi::transport::Transport storage;
    AmbiguousPublicationState* state = nullptr;
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::reconciliation::Input input;
    kasumi::reconciliation::Result result;
    std::vector<kasumi::history::LoadedCommit> commits;
    std::string history_root;
    kasumi::application::history_storage::retention::VerifiedRetention
        previous_retention;
    kasumi::application::history_storage::retention::RetentionPolicy
        previous_policy;
    kasumi::application::history_storage::HeadReference main_head;
    kasumi::application::history_storage::HeadReference recovery_head;
    std::vector<std::string> recovery_parents;
    kasumi::application::history_storage::retention::PhysicalHeadReference
        recovery_physical_head;
    bool ready = false;
};

PruningFixture make_pruning_fixture(
    kasumi::application::history_storage::retention::RetentionPolicy
        remote_policy = {.min_history_depth = 1, .min_history_age_hours = 6},
    std::uint32_t local_depth = 1,
    std::uint32_t local_age_hours = 6) {
    namespace ret = kasumi::application::history_storage::retention;
    PruningFixture fixture;
    fixture.workspace = kasumi::test::make_temp_workspace("pruning-acceptance");
    fixture.profile =
        kasumi::test::workspace_path(fixture.workspace, "profile");
    fixture.local = kasumi::test::workspace_path(fixture.workspace, "local");
    fixture.storage_path =
        kasumi::test::workspace_path(fixture.workspace, "storage");
    if (!std::filesystem::create_directories(fixture.profile) ||
        !std::filesystem::create_directories(fixture.local)) {
        return fixture;
    }
    fixture.runtime =
        make_runtime(fixture.profile, fixture.local, fixture.storage_path);
    fixture.runtime.min_history_depth = local_depth;
    fixture.runtime.min_history_age_hours = local_age_hours;
    fixture.storage = make_ambiguous_transport(fixture.state);
    if (!kasumi::transport::initialize(fixture.storage)) {
        return fixture;
    }

    fixture.input = empty_publication_input();
    fixture.input.local_tree.rows.front().mtime =
        canonical_mtime(fixture.local);
    kasumi::finalize_snapshot(fixture.input.local_tree);
    fixture.input.storage.tree = fixture.input.local_tree;
    fixture.input.storage.history_present = true;

    std::vector<kasumi::history::LoadedCommit> commits;
    auto c0 = kasumi::application::sync::publication::prepare_commit(
        fixture.input.storage.tree, false, {}, 0, {}, 100, fixture.key);
    if (!c0) {
        return fixture;
    }
    auto retention = ret::make_genesis_retention(
        c0->commit.history_root, remote_policy, c0->commit_id, 0, fixture.key);
    if (!retention) {
        return fixture;
    }
    for (std::uint64_t sequence = 1; sequence <= 2; ++sequence) {
        auto next_ret = ret::advance_retention(
            *retention,
            {{.commit_id = c0->commit_id, .height = 0}},
            fixture.key);
        if (!next_ret) {
            return fixture;
        }
        retention = std::move(*next_ret);
    }

    auto c0_pub = kasumi::application::sync::publication::publish_commit(
        fixture.storage, fixture.key, *c0, retention->state, fixture.profile);
    if (!c0_pub) {
        return fixture;
    }
    commits.push_back({.id = c0->commit_id, .commit = c0->commit});
    fixture.history_root = c0->commit.history_root;

    kasumi::application::history_storage::HeadReference main_head = c0_pub->head;
    for (std::uint64_t height = 1; height <= 5; ++height) {
        const std::vector<std::string> parents{commits.back().id};
        auto next = kasumi::application::sync::publication::prepare_commit(
            fixture.input.storage.tree,
            true,
            fixture.history_root,
            height - 1,
            parents,
            100 + static_cast<std::int64_t>(height) * 100,
            fixture.key);
        if (!next) {
            return fixture;
        }
        auto next_pub = kasumi::application::sync::publication::publish_commit(
            fixture.storage,
            fixture.key,
            *next,
            retention->state,
            fixture.profile);
        if (!next_pub) {
            return fixture;
        }
        main_head = next_pub->head;
        commits.push_back(kasumi::history::LoadedCommit{
            .id = next->commit_id, .commit = next->commit});
    }
    const std::vector<std::string> branch_parents{commits.front().id};
    auto branch = kasumi::application::sync::publication::prepare_commit(
        fixture.input.storage.tree,
        true,
        fixture.history_root,
        0,
        branch_parents,
        200,
        fixture.key);
    if (!branch) {
        return fixture;
    }
    auto branch_published =
        kasumi::application::sync::publication::publish_commit(
            fixture.storage,
            fixture.key,
            *branch,
            retention->state,
            fixture.profile);
    if (!branch_published) {
        return fixture;
    }
    commits.push_back(kasumi::history::LoadedCommit{
        .id = branch->commit_id, .commit = branch->commit});
    fixture.main_head = main_head;
    fixture.recovery_head = branch_published->head;
    fixture.recovery_parents = branch->commit.parents;
    fixture.recovery_physical_head = branch_published->physical_head;

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    erase_head_objects(*fixture.state, layout);
    for (const auto& active : {main_head, fixture.recovery_head}) {
        auto sealed = ret::seal_head(
            {.commit_id = active.commit_id,
             .ciphertext_id = active.ciphertext_id,
             .retention = retention->state},
            fixture.key);
        if (!sealed ||
            !kasumi::application::sync::publication::publish_head(
                fixture.storage, layout, fixture.key, *sealed, fixture.profile)) {
            return fixture;
        }
        if (active.commit_id == fixture.recovery_head.commit_id) {
            fixture.recovery_physical_head = sealed->reference;
        }
    }

    fixture.previous_retention = *retention;
    fixture.previous_policy = remote_policy;
    fixture.input.local_tree.rows.front().mtime =
        canonical_mtime(fixture.local);
    kasumi::finalize_snapshot(fixture.input.local_tree);
    fixture.input.storage.tree = fixture.input.local_tree;
    fixture.input.storage.generation = 5;
    fixture.input.storage.history_root = fixture.history_root;
    fixture.input.storage.retention_id = retention->reference().retention_id;
    fixture.input.storage.retention_sequence = retention->reference().sequence;
    fixture.input.storage.retention_policy =
        kasumi::reconciliation::RetentionPolicy{
            .min_history_depth = remote_policy.min_history_depth,
            .min_history_age_hours = remote_policy.min_history_age_hours};
    fixture.input.storage.retention_anchors = {
        {.commit_id = commits.front().id, .height = 0}};
    fixture.input.storage.logical_heads = {commits[5].id, commits.back().id};
    std::ranges::sort(fixture.input.storage.logical_heads);
    fixture.input.storage.marked_heads = fixture.input.storage.logical_heads;
    fixture.input.storage.reachable_commits = commits;
    fixture.commits = commits;
    for (const auto& commit : commits) {
        fixture.input.storage.reachable_commit_ids.push_back(commit.id);
    }

    auto result = kasumi::reconciliation::reconcile(fixture.input);
    if (!result || !result->requires_publication) {
        return fixture;
    }
    fixture.result = *result;
    fixture.ready = true;
    return fixture;
}

auto execute_fixture(PruningFixture& fixture) {
    return coord::execute(fixture.runtime,
                          fixture.storage,
                          fixture.key,
                          fixture.input,
                          fixture.result,
                          nullptr,
                          nullptr,
                          false,
                          {},
                          nullptr,
                          false,
                          coord::RetentionAdvancementPolicy::ExclusivePublisher);
}

[[nodiscard]] ::testing::AssertionResult
execute_fixture_error_expect(PruningFixture& fixture, CoordErrorCode expected) {
    const auto executed = execute_fixture(fixture);
    if (executed.has_value()) {
        return ::testing::AssertionFailure()
               << "expected execute error, succeeded instead";
    }
    if (executed.error().code != expected) {
        return ::testing::AssertionFailure()
               << "unexpected error detail: " << executed.error().detail;
    }
    return ::testing::AssertionSuccess();
}

TEST(SyncCoordinatorTest, PruningRetentionPersistsMatchingRetentionSequence) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;

    const auto loaded = kasumi::application::history_storage::load_history(
        fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    ASSERT_TRUE(loaded->retention.has_value());
    EXPECT_EQ(loaded->retention->sequence(), 3U);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->history_root, fixture.history_root);
    EXPECT_EQ((*state)->retention_id,
              loaded->retention->reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence, 3U);
    EXPECT_EQ((*state)->retention_sequence, loaded->retention->sequence());
}

TEST(
    SyncCoordinatorTest,
    ExistingVaultUsesAuthenticatedRemotePolicyInsteadOfMoreAggressiveLocalPolicy) {
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 5, .min_history_age_hours = 1}, 1, 1);
    ASSERT_TRUE(fixture.ready);

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;

    const auto loaded = kasumi::application::history_storage::load_history(
        fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    ASSERT_TRUE(loaded->retention.has_value());
    EXPECT_EQ(loaded->retention->reference(),
              fixture.previous_retention.reference());
    EXPECT_EQ(loaded->retention->state.policy.min_history_depth, 5U);
    EXPECT_EQ(loaded->retention->state.policy.min_history_age_hours, 1U);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              fixture.previous_retention.reference().sequence);
}

TEST(
    SyncCoordinatorTest,
    ExistingVaultUsesAuthenticatedRemotePolicyInsteadOfMoreConservativeLocalPolicy) {
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 1, .min_history_age_hours = 1}, 5, 24);
    ASSERT_TRUE(fixture.ready);

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;

    const auto loaded = kasumi::application::history_storage::load_history(
        fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    ASSERT_TRUE(loaded->retention.has_value());
    EXPECT_EQ(loaded->retention->sequence(),
              fixture.previous_retention.reference().sequence + 1);
    EXPECT_NE(loaded->retention->reference().retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ(loaded->retention->state.policy, fixture.previous_policy);
    EXPECT_EQ(loaded->retention->state.policy.min_history_depth, 1U);
    EXPECT_EQ(loaded->retention->state.policy.min_history_age_hours, 1U);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              loaded->retention->reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence, loaded->retention->sequence());
}

TEST(SyncCoordinatorTest,
     UnchangedFrontierDoesNotAdvanceRetentionSequence) {
    namespace ret = kasumi::application::history_storage::retention;
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 2, .min_history_age_hours = 1}, 2, 1);
    ASSERT_TRUE(fixture.ready);

    const auto now = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(now.has_value()) << now.error();
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        fixture.result.candidate_shared_tree,
        true,
        fixture.history_root,
        fixture.input.storage.generation,
        fixture.input.storage.logical_heads,
        *now,
        fixture.key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    auto dag = fixture.input.storage.reachable_commits;
    dag.push_back({.id = prepared->commit_id, .commit = prepared->commit});
    const auto plan = ret::plan_pruning(
        dag,
        fixture.previous_policy,
        ret::PruneOptions{
            .current_anchors = fixture.previous_retention.state.current_frontier});
    ASSERT_TRUE(plan.has_value()) << plan.error().reason;
    auto accepted = ret::advance_retention(
        fixture.previous_retention, plan->anchors, fixture.key);
    ASSERT_TRUE(accepted.has_value()) << accepted.error().detail;

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    erase_head_objects(*fixture.state, layout);
    for (const auto& active : {fixture.main_head, fixture.recovery_head}) {
        auto sealed = ret::seal_head(
            {.commit_id = active.commit_id,
             .ciphertext_id = active.ciphertext_id,
             .retention = accepted->state},
            fixture.key);
        ASSERT_TRUE(sealed.has_value()) << sealed.error().detail;
        ASSERT_TRUE(kasumi::application::sync::publication::publish_head(
            fixture.storage, layout, fixture.key, *sealed, fixture.profile));
    }

    fixture.previous_retention = *accepted;
    fixture.input.storage.retention_id = accepted->reference().retention_id;
    fixture.input.storage.retention_sequence = accepted->reference().sequence;
    fixture.input.storage.retention_anchors.clear();
    for (const auto& anchor : plan->anchors) {
        fixture.input.storage.retention_anchors.push_back(
            {.commit_id = anchor.commit_id, .height = anchor.height});
    }

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;

    const auto loaded = kasumi::application::history_storage::load_history(
        fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    ASSERT_TRUE(loaded->retention.has_value());
    EXPECT_EQ(loaded->retention->reference(),
              fixture.previous_retention.reference());

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              fixture.previous_retention.reference().sequence);
}

TEST(SyncCoordinatorTest, MaximumRetentionSequenceFailsBeforePublication) {
    namespace ret = kasumi::application::history_storage::retention;
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);

    auto current = ret::make_genesis_retention(fixture.history_root,
                                               fixture.previous_policy,
                                               fixture.commits.front().id,
                                               0,
                                               fixture.key);
    ASSERT_TRUE(current.has_value()) << current.error().detail;
    for (std::size_t step = 0; step < ret::maximum_retention_history_steps;
         ++step) {
        current = ret::advance_retention(
            *current,
            {{.commit_id = fixture.commits.front().id, .height = 0}},
            fixture.key);
        ASSERT_TRUE(current.has_value()) << step << ": " << current.error().detail;
    }

    fixture.input.storage.retention_id = current->reference().retention_id;
    fixture.input.storage.retention_sequence = current->reference().sequence;
    const auto now = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(now.has_value()) << now.error();
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        fixture.result.candidate_shared_tree,
        true,
        fixture.history_root,
        fixture.input.storage.generation,
        fixture.input.storage.logical_heads,
        *now,
        fixture.key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;

    const auto ret_res = coord::detail::prepare_commit_retention(
        fixture.input.storage,
        std::optional<ret::VerifiedRetention>{*current},
        *prepared,
        fixture.previous_policy,
        true,
        fixture.storage,
        fixture.key,
        fixture.local);

    ASSERT_FALSE(ret_res.has_value());
    EXPECT_EQ(ret_res.error().code, CoordErrorCode::PublicationFailure);
}

TEST(SyncCoordinatorTest,
     FutureAuthenticatedHeadInheritsTimestampAndDisablesPruning) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto local_now = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(local_now.has_value()) << local_now.error();
    const auto future_timestamp = *local_now + 3600;
    const auto main_head_id = fixture.commits[5].id;
    const auto branch_head_id = fixture.commits.back().id;
    const std::vector<std::string> parent_ids{main_head_id};

    auto future_parent = kasumi::application::sync::publication::prepare_commit(
        fixture.input.storage.tree,
        true,
        fixture.history_root,
        fixture.commits[5].commit.height,
        parent_ids,
        future_timestamp,
        fixture.key);
    ASSERT_TRUE(future_parent.has_value()) << future_parent.error().detail;
    ASSERT_TRUE(kasumi::application::sync::publication::publish_commit(
        fixture.storage,
        fixture.key,
        *future_parent,
        fixture.previous_retention.state,
        fixture.profile));
    fixture.commits.push_back(
        {.id = future_parent->commit_id, .commit = future_parent->commit});

    fixture.input.storage.generation = future_parent->commit.height;
    fixture.input.storage.logical_heads = {future_parent->commit_id,
                                           branch_head_id};
    std::ranges::sort(fixture.input.storage.logical_heads);
    fixture.input.storage.marked_heads = fixture.input.storage.logical_heads;
    fixture.input.storage.reachable_commits = fixture.commits;
    fixture.input.storage.reachable_commit_ids.clear();
    for (const auto& commit : fixture.commits) {
        fixture.input.storage.reachable_commit_ids.push_back(commit.id);
    }
    const auto result = kasumi::reconciliation::reconcile(fixture.input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);
    fixture.result = *result;

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              fixture.previous_retention.reference().sequence);
    const auto loaded =
        kasumi::application::sync::publication::find_reachable_commit(
            fixture.storage,
            fixture.key,
            fixture.runtime.database_path.parent_path(),
            (*state)->commit_id);
    ASSERT_TRUE(loaded.has_value() && *loaded);
    EXPECT_GE((**loaded).commit.created_at, future_timestamp);
}

TEST(SyncCoordinatorTest, MissingLogicalHeadFailsBeforeRemotePublication) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto missing_head = fixture.input.storage.logical_heads.front();
    std::erase_if(fixture.input.storage.reachable_commits,
                  [&](const auto& commit) {
                      return commit.id == missing_head;
                  });
    ASSERT_FALSE(std::ranges::any_of(fixture.input.storage.reachable_commits,
                                     [&](const auto& commit) {
                                         return commit.id == missing_head;
                                     }));
    const auto remote_puts = fixture.state->put_count;

    ASSERT_TRUE(
        execute_fixture_error_expect(fixture, CoordErrorCode::InvalidInput));
    EXPECT_EQ(fixture.state->put_count, remote_puts);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
}

TEST(SyncCoordinatorTest, MalformedObservedRetentionPolicyFailsClosed) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto remote_puts = fixture.state->put_count;
    fixture.input.storage.retention_policy =
        kasumi::reconciliation::RetentionPolicy{
            .min_history_depth = 0, .min_history_age_hours = 1};

    ASSERT_TRUE(
        execute_fixture_error_expect(fixture, CoordErrorCode::InvalidInput));
    EXPECT_EQ(fixture.state->put_count, remote_puts);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
}

TEST(SyncCoordinatorTest,
     RejectsEveryPartialObservedRetentionStateBeforeJournal) {
    const auto invalid = [](auto& storage, int case_number) {
        switch (case_number) {
            case 0: // history_root only
                storage.retention_id.clear();
                storage.retention_sequence = 0;
                storage.retention_policy.reset();
                storage.retention_anchors.clear();
                break;
            case 1: // policy only
                storage.history_root.clear();
                storage.retention_id.clear();
                storage.retention_sequence = 0;
                storage.retention_anchors.clear();
                break;
            case 2: // sequence > 0 only
                storage.history_root.clear();
                storage.retention_id.clear();
                storage.retention_sequence = 1;
                storage.retention_policy.reset();
                storage.retention_anchors.clear();
                break;
            case 3: // anchors only
                storage.history_root.clear();
                storage.retention_id.clear();
                storage.retention_sequence = 0;
                storage.retention_policy.reset();
                break;
            case 4: // retention_id without history_root
                storage.history_root.clear();
                break;
            case 5: // retention_id without policy
                storage.retention_policy.reset();
                break;
            case 6: // retention_id without anchors
                storage.retention_anchors.clear();
                break;
        }
    };

    for (int case_number = 0; case_number < 7; ++case_number) {
        auto fixture = make_pruning_fixture();
        ASSERT_TRUE(fixture.ready);
        invalid(fixture.input.storage, case_number);
        const auto remote_puts = fixture.state->put_count;
        const auto executed = execute_fixture(fixture);
        ASSERT_FALSE(executed.has_value()) << case_number;
        EXPECT_EQ(executed.error().code, CoordErrorCode::InvalidInput)
            << case_number;
        EXPECT_EQ(fixture.state->put_count, remote_puts) << case_number;
        EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path))
            << case_number;
    }
}

TEST(SyncCoordinatorTest,
     AuthenticatedRetentionPolicyPropagatesThroughObservation) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);

    const auto storage_state = app_obs::collect_storage_state(
        fixture.storage, fixture.key, fixture.profile, true);
    ASSERT_TRUE(storage_state.has_value()) << storage_state.error();
    ASSERT_TRUE(storage_state->retention_policy.has_value());
    EXPECT_EQ(storage_state->history_root, fixture.history_root);
    EXPECT_EQ(storage_state->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ(storage_state->retention_sequence,
              fixture.previous_retention.reference().sequence);
    EXPECT_EQ(storage_state->retention_policy->min_history_depth, 1U);
    EXPECT_EQ(storage_state->retention_policy->min_history_age_hours, 6U);

    ASSERT_FALSE(storage_state->reachable_commits.empty());
    const auto& base = storage_state->reachable_commits.front();
    ASSERT_TRUE(
        kasumi::state_storage::initialize(fixture.runtime.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        fixture.runtime.database_path,
        {.tree = base.commit.tree,
         .height = base.commit.height,
         .commit_id = base.id,
         .history_root = fixture.history_root,
         .head_object_id = kasumi::application::history_storage::head_object(
             kasumi::application::history_storage::derive_remote_layout(
                 fixture.key),
             fixture.recovery_physical_head),
         .retention_id = fixture.previous_retention.reference().retention_id,
         .retention_sequence =
             fixture.previous_retention.reference().sequence}));

    const auto observed = app_obs::collect_reconciliation_input(
        fixture.runtime, fixture.storage, fixture.key, true);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    ASSERT_TRUE(observed->storage.retention_policy.has_value());
    EXPECT_EQ(observed->storage.history_root, fixture.history_root);
    EXPECT_EQ(observed->storage.retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ(observed->storage.retention_sequence,
              fixture.previous_retention.reference().sequence);
    EXPECT_EQ(observed->storage.retention_policy->min_history_depth, 1U);
    EXPECT_EQ(observed->storage.retention_policy->min_history_age_hours, 6U);
}

TEST(SyncCoordinatorTest,
     HeadPublishFailureWithRetentionAdvancementNeverAdvancesAcceptedRetention) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto prev_head_id = kasumi::application::history_storage::head_object(
        layout, fixture.recovery_physical_head);
    ASSERT_TRUE(
        kasumi::state_storage::initialize(fixture.runtime.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        fixture.runtime.database_path,
        {.tree = fixture.commits[5].commit.tree,
         .height = fixture.input.storage.generation,
         .commit_id = fixture.commits[5].id,
         .ciphertext_id = std::string(64, 'c'),
         .history_root = fixture.history_root,
         .head_object_id = prev_head_id,
         .retention_id = fixture.previous_retention.reference().retention_id,
         .retention_sequence =
             fixture.previous_retention.reference().sequence}));
    fixture.input.base_tree = fixture.commits[5].commit.tree;
    fixture.input.base_commit_id = fixture.commits[5].id;
    fixture.input.base_ciphertext_id = std::string(64, 'c');
    fixture.input.base_state_present = true;
    fixture.input.local_generation = fixture.input.storage.generation;
    auto recomputed = kasumi::reconciliation::reconcile(fixture.input);
    ASSERT_TRUE(recomputed.has_value()) << recomputed.error().detail;
    ASSERT_TRUE(recomputed->requires_publication);
    fixture.result = *recomputed;

    fixture.state->fail_marker_put = true;
    ASSERT_TRUE(execute_fixture_error_expect(
        fixture, CoordErrorCode::PublicationFailure));

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              fixture.previous_retention.reference().sequence);
    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value());
    EXPECT_FALSE(pending->has_value());
}

TEST(SyncCoordinatorTest,
     HeadAmbiguousPutWithVerifiedEffectContinuesSafely) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    fixture.state->fail_marker_put = true;
    fixture.state->persist_marker_on_failure = true;

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_sequence, 3U);
    EXPECT_NE((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
}

TEST(SyncCoordinatorTest,
     HeadVerificationFailureWithTransportErrorPreservesJournalForRecovery) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    fixture.state->fail_marker_get = true;
    app_obs::LocalObservationSession session;
    session.observed_retention = fixture.previous_retention;
    const auto executed = coord::execute(
        fixture.runtime,
        fixture.storage,
        fixture.key,
        fixture.input,
        fixture.result,
        &session,
        nullptr,
        false,
        {},
        nullptr,
        false,
        coord::RetentionAdvancementPolicy::ExclusivePublisher);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::RecoveryIndeterminate);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::HeadPublished);

    fixture.state->fail_marker_get = false;
    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, RecoveryResult::RolledForward);
    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_sequence, 3U);
}

TEST(SyncCoordinatorTest,
     HeadVerifiedJournalFailureStopsBeforeDatabaseAndCleanup) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto old_head = kasumi::application::history_storage::head_object(
        layout, fixture.recovery_physical_head);

    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    fixture.state->on_head_verified = [temporary = paths->temporary_path] {
        std::error_code error;
        std::filesystem::create_directory(temporary, error);
        EXPECT_FALSE(error);
    };

    app_obs::LocalObservationSession session;
    session.observed_retention = fixture.previous_retention;
    const auto executed = coord::execute(
        fixture.runtime,
        fixture.storage,
        fixture.key,
        fixture.input,
        fixture.result,
        &session,
        nullptr,
        false,
        {},
        nullptr,
        false,
        coord::RetentionAdvancementPolicy::ExclusivePublisher);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::JournalFailure);
    EXPECT_TRUE(fixture.state->head_verified_callback_fired);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));

    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::HeadPublished);
    std::lock_guard lock(fixture.state->mutex);
    EXPECT_TRUE(fixture.state->objects.contains(old_head));
    EXPECT_TRUE(fixture.state->objects.contains((*pending)->head_object_id));
}

TEST(SyncCoordinatorTest, DatabaseFailurePreservesAcceptedPublicationHeads) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto old_head = kasumi::application::history_storage::head_object(
        layout, fixture.recovery_physical_head);

    ASSERT_TRUE(
        kasumi::state_storage::initialize(fixture.runtime.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        fixture.runtime.database_path,
        {.tree = fixture.input.storage.tree,
         .height = fixture.input.storage.generation,
         .commit_id = fixture.input.storage.logical_heads.front(),
         .ciphertext_id = std::string(64, 'c'),
         .history_root = fixture.history_root,
         .head_object_id = old_head,
         .retention_id = fixture.previous_retention.reference().retention_id,
         .retention_sequence =
             fixture.previous_retention.reference().sequence}));

    sqlite3* database = nullptr;
    ASSERT_EQ(
        sqlite3_open(fixture.runtime.database_path.string().c_str(), &database),
        SQLITE_OK);
    char* sqlite_error = nullptr;
    ASSERT_EQ(sqlite3_exec(
                  database,
                  "CREATE TRIGGER reject_state_write BEFORE INSERT ON metadata "
                  "WHEN NEW.key = 'commit_id' "
                  "BEGIN SELECT RAISE(ABORT, 'injected state failure'); END;",
                  nullptr,
                  nullptr,
                  &sqlite_error),
              SQLITE_OK)
        << (sqlite_error == nullptr ? "" : sqlite_error);
    sqlite3_free(sqlite_error);
    ASSERT_EQ(sqlite3_close(database), SQLITE_OK);

    ASSERT_TRUE(
        execute_fixture_error_expect(fixture, CoordErrorCode::DatabaseFailure));

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              fixture.previous_retention.reference().sequence);

    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::HeadVerified);
    std::lock_guard lock(fixture.state->mutex);
    EXPECT_TRUE(fixture.state->objects.contains(old_head));
    EXPECT_TRUE(fixture.state->objects.contains((*pending)->head_object_id));
}

kasumi::application::history_storage::retention::VerifiedRetention
make_pruning_candidate_retention(const PruningFixture& fixture,
                                 std::int64_t issued_offset = 0) {
    static_cast<void>(issued_offset);
    return kasumi::application::history_storage::retention::advance_retention(
               fixture.previous_retention,
               {{.commit_id = fixture.commits.front().id, .height = 0}},
               fixture.key)
        .value();
}

kasumi::application::history_storage::retention::SealedHead
publish_candidate_head(
    PruningFixture& fixture,
    const kasumi::application::history_storage::HeadReference& head,
    const kasumi::application::history_storage::retention::VerifiedRetention&
        retention) {
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    auto sealed = kasumi::application::history_storage::retention::seal_head(
        {.commit_id = head.commit_id,
         .ciphertext_id = head.ciphertext_id,
         .retention = retention.state},
        fixture.key);
    EXPECT_TRUE(sealed.has_value());
    EXPECT_TRUE(kasumi::application::sync::publication::publish_head(
        fixture.storage, layout, fixture.key, *sealed, fixture.local));
    return *sealed;
}

TEST(SyncCoordinatorTest,
     RecoveryKeepsExactJournalHeadWhenAValidNewerRetentionExists) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate_retention(fixture);
    const auto candidate_head =
        publish_candidate_head(fixture, fixture.recovery_head, candidate);
    const auto newer =
        kasumi::application::history_storage::retention::advance_retention(
            candidate,
            {{.commit_id = fixture.commits.front().id, .height = 0}},
            fixture.key)
            .value();
    static_cast<void>(publish_candidate_head(fixture, fixture.main_head, newer));
    ASSERT_FALSE(save_pruning_recovery_record(
                     fixture.profile,
                     kasumi::transaction::Phase::HeadPublished,
                     fixture.key,
                     fixture.recovery_head,
                     fixture.recovery_parents,
                     candidate,
                     candidate_head.reference)
                     .empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id, candidate.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence, candidate.reference().sequence);
}

TEST(SyncCoordinatorTest,
     RecoveryRejectsJournalHeadMissingFromListedHeadsWhenRemoteDiverges) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate_retention(fixture);
    const auto candidate_head =
        publish_candidate_head(fixture, fixture.recovery_head, candidate);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto candidate_obj =
        kasumi::application::history_storage::head_object(
            layout, candidate_head.reference);

    const auto prefix = layout.heads_prefix;
    std::vector<std::string> listing_without_candidate;
    for (const auto& [identifier, unused] : fixture.state->objects) {
        static_cast<void>(unused);
        if (identifier.starts_with(prefix) && identifier != candidate_obj) {
            listing_without_candidate.push_back(
                identifier.substr(prefix.size()));
        }
    }
    fixture.state->scripted_head_listings = {
        std::move(listing_without_candidate)};
    fixture.state->head_listing_prefix =
        prefix.ends_with('/') ? prefix.substr(0, prefix.size() - 1) : prefix;
    const auto count_heads = [&] {
        return std::ranges::count_if(
            fixture.state->objects, [&](const auto& entry) {
                return kasumi::application::history_storage::parse_head_object(
                           layout, entry.first)
                    .has_value();
            });
    };
    const auto heads_before = count_heads();
    ASSERT_FALSE(save_pruning_recovery_record(
                     fixture.profile,
                     kasumi::transaction::Phase::HeadPublished,
                     fixture.key,
                     fixture.recovery_head,
                     fixture.recovery_parents,
                     candidate,
                     candidate_head.reference)
                     .empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict)
        << recovered.error().detail;
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
    EXPECT_TRUE(
        std::filesystem::exists(fixture.profile / "transaction.bin.enc"));
    EXPECT_EQ(count_heads(), heads_before);
    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto journal = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(journal.has_value() && *journal);
    EXPECT_EQ((*journal)->phase, kasumi::transaction::Phase::HeadPublished);
}

TEST(SyncCoordinatorTest,
     RecoveryFailsClosedWhenUploadedHeadIsMissing) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate_retention(fixture);
    const auto unsealed_ref =
        kasumi::application::history_storage::retention::seal_head(
            {.commit_id = fixture.recovery_head.commit_id,
             .ciphertext_id = fixture.recovery_head.ciphertext_id,
             .retention = candidate.state},
            fixture.key)
            ->reference;
    const auto id = save_pruning_recovery_record(
        fixture.profile,
        kasumi::transaction::Phase::HeadPublished,
        fixture.key,
        fixture.recovery_head,
        fixture.recovery_parents,
        candidate,
        unsealed_ref);
    ASSERT_FALSE(id.empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
    EXPECT_TRUE(
        std::filesystem::exists(fixture.profile / "transaction.bin.enc"));
}

TEST(SyncCoordinatorTest,
     RecoveryFailsClosedWhenHeadAuthenticationFails) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate_retention(fixture);
    const auto candidate_head =
        publish_candidate_head(fixture, fixture.recovery_head, candidate);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto identifier =
        kasumi::application::history_storage::head_object(
            layout, candidate_head.reference);
    {
        std::lock_guard lock(fixture.state->mutex);
        auto& bytes = fixture.state->objects[identifier];
        ASSERT_FALSE(bytes.empty());
        bytes.back() ^= 0x01U;
    }
    const auto id = save_pruning_recovery_record(
        fixture.profile,
        kasumi::transaction::Phase::HeadPublished,
        fixture.key,
        fixture.recovery_head,
        fixture.recovery_parents,
        candidate,
        candidate_head.reference);
    ASSERT_FALSE(id.empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
}

TEST(SyncCoordinatorTest,
     HeadRetentionCrashCheckpointsRecoverDeterministically) {
    const std::array phases{kasumi::transaction::Phase::CommitVerified,
                            kasumi::transaction::Phase::HeadPublished,
                            kasumi::transaction::Phase::HeadVerified,
                            kasumi::transaction::Phase::DatabaseCommitted,
                            kasumi::transaction::Phase::CleanupCompleted};

    for (const auto phase : phases) {
        auto fixture = make_pruning_fixture();
        ASSERT_TRUE(fixture.ready) << static_cast<int>(phase);
        const auto layout =
            kasumi::application::history_storage::derive_remote_layout(
                fixture.key);

        const auto candidate = make_pruning_candidate_retention(fixture);
        const bool has_candidate_head =
            phase >= kasumi::transaction::Phase::HeadPublished;
        const auto sealed_candidate =
            kasumi::application::history_storage::retention::seal_head(
                {.commit_id = fixture.recovery_head.commit_id,
                 .ciphertext_id = fixture.recovery_head.ciphertext_id,
                 .retention = candidate.state},
                fixture.key);
        ASSERT_TRUE(sealed_candidate.has_value());
        if (has_candidate_head) {
            ASSERT_TRUE(kasumi::application::sync::publication::publish_head(
                fixture.storage,
                layout,
                fixture.key,
                *sealed_candidate,
                fixture.local));
        }

        const auto expected_retention =
            has_candidate_head ? candidate : fixture.previous_retention;
        const auto expected_physical = has_candidate_head
                                           ? sealed_candidate->reference
                                           : fixture.recovery_physical_head;
        const auto expected_head_id =
            kasumi::application::history_storage::head_object(
                layout, expected_physical);

        if (phase >= kasumi::transaction::Phase::DatabaseCommitted) {
            ASSERT_TRUE(kasumi::state_storage::initialize(
                fixture.runtime.database_path));
            const auto target =
                std::ranges::find(fixture.commits,
                                  fixture.recovery_head.commit_id,
                                  &kasumi::history::LoadedCommit::id);
            ASSERT_NE(target, fixture.commits.end());
            ASSERT_TRUE(kasumi::state_storage::save_state(
                fixture.runtime.database_path,
                {.tree = target->commit.tree,
                 .height = target->commit.height,
                 .commit_id = fixture.recovery_head.commit_id,
                 .ciphertext_id = fixture.recovery_head.ciphertext_id,
                 .history_root = fixture.history_root,
                 .head_object_id = expected_head_id,
                 .retention_id = expected_retention.reference().retention_id,
                 .retention_sequence = expected_retention.reference().sequence}));
        }

        const auto transaction_id = save_pruning_recovery_record(
            fixture.profile,
            phase,
            fixture.key,
            fixture.recovery_head,
            fixture.recovery_parents,
            expected_retention,
            expected_physical);
        ASSERT_FALSE(transaction_id.empty()) << static_cast<int>(phase);

        const auto recovered = coord::recover_if_needed(
            fixture.runtime, fixture.storage, fixture.key);
        ASSERT_TRUE(recovered.has_value())
            << static_cast<int>(phase) << ": " << recovered.error().detail;
        EXPECT_EQ(*recovered, RecoveryResult::RolledForward)
            << static_cast<int>(phase);

        const auto state =
            kasumi::state_storage::load_state(fixture.runtime.database_path);
        ASSERT_TRUE(state.has_value() && *state) << static_cast<int>(phase);
        EXPECT_EQ((*state)->history_root, fixture.history_root)
            << static_cast<int>(phase);
        EXPECT_EQ((*state)->retention_id,
                  expected_retention.reference().retention_id)
            << static_cast<int>(phase);
        EXPECT_EQ((*state)->retention_sequence,
                  expected_retention.reference().sequence)
            << static_cast<int>(phase);
        EXPECT_FALSE(
            std::filesystem::exists(fixture.profile / "transaction.bin.enc"));
        EXPECT_FALSE(std::filesystem::exists(fixture.profile / ".transactions" /
                                             transaction_id));
    }
}

TEST(SyncCoordinatorTest,
     SyncWithoutNewRetentionPreservesAcceptedRetentionReference) {
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 10, .min_history_age_hours = 6}, 10, 6);
    ASSERT_TRUE(fixture.ready);

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->retention_id,
              fixture.previous_retention.reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              fixture.previous_retention.reference().sequence);
}

TEST(SyncCoordinatorTest,
     MultiWriterSyncDefersPruningRetentionAcrossSameAndDifferentAnchors) {
    namespace ret = kasumi::application::history_storage::retention;
    auto workspace =
        kasumi::test::make_temp_workspace("sync-defer-pruning-retention");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto storage_path = root / "remote";
    const auto profile_a = root / "profile-a";
    const auto local_a = root / "local-a";
    const auto profile_b = root / "profile-b";
    const auto local_b = root / "local-b";
    const auto profile_c = root / "profile-c";
    const auto local_c = root / "local-c";
    for (const auto& dir : {storage_path,
                            profile_a,
                            local_a,
                            profile_b,
                            local_b,
                            profile_c,
                            local_c}) {
        ASSERT_TRUE(std::filesystem::create_directories(dir));
    }

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    key.fill(0x55U);
    const auto now = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(now.has_value()) << now.error();

    kasumi::Snapshot empty_tree;
    empty_tree.rows.push_back(dir_row("", canonical_mtime(local_a)));
    kasumi::finalize_snapshot(empty_tree);
    auto c0 = kasumi::application::sync::publication::prepare_commit(
        empty_tree, false, {}, 0, {}, *now - 10000, key);
    ASSERT_TRUE(c0.has_value()) << c0.error().detail;

    const ret::RetentionPolicy policy{.min_history_depth = 1,
                                      .min_history_age_hours = 1};
    auto r0 = ret::make_genesis_retention(
        c0->commit.history_root, policy, c0->commit_id, 0, key);
    ASSERT_TRUE(r0.has_value());
    auto c0_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c0, r0->state, profile_a);
    ASSERT_TRUE(c0_pub.has_value()) << c0_pub.error().detail;

    const std::vector<std::string> c1_parents{c0->commit_id};
    auto c1 = kasumi::application::sync::publication::prepare_commit(
        empty_tree,
        true,
        c0->commit.history_root,
        0,
        c1_parents,
        *now - 8000,
        key);
    ASSERT_TRUE(c1.has_value()) << c1.error().detail;
    auto c1_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c1, r0->state, profile_a);
    ASSERT_TRUE(c1_pub.has_value()) << c1_pub.error().detail;

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto c1_head_id = kasumi::application::history_storage::head_object(
        layout, c1_pub->physical_head);

    auto runtime_a = make_runtime(profile_a, local_a, storage_path);
    auto runtime_b = make_runtime(profile_b, local_b, storage_path);
    auto runtime_c = make_runtime(profile_c, local_c, storage_path);
    for (auto* rt : {&runtime_a, &runtime_b, &runtime_c}) {
        rt->min_history_depth = 1;
        rt->min_history_age_hours = 1;
        ASSERT_TRUE(kasumi::state_storage::initialize(rt->database_path));
        ASSERT_TRUE(kasumi::state_storage::save_state(
            rt->database_path,
            {.tree = empty_tree,
             .height = c1->commit.height,
             .commit_id = c1->commit_id,
             .ciphertext_id = c1_pub->head.ciphertext_id,
             .history_root = c0->commit.history_root,
             .head_object_id = c1_head_id,
             .retention_id = r0->reference().retention_id,
             .retention_sequence = r0->reference().sequence}));
    }

    kasumi::test::write_text(local_a / "a-same.txt", "branch-a-same");
    kasumi::test::write_text(local_b / "b-same.txt", "branch-b-same");
    auto obs_a1 =
        kasumi::application::observation::collect_reconciliation_input(
            runtime_a, *storage, key, false);
    auto obs_b1 =
        kasumi::application::observation::collect_reconciliation_input(
            runtime_b, *storage, key, false);
    ASSERT_TRUE(obs_a1.has_value() && obs_b1.has_value());
    auto rec_a1 = kasumi::reconciliation::reconcile(*obs_a1);
    auto rec_b1 = kasumi::reconciliation::reconcile(*obs_b1);
    ASSERT_TRUE(rec_a1.has_value() && rec_b1.has_value());
    ASSERT_TRUE(coord::execute(runtime_a, *storage, key, *obs_a1, *rec_a1));
    ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b1, *rec_b1));

    auto hist_same = kasumi::application::history_storage::load_history(
        *storage, key, profile_c);
    ASSERT_TRUE(hist_same.has_value()) << hist_same.error().detail;
    ASSERT_TRUE(hist_same->retention.has_value());
    EXPECT_EQ(hist_same->retention->reference(), r0->reference());

    kasumi::test::write_text(local_a / "a-diff.txt", "branch-a-diff");
    auto obs_a2 =
        kasumi::application::observation::collect_reconciliation_input(
            runtime_a, *storage, key, false);
    ASSERT_TRUE(obs_a2.has_value());
    auto rec_a2 = kasumi::reconciliation::reconcile(*obs_a2);
    ASSERT_TRUE(rec_a2.has_value());
    ASSERT_TRUE(coord::execute(runtime_a, *storage, key, *obs_a2, *rec_a2));

    kasumi::test::write_text(local_b / "b-diff.txt", "branch-b-diff");
    auto obs_b2 =
        kasumi::application::observation::collect_reconciliation_input(
            runtime_b, *storage, key, false);
    ASSERT_TRUE(obs_b2.has_value());
    auto rec_b2 = kasumi::reconciliation::reconcile(*obs_b2);
    ASSERT_TRUE(rec_b2.has_value());
    ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b2, *rec_b2));

    auto hist_diff = kasumi::application::history_storage::load_history(
        *storage, key, profile_c);
    ASSERT_TRUE(hist_diff.has_value()) << hist_diff.error().detail;
    ASSERT_TRUE(hist_diff->retention.has_value());
    EXPECT_EQ(hist_diff->retention->reference(), r0->reference());

    auto observed_c = kasumi::application::observation::history::observe(
        *storage, key, profile_c, true);
    ASSERT_TRUE(observed_c.has_value()) << observed_c.error().detail;
    EXPECT_EQ(observed_c->missing_content_count, 0U);
    EXPECT_NE(kasumi::find_row(observed_c->effective_tree, "a-same.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(observed_c->effective_tree, "a-diff.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(observed_c->effective_tree, "b-same.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(observed_c->effective_tree, "b-diff.txt"),
              nullptr);

    const auto gc_res = kasumi::application::integrity::garbage_collect(
        runtime_c,
        *storage,
        key,
        {.dry_run = false, .min_orphan_age = std::chrono::seconds{0}});
    ASSERT_TRUE(gc_res.has_value()) << gc_res.error().detail;

    auto observed_after_gc = kasumi::application::observation::history::observe(
        *storage, key, profile_c, true);
    ASSERT_TRUE(observed_after_gc.has_value())
        << observed_after_gc.error().detail;
    EXPECT_EQ(observed_after_gc->missing_content_count, 0U);
    EXPECT_NE(kasumi::find_row(observed_after_gc->effective_tree, "a-diff.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(observed_after_gc->effective_tree, "b-diff.txt"),
              nullptr);
}

TEST(SyncCoordinatorTest,
     MixedVersionExclusivePublisherAndMultiWriterClientConvergeSafely) {
    namespace ret = kasumi::application::history_storage::retention;
    auto workspace = kasumi::test::make_temp_workspace("sync-mixed-retention");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto storage_path = root / "remote";
    const auto profile_a = root / "profile-a";
    const auto local_a = root / "local-a";
    const auto profile_b = root / "profile-b";
    const auto local_b = root / "local-b";
    const auto profile_c = root / "profile-c";
    const auto local_c = root / "local-c";
    for (const auto& dir : {storage_path,
                            profile_a,
                            local_a,
                            profile_b,
                            local_b,
                            profile_c,
                            local_c}) {
        ASSERT_TRUE(std::filesystem::create_directories(dir));
    }

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    key.fill(0x55U);
    const auto now = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(now.has_value()) << now.error();

    kasumi::Snapshot empty_tree;
    empty_tree.rows.push_back(dir_row("", canonical_mtime(local_a)));
    kasumi::finalize_snapshot(empty_tree);
    auto c0 = kasumi::application::sync::publication::prepare_commit(
        empty_tree, false, {}, 0, {}, *now - 10000, key);
    ASSERT_TRUE(c0.has_value());

    const ret::RetentionPolicy policy{.min_history_depth = 2,
                                      .min_history_age_hours = 1};
    auto r0 = ret::make_genesis_retention(
        c0->commit.history_root, policy, c0->commit_id, 0, key);
    ASSERT_TRUE(r0.has_value());
    ASSERT_TRUE(kasumi::application::sync::publication::publish_commit(
        *storage, key, *c0, r0->state, profile_a));

    const std::vector<std::string> c1_parents{c0->commit_id};
    auto c1 = kasumi::application::sync::publication::prepare_commit(
        empty_tree,
        true,
        c0->commit.history_root,
        0,
        c1_parents,
        *now - 8000,
        key);
    ASSERT_TRUE(c1.has_value());
    auto c1_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c1, r0->state, profile_a);
    ASSERT_TRUE(c1_pub.has_value());

    const std::vector<std::string> c2_parents{c1->commit_id};
    auto c2 = kasumi::application::sync::publication::prepare_commit(
        empty_tree,
        true,
        c0->commit.history_root,
        c1->commit.height,
        c2_parents,
        *now - 7200,
        key);
    ASSERT_TRUE(c2.has_value());
    auto c2_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c2, r0->state, profile_a);
    ASSERT_TRUE(c2_pub.has_value());

    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto c2_head_id = kasumi::application::history_storage::head_object(
        layout, c2_pub->physical_head);

    auto runtime_a = make_runtime(profile_a, local_a, storage_path);
    auto runtime_b = make_runtime(profile_b, local_b, storage_path);
    auto runtime_c = make_runtime(profile_c, local_c, storage_path);
    for (auto* rt : {&runtime_a, &runtime_b, &runtime_c}) {
        rt->min_history_depth = 2;
        rt->min_history_age_hours = 1;
        ASSERT_TRUE(kasumi::state_storage::initialize(rt->database_path));
        ASSERT_TRUE(kasumi::state_storage::save_state(
            rt->database_path,
            {.tree = empty_tree,
             .height = c2->commit.height,
             .commit_id = c2->commit_id,
             .ciphertext_id = c2_pub->head.ciphertext_id,
             .history_root = c0->commit.history_root,
             .head_object_id = c2_head_id,
             .retention_id = r0->reference().retention_id,
             .retention_sequence = r0->reference().sequence}));
    }

    kasumi::test::write_text(local_a / "peer-a.txt", "from-peer-a");
    kasumi::test::write_text(local_b / "peer-b.txt", "from-peer-b");
    auto obs_a = kasumi::application::observation::collect_reconciliation_input(
        runtime_a, *storage, key, false);
    auto obs_b = kasumi::application::observation::collect_reconciliation_input(
        runtime_b, *storage, key, false);
    ASSERT_TRUE(obs_a.has_value() && obs_b.has_value());
    auto rec_a = kasumi::reconciliation::reconcile(*obs_a);
    auto rec_b = kasumi::reconciliation::reconcile(*obs_b);
    ASSERT_TRUE(rec_a.has_value() && rec_b.has_value());

    ASSERT_TRUE(
        coord::execute(runtime_a,
                       *storage,
                       key,
                       *obs_a,
                       *rec_a,
                       nullptr,
                       nullptr,
                       false,
                       {},
                       nullptr,
                       false,
                       coord::RetentionAdvancementPolicy::ExclusivePublisher));
    ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b, *rec_b));

    auto observed_c = kasumi::application::observation::history::observe(
        *storage, key, profile_c, true);
    ASSERT_TRUE(observed_c.has_value()) << observed_c.error().detail;
    ASSERT_TRUE(observed_c->retention.has_value());
    EXPECT_EQ(observed_c->retention->sequence(), 1U);
    EXPECT_EQ(observed_c->missing_content_count, 0U);
    EXPECT_NE(kasumi::find_row(observed_c->effective_tree, "peer-a.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(observed_c->effective_tree, "peer-b.txt"),
              nullptr);

    const auto gc_res = kasumi::application::integrity::garbage_collect(
        runtime_c,
        *storage,
        key,
        {.dry_run = false, .min_orphan_age = std::chrono::seconds{0}});
    ASSERT_TRUE(gc_res.has_value()) << gc_res.error().detail;

    auto observed_after_gc = kasumi::application::observation::history::observe(
        *storage, key, profile_c, true);
    ASSERT_TRUE(observed_after_gc.has_value())
        << observed_after_gc.error().detail;
    EXPECT_EQ(observed_after_gc->missing_content_count, 0U);
    EXPECT_NE(kasumi::find_row(observed_after_gc->effective_tree, "peer-a.txt"),
              nullptr);
    EXPECT_NE(kasumi::find_row(observed_after_gc->effective_tree, "peer-b.txt"),
              nullptr);
}

TEST(
    SyncCoordinatorTest,
    OfflineDeviceReturningAfterRetentionAdvancementFastForwardsUnchangedAndPreservesLocalEdits) {
    auto workspace =
        kasumi::test::make_temp_workspace("sync-offline-retention-return");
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
    key.fill(0x44U);
    auto runtime_a = make_runtime(profile_a, local_a, storage_path);
    auto runtime_b = make_runtime(profile_b, local_b, storage_path);
    runtime_a.min_history_depth = 2;
    runtime_a.min_history_age_hours = 1;
    runtime_b.min_history_depth = 2;
    runtime_b.min_history_age_hours = 1;

    const auto real_now = kasumi::platform::clock::unix_seconds().value();
    const auto sync_device = [&](const kasumi::runtime::RuntimeData& rt,
                                 std::int64_t ts) {
        kasumi::platform::clock::testing::ScopedUnixSecondsOverride clock(ts);
        auto obs =
            app_obs::collect_reconciliation_input(rt, *storage, key, false);
        if (!obs) {
            return ::testing::AssertionFailure() << obs.error().detail;
        }
        auto rec = kasumi::reconciliation::reconcile(*obs);
        if (!rec) {
            return ::testing::AssertionFailure() << rec.error().detail;
        }
        auto ex = coord::execute(rt, *storage, key, *obs, *rec);
        if (!ex) {
            return ::testing::AssertionFailure() << ex.error().detail;
        }
        return ::testing::AssertionSuccess();
    };

    kasumi::test::write_text(local_a / "same.txt", "same-v0");
    kasumi::test::write_text(local_a / "edited.txt", "edited-v0");
    kasumi::test::write_text(local_a / "deleted_remote.txt", "del-remote-v0");
    ASSERT_TRUE(sync_device(runtime_a, real_now - 10 * 3600));
    ASSERT_TRUE(sync_device(runtime_b, real_now - 10 * 3600 + 60));

    kasumi::test::write_text(local_b / "edited.txt", "b-local-edit");
    kasumi::test::write_text(local_b / "b_new.txt", "b-offline-created");

    kasumi::test::write_text(local_a / "same.txt", "same-v2");
    kasumi::test::write_text(local_a / "edited.txt", "a-remote-edit");
    ASSERT_TRUE(std::filesystem::remove(local_a / "deleted_remote.txt"));
    ASSERT_TRUE(sync_device(runtime_a, real_now - 9 * 3600));
    kasumi::test::write_text(local_a / "step2.txt", "s2");
    ASSERT_TRUE(sync_device(runtime_a, real_now - 8 * 3600));
    kasumi::test::write_text(local_a / "step3.txt", "s3");
    ASSERT_TRUE(sync_device(runtime_a, real_now - 60));

    {
        kasumi::platform::clock::testing::ScopedUnixSecondsOverride clock(
            real_now);
        const auto gc = kasumi::application::integrity::garbage_collect(
            runtime_a,
            *storage,
            key,
            kasumi::application::integrity::GarbageCollectOptions{
                .min_orphan_age = std::chrono::seconds{0}});
        ASSERT_TRUE(gc.has_value()) << gc.error().detail;
        EXPECT_TRUE(gc->retention_advanced);
        EXPECT_EQ(gc->target_retention_sequence,
                  std::optional<std::uint64_t>{1U});
    }

    ASSERT_TRUE(sync_device(runtime_b, real_now + 60));

    EXPECT_EQ(kasumi::test::read_text(local_b / "same.txt"), "same-v2");
    EXPECT_TRUE(std::filesystem::exists(local_b / "deleted_remote.txt"));
    EXPECT_EQ(kasumi::test::read_text(local_b / "b_new.txt"),
              "b-offline-created");
    bool saw_b_edit =
        kasumi::test::read_text(local_b / "edited.txt") == "b-local-edit";
    bool saw_a_edit =
        kasumi::test::read_text(local_b / "edited.txt") == "a-remote-edit";
    for (const auto& entry : std::filesystem::directory_iterator(local_b)) {
        const auto name = entry.path().filename().string();
        if (name.starts_with("edited.txt.kasumiconflict_")) {
            const auto text = kasumi::test::read_text(entry.path());
            saw_b_edit = saw_b_edit || (text == "b-local-edit");
            saw_a_edit = saw_a_edit || (text == "a-remote-edit");
        }
    }
    EXPECT_TRUE(saw_b_edit);
    EXPECT_TRUE(saw_a_edit);

    const auto state_b =
        kasumi::state_storage::load_state(runtime_b.database_path);
    ASSERT_TRUE(state_b.has_value() && *state_b);
    EXPECT_GE((*state_b)->retention_sequence, 1U);

    auto bare_obs = kasumi::application::observation::history::observe(
        *storage, key, profile_b, false);
    ASSERT_TRUE(bare_obs.has_value())
        << "bare observe before forged check failed: "
        << bare_obs.error().detail;
    auto forged = **state_b;
    forged.commit_id = std::string(64, 'f');
    forged.height = 99;
    forged.retention_sequence = 0;
    forged.retention_id.clear();
    ASSERT_TRUE(
        kasumi::state_storage::save_state(runtime_b.database_path, forged));
    kasumi::platform::clock::testing::ScopedUnixSecondsOverride clock(real_now +
                                                                      120);
    const auto regressed =
        app_obs::collect_reconciliation_input(runtime_b, *storage, key, false);
    ASSERT_FALSE(regressed.has_value());
    EXPECT_EQ(regressed.error().code,
              kasumi::reconciliation::ErrorCode::StorageHistoryRegression)
        << regressed.error().detail;
}

} // namespace
