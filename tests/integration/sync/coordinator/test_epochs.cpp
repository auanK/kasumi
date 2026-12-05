#include "support.hpp"

#include "history_storage/epoch.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/integrity/maintenance/maintenance.hpp"
#include "application/observation/history.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/coordinator/epochs.hpp"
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
#include <condition_variable>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <gtest/gtest.h>
#include <limits>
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

std::string save_pruning_recovery_record(
    const std::filesystem::path& profile,
    kasumi::transaction::Phase phase,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    const kasumi::application::history_storage::HeadReference& head,
    const std::vector<std::string>& parents,
    const kasumi::application::history_storage::epoch::SealedEpoch& epoch,
    std::string vault_id) {
    std::filesystem::create_directories(profile / ".transactions");
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    EXPECT_TRUE(record.has_value());
    if (!record) {
        return {};
    }
    record->phase = phase;
    record->commit_id = head.commit_id;
    record->ciphertext_id = head.ciphertext_id;
    record->parent_ids = parents;
    record->marker_id = kasumi::application::history_storage::marker_identifier(
        kasumi::application::history_storage::derive_remote_layout(key), head);
    record->epoch_vault_id = std::move(vault_id);
    record->epoch_id = epoch.reference.epoch_id;
    record->epoch_issued_at = 123;
    record->epoch_min_history_depth = 1;
    record->epoch_min_history_age_hours = 6;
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
    kasumi::application::history_storage::epoch::SealedEpoch previous_epoch;
    kasumi::application::history_storage::epoch::RetentionPolicy
        previous_policy;
    kasumi::application::history_storage::HeadReference recovery_head;
    std::vector<std::string> recovery_parents;
    bool ready = false;
};

PruningFixture make_pruning_fixture(
    kasumi::application::history_storage::epoch::RetentionPolicy remote_policy =
        {.min_history_depth = 1, .min_history_age_hours = 6},
    std::uint32_t local_depth = 1,
    std::uint32_t local_age_hours = 6) {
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
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        fixture.input.storage.tree, false, 0, {}, 100, fixture.key);
    if (!prepared ||
        !kasumi::application::sync::publication::publish_commit(
            fixture.storage, fixture.key, *prepared, fixture.local)) {
        return fixture;
    }
    commits.push_back({.id = prepared->commit_id, .commit = prepared->commit});
    for (std::uint64_t height = 1; height <= 5; ++height) {
        const std::vector<std::string> parents{commits.back().id};
        auto next = kasumi::application::sync::publication::prepare_commit(
            fixture.input.storage.tree,
            true,
            height - 1,
            parents,
            100 + static_cast<std::int64_t>(height) * 100,
            fixture.key);
        if (!next || !kasumi::application::sync::publication::publish_commit(
                         fixture.storage, fixture.key, *next, fixture.local)) {
            return fixture;
        }
        commits.push_back(kasumi::history::LoadedCommit{
            .id = next->commit_id, .commit = next->commit});
    }
    const std::vector<std::string> branch_parents{commits.front().id};
    auto branch = kasumi::application::sync::publication::prepare_commit(
        fixture.input.storage.tree, true, 0, branch_parents, 200, fixture.key);
    if (!branch) {
        return fixture;
    }
    auto branch_published =
        kasumi::application::sync::publication::publish_commit(
            fixture.storage, fixture.key, *branch, fixture.local);
    if (!branch_published) {
        return fixture;
    }
    commits.push_back(kasumi::history::LoadedCommit{.id = branch->commit_id,
                                                    .commit = branch->commit});
    fixture.recovery_head = branch_published->head;
    fixture.recovery_parents = branch->commit.parents;
    {
        std::lock_guard lock(fixture.state->mutex);
        for (auto it = fixture.state->objects.begin();
             it != fixture.state->objects.end();) {
            if (it->first.find('-') != std::string::npos &&
                it->first.substr(it->first.rfind('/') + 1).size() == 129) {
                it = fixture.state->objects.erase(it);
            } else {
                ++it;
            }
        }
    }
    const auto fixture_layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    if (!kasumi::application::sync::publication::publish_head_marker(
            fixture.storage,
            fixture_layout,
            fixture.recovery_head,
            fixture.local)) {
        return fixture;
    }

    const auto vault_id = std::string(64, 'e');
    std::optional<kasumi::application::history_storage::epoch::SealedEpoch>
        previous;
    for (std::uint64_t sequence = 0; sequence <= 2; ++sequence) {
        auto current = kasumi::application::history_storage::epoch::seal(
            {.vault_id = vault_id,
             .sequence = sequence,
             .issued_at = 123 + static_cast<std::int64_t>(sequence),
             .policy = remote_policy,
             .anchors = {{.commit_id = commits.front().id, .height = 0}},
             .previous_epoch_id =
                 previous ? previous->reference.epoch_id : std::string{}},
            fixture.key);
        if (!current ||
            !kasumi::application::history_storage::epoch::publish(
                fixture.storage, fixture.key, *current, fixture.local)) {
            return fixture;
        }
        previous = std::move(*current);
    }
    fixture.previous_epoch = *previous;
    fixture.previous_policy = remote_policy;
    fixture.input.local_tree.rows.front().mtime =
        canonical_mtime(fixture.local);
    kasumi::finalize_snapshot(fixture.input.local_tree);
    fixture.input.storage.tree = fixture.input.local_tree;
    fixture.input.storage.generation = 5;
    fixture.input.storage.epoch_vault_id = vault_id;
    fixture.input.storage.epoch_id = previous->reference.epoch_id;
    fixture.input.storage.epoch_sequence = previous->reference.sequence;
    fixture.input.storage.epoch_policy =
        kasumi::reconciliation::EpochRetentionPolicy{
            .min_history_depth = remote_policy.min_history_depth,
            .min_history_age_hours = remote_policy.min_history_age_hours};
    fixture.input.storage.epoch_anchors = {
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
                          coord::EpochAdvancementPolicy::ExclusivePublisher);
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

TEST(SyncCoordinatorTest, PruningEpochPersistsMatchingEpochSequence) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("pruning-epoch-sequence");

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto id = [](char value) {
        return std::string(64, value);
    };
    const auto vault_id = id('e');
    const auto policy =
        kasumi::application::history_storage::epoch::RetentionPolicy{};
    std::optional<kasumi::application::history_storage::epoch::SealedEpoch>
        previous;
    for (std::uint64_t sequence = 0; sequence <= 2; ++sequence) {
        auto current = kasumi::application::history_storage::epoch::seal(
            {.vault_id = vault_id,
             .sequence = sequence,
             .issued_at = 123 + static_cast<std::int64_t>(sequence),
             .policy = policy,
             .anchors = {{.commit_id = id('1'), .height = 0}},
             .previous_epoch_id =
                 previous ? previous->reference.epoch_id : std::string{}},
            key);
        ASSERT_TRUE(current.has_value());
        ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
            *storage, key, *current, profile));
        previous = std::move(*current);
    }
    ASSERT_TRUE(previous.has_value());

    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    kasumi::finalize_snapshot(input.local_tree);
    input.storage.tree = input.local_tree;
    input.storage.history_present = true;
    input.storage.generation = 5;
    input.storage.epoch_vault_id = vault_id;
    input.storage.epoch_id = previous->reference.epoch_id;
    input.storage.epoch_sequence = previous->reference.sequence;
    input.storage.epoch_policy = kasumi::reconciliation::EpochRetentionPolicy{
        .min_history_depth = policy.min_history_depth,
        .min_history_age_hours = policy.min_history_age_hours};
    input.storage.logical_heads = {id('6'), id('a')};
    input.storage.marked_heads = input.storage.logical_heads;
    for (unsigned value = 1; value <= 6; ++value) {
        std::vector<std::string> parents;
        if (value > 1) {
            parents.push_back(id(static_cast<char>('0' + value - 1)));
        }
        input.storage.reachable_commits.push_back(
            {.id = id(static_cast<char>('0' + value)),
             .commit = {.height = value - 1,
                        .created_at = static_cast<std::int64_t>(value) * 5000,
                        .parents = std::move(parents),
                        .tree = input.storage.tree}});
    }
    input.storage.reachable_commits.push_back(
        {.id = id('a'),
         .commit = {
             .height = 0, .created_at = 5000, .tree = input.storage.tree}});
    for (const auto& commit : input.storage.reachable_commits) {
        input.storage.reachable_commit_ids.push_back(commit.id);
    }

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);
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
    ASSERT_TRUE(executed) << executed.error().detail;

    const auto state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    const auto latest =
        kasumi::application::history_storage::epoch::load_latest(
            *storage, key, profile);
    ASSERT_TRUE(latest.has_value());
    ASSERT_TRUE(*latest);
    EXPECT_EQ((*state)->epoch_id, (**latest).reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence, 3U);
    EXPECT_EQ((*state)->epoch_sequence, (**latest).reference.sequence);
}

TEST(
    SyncCoordinatorTest,
    ExistingVaultUsesAuthenticatedRemotePolicyInsteadOfMoreAggressiveLocalPolicy) {
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 5, .min_history_age_hours = 1}, 1, 1);
    ASSERT_TRUE(fixture.ready);
    const auto epoch_puts = fixture.state->epoch_put_count;

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts);

    const auto latest =
        kasumi::application::history_storage::epoch::load_latest(
            fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(latest.has_value() && *latest);
    EXPECT_EQ((**latest).reference, fixture.previous_epoch.reference);
    EXPECT_EQ((**latest).value.policy.min_history_depth, 5U);
    EXPECT_EQ((**latest).value.policy.min_history_age_hours, 1U);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence,
              fixture.previous_epoch.reference.sequence);
}

TEST(
    SyncCoordinatorTest,
    ExistingVaultUsesAuthenticatedRemotePolicyInsteadOfMoreConservativeLocalPolicy) {
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 1, .min_history_age_hours = 1}, 5, 24);
    ASSERT_TRUE(fixture.ready);
    const auto epoch_puts = fixture.state->epoch_put_count;

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts + 1);

    const auto latest =
        kasumi::application::history_storage::epoch::load_latest(
            fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(latest.has_value() && *latest);
    EXPECT_EQ((**latest).reference.sequence,
              fixture.previous_epoch.reference.sequence + 1);
    EXPECT_EQ((**latest).value.previous_epoch_id,
              fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((**latest).value.policy, fixture.previous_policy);
    EXPECT_EQ((**latest).value.policy.min_history_depth, 1U);
    EXPECT_EQ((**latest).value.policy.min_history_age_hours, 1U);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, (**latest).reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence, (**latest).reference.sequence);
}

TEST(SyncCoordinatorTest, UnchangedFrontierDoesNotPublishRedundantEpoch) {
    auto fixture = make_pruning_fixture(
        {.min_history_depth = 2, .min_history_age_hours = 1}, 2, 1);
    ASSERT_TRUE(fixture.ready);

    const auto now = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(now.has_value()) << now.error();
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        fixture.result.candidate_shared_tree,
        true,
        fixture.input.storage.generation,
        fixture.input.storage.logical_heads,
        *now,
        fixture.key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    auto dag = fixture.input.storage.reachable_commits;
    dag.push_back({.id = prepared->commit_id, .commit = prepared->commit});
    const auto plan = kasumi::application::history_storage::epoch::plan_pruning(
        dag, fixture.previous_policy);
    ASSERT_TRUE(plan.has_value()) << plan.error().reason;
    auto accepted = kasumi::application::history_storage::epoch::seal(
        {.vault_id = fixture.input.storage.epoch_vault_id,
         .sequence = fixture.previous_epoch.reference.sequence + 1,
         .issued_at = 124,
         .policy = fixture.previous_policy,
         .anchors = plan->anchors,
         .previous_epoch_id = fixture.previous_epoch.reference.epoch_id},
        fixture.key);
    ASSERT_TRUE(accepted.has_value()) << accepted.error().detail;
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, *accepted, fixture.profile));
    fixture.previous_epoch = *accepted;
    fixture.input.storage.epoch_id = accepted->reference.epoch_id;
    fixture.input.storage.epoch_sequence = accepted->reference.sequence;
    fixture.input.storage.epoch_anchors.clear();
    for (const auto& anchor : plan->anchors) {
        fixture.input.storage.epoch_anchors.push_back(
            {.commit_id = anchor.commit_id, .height = anchor.height});
    }
    const auto epoch_puts = fixture.state->epoch_put_count;

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts);

    const auto latest =
        kasumi::application::history_storage::epoch::load_latest(
            fixture.storage, fixture.key, fixture.profile);
    ASSERT_TRUE(latest.has_value() && *latest);
    EXPECT_EQ((**latest).reference, fixture.previous_epoch.reference);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence,
              fixture.previous_epoch.reference.sequence);
}

TEST(SyncCoordinatorTest, MaximumEpochSequenceFailsBeforePublication) {
    kasumi::transaction::Record record;
    const kasumi::application::history_storage::epoch::EpochPlan plan{
        .anchors = {{.commit_id = std::string(64, 'a'), .height = 0}}};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto prepared = coord::detail::prepare_pruning_epoch(
        record,
        {},
        plan,
        std::string(64, 'b'),
        std::numeric_limits<std::uint64_t>::max(),
        std::string(64, 'c'),
        key);

    ASSERT_FALSE(prepared.has_value());
    EXPECT_EQ(prepared.error().code, CoordErrorCode::InvalidInput);
    EXPECT_TRUE(record.epoch_id.empty());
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
        fixture.commits[5].commit.height,
        parent_ids,
        future_timestamp,
        fixture.key);
    ASSERT_TRUE(future_parent.has_value()) << future_parent.error().detail;
    ASSERT_TRUE(kasumi::application::sync::publication::publish_commit(
        fixture.storage, fixture.key, *future_parent, fixture.profile));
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

    const auto epoch_puts = fixture.state->epoch_put_count;
    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts);

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence,
              fixture.previous_epoch.reference.sequence);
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
    const auto epoch_puts = fixture.state->epoch_put_count;

    ASSERT_TRUE(
        execute_fixture_error_expect(fixture, CoordErrorCode::InvalidInput));
    EXPECT_EQ(fixture.state->put_count, remote_puts);
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
}

TEST(SyncCoordinatorTest, MalformedObservedEpochPolicyFailsClosed) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto epoch_puts = fixture.state->epoch_put_count;
    fixture.input.storage.epoch_policy =
        kasumi::reconciliation::EpochRetentionPolicy{
            .min_history_depth = 0, .min_history_age_hours = 1};

    ASSERT_TRUE(
        execute_fixture_error_expect(fixture, CoordErrorCode::InvalidInput));
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
}

TEST(SyncCoordinatorTest, RejectsEveryPartialObservedEpochStateBeforeJournal) {
    const auto invalid = [](auto& storage, int case_number) {
        switch (case_number) {
            case 0: // vault only
                storage.epoch_id.clear();
                storage.epoch_sequence = 0;
                storage.epoch_policy.reset();
                break;
            case 1: // policy only
                storage.epoch_vault_id.clear();
                storage.epoch_id.clear();
                storage.epoch_sequence = 0;
                break;
            case 2: // sequence > 0 only
                storage.epoch_vault_id.clear();
                storage.epoch_id.clear();
                storage.epoch_sequence = 1;
                storage.epoch_policy.reset();
                break;
            case 3: // id without vault
                storage.epoch_vault_id.clear();
                break;
            case 4: // id without policy
                storage.epoch_policy.reset();
                break;
        }
    };

    for (int case_number = 0; case_number < 5; ++case_number) {
        auto fixture = make_pruning_fixture();
        ASSERT_TRUE(fixture.ready);
        invalid(fixture.input.storage, case_number);
        const auto epoch_puts = fixture.state->epoch_put_count;
        const auto executed = execute_fixture(fixture);
        ASSERT_FALSE(executed.has_value()) << case_number;
        EXPECT_EQ(executed.error().code, CoordErrorCode::InvalidInput)
            << case_number;
        EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts) << case_number;
        EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path))
            << case_number;
    }
}

TEST(SyncCoordinatorTest,
     AuthenticatedEpochPolicyPropagatesThroughObservation) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);

    const auto storage_state = app_obs::collect_storage_state(
        fixture.storage, fixture.key, fixture.profile, true);
    ASSERT_TRUE(storage_state.has_value()) << storage_state.error();
    ASSERT_TRUE(storage_state->epoch_policy.has_value());
    EXPECT_EQ(storage_state->epoch_policy->min_history_depth, 1U);
    EXPECT_EQ(storage_state->epoch_policy->min_history_age_hours, 6U);

    ASSERT_FALSE(storage_state->reachable_commits.empty());
    const auto& base = storage_state->reachable_commits.front();
    ASSERT_TRUE(
        kasumi::state_storage::initialize(fixture.runtime.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        fixture.runtime.database_path,
        {.tree = base.commit.tree,
         .height = base.commit.height,
         .commit_id = base.id,
         .epoch_id = fixture.previous_epoch.reference.epoch_id,
         .epoch_sequence = fixture.previous_epoch.reference.sequence}));

    const auto observed = app_obs::collect_reconciliation_input(
        fixture.runtime, fixture.storage, fixture.key, true);
    ASSERT_TRUE(observed.has_value()) << observed.error().detail;
    ASSERT_TRUE(observed->storage.epoch_policy.has_value());
    EXPECT_EQ(observed->storage.epoch_policy->min_history_depth, 1U);
    EXPECT_EQ(observed->storage.epoch_policy->min_history_age_hours, 6U);
}

TEST(SyncCoordinatorTest,
     PruningEpochPublishFailureNeverAdvancesAcceptedEpoch) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    ASSERT_TRUE(
        kasumi::state_storage::initialize(fixture.runtime.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        fixture.runtime.database_path,
        {.tree = fixture.commits[5].commit.tree,
         .height = fixture.input.storage.generation,
         .commit_id = fixture.commits[5].id,
         .ciphertext_id = std::string(64, 'c'),
         .epoch_id = fixture.previous_epoch.reference.epoch_id,
         .epoch_sequence = fixture.previous_epoch.reference.sequence}));
    fixture.input.base_tree = fixture.commits[5].commit.tree;
    fixture.input.base_commit_id = fixture.commits[5].id;
    fixture.input.base_ciphertext_id = std::string(64, 'c');
    fixture.input.base_state_present = true;
    fixture.input.local_generation = fixture.input.storage.generation;
    auto recomputed = kasumi::reconciliation::reconcile(fixture.input);
    ASSERT_TRUE(recomputed.has_value()) << recomputed.error().detail;
    ASSERT_TRUE(recomputed->requires_publication);
    fixture.result = *recomputed;

    fixture.state->fail_epoch_put = true;
    ASSERT_TRUE(execute_fixture_error_expect(
        fixture, CoordErrorCode::PublicationFailure));

    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence,
              fixture.previous_epoch.reference.sequence);
    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::HeadVerified);
    EXPECT_TRUE((*pending)->epoch_id.empty());

    fixture.state->fail_epoch_put = false;
    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_EQ(*recovered, RecoveryResult::RolledForward);
    const auto after_recovery =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(after_recovery.has_value() && *after_recovery);
    EXPECT_EQ((*after_recovery)->epoch_id,
              fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((*after_recovery)->epoch_sequence,
              fixture.previous_epoch.reference.sequence);
}

TEST(SyncCoordinatorTest,
     PruningEpochAmbiguousPutWithVerifiedEffectContinuesSafely) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto epoch_puts_before = fixture.state->epoch_put_count;
    fixture.state->fail_epoch_put = true;
    fixture.state->persist_epoch_on_put_failure = true;

    const auto executed = execute_fixture(fixture);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts_before + 1);
    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_sequence, 3U);
    EXPECT_NE((*state)->epoch_id, fixture.previous_epoch.reference.epoch_id);
}

TEST(SyncCoordinatorTest,
     PruningEpochVerificationFailureDoesNotCommitCandidate) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    fixture.state->fail_epoch_get = true;

    ASSERT_TRUE(execute_fixture_error_expect(
        fixture, CoordErrorCode::PublicationFailure));
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::EpochUploaded);

    fixture.state->fail_epoch_get = false;
    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_sequence, 3U);
}

TEST(SyncCoordinatorTest,
     EpochVerifiedJournalFailureStopsBeforeDatabaseAndCleanup) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto old_marker =
        kasumi::application::history_storage::marker_identifier(
            layout, fixture.recovery_head);
    fixture.input.storage.marked_head_identifiers = {old_marker};

    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    fixture.state->on_epoch_verified = [temporary = paths->temporary_path] {
        std::error_code error;
        std::filesystem::create_directory(temporary, error);
        EXPECT_FALSE(error);
    };

    ASSERT_TRUE(
        execute_fixture_error_expect(fixture, CoordErrorCode::JournalFailure));
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));

    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::EpochUploaded);
    std::lock_guard lock(fixture.state->mutex);
    EXPECT_TRUE(fixture.state->objects.contains(old_marker));
    EXPECT_TRUE(fixture.state->objects.contains((*pending)->marker_id));
}

TEST(SyncCoordinatorTest, DatabaseFailurePreservesAcceptedPublicationMarkers) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto old_marker =
        kasumi::application::history_storage::marker_identifier(
            layout, fixture.recovery_head);
    fixture.input.storage.marked_head_identifiers = {old_marker};

    ASSERT_TRUE(
        kasumi::state_storage::initialize(fixture.runtime.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        fixture.runtime.database_path,
        {.tree = fixture.input.storage.tree,
         .height = fixture.input.storage.generation,
         .commit_id = fixture.input.storage.logical_heads.front(),
         .ciphertext_id = std::string(64, 'c'),
         .epoch_id = fixture.previous_epoch.reference.epoch_id,
         .epoch_sequence = fixture.previous_epoch.reference.sequence}));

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
    EXPECT_EQ((*state)->epoch_id, fixture.previous_epoch.reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence,
              fixture.previous_epoch.reference.sequence);

    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::EpochVerified);
    std::lock_guard lock(fixture.state->mutex);
    EXPECT_TRUE(fixture.state->objects.contains(old_marker));
    EXPECT_TRUE(fixture.state->objects.contains((*pending)->marker_id));
}

kasumi::application::history_storage::epoch::SealedEpoch
make_pruning_candidate(const PruningFixture& fixture) {
    return kasumi::application::history_storage::epoch::seal(
               {.vault_id = std::string(64, 'e'),
                .sequence = 3,
                .issued_at = 123,
                .policy = fixture.previous_policy,
                .anchors = {{.commit_id = fixture.recovery_parents.front(),
                             .height = 0}},
                .previous_epoch_id = fixture.previous_epoch.reference.epoch_id},
               fixture.key)
        .value();
}

kasumi::application::history_storage::epoch::SealedEpoch make_pruning_successor(
    const kasumi::application::history_storage::epoch::SealedEpoch& previous,
    const PruningFixture& fixture) {
    return kasumi::application::history_storage::epoch::seal(
               {.vault_id = std::string(64, 'e'),
                .sequence = 4,
                .issued_at = 124,
                .policy = fixture.previous_policy,
                .anchors = {{.commit_id = fixture.recovery_parents.front(),
                             .height = 0}},
                .previous_epoch_id = previous.reference.epoch_id},
               fixture.key)
        .value();
}

std::string epoch_listing_name(
    const kasumi::application::history_storage::epoch::SealedEpoch& epoch) {
    auto sequence_text = std::to_string(epoch.reference.sequence);
    if (sequence_text.size() < 20) {
        sequence_text.insert(0, 20 - sequence_text.size(), '0');
    }
    return sequence_text + "-" + epoch.reference.epoch_id;
}

TEST(SyncCoordinatorTest,
     RecoveryKeepsExactJournalEpochWhenAValidNewerEpochExists) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate(fixture);
    const auto newer = make_pruning_successor(candidate, fixture);
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, candidate, fixture.local));
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, newer, fixture.local));
    ASSERT_FALSE(
        save_pruning_recovery_record(fixture.profile,
                                     kasumi::transaction::Phase::EpochUploaded,
                                     fixture.key,
                                     fixture.recovery_head,
                                     fixture.recovery_parents,
                                     candidate,
                                     std::string(64, 'e'))
            .empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    const auto state =
        kasumi::state_storage::load_state(fixture.runtime.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, candidate.reference.epoch_id);
    EXPECT_EQ((*state)->epoch_sequence, candidate.reference.sequence);
}

TEST(SyncCoordinatorTest,
     RecoveryRejectsJournalEpochNotInChangingRemoteAncestry) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate_a = make_pruning_candidate(fixture);
    const auto candidate_b =
        kasumi::application::history_storage::epoch::seal(
            {.vault_id = std::string(64, 'e'),
             .sequence = 3,
             .issued_at = 124,
             .policy = fixture.previous_policy,
             .anchors = {{.commit_id = fixture.recovery_parents.front(),
                          .height = 0}},
             .previous_epoch_id = fixture.previous_epoch.reference.epoch_id},
            fixture.key)
            .value();
    const auto successor_b =
        kasumi::application::history_storage::epoch::seal(
            {.vault_id = std::string(64, 'e'),
             .sequence = 4,
             .issued_at = 125,
             .policy = fixture.previous_policy,
             .anchors = {{.commit_id = fixture.recovery_parents.front(),
                          .height = 0}},
             .previous_epoch_id = candidate_b.reference.epoch_id},
            fixture.key)
            .value();
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, candidate_a, fixture.local));
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, candidate_b, fixture.local));
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, successor_b, fixture.local));

    const auto fixture_layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto prefix = fixture_layout.epochs_prefix;
    std::vector<std::string> first_listing;
    for (const auto& [identifier, unused] : fixture.state->objects) {
        static_cast<void>(unused);
        if (!identifier.starts_with(prefix)) {
            continue;
        }
        const auto parsed = kasumi::application::history_storage::epoch::
            parse_object_identifier(fixture_layout, identifier);
        ASSERT_TRUE(parsed.has_value());
        if (parsed->sequence <= 2) {
            first_listing.push_back(identifier.substr(prefix.size()));
        }
    }
    first_listing.push_back(epoch_listing_name(candidate_a));
    auto second_listing = first_listing;
    second_listing.pop_back();
    second_listing.push_back(epoch_listing_name(candidate_b));
    second_listing.push_back(epoch_listing_name(successor_b));
    fixture.state->scripted_epoch_listings = {std::move(first_listing),
                                              std::move(second_listing)};
    fixture.state->epoch_listing_prefix =
        prefix.ends_with('/') ? prefix.substr(0, prefix.size() - 1) : prefix;
    const auto epoch_puts = fixture.state->epoch_put_count;
    ASSERT_FALSE(
        save_pruning_recovery_record(fixture.profile,
                                     kasumi::transaction::Phase::EpochUploaded,
                                     fixture.key,
                                     fixture.recovery_head,
                                     fixture.recovery_parents,
                                     candidate_a,
                                     std::string(64, 'e'))
            .empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict)
        << recovered.error().detail;
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
    EXPECT_TRUE(
        std::filesystem::exists(fixture.profile / "transaction.bin.enc"));
    EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts);
    const auto paths = sync_journal::make_paths(fixture.profile);
    ASSERT_TRUE(paths.has_value());
    const auto journal = sync_journal::load(*paths, fixture.key);
    ASSERT_TRUE(journal.has_value() && *journal);
    EXPECT_EQ((*journal)->phase, kasumi::transaction::Phase::EpochUploaded);
}

TEST(SyncCoordinatorTest,
     RecoveryFailsClosedWhenUploadedPruningEpochIsMissing) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate(fixture);
    const auto id =
        save_pruning_recovery_record(fixture.profile,
                                     kasumi::transaction::Phase::EpochUploaded,
                                     fixture.key,
                                     fixture.recovery_head,
                                     fixture.recovery_parents,
                                     candidate,
                                     std::string(64, 'e'));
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
     RecoveryRejectsAuthenticCandidateWhenItsHistoricalPredecessorIsMissing) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate(fixture);
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, candidate, fixture.local));
    const auto fixture_layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto predecessor_identifier =
        kasumi::application::history_storage::epoch::object_identifier(
            fixture_layout, fixture.previous_epoch.reference)
            .value();
    {
        std::lock_guard lock(fixture.state->mutex);
        EXPECT_EQ(fixture.state->objects.erase(predecessor_identifier), 1U);
    }
    ASSERT_FALSE(
        save_pruning_recovery_record(fixture.profile,
                                     kasumi::transaction::Phase::EpochUploaded,
                                     fixture.key,
                                     fixture.recovery_head,
                                     fixture.recovery_parents,
                                     candidate,
                                     std::string(64, 'e'))
            .empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
    EXPECT_TRUE(
        std::filesystem::exists(fixture.profile / "transaction.bin.enc"));
}

TEST(SyncCoordinatorTest,
     RecoveryFailsClosedWhenPruningEpochAuthenticationFails) {
    auto fixture = make_pruning_fixture();
    ASSERT_TRUE(fixture.ready);
    const auto candidate = make_pruning_candidate(fixture);
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        fixture.storage, fixture.key, candidate, fixture.local));
    const auto fixture_layout =
        kasumi::application::history_storage::derive_remote_layout(fixture.key);
    const auto identifier =
        kasumi::application::history_storage::epoch::object_identifier(
            fixture_layout, candidate.reference)
            .value();
    {
        std::lock_guard lock(fixture.state->mutex);
        auto& bytes = fixture.state->objects[identifier];
        ASSERT_FALSE(bytes.empty());
        bytes.back() ^= 0x01U;
    }
    const auto id =
        save_pruning_recovery_record(fixture.profile,
                                     kasumi::transaction::Phase::EpochUploaded,
                                     fixture.key,
                                     fixture.recovery_head,
                                     fixture.recovery_parents,
                                     candidate,
                                     std::string(64, 'e'));
    ASSERT_FALSE(id.empty());

    const auto recovered =
        coord::recover_if_needed(fixture.runtime, fixture.storage, fixture.key);
    ASSERT_FALSE(recovered.has_value());
    EXPECT_EQ(recovered.error().code, CoordErrorCode::RecoveryConflict);
    EXPECT_FALSE(std::filesystem::exists(fixture.runtime.database_path));
}

TEST(SyncCoordinatorTest,
     PruningEpochCrashCheckpointsRecoverDeterministically) {
    const std::array phases{kasumi::transaction::Phase::HeadVerified,
                            kasumi::transaction::Phase::EpochUploaded,
                            kasumi::transaction::Phase::EpochVerified,
                            kasumi::transaction::Phase::DatabaseCommitted,
                            kasumi::transaction::Phase::CleanupCompleted};

    for (const auto phase : phases) {
        auto fixture = make_pruning_fixture();
        ASSERT_TRUE(fixture.ready) << static_cast<int>(phase);

        const auto candidate = make_pruning_candidate(fixture);
        const bool has_candidate =
            phase >= kasumi::transaction::Phase::EpochUploaded;
        if (has_candidate) {
            ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
                fixture.storage, fixture.key, candidate, fixture.local));
        }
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
                 .epoch_id = candidate.reference.epoch_id,
                 .epoch_sequence = candidate.reference.sequence}));
        }

        const auto epoch_puts = fixture.state->epoch_put_count;
        const auto transaction_id =
            has_candidate
                ? save_pruning_recovery_record(fixture.profile,
                                               phase,
                                               fixture.key,
                                               fixture.recovery_head,
                                               fixture.recovery_parents,
                                               candidate,
                                               std::string(64, 'e'))
                : save_recovery_record(fixture.profile,
                                       phase,
                                       fixture.key,
                                       fixture.recovery_head.commit_id,
                                       fixture.recovery_head.ciphertext_id,
                                       fixture.recovery_parents);
        ASSERT_FALSE(transaction_id.empty()) << static_cast<int>(phase);

        const auto recovered = coord::recover_if_needed(
            fixture.runtime, fixture.storage, fixture.key);
        ASSERT_TRUE(recovered.has_value())
            << static_cast<int>(phase) << ": " << recovered.error().detail;
        EXPECT_EQ(*recovered, RecoveryResult::RolledForward)
            << static_cast<int>(phase);
        EXPECT_EQ(fixture.state->epoch_put_count, epoch_puts)
            << static_cast<int>(phase);

        const auto state =
            kasumi::state_storage::load_state(fixture.runtime.database_path);
        ASSERT_TRUE(state.has_value() && *state) << static_cast<int>(phase);
        EXPECT_EQ((*state)->epoch_id,
                  has_candidate ? candidate.reference.epoch_id
                                : fixture.previous_epoch.reference.epoch_id)
            << static_cast<int>(phase);
        EXPECT_EQ((*state)->epoch_sequence,
                  has_candidate ? candidate.reference.sequence
                                : fixture.previous_epoch.reference.sequence)
            << static_cast<int>(phase);
        EXPECT_FALSE(
            std::filesystem::exists(fixture.profile / "transaction.bin.enc"));
        EXPECT_FALSE(std::filesystem::exists(fixture.profile / ".transactions" /
                                             transaction_id));
    }
}

TEST(SyncCoordinatorTest, SyncWithoutNewEpochPreservesAcceptedEpochReference) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("preserve-epoch-sequence");

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    const auto id = [](char value) {
        return std::string(64, value);
    };
    auto input = empty_publication_input();
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    kasumi::finalize_snapshot(input.local_tree);
    input.storage.tree = input.local_tree;
    input.storage.history_present = true;
    input.storage.generation = 0;
    input.storage.logical_heads = {id('a'), id('b')};
    input.storage.marked_heads = input.storage.logical_heads;
    input.storage.reachable_commits = {
        {.id = id('a'), .commit = {.height = 0, .tree = input.storage.tree}},
        {.id = id('b'), .commit = {.height = 0, .tree = input.storage.tree}}};
    input.storage.reachable_commit_ids = {id('a'), id('b')};
    input.storage.epoch_vault_id = id('a');
    input.storage.epoch_id = id('e');
    input.storage.epoch_sequence = 3;
    input.storage.epoch_policy = kasumi::reconciliation::EpochRetentionPolicy{
        .min_history_depth = 5, .min_history_age_hours = 6};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);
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
    ASSERT_TRUE(executed) << executed.error().detail;

    const auto state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_EQ((*state)->epoch_id, id('e'));
    EXPECT_EQ((*state)->epoch_sequence, 3U);
}

TEST(SyncCoordinatorTest,
     MultiWriterSyncDefersPruningEpochAcrossSameAndDifferentAnchors) {
    auto workspace =
        kasumi::test::make_temp_workspace("sync-defer-pruning-epoch");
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

    // Seed old genesis commit + genesis Epoch (depth=1, age=1h) + child C1 so
    // the next client commits immediately cross the retention boundary.
    kasumi::Snapshot empty_tree;
    empty_tree.rows.push_back(dir_row("", canonical_mtime(local_a)));
    kasumi::finalize_snapshot(empty_tree);
    auto c0 = kasumi::application::sync::publication::prepare_commit(
        empty_tree, false, 0, {}, *now - 10000, key);
    ASSERT_TRUE(c0.has_value()) << c0.error().detail;
    auto c0_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c0, profile_a);
    ASSERT_TRUE(c0_pub.has_value()) << c0_pub.error().detail;

    const auto vault_id = std::string(64, '7');
    const kasumi::application::history_storage::epoch::RetentionPolicy policy{
        .min_history_depth = 1, .min_history_age_hours = 1};
    auto e0 = kasumi::application::history_storage::epoch::seal(
        {.vault_id = vault_id,
         .sequence = 0,
         .issued_at = *now - 10000,
         .policy = policy,
         .anchors = {{.commit_id = c0->commit_id, .height = 0}}},
        key);
    ASSERT_TRUE(e0.has_value());
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        *storage, key, *e0, profile_a));

    const std::vector<std::string> c1_parents{c0->commit_id};
    auto c1 = kasumi::application::sync::publication::prepare_commit(
        empty_tree, true, 0, c1_parents, *now - 8000, key);
    ASSERT_TRUE(c1.has_value()) << c1.error().detail;
    auto c1_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c1, profile_a);
    ASSERT_TRUE(c1_pub.has_value()) << c1_pub.error().detail;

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
             .epoch_id = e0->reference.epoch_id,
             .epoch_sequence = e0->reference.sequence}));
    }

    // Phase 1: A and B observe the same frontier and cross retention with SAME
    // planned anchors.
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

    auto chain_same = kasumi::application::history_storage::epoch::load_chain(
        *storage, key, profile_c);
    ASSERT_TRUE(chain_same.has_value()) << chain_same.error().detail;
    EXPECT_EQ(chain_same->size(), 1U);
    EXPECT_EQ(chain_same->front().reference, e0->reference);

    // Phase 2: A observes merged {CA, CB} + commits a deeper edit while B still
    // observes {C1} -> DIFFERENT planned anchors, still crossing retention.
    kasumi::test::write_text(local_a / "a-diff.txt", "branch-a-diff");
    auto obs_a2 =
        kasumi::application::observation::collect_reconciliation_input(
            runtime_a, *storage, key, false);
    ASSERT_TRUE(obs_a2.has_value());
    auto rec_a2 = kasumi::reconciliation::reconcile(*obs_a2);
    ASSERT_TRUE(rec_a2.has_value());
    // Install b-same.txt on A while publishing a-diff.txt.
    ASSERT_TRUE(coord::execute(runtime_a, *storage, key, *obs_a2, *rec_a2));

    kasumi::test::write_text(local_b / "b-diff.txt", "branch-b-diff");
    auto obs_b2 =
        kasumi::application::observation::collect_reconciliation_input(
            runtime_b, *storage, key, false);
    ASSERT_TRUE(obs_b2.has_value());
    auto rec_b2 = kasumi::reconciliation::reconcile(*obs_b2);
    ASSERT_TRUE(rec_b2.has_value());
    ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b2, *rec_b2));

    auto chain_diff = kasumi::application::history_storage::epoch::load_chain(
        *storage, key, profile_c);
    ASSERT_TRUE(chain_diff.has_value()) << chain_diff.error().detail;
    EXPECT_EQ(chain_diff->size(), 1U);

    // 3rd client opens the vault and GC preserves content from both branches.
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
    auto workspace = kasumi::test::make_temp_workspace("sync-mixed-epoch");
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
        empty_tree, false, 0, {}, *now - 10000, key);
    ASSERT_TRUE(c0.has_value());
    ASSERT_TRUE(kasumi::application::sync::publication::publish_commit(
        *storage, key, *c0, profile_a));

    const auto vault_id = std::string(64, '8');
    const kasumi::application::history_storage::epoch::RetentionPolicy policy{
        .min_history_depth = 1, .min_history_age_hours = 1};
    auto e0 = kasumi::application::history_storage::epoch::seal(
        {.vault_id = vault_id,
         .sequence = 0,
         .issued_at = *now - 10000,
         .policy = policy,
         .anchors = {{.commit_id = c0->commit_id, .height = 0}}},
        key);
    ASSERT_TRUE(e0.has_value());
    ASSERT_TRUE(kasumi::application::history_storage::epoch::publish(
        *storage, key, *e0, profile_a));

    const std::vector<std::string> c1_parents{c0->commit_id};
    auto c1 = kasumi::application::sync::publication::prepare_commit(
        empty_tree, true, 0, c1_parents, *now - 8000, key);
    ASSERT_TRUE(c1.has_value());
    auto c1_pub = kasumi::application::sync::publication::publish_commit(
        *storage, key, *c1, profile_a);
    ASSERT_TRUE(c1_pub.has_value());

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
             .epoch_id = e0->reference.epoch_id,
             .epoch_sequence = e0->reference.sequence}));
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

    // Client A models an exclusive publisher advancing Epoch to sequence 1
    // while concurrent Client B defers pruning Epoch advancement.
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
                       coord::EpochAdvancementPolicy::ExclusivePublisher));
    ASSERT_TRUE(coord::execute(runtime_b, *storage, key, *obs_b, *rec_b));

    auto chain = kasumi::application::history_storage::epoch::load_chain(
        *storage, key, profile_c);
    ASSERT_TRUE(chain.has_value()) << chain.error().detail;
    ASSERT_EQ(chain->size(), 2U);
    EXPECT_EQ((*chain)[0].reference.sequence, 0U);
    EXPECT_EQ((*chain)[1].reference.sequence, 1U);

    // 3rd client opens the vault cleanly at sequence 1 and GC keeps both files.
    auto observed_c = kasumi::application::observation::history::observe(
        *storage, key, profile_c, true);
    ASSERT_TRUE(observed_c.has_value()) << observed_c.error().detail;
    ASSERT_TRUE(observed_c->epoch.has_value());
    EXPECT_EQ(observed_c->epoch->reference.sequence, 1U);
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
    OfflineDeviceReturningAfterEpochAdvancementFastForwardsUnchangedAndPreservesLocalEdits) {
    auto workspace =
        kasumi::test::make_temp_workspace("sync-offline-epoch-return");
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

    // Initial convergence at c0 (height 0): same.txt, edited.txt,
    // deleted_remote.txt.
    kasumi::test::write_text(local_a / "same.txt", "same-v0");
    kasumi::test::write_text(local_a / "edited.txt", "edited-v0");
    kasumi::test::write_text(local_a / "deleted_remote.txt", "del-remote-v0");
    ASSERT_TRUE(sync_device(runtime_a, real_now - 10 * 3600));
    ASSERT_TRUE(sync_device(runtime_b, real_now - 10 * 3600 + 60));

    // Device B goes offline: leaves same.txt and deleted_remote.txt untouched,
    // edits edited.txt, and creates b_new.txt.
    kasumi::test::write_text(local_b / "edited.txt", "b-local-edit");
    kasumi::test::write_text(local_b / "b_new.txt", "b-offline-created");

    // Device A advances past c0 (c1, c2 old; c3 recent) and deletes
    // deleted_remote.txt, then GC publishes Epoch 1 anchoring above c0.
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
        EXPECT_TRUE(gc->epoch_advanced);
        EXPECT_EQ(gc->target_epoch_sequence, std::optional<std::uint64_t>{1U});
    }

    // Device B returns with base c0 (behind Epoch 1 anchors).
    ASSERT_TRUE(sync_device(runtime_b, real_now + 60));

    // Untouched same.txt fast-forwarded cleanly without false conflict.
    EXPECT_EQ(kasumi::test::read_text(local_b / "same.txt"), "same-v2");
    // Ambiguous delete vs offline base preserves deleted_remote.txt instead of
    // silently deleting local data from an expired base.
    EXPECT_TRUE(std::filesystem::exists(local_b / "deleted_remote.txt"));
    // Offline new file uploaded & kept.
    EXPECT_EQ(kasumi::test::read_text(local_b / "b_new.txt"),
              "b-offline-created");
    // Local edit + remote edit both preserved (edited.txt + conflict copy).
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
    EXPECT_GE((*state_b)->epoch_sequence, 1U);

    // If local_generation >= anchor.height and base is missing, fail closed
    // with StorageHistoryRegression (never fall back when not behind Epoch).
    auto bare_obs = kasumi::application::observation::history::observe(
        *storage, key, profile_b, false);
    ASSERT_TRUE(bare_obs.has_value())
        << "bare observe before forged check failed: "
        << bare_obs.error().detail;
    auto forged = **state_b;
    forged.commit_id = std::string(64, 'f');
    forged.height = 99;
    forged.epoch_sequence = 0;
    forged.epoch_id.clear();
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
