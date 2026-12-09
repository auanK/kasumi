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
#include "platform/clock.hpp"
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
#include <fstream>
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

[[nodiscard]] ::testing::AssertionResult
collect_local_input(const std::filesystem::path& local,
                    kasumi::reconciliation::Input& input) {
    const auto local_tree = app_obs::collect_local_tree(local);
    if (!local_tree.has_value()) {
        return ::testing::AssertionFailure() << local_tree.error();
    }
    input = empty_publication_input();
    input.local_tree = *local_tree;
    return ::testing::AssertionSuccess();
}

TEST(SyncCoordinatorTest, PrepareCommitTimestampSurvivesCanonicalRoundTrip) {
    kasumi::Snapshot tree{.rows = {dir_row("")}};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto prepared =
        kasumi::application::sync::publication::prepare_commit(
            tree, false, test_history_root(key), 0, {}, 123456, key);
    ASSERT_TRUE(prepared.has_value()) << prepared.error().detail;
    EXPECT_EQ(prepared->commit.created_at, 123456);

    const auto encoded = kasumi::history::serialize(prepared->commit);
    ASSERT_TRUE(encoded.has_value()) << encoded.error().detail;
    const auto decoded = kasumi::history::deserialize(*encoded);
    ASSERT_TRUE(decoded.has_value()) << decoded.error().detail;
    EXPECT_EQ(decoded->created_at, 123456);
}

TEST(SyncCoordinatorTest,
     ReadOnlyUploadPublishesStateAndRemovesTransactionArtifacts) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-read-only-upload");
    const auto source = local / "read-only.txt";
    kasumi::test::write_text(source, "read-only");
    std::error_code permission_error;
    std::filesystem::permissions(source,
                                 std::filesystem::perms::owner_write |
                                     std::filesystem::perms::group_write |
                                     std::filesystem::perms::others_write,
                                 std::filesystem::perm_options::remove,
                                 permission_error);
    ASSERT_FALSE(permission_error);

    auto input = empty_publication_input();
    const auto hash = kasumi::hasher::hash_string("read-only");
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    input.local_tree.rows.push_back(
        kasumi::NodeRow{.path = "read-only.txt",
                        .hash = hash,
                        .size = 9,
                        .mtime = canonical_mtime(source),
                        .is_directory = false});
    kasumi::finalize_snapshot(input.local_tree);
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(std::ranges::any_of(
        result->plan.operations, [](const kasumi::Operation& operation) {
            return operation.action == kasumi::Action::Upload;
        }));

    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());
    runtime_data.min_history_depth = 7;
    runtime_data.min_history_age_hours = 9;
    const auto before = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(before.has_value()) << before.error();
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
                       coord::RetentionAdvancementPolicy::ExclusivePublisher);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    const auto after = kasumi::platform::clock::unix_seconds();
    ASSERT_TRUE(after.has_value()) << after.error();

    const auto state =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(state.has_value() && *state);
    EXPECT_TRUE(kasumi::history::valid_commit_id((*state)->commit_id));
    const auto loaded_commit =
        kasumi::application::sync::publication::find_reachable_commit(
            *storage,
            key,
            runtime_data.database_path.parent_path(),
            (*state)->commit_id);
    ASSERT_TRUE(loaded_commit.has_value() && *loaded_commit);
    EXPECT_GT((**loaded_commit).commit.created_at, 0);
    EXPECT_GE((**loaded_commit).commit.created_at, *before);
    EXPECT_LE((**loaded_commit).commit.created_at, *after);
    EXPECT_TRUE(kasumi::history::valid_commit_id((*state)->retention_id));
    EXPECT_EQ((*state)->retention_sequence, 0U);
    const auto loaded_history =
        kasumi::application::history_storage::load_history(
            *storage, key, runtime_data.database_path.parent_path());
    ASSERT_TRUE(loaded_history.has_value()) << loaded_history.error().detail;
    ASSERT_TRUE(loaded_history->retention.has_value());
    EXPECT_EQ((*state)->retention_id,
              loaded_history->retention->reference().retention_id);
    EXPECT_EQ((*state)->retention_sequence,
              loaded_history->retention->reference().sequence);
    EXPECT_EQ(loaded_history->retention->state.policy.min_history_depth, 7U);
    EXPECT_EQ(loaded_history->retention->state.policy.min_history_age_hours,
              9U);
    const auto remote_objects = kasumi::transport::list(*storage);
    ASSERT_TRUE(remote_objects.has_value());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    EXPECT_EQ(std::ranges::count_if(*remote_objects,
                                    [&](const auto& identifier) {
                                        return identifier.starts_with(
                                            layout.heads_prefix);
                                    }),
              1U);
    EXPECT_EQ(kasumi::transport::presence(
                  *storage, remote_content_id(key, kasumi::hash_hex(hash))),
              kasumi::transport::Presence::Present);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
    EXPECT_EQ(std::filesystem::status(source).permissions() &
                  std::filesystem::perms::owner_write,
              std::filesystem::perms::none);
}

TEST(SyncCoordinatorTest,
     CommitUploadOverlapsContentAndHeadWaitsForBothVerifications) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("transaction-overlapped-commit-upload");
    kasumi::test::write_text(local / "file.txt", "contents");

    kasumi::reconciliation::Input input;
    ASSERT_TRUE(collect_local_input(local, input));
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    state.require_commit_overlap = true;
    auto storage = make_reobserve_transport(state);

    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_FALSE(state.commit_overlap_timed_out);

    const auto event_index = [&](std::string_view name) {
        const auto found = std::ranges::find(state.events, name);
        EXPECT_NE(found, state.events.end()) << name;
        return static_cast<std::size_t>(
            std::ranges::distance(state.events.begin(), found));
    };
    const auto content_verified = event_index("content verified");
    const auto commit_verified = event_index("commit verified");
    const auto head_put = event_index("head PUT");
    const auto head_verified = event_index("head verified");
    EXPECT_LT(content_verified, head_put);
    EXPECT_LT(commit_verified, head_put);
    EXPECT_LT(head_put, head_verified);
}

TEST(SyncCoordinatorTest, CommitVerificationFailurePreventsHeadPublication) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("commit-verification-failure-no-head");
    kasumi::test::write_text(local / "file.txt", "contents");

    kasumi::reconciliation::Input input;
    ASSERT_TRUE(collect_local_input(local, input));
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    state.fail_commit_verification = true;
    auto storage = make_reobserve_transport(state);

    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::PublicationFailure);

    // HEAD PUT was never attempted.
    EXPECT_TRUE(std::ranges::find(state.events, "head PUT") ==
                state.events.end());

    // Commit object was uploaded, but NO head marker exists remotely.
    EXPECT_TRUE(std::ranges::find(state.events, "commit PUT") !=
                state.events.end());
    const auto listing = kasumi::transport::list(*base);
    ASSERT_TRUE(listing.has_value());
    const auto& layout = test_remote_layout();
    EXPECT_TRUE(std::ranges::none_of(*listing, [&](const auto& id) {
        return id.starts_with(layout.heads_prefix);
    }));

    // Local state database was not created.
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));

    // Journal was rolled back and does not claim CommitVerified or
    // HeadPublished.
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
}

TEST(SyncCoordinatorTest,
     JournalSaveFailureBeforeHeadMarkerPreventsPublication) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("journal-failure-before-head-put");
    kasumi::test::write_text(local / "file.txt", "contents");

    kasumi::reconciliation::Input input;
    ASSERT_TRUE(collect_local_input(local, input));
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    // When commit verification finishes, sabotage temporary journal path so
    // journal save fails.
    state.on_commit_verified = [&]() {
        std::filesystem::create_directories(profile / "transaction.bin.enc" /
                                            "snapshot.enc.new");
    };
    auto storage = make_reobserve_transport(state);

    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());

    // HEAD PUT was never attempted.
    EXPECT_TRUE(std::ranges::find(state.events, "head PUT") ==
                state.events.end());

    // No head marker exists remotely.
    const auto listing = kasumi::transport::list(*base);
    ASSERT_TRUE(listing.has_value());
    const auto& layout = test_remote_layout();
    EXPECT_TRUE(std::ranges::none_of(*listing, [&](const auto& id) {
        return id.starts_with(layout.heads_prefix);
    }));

    // Local state database was not created.
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
}

TEST(SyncCoordinatorTest, AmbiguousCommitUploadAbsentPreventsHeadPublication) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("ambiguous-commit-absent-no-head");
    kasumi::test::write_text(local / "file.txt", "contents");

    kasumi::reconciliation::Input input;
    ASSERT_TRUE(collect_local_input(local, input));
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    state.fail_commit_put_ambiguous_absent = true;
    auto storage = make_reobserve_transport(state);

    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::PublicationFailure);

    // HEAD PUT was never attempted.
    EXPECT_TRUE(std::ranges::find(state.events, "head PUT") ==
                state.events.end());

    // Commit and head marker are absent remotely.
    const auto listing = kasumi::transport::list(*base);
    ASSERT_TRUE(listing.has_value());
    const auto& layout = test_remote_layout();
    EXPECT_TRUE(std::ranges::none_of(*listing, [&](const auto& id) {
        return id.starts_with(layout.heads_prefix) ||
               id.starts_with(layout.commits_prefix);
    }));

    // Local state database was not created.
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
}

TEST(SyncCoordinatorTest, HeadVerificationFailurePreventsDatabaseAdvance) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("head-verification-failure-no-db");
    kasumi::test::write_text(local / "file.txt", "contents");

    kasumi::reconciliation::Input input;
    ASSERT_TRUE(collect_local_input(local, input));
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    state.fail_head_verification = true;
    auto storage = make_reobserve_transport(state);

    const auto executed =
        execute_at(profile, local, storage_path, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::PublicationFailure);

    // HEAD PUT was attempted.
    EXPECT_TRUE(std::ranges::find(state.events, "head PUT") !=
                state.events.end());

    // But verification failure prevented database advance!
    EXPECT_FALSE(std::filesystem::exists(profile / "state.db"));
}

TEST(SyncCoordinatorTest,
     UnknownHeadVerificationPreservesVisiblePublicationForRecovery) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("head-verification-unknown");
    kasumi::test::write_text(local / "file.txt", "contents");

    kasumi::reconciliation::Input input;
    ASSERT_TRUE(collect_local_input(local, input));
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    auto base = open_initialized_storage(storage_path);
    ASSERT_TRUE(base.has_value());
    ReobserveTransportState state{};
    state.base = &*base;
    state.storage_root = storage_path;
    state.fail_head_verification_unknown = true;
    auto storage = make_reobserve_transport(state);
    const auto runtime = make_runtime(profile, local, storage_path);

    const auto executed = coord::execute(runtime, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::RecoveryIndeterminate);
    EXPECT_FALSE(std::filesystem::exists(runtime.database_path));

    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && *pending);
    EXPECT_EQ((*pending)->phase, kasumi::transaction::Phase::HeadPublished);
    EXPECT_TRUE(std::filesystem::exists(profile / ".transactions" /
                                        (*pending)->operation_id));
    const auto marker =
        kasumi::transport::presence(*base, (*pending)->head_object_id);
    ASSERT_TRUE(marker.has_value());
    EXPECT_EQ(*marker, kasumi::transport::Presence::Present);
    const auto& layout = test_remote_layout();
    const auto commit_object =
        kasumi::application::history_storage::commit_object(
            layout,
            {.commit_id = (*pending)->commit_id,
             .ciphertext_id = (*pending)->ciphertext_id});
    const auto commit_puts_before =
        std::ranges::count(state.request_events, "PUT " + commit_object);
    const auto head_puts_before = std::ranges::count(
        state.request_events, "PUT " + (*pending)->head_object_id);

    const auto still_unknown = coord::recover_if_needed(runtime, storage, key);
    ASSERT_FALSE(still_unknown.has_value());
    EXPECT_EQ(still_unknown.error().code,
              CoordErrorCode::RecoveryIndeterminate);
    EXPECT_TRUE(std::filesystem::exists(paths->final_path));
    EXPECT_FALSE(std::filesystem::exists(runtime.database_path));

    state.fail_head_verification_unknown = false;
    ASSERT_TRUE(
        recover_expect(runtime, storage, key, RecoveryResult::RolledForward));
    const auto stored =
        kasumi::state_storage::load_state(runtime.database_path);
    ASSERT_TRUE(stored.has_value() && *stored);
    EXPECT_EQ((*stored)->commit_id, (*pending)->commit_id);
    EXPECT_EQ(std::ranges::count(state.request_events, "PUT " + commit_object),
              commit_puts_before);
    EXPECT_EQ(std::ranges::count(state.request_events,
                                 "PUT " + (*pending)->head_object_id),
              head_puts_before);
    const auto visible_after_recovery =
        kasumi::transport::presence(*base, (*pending)->head_object_id);
    ASSERT_TRUE(visible_after_recovery.has_value());
    EXPECT_EQ(*visible_after_recovery, kasumi::transport::Presence::Present);
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));

    ASSERT_TRUE(
        recover_expect(runtime, storage, key, RecoveryResult::NoJournal));
}

TEST(SyncCoordinatorTest, ConcurrentImmutablePublicationsRemainMultipleHeads) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("sync-concurrent-heads");
    auto storage = open_initialized_storage(storage_path);
    ASSERT_TRUE(storage.has_value());

    const kasumi::Snapshot root_tree{.rows = {dir_row("")}};
    auto branch_tree = [](std::string_view path, std::string_view contents) {
        auto tree =
            make_snapshot({file_row(std::string(path),
                                    kasumi::hasher::hash_string(contents),
                                    contents.size())});
        return tree;
    };
    const auto first_tree = branch_tree("first.txt", "one");
    const auto second_tree = branch_tree("second.txt", "two");
    const auto hroot = test_history_root(key);
    auto root = kasumi::application::sync::publication::prepare_commit(
        root_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(root.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, root->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    const std::vector<std::string> root_heads{root->commit_id};
    auto first = kasumi::application::sync::publication::prepare_commit(
        first_tree, true, hroot, 0, root_heads, 200, key);
    auto second = kasumi::application::sync::publication::prepare_commit(
        second_tree, true, hroot, 0, root_heads, 200, key);
    ASSERT_TRUE(first.has_value() && second.has_value());

    const auto publish = [&](const auto& prepared) {
        auto object =
            kasumi::application::sync::publication::publish_commit_object(
                *storage, key, prepared, local);
        EXPECT_TRUE(object.has_value());
        if (!object)
            return;
        EXPECT_TRUE(
            kasumi::application::sync::publication::verify_commit_object(
                *storage, key, prepared, object->head, local));
        const auto current_layout =
            kasumi::application::history_storage::derive_remote_layout(key);
        const kasumi::application::history_storage::retention::HeadCertificate
            cert{.commit_id = object->head.commit_id,
                 .ciphertext_id = object->head.ciphertext_id,
                 .retention = g0->state};
        auto sealed =
            kasumi::application::history_storage::retention::seal_head(cert,
                                                                       key);
        ASSERT_TRUE(sealed.has_value());
        auto marker = kasumi::application::sync::publication::publish_head(
            *storage, current_layout, key, *sealed, local);
        EXPECT_TRUE(marker.has_value());
        EXPECT_TRUE(kasumi::application::sync::publication::verify_head(
            *storage, current_layout, key, cert, sealed->reference, local));
    };
    publish(*root);
    publish(*first);
    publish(*second);

    const auto observed =
        app_obs::collect_storage_state(*storage, key, local, false);
    ASSERT_TRUE(observed.has_value());
    std::vector<std::string> heads = observed->logical_heads;
    std::ranges::sort(heads);
    std::vector<std::string> expected{first->commit_id, second->commit_id};
    std::ranges::sort(expected);
    EXPECT_EQ(heads, expected);
    const auto listing = kasumi::transport::list(*storage);
    ASSERT_TRUE(listing.has_value());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    EXPECT_EQ(std::ranges::count_if(*listing,
                                    [&](const auto& id) {
                                        return id.starts_with(
                                            layout.heads_prefix);
                                    }),
              3);
}

TEST(SyncCoordinatorTest,
     UploadRepairRejectsEveryCorruptionAfterSuccessfulPut) {
    using Corruption = AmbiguousPublicationState::UploadCorruption;
    const std::array corruptions{
        Corruption::Truncated,
        Corruption::Altered,
        Corruption::OtherContent,
        Corruption::TooLarge,
        Corruption::MissingOnGet,
        Corruption::DecryptFailure,
        Corruption::PlaintextSizeMismatch,
    };
    const auto expected_hash =
        kasumi::hash_hex(kasumi::hasher::hash_string("alpha"));
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    for (const auto corruption : corruptions) {
        SCOPED_TRACE(static_cast<int>(corruption));
        auto workspace =
            kasumi::test::make_temp_workspace("upload-repair-corruption");
        const auto local = kasumi::test::workspace_path(workspace, "local");
        const auto transaction =
            kasumi::test::workspace_path(workspace, "transaction");
        ASSERT_TRUE(std::filesystem::create_directories(local));
        ASSERT_TRUE(std::filesystem::create_directories(transaction));
        kasumi::test::write_text(local / "alpha.txt", "alpha");

        AmbiguousPublicationState* state = nullptr;
        auto storage = make_initialized_ambiguous_storage(state);
        state->upload_corruption = corruption;
        state->claim_present_after_upload = true;

        if (corruption == Corruption::OtherContent ||
            corruption == Corruption::PlaintextSizeMismatch) {
            const auto other = kasumi::test::workspace_path(workspace, "other");
            const auto encrypted =
                kasumi::test::workspace_path(workspace, "other.enc");
            kasumi::test::write_text(other,
                                     corruption == Corruption::OtherContent
                                         ? "bravo"
                                         : "other-content");
            ASSERT_TRUE(kasumi::crypto::encrypt_file(other, encrypted, key));
            std::ifstream input(encrypted, std::ios::binary | std::ios::ate);
            ASSERT_TRUE(input);
            const auto size = input.tellg();
            ASSERT_GE(size, std::streampos{0});
            state->replacement_object.resize(static_cast<std::size_t>(size));
            input.seekg(0, std::ios::beg);
            input.read(
                reinterpret_cast<char*>(state->replacement_object.data()),
                static_cast<std::streamsize>(state->replacement_object.size()));
            ASSERT_TRUE(input || state->replacement_object.empty());
        }

        const kasumi::Operation operation{.action = kasumi::Action::Upload,
                                          .path = "alpha.txt",
                                          .hash = expected_hash,
                                          .alt_path = {},
                                          .size = 5};
        const kasumi::platform::Workspace tx{.root = transaction};
        const auto applied =
            kasumi::application::sync::mutation::apply_operation(
                operation, 0, local, storage, key, tx, {});
        EXPECT_FALSE(applied.has_value());
        EXPECT_EQ(kasumi::transport::presence(
                      storage, remote_content_id(key, expected_hash))
                      .value(),
                  kasumi::transport::Presence::Present);
        EXPECT_EQ(state->put_count, 1U);
        EXPECT_EQ(state->get_count, 1U);
        EXPECT_FALSE(
            std::filesystem::exists(transaction / "0.upload.verify.enc"));
        EXPECT_FALSE(
            std::filesystem::exists(transaction / "0.upload.verify.plain"));
    }
}

TEST(SyncCoordinatorTest, AmbiguousContentPutRollsForwardFromVerifiedEffect) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("ambiguous-content-put");
    kasumi::test::write_text(local / "alpha.txt", "alpha");

    auto input = empty_publication_input();
    input.local_tree.rows.push_back(
        text_row("alpha.txt", "alpha", canonical_mtime(local / "alpha.txt")));
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.storage.tree;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    state->fail_content_put_after_store = true;

    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);

    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(state->put_count, 3U);
    EXPECT_FALSE(state->fail_content_put_after_store);
    EXPECT_TRUE(std::filesystem::exists(runtime_data.database_path));
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    EXPECT_TRUE(std::filesystem::is_empty(profile / ".transactions"));
}

TEST(SyncCoordinatorTest, UnknownContentPutEffectPreservesJournalForRecovery) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("unknown-content-put");
    kasumi::test::write_text(local / "alpha.txt", "alpha");

    auto input = empty_publication_input();
    input.local_tree.rows.push_back(
        text_row("alpha.txt", "alpha", canonical_mtime(local / "alpha.txt")));
    input.local_tree.rows.front().mtime = canonical_mtime(local);
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.storage.tree;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    state->fail_content_put_after_store = true;
    state->fail_content_get = true;

    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);

    ASSERT_FALSE(executed.has_value());
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto pending = sync_journal::load(*paths, key);
    ASSERT_TRUE(pending.has_value() && pending->has_value());
    EXPECT_TRUE(std::filesystem::exists(profile / ".transactions" /
                                        (*pending)->operation_id));

    state->fail_content_get = false;
    ASSERT_TRUE(
        recover_expect(runtime_data, storage, key, RecoveryResult::RolledBack));
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
}

TEST(SyncCoordinatorTest,
     CorruptUploadLeavesOnlyUnreachableCommitAndDoesNotAdvanceState) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("corrupt-upload-publication");
    kasumi::test::write_text(local / "alpha.txt", "alpha");

    auto input = empty_publication_input();
    input.local_tree.rows.push_back(
        file_row("alpha.txt", kasumi::hasher::hash_string("alpha"), 5));
    kasumi::finalize_snapshot(input.local_tree);
    input.base_tree = input.storage.tree;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    state->upload_corruption =
        AmbiguousPublicationState::UploadCorruption::Truncated;
    state->claim_present_after_upload = true;

    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::MutationFailure);
    EXPECT_EQ(state->put_count, 2U);
    EXPECT_EQ(state->get_count, 2U);
    EXPECT_FALSE(std::filesystem::exists(profile / "transaction.bin.enc"));
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto listing = kasumi::transport::list(storage);
    ASSERT_TRUE(listing.has_value());
    EXPECT_EQ(
        std::ranges::count_if(*listing,
                              [&](const auto& id) {
                                  return kasumi::application::history_storage::
                                      parse_commit_object(layout, id)
                                          .has_value();
                              }),
        1);
    EXPECT_TRUE(std::ranges::none_of(*listing, [&](const auto& id) {
        return kasumi::application::history_storage::parse_head_object(
                   layout, id)
            .has_value();
    }));
}

TEST(SyncCoordinatorTest, StablePublicationPerformsNoListOrPresence) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("stable-publication-inventory");
    kasumi::test::write_text(local / "alpha.txt", "alpha");

    auto input = empty_publication_input();
    const auto local_tree = app_obs::collect_local_tree(local);
    ASSERT_TRUE(local_tree.has_value()) << local_tree.error();
    input.local_tree = *local_tree;
    input.base_tree = input.storage.tree;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);
    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);

    ASSERT_TRUE(executed.has_value()) << executed.error().detail;
    EXPECT_EQ(state->list_count, 0);
    EXPECT_EQ(state->presence_count, 0);
    EXPECT_EQ(state->remove_count, 0);
}

TEST(SyncCoordinatorTest, ObservedParentCleanupPreservesConcurrentHeads) {
    namespace retention = kasumi::application::history_storage::retention;
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_ambiguous_transport(state);
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto hroot = test_history_root(key);
    const auto& layout = test_remote_layout();

    const std::string parent_id(64, 'a');
    const std::string active_id(64, 'c');
    const std::string concurrent_id(64, 'e');
    const auto g0 =
        retention::make_genesis_retention(hroot, {}, parent_id, 0, key);
    ASSERT_TRUE(g0.has_value());

    const auto make_verified = [&](std::string cid,
                                   std::string cipher_id,
                                   std::string tag_fill) {
        const auto hid = kasumi::application::history_storage::head_object(
            layout,
            {.head_id = cid,
             .ciphertext_tag = std::string(
                 retention::ciphertext_tag_hex_size, tag_fill[0])});
        state->objects[hid] = {1};
        return retention::VerifiedHead{
            .object_identifier = hid,
            .physical =
                {.head_id = cid,
                 .ciphertext_tag = std::string(
                     retention::ciphertext_tag_hex_size, tag_fill[0])},
            .certificate = {.commit_id = cid,
                            .ciphertext_id = cipher_id,
                            .retention = g0->state},
            .retention = *g0,
        };
    };

    const auto parent_head =
        make_verified(parent_id, std::string(64, 'b'), "1");
    const auto active_head =
        make_verified(active_id, std::string(64, 'd'), "2");
    const auto concurrent_head =
        make_verified(concurrent_id, std::string(64, 'f'), "3");
    const std::vector<retention::VerifiedHead> all_heads{
        parent_head, active_head, concurrent_head};
    const std::vector<std::string> surviving{active_id};
    const std::vector<kasumi::history::LoadedCommit> commits{
        {.id = parent_id,
         .commit = {.history_root = hroot, .height = 0, .parents = {}}},
        {.id = active_id,
         .commit = {.history_root = hroot,
                    .height = 1,
                    .parents = {parent_id}}},
        {.id = concurrent_id,
         .commit = {.history_root = hroot, .height = 0, .parents = {}}},
    };

    const auto pruned =
        kasumi::application::sync::publication::prune_obsolete_heads(
            storage, layout, all_heads, *g0, surviving, commits);

    ASSERT_TRUE(pruned.has_value()) << pruned.error().detail;
    EXPECT_EQ(pruned->removed_heads, 1U);
    EXPECT_FALSE(state->objects.contains(parent_head.object_identifier));
    EXPECT_TRUE(state->objects.contains(active_head.object_identifier));
    EXPECT_TRUE(state->objects.contains(concurrent_head.object_identifier));
    EXPECT_EQ(state->list_count, 0U);
    EXPECT_EQ(state->remove_count, 1U);
}

TEST(SyncCoordinatorTest, EmptyPlanPublishesAndPersistsConvergenceCommit) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("runtime-convergence");
    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;

    const auto make_tree =
        [](std::initializer_list<std::pair<std::string, std::string>> files) {
            kasumi::Snapshot tree{.rows = {dir_row("")}};
            for (const auto& [path, contents] : files) {
                tree.rows.push_back(
                    file_row(path,
                             kasumi::hasher::hash_string(contents),
                             contents.size()));
            }
            kasumi::finalize_snapshot(tree);
            return tree;
        };
    const auto first_tree = make_tree({{"first.txt", "first"}});
    const auto second_tree = make_tree({{"second.txt", "second"}});
    auto effective_tree =
        make_tree({{"first.txt", "first"}, {"second.txt", "second"}});
    kasumi::test::write_text(local / "first.txt", "first");
    kasumi::test::write_text(local / "second.txt", "second");
    effective_tree.rows.front().mtime = canonical_mtime(local);
    for (auto& row : effective_tree.rows) {
        if (!row.is_directory) {
            row.mtime = canonical_mtime(local / row.path);
        }
    }
    for (const auto& path : {local / "first.txt", local / "second.txt"}) {
        const auto hash = kasumi::crypto::content::hash_file(path);
        ASSERT_TRUE(hash.has_value());
        ASSERT_TRUE(kasumi::transport::put(
            storage, path, remote_content_id(key, kasumi::hash_hex(*hash))));
    }

    const auto hroot = test_history_root(key);
    const auto root_tree = make_tree({});
    auto root = kasumi::application::sync::publication::prepare_commit(
        root_tree, false, hroot, 0, {}, 100, key);
    ASSERT_TRUE(root.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, root->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    const std::vector<std::string> root_heads{root->commit_id};
    auto first = kasumi::application::sync::publication::prepare_commit(
        first_tree, true, hroot, 0, root_heads, 200, key);
    auto second = kasumi::application::sync::publication::prepare_commit(
        second_tree, true, hroot, 0, root_heads, 200, key);
    ASSERT_TRUE(root.has_value() && first.has_value() && second.has_value());
    const auto root_published =
        kasumi::application::sync::publication::publish_commit(
            storage, key, *root, g0->state, profile);
    const auto first_published =
        kasumi::application::sync::publication::publish_commit(
            storage, key, *first, g0->state, profile);
    const auto second_published =
        kasumi::application::sync::publication::publish_commit(
            storage, key, *second, g0->state, profile);
    ASSERT_TRUE(root_published.has_value());
    ASSERT_TRUE(first_published.has_value());
    ASSERT_TRUE(second_published.has_value());
    std::vector<std::string> heads{first->commit_id, second->commit_id};
    std::ranges::sort(heads);

    kasumi::reconciliation::Input input{
        .local_tree = effective_tree,
        .base_tree = effective_tree,
        .base_commit_id = {},
        .base_state_present = false,
        .storage =
            {.tree = effective_tree,
             .object_identifiers =
                 {kasumi::hash_hex(first_tree.rows.back().hash),
                  kasumi::hash_hex(second_tree.rows.back().hash)},
             .reachable_commits =
                 {{.id = root->commit_id, .commit = root->commit},
                  {.id = first->commit_id, .commit = first->commit},
                  {.id = second->commit_id, .commit = second->commit}},
             .reachable_commit_ids = {root->commit_id,
                                      first->commit_id,
                                      second->commit_id},
             .marked_heads = heads,
             .marked_head_identifiers =
                 {root_published->head_object_id,
                  first_published->head_object_id,
                  second_published->head_object_id},
             .logical_heads = heads,
             .ancestral_marked_heads = {root->commit_id},
             .history_root = hroot,
             .retention_id = g0->reference().retention_id,
             .retention_sequence = 0,
             .retention_policy =
                 kasumi::reconciliation::RetentionPolicy{
                     .min_history_depth = g0->state.policy.min_history_depth,
                     .min_history_age_hours =
                         g0->state.policy.min_history_age_hours},
             .retention_anchors = {{.commit_id = root->commit_id, .height = 0}},
             .generation = 1,
             .history_present = true,
             .history_has_conflicts = false},
        .local_generation = 0,
        .audit_storage_objects = false};
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->plan.operations.empty());
    ASSERT_TRUE(result->requires_publication);
    const auto local_before = kasumi::test::snapshot_tree(local);
    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_TRUE(executed) << executed.error().detail;
    EXPECT_EQ(kasumi::test::snapshot_tree(local), local_before);
    const auto stored =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(stored.has_value() && *stored);
    EXPECT_EQ((*stored)->height, 2U);
    const auto convergence =
        kasumi::application::sync::publication::find_reachable_commit(
            storage, key, profile, (*stored)->commit_id);
    ASSERT_TRUE(convergence.has_value() && *convergence);
    EXPECT_EQ((*convergence)->commit.height, 2U);
    EXPECT_EQ((*convergence)->commit.parents, heads);
    ASSERT_EQ((*convergence)->commit.tree.rows.size(),
              effective_tree.rows.size());
    for (std::size_t index = 0; index < effective_tree.rows.size(); ++index) {
        EXPECT_EQ((*convergence)->commit.tree.rows[index].path,
                  effective_tree.rows[index].path);
        EXPECT_EQ((*convergence)->commit.tree.rows[index].hash,
                  effective_tree.rows[index].hash);
        EXPECT_EQ((*convergence)->commit.tree.rows[index].size,
                  effective_tree.rows[index].size);
        EXPECT_EQ((*convergence)->commit.tree.rows[index].is_directory,
                  effective_tree.rows[index].is_directory);
    }
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto listing = kasumi::transport::list(storage);
    ASSERT_TRUE(listing.has_value());
    EXPECT_EQ(
        std::ranges::count_if(*listing,
                              [&](const auto& id) {
                                  return kasumi::application::history_storage::
                                      parse_commit_object(layout, id)
                                          .has_value();
                              }),
        4);
    EXPECT_EQ(std::ranges::count_if(
                  *listing,
                  [&](const auto& id) {
                      return kasumi::application::history_storage::
                          parse_head_object(layout, id)
                              .has_value();
                  }),
              1);
}

TEST(SyncCoordinatorTest, PublishedCommitMatchesCandidateTreeMetadata) {
    auto workspace =
        kasumi::test::make_temp_workspace("candidate-commit-fidelity");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto storage_path =
        kasumi::test::workspace_path(workspace, "storage");
    ASSERT_TRUE(std::filesystem::create_directories(profile));
    ASSERT_TRUE(std::filesystem::create_directories(local / "docs"));
    kasumi::test::write_text(local / "docs" / "alpha.txt", "alpha");

    const auto root_requested =
        std::filesystem::file_time_type::clock::now() - std::chrono::hours{3};
    const auto directory_requested =
        std::filesystem::file_time_type::clock::now() - std::chrono::hours{2};
    const auto file_requested =
        std::filesystem::file_time_type::clock::now() - std::chrono::hours{1};
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(
        local / "docs" / "alpha.txt", file_requested));
    ASSERT_TRUE(kasumi::platform::metadata::set_last_write_time(
        local / "docs", directory_requested));
    ASSERT_TRUE(
        kasumi::platform::metadata::set_last_write_time(local, root_requested));
    const auto file_mtime = canonical_mtime(local / "docs" / "alpha.txt");
    const auto directory_mtime = canonical_mtime(local / "docs");
    const auto root_mtime = canonical_mtime(local);

    auto local_tree = make_snapshot(
        {kasumi::NodeRow{.path = "", .mtime = root_mtime, .is_directory = true},
         dir_row("docs", directory_mtime),
         text_row("docs/alpha.txt", "alpha", file_mtime)});
    auto storage_tree = make_snapshot({});

    auto storage = kasumi::transport::open_transport(storage_path.string());
    ASSERT_TRUE(storage.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    ASSERT_TRUE(kasumi::transport::put(
        *storage,
        local / "docs" / "alpha.txt",
        remote_content_id(key, kasumi::hash_hex(kasumi::hasher::hash_string(
                                   "alpha")))));

    auto input = empty_publication_input();
    input.local_tree = local_tree;
    input.storage.tree = storage_tree;
    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value()) << result.error().detail;
    ASSERT_TRUE(result->requires_publication);

    const auto runtime_data = make_runtime(profile, local, storage_path);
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
                       coord::RetentionAdvancementPolicy::ExclusivePublisher);
    ASSERT_TRUE(executed) << executed.error().detail;

    const auto stored =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(stored.has_value() && *stored);
    const auto loaded =
        kasumi::application::sync::publication::find_reachable_commit(
            *storage, key, local, (*stored)->commit_id);
    ASSERT_TRUE(loaded.has_value() && *loaded);
    ASSERT_EQ((*loaded)->commit.tree.rows.size(),
              result->candidate_shared_tree.rows.size());
    for (std::size_t index = 0;
         index < result->candidate_shared_tree.rows.size();
         ++index) {
        const auto& expected = result->candidate_shared_tree.rows[index];
        const auto& actual = (*loaded)->commit.tree.rows[index];
        EXPECT_EQ(actual.path, expected.path);
        EXPECT_EQ(actual.hash, expected.hash);
        EXPECT_EQ(actual.size, expected.size);
        EXPECT_EQ(actual.mtime, expected.mtime);
        EXPECT_EQ(actual.is_directory, expected.is_directory);
    }
}

TEST(SyncCoordinatorTest,
     ResolveMissingPublicationFailurePreservesAllPendingMaterializations) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("resolve-missing-pub-failure");
    AmbiguousPublicationState* state = nullptr;
    auto storage = make_initialized_ambiguous_storage(state);

    const auto hash_a = kasumi::hasher::hash_string("payload-a");
    const auto hash_b = kasumi::hasher::hash_string("payload-b");
    const kasumi::Snapshot base_tree{.rows = {
                                         dir_row(""),
                                         file_row("a.txt", hash_a, 9),
                                         file_row("b.txt", hash_b, 9),
                                     }};
    const auto row_a = *kasumi::find_row(base_tree, "a.txt");
    const auto row_b = *kasumi::find_row(base_tree, "b.txt");
    auto input = make_base_input(base_tree);
    seed_reachable_head(storage, key, profile, input);
    ASSERT_TRUE(kasumi::state_storage::initialize(runtime_data.database_path));
    ASSERT_TRUE(kasumi::state_storage::save_state(
        runtime_data.database_path,
        kasumi::state_storage::StoredState{
            .tree = base_tree,
            .height = input.storage.generation,
            .commit_id = input.storage.logical_heads.front(),
            .ciphertext_id = std::string(64, 'c'),
            .history_root = input.storage.history_root,
            .head_object_id = input.storage.marked_head_identifiers.front(),
            .retention_id = input.storage.retention_id,
            .retention_sequence = input.storage.retention_sequence,
            .pending_materializations = {row_a, row_b},
        }));

    input.pending_materializations = {row_a, row_b};
    input.known_missing_content_objects.insert(hash_a);
    input.known_missing_content_objects.insert(hash_b);
    input.pending_deletion_authority = {row_a, row_b};

    const auto result = kasumi::reconciliation::reconcile(input);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->requires_publication);

    // Inject failure at marker put (publication failure)
    state->fail_marker_put = true;

    const auto executed =
        coord::execute(runtime_data, storage, key, input, *result);
    ASSERT_FALSE(executed.has_value());
    EXPECT_EQ(executed.error().code, CoordErrorCode::PublicationFailure);

    // Verify physical content removal authority was never exercised
    EXPECT_EQ(state->remove_count, 0U);

    // Verify DB was NOT partially modified: BOTH pending paths remain intact!
    const auto loaded =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(loaded.has_value() && *loaded);
    EXPECT_EQ((*loaded)->pending_materializations.size(), 2U);
    EXPECT_NE(kasumi::find_row((*loaded)->tree, "a.txt"), nullptr);
    EXPECT_NE(kasumi::find_row((*loaded)->tree, "b.txt"), nullptr);
}

TEST(SyncCoordinatorTest,
     ResolveMissingDurablePublicationRollsForwardToCoherentState) {
    auto [workspace, profile, local, storage_path, runtime_data, key] =
        make_coordinator_env("resolve-missing-rollforward");

    auto opened = open_initialized_storage(storage_path);
    ASSERT_TRUE(opened.has_value());
    auto& storage = *opened;

    const auto hash_a = kasumi::hasher::hash_string("payload-a");
    const kasumi::Snapshot initial_tree{.rows = {
                                            dir_row(""),
                                            file_row("a.txt", hash_a, 9),
                                        }};
    const auto hroot = test_history_root(key);
    auto initial_prepared =
        kasumi::application::sync::publication::prepare_commit(
            initial_tree, false, hroot, 0, {}, 90, key);
    ASSERT_TRUE(initial_prepared.has_value());
    const auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(
            hroot, {}, initial_prepared->commit_id, 0, key);
    ASSERT_TRUE(g0.has_value());
    auto initial_published =
        kasumi::application::sync::publication::publish_commit(
            storage, key, *initial_prepared, g0->state, local);
    ASSERT_TRUE(initial_published.has_value());

    const auto row_a = *kasumi::find_row(initial_tree, "a.txt");
    ASSERT_TRUE(init_and_save_state(
        runtime_data.database_path,
        kasumi::state_storage::StoredState{
            .tree = initial_tree,
            .height = initial_prepared->commit.height,
            .commit_id = initial_prepared->commit_id,
            .ciphertext_id = initial_published->head.ciphertext_id,
            .history_root = hroot,
            .head_object_id = initial_published->head_object_id,
            .retention_id = g0->reference().retention_id,
            .retention_sequence = 0,
            .pending_materializations = {row_a},
        }));

    // Prepare publication where a.txt is logically deleted
    const kasumi::Snapshot resolved_tree{.rows = {
                                             dir_row(""),
                                         }};
    const std::array<std::string, 1> parent_ids{initial_prepared->commit_id};
    auto prepared = kasumi::application::sync::publication::prepare_commit(
        resolved_tree,
        true,
        hroot,
        initial_prepared->commit.height,
        parent_ids,
        100,
        key);
    ASSERT_TRUE(prepared.has_value());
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

    std::filesystem::create_directories(profile / ".transactions");
    auto record = sync_journal::create_record(
        initial_prepared->commit.height,
        initial_prepared->commit.height,
        kasumi::make_sync_plan({}, prepared->commit.height),
        true,
        initial_prepared->commit_id);
    ASSERT_TRUE(record.has_value()) << record.error();
    record->observed_base_id = initial_prepared->commit_id;
    record->observed_pending_paths = {"a.txt"};
    record->phase = kasumi::transaction::Phase::CommitVerified;
    record->commit_id = prepared->commit_id;
    record->ciphertext_id = object->head.ciphertext_id;
    record->parent_ids = {initial_prepared->commit_id};
    record->head_object_id = kasumi::application::history_storage::head_object(
        layout, sealed->reference);
    record->history_root = hroot;
    record->retention_id = g0->reference().retention_id;
    record->retention_sequence = 0;
    record->retention_min_history_depth = g0->state.policy.min_history_depth;
    record->retention_min_history_age_hours =
        g0->state.policy.min_history_age_hours;
    const auto paths = sync_journal::make_paths(profile);
    ASSERT_TRUE(paths.has_value());
    const auto saved = sync_journal::save(*paths, *record, key);
    ASSERT_TRUE(saved.has_value()) << saved.error();
    auto tx_workspace = coord::detail::create_transaction_workspace(
        profile, record->operation_id, key);
    ASSERT_TRUE(tx_workspace.has_value()) << tx_workspace.error().detail;

    // Recovery runs
    ASSERT_TRUE(recover_expect(
        runtime_data, storage, key, RecoveryResult::RolledForward));

    // State database converged: a.txt is deleted, pending materializations is
    // empty!
    const auto loaded =
        kasumi::state_storage::load_state(runtime_data.database_path);
    ASSERT_TRUE(loaded.has_value() && *loaded);
    EXPECT_EQ((*loaded)->commit_id, prepared->commit_id);
    EXPECT_EQ((*loaded)->height, prepared->commit.height);
    EXPECT_EQ(kasumi::find_row((*loaded)->tree, "a.txt"), nullptr);
    EXPECT_TRUE((*loaded)->pending_materializations.empty());
    EXPECT_FALSE(std::filesystem::exists(paths->final_path));
}

} // namespace
