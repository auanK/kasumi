#include "history_storage/commit_cache.hpp"
#include "history_storage/history_storage.hpp"
#include "history_storage/publication.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/history_storage.hpp"
#include "kasumi/test/history_timestamp_fixture.hpp"
#include "platform/cancellation.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace {

kasumi::transport::Result
fake_get_batch(void* context, const kasumi::transport::GetBatch& batch) {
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
        const auto& layout = test_layout();
        const auto commits_prefix =
            layout.commits_prefix.substr(0, layout.commits_prefix.size() - 1U);
        const auto heads_prefix =
            layout.heads_prefix.substr(0, layout.heads_prefix.size() - 1U);
        if (batch.source_prefix == commits_prefix) {
            --fake_state(context)->commit_get_count;
        } else if (batch.source_prefix == heads_prefix) {
            --fake_state(context)->marker_get_count;
        }
        fake_state(context)->remote_events.pop_back();
    }
    return {};
}

std::mutex test_fake_state_mutex;

kasumi::transport::Result
safe_fake_get_batch(void* context, const kasumi::transport::GetBatch& batch) {
    std::scoped_lock lock(test_fake_state_mutex);
    return fake_get_batch(context, batch);
}

kasumi::transport::Result
safe_fake_get(void* context,
              std::string_view identifier,
              const std::filesystem::path& destination) {
    std::scoped_lock lock(test_fake_state_mutex);
    return fake_get(context, identifier, destination);
}

struct HistoryReadGates {
    bool batch_entered = false;
    bool head_entered = false;
    bool heads_entered = false;

    std::size_t current_in_flight = 0;
    std::size_t peak_in_flight = 0;

    bool release_batch = false;
    bool release_head = false;
    bool release_heads = false;

    bool fail_batch = false;
    bool fail_head = false;
    bool fail_heads = false;

    std::mutex mutex;
    std::mutex fake_state_mutex;
    std::condition_variable cv;

    void update_peak(std::size_t active) {
        if (active > peak_in_flight) {
            peak_in_flight = active;
        }
    }

    void release_all() {
        std::lock_guard lock(mutex);
        release_batch = true;
        release_head = true;
        release_heads = true;
        cv.notify_all();
    }
};

HistoryReadGates* active_gates = nullptr;

bool is_head_object_path(std::string_view identifier) {
    return identifier.starts_with(test_layout().heads_prefix);
}

kasumi::transport::ListingResult
gated_fake_list_prefix(void* context, std::string_view prefix) {
    const auto& layout = test_layout();
    if (prefix ==
        layout.heads_prefix.substr(0, layout.heads_prefix.size() - 1)) {
        std::unique_lock lock(active_gates->mutex);
        active_gates->heads_entered = true;
        active_gates->update_peak(++active_gates->current_in_flight);
        active_gates->cv.notify_all();
        active_gates->cv.wait(lock, [&] {
            return active_gates->release_heads ||
                   kasumi::platform::cancellation::requested();
        });
        --active_gates->current_in_flight;
        if (active_gates->fail_heads) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "injected heads failure"});
        }
    }
    std::scoped_lock lock(active_gates->fake_state_mutex);
    return fake_list_prefix(context, prefix);
}

struct GatesSessionGuard {
    HistoryReadGates& gates;
    std::jthread& worker;
    ~GatesSessionGuard() {
        gates.release_all();
        if (worker.joinable()) {
            worker.join();
        }
        active_gates = nullptr;
    }
};

kasumi::transport::Result
gated_fake_get_batch(void* context, const kasumi::transport::GetBatch& batch) {
    bool should_fail = false;
    bool is_heads_batch = false;
    if (active_gates) {
        const auto& layout = test_layout();
        is_heads_batch =
            batch.source_prefix ==
            layout.heads_prefix.substr(0, layout.heads_prefix.size() - 1U);
        std::string failure_message;
        {
            std::unique_lock lock(active_gates->mutex);
            if (is_heads_batch) {
                active_gates->head_entered = true;
            } else {
                active_gates->batch_entered = true;
            }
            const auto active = ++active_gates->current_in_flight;
            active_gates->update_peak(active);
            active_gates->cv.notify_all();
            active_gates->cv.wait(lock, [&] {
                return (is_heads_batch ? active_gates->release_head
                                       : active_gates->release_batch) ||
                       kasumi::platform::cancellation::requested();
            });
            --active_gates->current_in_flight;
            should_fail = is_heads_batch ? active_gates->fail_head
                                         : active_gates->fail_batch;
            failure_message = is_heads_batch ? "injected head failure"
                                             : "injected batch failure";
        }
        if (should_fail) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = std::move(failure_message),
            });
        }
    }
    if (active_gates) {
        std::scoped_lock lock(active_gates->fake_state_mutex);
        return fake_get_batch(context, batch);
    }
    return fake_get_batch(context, batch);
}

kasumi::transport::Result
gated_fake_get(void* context,
               std::string_view identifier,
               const std::filesystem::path& destination) {
    if (active_gates && is_head_object_path(identifier)) {
        bool should_fail = false;
        {
            std::unique_lock lock(active_gates->mutex);
            active_gates->head_entered = true;
            const auto active = ++active_gates->current_in_flight;
            active_gates->update_peak(active);
            active_gates->cv.notify_all();
            active_gates->cv.wait(lock, [&] {
                return active_gates->release_head ||
                       kasumi::platform::cancellation::requested();
            });
            --active_gates->current_in_flight;
            should_fail = active_gates->fail_head;
        }
        if (should_fail) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "injected head failure",
            });
        }
    }
    if (active_gates) {
        std::scoped_lock lock(active_gates->fake_state_mutex);
        return fake_get(context, identifier, destination);
    }
    return fake_get(context, identifier, destination);
}

HeadReference seed_fake_commit(
    FakeState& state,
    const std::filesystem::path& root,
    const Commit& commit,
    std::string_view name,
    const kasumi::application::history_storage::retention::RetentionState*
        retention_override = nullptr,
    std::string* out_head_object_id = nullptr) {
    const auto canonical = kasumi::history::serialize(commit).value();
    const auto plaintext = root / (std::string{name} + ".plain");
    const auto ciphertext = root / (std::string{name} + ".cipher");
    kasumi::test::write_binary(plaintext, std::as_bytes(std::span{canonical}));
    EXPECT_TRUE(
        kasumi::crypto::encrypt_file(plaintext,
                                     ciphertext,
                                     test_key(),
                                     kasumi::crypto::FilePurpose::History));
    const auto hash = kasumi::crypto::content::hash_file(ciphertext).value();
    const HeadReference reference{.commit_id = commit_id(commit),
                                  .ciphertext_id = kasumi::hash_hex(hash)};
    EXPECT_TRUE(fake_put(&state, ciphertext, object_path(reference)));
    const auto retention =
        retention_override != nullptr
            ? *retention_override
            : make_test_retention_state(
                  commit.history_root, reference.commit_id, commit.height);
    const auto sealed = seal_test_head(reference, retention);
    const auto head_cipher = root / (std::string{name} + ".head");
    kasumi::test::write_binary(head_cipher,
                               std::as_bytes(std::span{sealed.bytes}));
    const auto head_id =
        kasumi::application::history_storage::head_object(test_layout(),
                                                          sealed.reference);
    EXPECT_TRUE(fake_put(&state, head_cipher, head_id));
    if (out_head_object_id != nullptr) {
        *out_head_object_id = head_id;
    }
    return reference;
}

kasumi::transport::Transport init_fake_transport(FakeState*& state) {
    auto transport = make_fake_transport(state);
    EXPECT_TRUE(kasumi::transport::initialize(transport));
    return transport;
}

TEST(HistoryStorageTest, FrontierComparisonListsOnlyHeadsPrefixWithoutGets) {
    namespace stored = kasumi::application::history_storage;
    using Comparison = stored::FrontierComparison;
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    const auto& layout = test_layout();
    const auto accepted_head = stored::head_object(
        layout,
        stored::retention::PhysicalHeadReference{
            .head_id = std::string(64, 'a'),
            .ciphertext_tag = std::string(16, 'b')});
    state->objects.emplace(accepted_head, std::vector<std::uint8_t>{});

    const auto unchanged =
        stored::compare_remote_frontier(storage, layout, accepted_head);
    ASSERT_TRUE(unchanged.has_value()) << unchanged.error().detail;
    EXPECT_EQ(*unchanged, Comparison::Unchanged);
    EXPECT_EQ(state->prefix_list_count, 1U);
    EXPECT_EQ(state->full_list_count, 0U);
    EXPECT_EQ(state->get_count, 0U);

    const auto second_head = stored::head_object(
        layout,
        stored::retention::PhysicalHeadReference{
            .head_id = std::string(64, 'c'),
            .ciphertext_tag = std::string(16, 'd')});
    state->objects.emplace(second_head, std::vector<std::uint8_t>{});
    const auto changed =
        stored::compare_remote_frontier(storage, layout, accepted_head);
    ASSERT_TRUE(changed.has_value()) << changed.error().detail;
    EXPECT_EQ(*changed, Comparison::HeadsChanged);
    EXPECT_EQ(state->prefix_list_count, 2U);
    EXPECT_EQ(state->full_list_count, 0U);
    EXPECT_EQ(state->get_count, 0U);

    state->objects.clear();
    const auto empty =
        stored::compare_remote_frontier(storage, layout, accepted_head);
    ASSERT_TRUE(empty.has_value()) << empty.error().detail;
    EXPECT_EQ(*empty, Comparison::HeadsChanged);

    state->objects.emplace(accepted_head, std::vector<std::uint8_t>{});
    const auto malformed =
        stored::compare_remote_frontier(storage, layout, "not-a-head-object");
    ASSERT_TRUE(malformed.has_value()) << malformed.error().detail;
    EXPECT_EQ(*malformed, Comparison::HeadsChanged);
}

TEST(HistoryStorageTest, CompleteLoadConsumesTwoNativeBatches) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-native-get-batch");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    const auto root = kasumi::test::workspace_root(workspace);

    const auto parent = make_commit(0, {}, "file.txt", "zero").value();
    const auto parent_retention = make_test_retention_state(
        parent.history_root, commit_id(parent), parent.height);
    std::string parent_head_object;
    const auto published_parent = seed_fake_commit(
        *state, root, parent, "parent", &parent_retention, &parent_head_object);
    const auto child =
        make_commit(1, {published_parent.commit_id}, "file.txt", "one").value();
    seed_fake_commit(*state, root, child, "child", &parent_retention);
    state->objects.erase(parent_head_object);

    storage.storage.get = safe_fake_get;
    storage.storage.get_batch = safe_fake_get_batch;
    reset_remote_counts(*state);
    state->get_batch_count = 0;
    const auto loaded = kasumi::application::history_storage::load_history(
        storage, test_key(), root);

    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    EXPECT_EQ(loaded->commits.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 2U);
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(HistoryStorageTest, LinuxNanosecondGoldenVariantAuthenticates) {
    auto storage = make_local_storage();
    const auto decoded = kasumi::history::deserialize(
        std::span<const std::uint8_t>{
            kasumi::test::fixtures::linux_nanosecond_commit});
    ASSERT_TRUE(decoded.has_value());
    const auto root = kasumi::test::workspace_root(storage.workspace);
    const auto plain = kasumi::test::workspace_path(storage.workspace, "golden.plain");
    const auto cipher =
        kasumi::test::workspace_path(storage.workspace, "golden.cipher");
    kasumi::test::write_binary(
        plain,
        std::as_bytes(std::span<const std::uint8_t>{
            kasumi::test::fixtures::linux_nanosecond_commit}));
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        plain, cipher, test_key(), kasumi::crypto::FilePurpose::History));
    const auto cipher_hash = kasumi::crypto::content::hash_file(cipher).value();
    const HeadReference reference{.commit_id = commit_id(*decoded),
                                  .ciphertext_id = kasumi::hash_hex(cipher_hash)};
    ASSERT_TRUE(kasumi::transport::put(
        storage.transport, cipher, object_path(reference)));
    const auto retention = make_test_retention_state(
        decoded->history_root, reference.commit_id, decoded->height);
    const auto sealed = seal_test_head(reference, retention);
    ASSERT_TRUE(kasumi::application::history_storage::publish_head(
        storage.transport, test_layout(), test_key(), sealed, root));

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport, test_key(), root);

    ASSERT_TRUE(loaded.has_value())
        << (loaded.has_value() ? "" : loaded.error().detail);
    ASSERT_EQ(loaded->commits.size(), 1U);
    EXPECT_EQ(loaded->commits.front().id, reference.commit_id);
    EXPECT_EQ(loaded->authenticated_commit_variants, std::vector{reference});
}

TEST(HistoryStorageTest,
     InspectsOnlySelectedPhysicalCommitVariantsWithoutMutation) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-inspect-variants");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    const auto root = kasumi::test::workspace_root(workspace);
    const auto selected = make_commit(0, {}, "selected", "selected").value();
    const auto other = make_commit(0, {}, "other", "other").value();
    const auto selected_object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, test_key(), selected, root);
    const auto other_object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, test_key(), other, root);
    ASSERT_TRUE(selected_object.has_value());
    ASSERT_TRUE(other_object.has_value());

    const HeadReference incompatible{
        .commit_id = selected_object->head.commit_id,
        .ciphertext_id = other_object->head.ciphertext_id,
    };
    state->objects[object_path(incompatible)] =
        state->objects.at(object_path(other_object->head));
    const HeadReference invalid_ciphertext{
        .commit_id = selected_object->head.commit_id,
        .ciphertext_id = std::string(64, 'f'),
    };
    state->objects[object_path(invalid_ciphertext)] = {
        'i', 'n', 'v', 'a', 'l', 'i', 'd'};

    const auto objects_before = state->objects;
    const auto puts_before = state->put_count;
    const auto removes_before = state->remove_count;
    reset_remote_counts(*state);
    const auto inspected =
        kasumi::application::history_storage::inspect_commit_variants(
            storage, test_key(), selected_object->head.commit_id, root);

    ASSERT_TRUE(inspected.has_value()) << inspected.error().detail;
    ASSERT_EQ(inspected->size(), 3U);
    EXPECT_TRUE(std::ranges::is_sorted(*inspected, {}, [](const auto& variant) {
        return variant.reference;
    }));
    const auto state_for = [&](std::string_view ciphertext_id) {
        const auto found = std::ranges::find(
            *inspected, ciphertext_id, [](const auto& variant) {
                return variant.reference.ciphertext_id;
            });
        EXPECT_NE(found, inspected->end());
        return found == inspected->end()
                   ? kasumi::application::history_storage::
                         PhysicalCommitVariantState::InvalidCiphertext
                   : found->state;
    };
    EXPECT_EQ(state_for(selected_object->head.ciphertext_id),
              kasumi::application::history_storage::PhysicalCommitVariantState::
                  Valid);
    EXPECT_EQ(state_for(incompatible.ciphertext_id),
              kasumi::application::history_storage::PhysicalCommitVariantState::
                  InvalidCommit);
    EXPECT_EQ(state_for(invalid_ciphertext.ciphertext_id),
              kasumi::application::history_storage::PhysicalCommitVariantState::
                  InvalidCiphertext);
    EXPECT_EQ(state->commit_get_count, 3U);
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->put_count, puts_before);
    EXPECT_EQ(state->remove_count, removes_before);
    EXPECT_EQ(state->objects, objects_before);
}

TEST(HistoryStorageTest, AmbiguousCommitAndHeadPutsRollForwardWithoutRetry) {
    auto workspace = kasumi::test::make_temp_workspace("history-ambiguous-put");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    state->physical_hash_supported = true;
    state->fail_commit_put = true;
    state->persist_commit_on_put_failure = true;
    const auto commit = make_commit(0, {}, "file.txt", "contents").value();
    const auto root = kasumi::test::workspace_root(workspace);

    auto object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, test_key(), commit, root);
    ASSERT_TRUE(object.has_value()) << object.error().detail;
    EXPECT_EQ(state->commit_put_count, 1U);
    EXPECT_EQ(state->physical_hash_count, 1U);

    state->fail_marker_put = true;
    state->persist_marker_on_put_failure = true;
    reset_remote_counts(*state);
    const auto retention = make_test_retention_state(
        commit.history_root, object->head.commit_id, commit.height);
    const auto sealed = seal_test_head(object->head, retention);
    auto head_result = kasumi::application::history_storage::publish_head_scoped(
        storage, test_layout(), test_key(), sealed, root);
    ASSERT_TRUE(head_result.has_value()) << head_result.error().detail;
    EXPECT_EQ(state->marker_put_count, 1U);
    EXPECT_EQ(state->physical_hash_count, 1U);
}

TEST(HistoryStorageTest, StrongPhysicalHashAvoidsCommitAndHeadReadback) {
    auto workspace = kasumi::test::make_temp_workspace("history-physical-hash");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    state->physical_hash_supported = true;
    const auto commit = make_commit(0, {}, "file.txt", "contents").value();
    const auto root = kasumi::test::workspace_root(workspace);

    auto object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, test_key(), commit, root);
    ASSERT_TRUE(object.has_value()) << object.error().detail;
    EXPECT_EQ(state->list_count, 0U);
    reset_remote_counts(*state);
    auto commit_verified =
        kasumi::application::history_storage::verify_commit_object(
            storage,
            test_key(),
            commit,
            object->head,
            root,
            object->physical_hash);
    ASSERT_TRUE(commit_verified.has_value()) << commit_verified.error().detail;
    EXPECT_EQ(state->physical_hash_count, 1U);
    EXPECT_EQ(state->commit_get_count, 0U);

    const auto retention = make_test_retention_state(
        commit.history_root, object->head.commit_id, commit.height);
    const auto sealed = seal_test_head(object->head, retention);
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = object->head.commit_id,
        .ciphertext_id = object->head.ciphertext_id,
        .retention = retention,
    };
    auto head_result = kasumi::application::history_storage::publish_head_scoped(
        storage, test_layout(), test_key(), sealed, root);
    ASSERT_TRUE(head_result.has_value()) << head_result.error().detail;
    EXPECT_EQ(state->list_count, 0U);
    reset_remote_counts(*state);
    auto head_verified = kasumi::application::history_storage::verify_head(
        storage,
        test_layout(),
        test_key(),
        cert,
        sealed.reference,
        root,
        head_result->physical_hash);
    ASSERT_TRUE(head_verified.has_value()) << head_verified.error().detail;
    EXPECT_EQ(state->physical_hash_count, 1U);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(HistoryStorageTest, UnsupportedPhysicalHashFallsBackToSemanticReadback) {
    auto workspace = kasumi::test::make_temp_workspace("history-hash-fallback");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    const auto commit = make_commit(0, {}, "file.txt", "contents").value();
    const auto root = kasumi::test::workspace_root(workspace);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());

    auto object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, layout, test_key(), commit, root);
    ASSERT_TRUE(object.has_value());
    reset_remote_counts(*state);
    ASSERT_TRUE(kasumi::application::history_storage::verify_commit_object(
        storage,
        layout,
        test_key(),
        commit,
        object->head,
        root,
        object->physical_hash));
    EXPECT_EQ(state->physical_hash_count, 1U);
    EXPECT_EQ(state->commit_get_count, 1U);

    const auto retention = make_test_retention_state(
        commit.history_root, object->head.commit_id, commit.height);
    const auto sealed = seal_test_head(object->head, retention);
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = object->head.commit_id,
        .ciphertext_id = object->head.ciphertext_id,
        .retention = retention,
    };
    auto head_result = kasumi::application::history_storage::publish_head_scoped(
        storage, layout, test_key(), sealed, root);
    ASSERT_TRUE(head_result.has_value());
    reset_remote_counts(*state);
    ASSERT_TRUE(kasumi::application::history_storage::verify_head(
        storage,
        layout,
        test_key(),
        cert,
        sealed.reference,
        root,
        head_result->physical_hash));
    EXPECT_EQ(state->physical_hash_count, 1U);
    EXPECT_EQ(state->marker_get_count, 1U);
}

TEST(HistoryStorageTest, PhysicalHashMismatchFailsCommitAndHeadVerification) {
    auto workspace = kasumi::test::make_temp_workspace("history-hash-mismatch");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    state->physical_hash_supported = true;
    const auto commit = make_commit(0, {}, "file.txt", "contents").value();
    const auto root = kasumi::test::workspace_root(workspace);
    auto object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, test_key(), commit, root);
    ASSERT_TRUE(object.has_value());
    const auto retention = make_test_retention_state(
        commit.history_root, object->head.commit_id, commit.height);
    const auto sealed = seal_test_head(object->head, retention);
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = object->head.commit_id,
        .ciphertext_id = object->head.ciphertext_id,
        .retention = retention,
    };
    auto head_result = kasumi::application::history_storage::publish_head_scoped(
        storage, test_layout(), test_key(), sealed, root);
    ASSERT_TRUE(head_result.has_value());

    state->physical_hash_mismatch = true;
    const auto commit_verified =
        kasumi::application::history_storage::verify_commit_object(
            storage,
            test_key(),
            commit,
            object->head,
            root,
            object->physical_hash);
    ASSERT_FALSE(commit_verified.has_value());
    EXPECT_EQ(
        commit_verified.error().code,
        kasumi::application::history_storage::ErrorCode::VerificationFailure);
    const auto head_verified = kasumi::application::history_storage::verify_head(
        storage,
        test_layout(),
        test_key(),
        cert,
        sealed.reference,
        root,
        head_result->physical_hash);
    ASSERT_FALSE(head_verified.has_value());
    EXPECT_EQ(
        head_verified.error().code,
        kasumi::application::history_storage::ErrorCode::VerificationFailure);
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(HistoryStorageTest,
     PhysicalHashTransportFailureDoesNotFallbackToReadback) {
    auto workspace = kasumi::test::make_temp_workspace("history-hash-error");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    state->physical_hash_supported = true;
    const auto commit = make_commit(0, {}, "file.txt", "contents").value();
    const auto root = kasumi::test::workspace_root(workspace);
    auto object =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, test_key(), commit, root);
    ASSERT_TRUE(object.has_value());
    const auto retention = make_test_retention_state(
        commit.history_root, object->head.commit_id, commit.height);
    const auto sealed = seal_test_head(object->head, retention);
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = object->head.commit_id,
        .ciphertext_id = object->head.ciphertext_id,
        .retention = retention,
    };
    auto head_result = kasumi::application::history_storage::publish_head_scoped(
        storage, test_layout(), test_key(), sealed, root);
    ASSERT_TRUE(head_result.has_value());

    state->physical_hash_failure = kasumi::transport::ErrorCode::Io;
    reset_remote_counts(*state);
    const auto commit_verified =
        kasumi::application::history_storage::verify_commit_object(
            storage,
            test_key(),
            commit,
            object->head,
            root,
            object->physical_hash);
    ASSERT_FALSE(commit_verified.has_value());
    EXPECT_EQ(
        commit_verified.error().code,
        kasumi::application::history_storage::ErrorCode::TransportFailure);
    EXPECT_EQ(state->commit_get_count, 0U);

    reset_remote_counts(*state);
    const auto head_verified = kasumi::application::history_storage::verify_head(
        storage,
        test_layout(),
        test_key(),
        cert,
        sealed.reference,
        root,
        head_result->physical_hash);
    ASSERT_FALSE(head_verified.has_value());
    EXPECT_EQ(
        head_verified.error().code,
        kasumi::application::history_storage::ErrorCode::TransportFailure);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(HistoryStorageTest, HealthyPublicationUsesOrderedRemoteVerification) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-publication-order");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    state->physical_hash_supported = true;
    const auto commit = make_commit(0, {}, "file.txt", "contents").value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);

    const auto published = kasumi::application::history_storage::publish_commit(
        storage,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(published.has_value()) << published.error().detail;
    EXPECT_EQ(state->remote_events,
              (std::vector<std::string>{
                  "PutCommit", "HashCommit", "PutHead", "HashHead"}));
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(state->marker_get_count, 0U);
}

TEST(HistoryStorageTest, CommitCacheSkipsVerifiedHeadsWhileFetchingNewHead) {
    auto workspace = kasumi::test::make_temp_workspace("history-head-reuse");
    FakeState* state = nullptr;
    auto storage = init_fake_transport(state);
    const auto root = kasumi::test::workspace_root(workspace);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    const auto first_commit = make_commit(0, {}, "first.txt", "first").value();
    const auto r1 = make_test_retention_state(
        first_commit.history_root, commit_id(first_commit), first_commit.height);
    auto first_obj =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, layout, test_key(), first_commit, root);
    ASSERT_TRUE(first_obj.has_value());
    auto first_sealed = seal_test_head(first_obj->head, r1);
    auto first_head = kasumi::application::history_storage::publish_head_scoped(
        storage, layout, test_key(), first_sealed, root);
    ASSERT_TRUE(first_head.has_value());

    kasumi::application::history_storage::CommitCache cache;
    reset_remote_counts(*state);
    auto initial = kasumi::application::history_storage::load_history_scoped(
        storage, test_key(), root, nullptr, {}, &cache);
    ASSERT_TRUE(initial.has_value()) << initial.error().detail;
    EXPECT_EQ(state->marker_get_count, 1U);
    ASSERT_EQ(initial->marked_head_identifiers,
              (std::vector<std::string>{first_head->head_object_id}));

    reset_remote_counts(*state);
    auto unchanged = kasumi::application::history_storage::load_history_scoped(
        storage,
        test_key(),
        root,
        nullptr,
        initial->marked_head_identifiers,
        &cache);
    ASSERT_TRUE(unchanged.has_value()) << unchanged.error().detail;
    EXPECT_EQ(state->marker_get_count, 0U);

    const auto second_commit =
        make_commit(1, {first_obj->head.commit_id}, "second.txt", "second")
            .value();
    const auto verified_r1 =
        kasumi::application::history_storage::retention::verify_retention(
            r1, test_key())
            .value();
    const auto r2 =
        kasumi::application::history_storage::retention::advance_retention(
            verified_r1,
            {{commit_id(second_commit), second_commit.height}},
            test_key())
            .value()
            .state;
    auto second_obj =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage, layout, test_key(), second_commit, root);
    ASSERT_TRUE(second_obj.has_value());
    auto second_sealed = seal_test_head(second_obj->head, r2);
    auto second_head = kasumi::application::history_storage::publish_head_scoped(
        storage, layout, test_key(), second_sealed, root);
    ASSERT_TRUE(second_head.has_value());

    reset_remote_counts(*state);
    auto changed = kasumi::application::history_storage::load_history_scoped(
        storage,
        test_key(),
        root,
        nullptr,
        initial->marked_head_identifiers,
        &cache);
    ASSERT_TRUE(changed.has_value()) << changed.error().detail;
    EXPECT_EQ(state->marker_get_count, 1U);
    EXPECT_EQ(changed->marked_head_identifiers.size(), 2U);
}

TEST(HistoryStorageTest, TamperedRemoteHeadFailsClosedEvenIfListedAsHint) {
    auto storage = make_local_storage();
    const auto commit = make_commit(0, {}, "first.txt", "first").value();
    const auto published = publish(storage, commit);
    const auto head_file =
        kasumi::test::workspace_path(storage.workspace, "storage") /
        std::filesystem::path{published.head_object_id};
    kasumi::test::write_text(head_file, "tampered head ciphertext");

    const kasumi::application::history_storage::KnownHistoryAnchor anchor{
        .commit_id = published.head.commit_id,
        .height = commit.height,
        .tree = commit.tree};
    const auto ret = make_test_retention_state(
        commit.history_root, published.head.commit_id, commit.height);
    const auto verified_ret =
        kasumi::application::history_storage::retention::verify_retention(
            ret, test_key())
            .value();
    const kasumi::application::history_storage::KnownHistoryFrontier frontier{
        .anchors = {anchor},
        .history_root = commit.history_root,
        .accepted_retention = verified_ret.reference()};
    const std::vector<std::string> trusted{published.head_object_id};

    const auto hinted_load =
        kasumi::application::history_storage::load_history_scoped(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace),
            &frontier,
            trusted);
    ASSERT_FALSE(hinted_load.has_value());
    EXPECT_EQ(hinted_load.error().code, ErrorCode::InvalidMarker);

    const auto strict_load =
        kasumi::application::history_storage::load_history_scoped(
            storage.transport,
            test_key(),
            kasumi::test::workspace_root(storage.workspace),
            &frontier);
    ASSERT_FALSE(strict_load.has_value());
    EXPECT_EQ(strict_load.error().code, ErrorCode::InvalidMarker);
}

std::string indexed_id(std::size_t index) {
    const auto digits = std::string{"0123456789abcdef"};
    auto result = std::string(64, '0');
    result[61] = digits[(index >> 8U) & 0x0fU];
    result[62] = digits[(index >> 4U) & 0x0fU];
    result[63] = digits[index & 0x0fU];
    return result;
}

std::string indexed_tag(std::size_t index) {
    const auto digits = std::string{"0123456789abcdef"};
    auto result = std::string(16, '0');
    result[13] = digits[(index >> 8U) & 0x0fU];
    result[14] = digits[(index >> 4U) & 0x0fU];
    result[15] = digits[index & 0x0fU];
    return result;
}

void add_head_variants(LocalStorage& storage,
                       const Commit& commit,
                       std::size_t count) {
    const auto head_file =
        kasumi::test::workspace_path(storage.workspace, "extra.head");
    const auto cid = commit_id(commit);
    const auto retention =
        make_test_retention_state(commit.history_root, cid, commit.height);
    const HeadReference base_ref{.commit_id = cid,
                                 .ciphertext_id = std::string(64, '0')};
    for (std::size_t index = 0; index < count; ++index) {
        const HeadReference reference{cid, indexed_id(index + 1U)};
        const auto sealed = seal_test_head(reference, retention);
        kasumi::test::write_binary(
            head_file, std::as_bytes(std::span{sealed.bytes}));
        EXPECT_TRUE(kasumi::transport::put(
            storage.transport,
            head_file,
            kasumi::application::history_storage::head_object(
                test_layout(), sealed.reference)));
    }
    (void)base_ref;
}

void add_fake_commit_variants(FakeState& state,
                              std::string_view commit,
                              std::size_t count) {
    for (std::size_t index = 0; index < count; ++index) {
        const HeadReference reference{std::string{commit}, indexed_id(index)};
        state.objects.emplace(object_path(reference),
                              std::vector<std::uint8_t>{0});
    }
}

void add_fake_head_objects(FakeState& state,
                           std::string_view commit_hex,
                           std::size_t count) {
    for (std::size_t index = 0; index < count; ++index) {
        const kasumi::application::history_storage::retention::
            PhysicalHeadReference ref{.head_id = std::string{commit_hex},
                                      .ciphertext_tag = indexed_tag(index)};
        state.objects.emplace(
            kasumi::application::history_storage::head_object(test_layout(),
                                                              ref),
            std::vector<std::uint8_t>{0});
    }
}

TEST(HistoryStorageTest, HeadCodecAndSealingRejectMalformedOrTamperedBytes) {
    const HeadReference target{std::string(64, 'a'), std::string(64, 'b')};
    const auto retention = make_test_retention_state(
        default_test_history_root(), target.commit_id, 0);
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = target.commit_id,
        .ciphertext_id = target.ciphertext_id,
        .retention = retention,
    };

    const auto encoded =
        kasumi::application::history_storage::retention::encode_head(cert);
    ASSERT_TRUE(encoded.has_value());
    const auto decoded =
        kasumi::application::history_storage::retention::decode_head(*encoded);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->commit_id, target.commit_id);
    EXPECT_EQ(decoded->ciphertext_id, target.ciphertext_id);
    EXPECT_EQ(decoded->retention, retention);

    auto truncated = *encoded;
    truncated.pop_back();
    EXPECT_EQ(kasumi::application::history_storage::retention::decode_head(
                  truncated)
                  .error()
                  .code,
              kasumi::application::history_storage::retention::ErrorCode::
                  InvalidEncoding);

    auto bad_magic = *encoded;
    bad_magic[0] = 'X';
    EXPECT_EQ(kasumi::application::history_storage::retention::decode_head(
                  bad_magic)
                  .error()
                  .code,
              kasumi::application::history_storage::retention::ErrorCode::
                  InvalidEncoding);

    const auto first_sealed = seal_test_head(target, retention);
    const auto second_sealed = seal_test_head(target, retention);
    EXPECT_NE(first_sealed.reference.ciphertext_tag,
              second_sealed.reference.ciphertext_tag);

    const auto opened =
        kasumi::application::history_storage::retention::open_head(
            first_sealed.bytes, first_sealed.reference, test_key());
    ASSERT_TRUE(opened.has_value());
    EXPECT_EQ(opened->certificate.commit_id, target.commit_id);
    EXPECT_EQ(opened->certificate.ciphertext_id, target.ciphertext_id);

    auto mismatched_ref = first_sealed.reference;
    mismatched_ref.ciphertext_tag[0] =
        mismatched_ref.ciphertext_tag[0] == 'a' ? 'b' : 'a';
    EXPECT_FALSE(kasumi::application::history_storage::retention::open_head(
                     first_sealed.bytes, mismatched_ref, test_key())
                     .has_value());

    EXPECT_FALSE(
        kasumi::application::history_storage::retention::
            valid_physical_head_reference(
                kasumi::application::history_storage::retention::
                    PhysicalHeadReference{std::string(64, 'A'),
                                          std::string(16, 'b')}));
    EXPECT_FALSE(
        kasumi::application::history_storage::retention::
            valid_physical_head_reference(
                kasumi::application::history_storage::retention::
                    PhysicalHeadReference{std::string(64, 'a'),
                                          std::string(15, 'b')}));
}

TEST(HistoryStorageTest, CommitAndHeadPublicationHaveSeparateDurableStages) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto key = test_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);

    const auto object =
        kasumi::application::history_storage::publish_commit_object(
            storage.transport,
            layout,
            key,
            commit,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(object.has_value());
    EXPECT_EQ(kasumi::transport::presence(storage.transport,
                                          object_path(object->head))
                  .value(),
              kasumi::transport::Presence::Present);

    ASSERT_TRUE(kasumi::application::history_storage::verify_commit_object(
                    storage.transport,
                    layout,
                    key,
                    commit,
                    object->head,
                    kasumi::test::workspace_root(storage.workspace))
                    .has_value());
    const auto retention = make_test_retention_state(
        commit.history_root, object->head.commit_id, commit.height);
    const auto sealed = seal_test_head(object->head, retention);
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = object->head.commit_id,
        .ciphertext_id = object->head.ciphertext_id,
        .retention = retention,
    };
    EXPECT_EQ(
        kasumi::transport::presence(
            storage.transport,
            kasumi::application::history_storage::head_object(layout,
                                                              sealed.reference))
            .value(),
        kasumi::transport::Presence::Absent);
    const auto head_result = kasumi::application::history_storage::publish_head(
        storage.transport,
        layout,
        key,
        sealed,
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(head_result.has_value());
    ASSERT_TRUE(kasumi::application::history_storage::verify_head(
                    storage.transport,
                    layout,
                    key,
                    cert,
                    sealed.reference,
                    kasumi::test::workspace_root(storage.workspace))
                    .has_value());

    const auto repeated =
        kasumi::application::history_storage::publish_commit_object(
            storage.transport,
            layout,
            key,
            commit,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(repeated.has_value());
    EXPECT_TRUE(repeated->reused_existing_ciphertext);
}

TEST(HistoryStorageTest, PublishesLoadsAndResolvesThroughLocalTransport) {
    auto storage = make_local_storage();
    const auto base =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, base);
    ASSERT_TRUE(kasumi::application::history_storage::valid(published.head));
    EXPECT_EQ(kasumi::transport::presence(storage.transport,
                                          object_path(published.head))
                  .value(),
              kasumi::transport::Presence::Present);
    EXPECT_EQ(kasumi::transport::presence(storage.transport,
                                          published.head_object_id)
                  .value(),
              kasumi::transport::Presence::Present);

    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 1U);
    ASSERT_EQ(loaded.marked_heads, std::vector<std::string>{commit_id(base)});
    const auto resolved = kasumi::history::resolve_authenticated(
        loaded.commits, loaded.marked_heads);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_FALSE(resolved->has_conflicts);
}

TEST(HistoryStorageTest, PublishingTwiceReusesTheExistingCiphertext) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto first = publish(storage, commit);
    const auto second = publish(storage, commit);
    EXPECT_EQ(first.head, second.head);
    EXPECT_TRUE(second.reused_existing_ciphertext);
    const auto loaded = load(storage);
    EXPECT_EQ(loaded.commits.size(), 1U);
    EXPECT_EQ(loaded.marked_heads.size(), 1U);
}

TEST(HistoryStorageTest, MultipleCiphertextVariantsBecomeOneLogicalHead) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto first = publish(storage, commit);
    const auto second = add_variant(storage, commit);
    ASSERT_NE(first.head.ciphertext_id, second.ciphertext_id);

    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 1U);
    ASSERT_EQ(loaded.marked_heads,
              std::vector<std::string>{first.head.commit_id});
}

TEST(HistoryStorageTest, CorruptVariantFallsBackToAnotherValidVariant) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto first = publish(storage, commit);
    const auto second = add_variant(storage, commit);
    const auto corrupt =
        std::min(first.head.ciphertext_id, second.ciphertext_id);
    const HeadReference corrupt_reference{first.head.commit_id, corrupt};
    const auto path =
        kasumi::test::workspace_path(storage.workspace, "storage/") /
        std::filesystem::path{object_path(corrupt_reference)};
    kasumi::test::write_text(path, "corrupt variant");

    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 1U);
    EXPECT_EQ(loaded.marked_heads.front(), first.head.commit_id);
}

TEST(HistoryStorageTest,
     CorruptHeadInHeadsDirectoryFailsClosedEvenWithValidHead) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    const kasumi::application::history_storage::retention::PhysicalHeadReference
        invalid_ref{published.head.commit_id, std::string(16, 'c')};
    const auto head_file =
        kasumi::test::workspace_path(storage.workspace, "invalid.head");
    kasumi::test::write_text(head_file, "not a head certificate");
    ASSERT_TRUE(kasumi::transport::put(
        storage.transport,
        head_file,
        kasumi::application::history_storage::head_object(test_layout(),
                                                          invalid_ref)));

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::InvalidMarker);
}

TEST(HistoryStorageTest, LoadsOnlyTheLatestLogicalHeadFromACompleteDag) {
    auto storage = make_local_storage();
    const auto base =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto base_id = commit_id(base);
    const auto r0 = make_test_retention_state(base.history_root, base_id, 0);
    const auto left = make_commit(1, {base_id}, "left.txt", "left").value();
    const auto right = make_commit(1, {base_id}, "right.txt", "right").value();
    const auto left_id = commit_id(left);
    const auto right_id = commit_id(right);
    const auto merge = kasumi::history::make_commit(
                           default_test_history_root(),
                           2,
                           {left_id, right_id},
                           make_tree("merge.txt", "M"))
                           .value();
    const auto root = kasumi::test::workspace_root(storage.workspace);
    const auto pub_base = kasumi::application::history_storage::publish_commit(
                              storage.transport, test_key(), base, r0, root)
                              .value();
    const auto pub_left = kasumi::application::history_storage::publish_commit(
                              storage.transport, test_key(), left, r0, root)
                              .value();
    const auto pub_right = kasumi::application::history_storage::publish_commit(
                               storage.transport, test_key(), right, r0, root)
                               .value();
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport, test_key(), merge, r0, root));
    for (const auto& old_head : {pub_base.head_object_id,
                                 pub_left.head_object_id,
                                 pub_right.head_object_id}) {
        ASSERT_EQ(
            kasumi::transport::remove(storage.transport, old_head).value(),
            kasumi::transport::Removal::Removed);
    }

    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 4U);
    const auto resolved = kasumi::history::resolve_authenticated(
        loaded.commits, loaded.marked_heads);
    ASSERT_TRUE(resolved.has_value());
    ASSERT_EQ(resolved->heads.size(), 1U);
    EXPECT_EQ(resolved->heads.front(), commit_id(merge));
    EXPECT_NE(kasumi::find_row(resolved->tree, "merge.txt"), nullptr);
}

TEST(HistoryStorageTest, EmptyHistoryIgnoresNonHistoryObjects) {
    auto storage = make_local_storage();
    const auto source =
        kasumi::test::workspace_path(storage.workspace, "ordinary.bin");
    kasumi::test::write_text(source, "ordinary");
    ASSERT_TRUE(kasumi::transport::put(storage.transport, source, "content/x"));
    const auto loaded = load(storage);
    EXPECT_TRUE(loaded.commits.empty());
    EXPECT_TRUE(loaded.marked_heads.empty());
}

TEST(HistoryStorageTest, IgnoresLargeNonHistoryListings) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-large-listing");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    for (std::size_t index = 0; index < 9000; ++index) {
        state->objects.emplace("content/" + std::to_string(index),
                               std::vector<std::uint8_t>{});
    }

    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto published = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(published.has_value());
    const auto loaded = kasumi::application::history_storage::load_history(
        transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->commits.size(), 1U);
}

TEST(HistoryStorageTest, RejectsNewPublicationAtHistoryObjectLimitBeforePut) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-object-budget");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    for (std::size_t index = 0; index < 8192; ++index) {
        state->objects.emplace(layout.commits_prefix + "unknown/" +
                                   std::to_string(index),
                               std::vector<std::uint8_t>{});
    }

    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::LimitExceeded);
    EXPECT_EQ(state->marker_put_count, 0U);
    EXPECT_EQ(state->objects.size(), 8192U);
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

TEST(HistoryStorageTest, IdempotentPublicationWorksAtHistoryObjectLimit) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-idempotent-budget");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto first = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(first.has_value());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    for (std::size_t index = 0; index < 8189; ++index) {
        state->objects.emplace(layout.commits_prefix + "unknown/" +
                                   std::to_string(index),
                               std::vector<std::uint8_t>{});
    }
    state->commit_put_count = 0;
    state->marker_put_count = 0;
    const auto second = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->head, first->head);
    EXPECT_TRUE(second->reused_existing_ciphertext);
    EXPECT_EQ(state->commit_put_count, 0U);
    EXPECT_EQ(state->marker_put_count, 1U);
    const auto loaded = kasumi::application::history_storage::load_history(
        transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->commits.size(), 1U);
}

TEST(HistoryStorageTest, RejectsThe65thCommitVariantBeforePut) {
    auto workspace = kasumi::test::make_temp_workspace(
        "history-storage-commit-variant-budget");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    add_fake_commit_variants(*state, commit_id(commit), 64);
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);

    const auto result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::LimitExceeded);
    EXPECT_EQ(state->marker_put_count, 0U);
}

TEST(HistoryStorageTest, CreatesThe64thCommitVariant) {
    auto workspace = kasumi::test::make_temp_workspace(
        "history-storage-commit-variant-boundary");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    add_fake_commit_variants(*state, commit_id(commit), 63);
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);

    const auto result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->reused_existing_ciphertext);
    EXPECT_EQ(state->commit_put_count, 1U);
    EXPECT_EQ(state->marker_put_count, 1U);
    const auto loaded = kasumi::application::history_storage::load_history(
        transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->commits.size(), 1U);
}

TEST(HistoryStorageTest, RejectsThe257thHeadObjectBeforePut) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-head-budget");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    add_fake_head_objects(*state, commit_id(commit), 256);

    const auto result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::LimitExceeded);
    EXPECT_EQ(state->marker_put_count, 0U);
}

TEST(HistoryStorageTest, AllowsAndLoads256HeadObjectsAndRejects257) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    add_head_variants(storage, commit, 255);

    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 1U);
    EXPECT_EQ(loaded.marked_heads,
              std::vector<std::string>{published.head.commit_id});

    add_head_variants(storage, commit, 256);
    const auto rejected = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(rejected.has_value());
    EXPECT_EQ(rejected.error().code, ErrorCode::LimitExceeded);
}

TEST(HistoryStorageTest, PropagatesCommitTransportFailure) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-transport-failure");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto published = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(published.has_value());

    state->fail_commit_get = true;
    const auto loaded = kasumi::application::history_storage::load_history(
        transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::TransportFailure);
}

TEST(HistoryStorageTest, PropagatesHeadGetFailureDuringLoad) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-head-failure");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto first = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(first.has_value());

    state->fail_marker_get = true;
    const auto loaded = kasumi::application::history_storage::load_history(
        transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::TransportFailure);
}

TEST(HistoryStorageTest, PropagatesCommitGetFailureDuringReuse) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-commit-failure");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto first = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(first.has_value());
    const auto object_count = state->objects.size();

    state->fail_commit_get = true;
    const auto republished =
        kasumi::application::history_storage::publish_commit(
            transport,
            test_key(),
            commit,
            retention,
            kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(republished.has_value());
    EXPECT_EQ(republished.error().code, ErrorCode::TransportFailure);
    EXPECT_EQ(state->objects.size(), object_count);
}

TEST(HistoryStorageTest, RejectsOversizedDownloadedCiphertext) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-large-ciphertext");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const HeadReference reference{commit_id(commit), std::string(64, 'a')};
    state->objects[object_path(reference)] =
        std::vector<std::uint8_t>(64U * 1024U * 1024U + 1024U);
    const auto retention = make_test_retention_state(
        commit.history_root, reference.commit_id, commit.height);
    const auto sealed = seal_test_head(reference, retention);
    state->objects[kasumi::application::history_storage::head_object(
        test_layout(), sealed.reference)] = sealed.bytes;

    const auto loaded = kasumi::application::history_storage::load_history(
        transport, test_key(), kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::InvalidCiphertext);
}

TEST(HistoryStorageTest, OversizedVariantFallsBackToValidVariant) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto valid_variant = publish(storage, commit);
    const HeadReference oversized{valid_variant.head.commit_id,
                                  std::string(63, '0') + "1"};
    const auto source =
        kasumi::test::workspace_path(storage.workspace, "oversized.ciphertext");
    constexpr auto oversized_size = std::uintmax_t{64} * 1024U * 1024U + 1024U;
    std::ofstream output(source, std::ios::binary);
    ASSERT_TRUE(output);
    output.seekp(static_cast<std::streamoff>(oversized_size - 1));
    output.put('\0');
    ASSERT_TRUE(output);
    output.close();
    ASSERT_TRUE(kasumi::transport::put(
        storage.transport, source, object_path(oversized)));

    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 1U);
    EXPECT_EQ(loaded.marked_heads.front(), valid_variant.head.commit_id);
}

TEST(HistoryStorageTest, RepublishCreatesValidHeadObject) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        published.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);

    const auto retention = make_test_retention_state(
        commit.history_root, published.head.commit_id, commit.height);
    const auto republished =
        kasumi::application::history_storage::publish_commit(
            storage.transport,
            test_key(),
            commit,
            retention,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(republished.has_value());
    EXPECT_TRUE(republished->reused_existing_ciphertext);
    EXPECT_EQ(republished->head.commit_id, published.head.commit_id);
    EXPECT_NE(republished->head_object_id, "");
    EXPECT_TRUE(kasumi::transport::presence(storage.transport,
                                            object_path(republished->head))
                    .value() == kasumi::transport::Presence::Present);
    EXPECT_TRUE(kasumi::transport::presence(storage.transport,
                                            republished->head_object_id)
                    .value() == kasumi::transport::Presence::Present);
    const auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 1U);
    EXPECT_EQ(loaded.marked_heads.front(), published.head.commit_id);
}

TEST(HistoryStorageTest, EmptyOptionalVariantCreatesANewCiphertext) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    const auto object =
        kasumi::test::workspace_path(storage.workspace, "storage/") /
        std::filesystem::path{object_path(published.head)};
    kasumi::test::write_text(object, "bad ciphertext");

    const auto retention = make_test_retention_state(
        commit.history_root, published.head.commit_id, commit.height);
    const auto republished =
        kasumi::application::history_storage::publish_commit(
            storage.transport,
            test_key(),
            commit,
            retention,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(republished.has_value());
    EXPECT_FALSE(republished->reused_existing_ciphertext);
    EXPECT_NE(republished->head.ciphertext_id, published.head.ciphertext_id);
    EXPECT_EQ(kasumi::test::read_text(object), "bad ciphertext");
}

TEST(HistoryStorageTest, ParentVariantFallbackLoadsAndResolves) {
    auto storage = make_local_storage();
    const auto base =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto first = publish(storage, base);
    const auto second = add_variant(storage, base);
    const auto child =
        make_commit(1, {first.head.commit_id}, "child.txt", "child").value();
    const auto r0 = make_test_retention_state(
        base.history_root, first.head.commit_id, base.height);
    ASSERT_TRUE(kasumi::application::history_storage::publish_commit(
        storage.transport,
        test_key(),
        child,
        r0,
        kasumi::test::workspace_root(storage.workspace)));

    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        first.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);

    const auto corrupt =
        std::min(first.head.ciphertext_id, second.ciphertext_id);
    const HeadReference corrupt_reference{first.head.commit_id, corrupt};
    const auto corrupt_path =
        kasumi::test::workspace_path(storage.workspace, "storage/") /
        std::filesystem::path{object_path(corrupt_reference)};
    kasumi::test::write_text(corrupt_path, "corrupt parent variant");

    auto loaded = load(storage);
    ASSERT_EQ(loaded.commits.size(), 2U);
    const auto resolved = kasumi::history::resolve_authenticated(
        loaded.commits, loaded.marked_heads);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(resolved->heads, std::vector<std::string>{commit_id(child)});

    const auto valid_parent =
        first.head.ciphertext_id == corrupt ? second : first.head;
    const auto valid_path =
        kasumi::test::workspace_path(storage.workspace, "storage/") /
        std::filesystem::path{object_path(valid_parent)};
    kasumi::test::write_text(valid_path, "corrupt parent variant too");
    const auto failed = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(failed.has_value());
    EXPECT_EQ(failed.error().code, ErrorCode::InvalidCiphertext);
}

TEST(HistoryStorageTest, WrongKeyIsNotAnOperationalFailure) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    auto wrong_key = test_key();
    wrong_key[0] ^= 0xffU;
    const auto wrong_layout =
        kasumi::application::history_storage::derive_remote_layout(wrong_key);
    ASSERT_TRUE(kasumi::transport::put(
        storage.transport,
        kasumi::test::workspace_path(storage.workspace, "storage") /
            std::filesystem::path{object_path(published.head)},
        kasumi::application::history_storage::commit_object(wrong_layout,
                                                            published.head)));
    const auto wrong_head =
        kasumi::application::history_storage::head_object(
            wrong_layout,
            kasumi::application::history_storage::retention::
                PhysicalHeadReference{published.head.commit_id,
                                      published.head_object_id.substr(
                                          published.head_object_id.size() -
                                          16U)});
    ASSERT_TRUE(kasumi::transport::put(
        storage.transport,
        kasumi::test::workspace_path(storage.workspace, "storage") /
            std::filesystem::path{published.head_object_id},
        wrong_head));

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        wrong_key,
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::InvalidMarker);
}

TEST(HistoryStorageTest, TemporaryWorkspacesAreRemovedAfterSuccessAndFailure) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(storage.workspace)));
    publish(storage, commit);
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(storage.workspace)));
    load(storage);
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(storage.workspace)));

    const auto objects = kasumi::transport::list(storage.transport).value();
    ASSERT_FALSE(objects.empty());
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    const auto first_head =
        std::ranges::find_if(objects, [&](const std::string& id) {
            return id.starts_with(layout.heads_prefix);
        });
    ASSERT_NE(first_head, objects.end());
    const auto head_file =
        kasumi::test::workspace_path(storage.workspace, "storage/") /
        std::filesystem::path{*first_head};
    kasumi::test::write_text(head_file, "bad head");
    const auto failed = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(failed.has_value());
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(storage.workspace)));
}

TEST(HistoryStorageTest, LocalCiphertextVerificationFailureIsNotCorruption) {
    auto workspace = kasumi::test::make_temp_workspace(
        "history-storage-local-verification-failure");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto first = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(first.has_value());

    state->directory_destination = true;
    const auto result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::WorkspaceFailure);
    EXPECT_FALSE(kasumi::test::has_temporary_history_workspace(
        kasumi::test::workspace_root(workspace)));
}

TEST(HistoryStorageTest, MissingHeadReusesCommitCiphertext) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    ASSERT_EQ(kasumi::transport::remove(storage.transport,
                                        published.head_object_id)
                  .value(),
              kasumi::transport::Removal::Removed);

    const auto retention = make_test_retention_state(
        commit.history_root, published.head.commit_id, commit.height);
    const auto republished =
        kasumi::application::history_storage::publish_commit(
            storage.transport,
            test_key(),
            commit,
            retention,
            kasumi::test::workspace_root(storage.workspace));
    ASSERT_TRUE(republished.has_value());
    EXPECT_EQ(republished->head, published.head);
    EXPECT_TRUE(republished->reused_existing_ciphertext);
    EXPECT_EQ(kasumi::transport::presence(storage.transport,
                                          republished->head_object_id)
                  .value(),
              kasumi::transport::Presence::Present);
}

TEST(HistoryStorageTest, CorruptedCiphertextAndHeadAreNotAccepted) {
    auto storage = make_local_storage();
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published = publish(storage, commit);
    const auto object =
        kasumi::test::workspace_path(storage.workspace, "storage/") /
        std::filesystem::path{object_path(published.head)};
    kasumi::test::write_text(object, "corrupted");
    auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::InvalidCiphertext);

    auto head_storage = make_local_storage();
    const auto head_published = publish(head_storage, commit);
    const auto head_file =
        kasumi::test::workspace_path(head_storage.workspace, "storage/") /
        std::filesystem::path{head_published.head_object_id};
    kasumi::test::write_text(head_file, "bad head");
    loaded = kasumi::application::history_storage::load_history(
        head_storage.transport,
        test_key(),
        kasumi::test::workspace_root(head_storage.workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::InvalidMarker);
}

TEST(HistoryStorageTest, HeightMaximumIsRejectedBeforePublishing) {
    auto storage = make_local_storage();
    const auto commit = kasumi::history::make_bootstrap(
                            default_test_history_root(),
                            make_tree("max.txt", "max"),
                            std::numeric_limits<std::uint64_t>::max())
                            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);
    const auto result = kasumi::application::history_storage::publish_commit(
        storage.transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::LimitExceeded);
    const auto listing = kasumi::transport::list(storage.transport).value();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    EXPECT_TRUE(std::ranges::none_of(listing, [&](const std::string& id) {
        return id.starts_with(layout.heads_prefix);
    }));
}

TEST(HistoryStorageTest, HeadIsNeverPublishedBeforeCommitVerification) {
    auto workspace =
        kasumi::test::make_temp_workspace("history-storage-faults");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);
    const auto commit =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto retention = make_test_retention_state(
        commit.history_root, commit_id(commit), commit.height);

    state->fail_commit_put = true;
    auto result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(std::ranges::none_of(state->objects, [](const auto& item) {
        return is_head_object_path(item.first);
    }));

    state->fail_commit_put = false;
    state->fail_commit_get = true;
    result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(std::ranges::none_of(state->objects, [](const auto& item) {
        return is_head_object_path(item.first);
    }));

    state->fail_commit_get = false;
    state->fail_marker_put = true;
    result = kasumi::application::history_storage::publish_commit(
        transport,
        test_key(),
        commit,
        retention,
        kasumi::test::workspace_root(workspace));
    ASSERT_FALSE(result.has_value());
    EXPECT_TRUE(std::ranges::none_of(state->objects, [](const auto& item) {
        return is_head_object_path(item.first);
    }));
}

TEST(HistoryStorageTest, EmptyHeadRemovalDoesNotListOrRemove) {
    auto workspace = kasumi::test::make_temp_workspace("history-empty-prune");
    FakeState* state = nullptr;
    auto transport = init_fake_transport(state);

    const auto result =
        kasumi::application::history_storage::remove_exact_head_objects(
            transport, test_layout(), {});
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->removed, 0U);
    EXPECT_EQ(state->list_count, 0U);
    EXPECT_EQ(state->remove_count, 0U);
}

TEST(HistoryStorageTest, ExactHeadRemovalRejectsNonHeadPathBeforeMutation) {
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    const HeadReference commit_ref{std::string(64, 'a'), std::string(64, '1')};
    const auto non_head_path = object_path(commit_ref);
    state->objects.emplace(non_head_path, std::vector<std::uint8_t>{1});

    const auto result =
        kasumi::application::history_storage::remove_exact_head_objects(
            transport, test_layout(), std::array{non_head_path});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::InvalidIdentifier);
    EXPECT_EQ(state->remove_count, 0U);
    EXPECT_TRUE(state->objects.contains(non_head_path));
}

TEST(HistoryStorageTest, PartialHeadRemovalCanBeRetriedIdempotently) {
    FakeState* state = nullptr;
    auto transport = make_fake_transport(state);
    const auto layout = test_layout();
    const auto first = kasumi::application::history_storage::head_object(
        layout,
        kasumi::application::history_storage::retention::PhysicalHeadReference{
            std::string(64, 'a'), std::string(16, '1')});
    const auto second = kasumi::application::history_storage::head_object(
        layout,
        kasumi::application::history_storage::retention::PhysicalHeadReference{
            std::string(64, 'b'), std::string(16, '2')});
    const auto current = kasumi::application::history_storage::head_object(
        layout,
        kasumi::application::history_storage::retention::PhysicalHeadReference{
            std::string(64, 'c'), std::string(16, '3')});
    for (const auto& id : {first, second, current}) {
        state->objects.emplace(id, std::vector<std::uint8_t>{1});
    }
    state->fail_remove_at = 2;
    const std::array<std::string, 2> ancestral{first, second};
    const auto first_attempt =
        kasumi::application::history_storage::remove_exact_head_objects(
            transport, layout, ancestral);
    ASSERT_FALSE(first_attempt.has_value());
    EXPECT_FALSE(state->objects.contains(first));
    EXPECT_TRUE(state->objects.contains(second));
    EXPECT_TRUE(state->objects.contains(current));

    state->fail_remove_at = 0;
    const auto second_attempt =
        kasumi::application::history_storage::remove_exact_head_objects(
            transport, layout, ancestral);
    ASSERT_TRUE(second_attempt.has_value());
    EXPECT_EQ(second_attempt->removed, 1U);
    EXPECT_FALSE(state->objects.contains(second));
    EXPECT_TRUE(state->objects.contains(current));
}

struct TestHistoryFixture {
    kasumi::test::TempWorkspace workspace;
    FakeState* state = nullptr;
    kasumi::transport::Transport storage;
    std::filesystem::path root;
    Commit commit;
    HeadReference head_ref;
    std::string head_object_id;
};

TestHistoryFixture make_test_history_fixture(std::string_view name) {
    auto workspace = kasumi::test::make_temp_workspace(name);
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    EXPECT_TRUE(kasumi::transport::initialize(storage));
    const auto root = kasumi::test::workspace_root(workspace);

    const auto commit = make_commit(0, {}, "file.txt", "content").value();
    std::string head_object_id;
    const auto head_ref =
        seed_fake_commit(*state, root, commit, "c1", nullptr, &head_object_id);

    return TestHistoryFixture{
        .workspace = std::move(workspace),
        .state = state,
        .storage = std::move(storage),
        .root = root,
        .commit = commit,
        .head_ref = head_ref,
        .head_object_id = std::move(head_object_id),
    };
}

TEST(HistoryStorageTest,
     NativeCompletePathOverlapsBatchAndHeadFetchWithPeakTwo) {
    auto fixture = make_test_history_fixture("history-concurrent-peak");
    HistoryReadGates gates;
    active_gates = &gates;
    fixture.storage.storage.get_batch = gated_fake_get_batch;
    fixture.storage.storage.get = gated_fake_get;

    kasumi::application::history_storage::LoadResult loaded;
    std::jthread worker([&] {
        loaded = kasumi::application::history_storage::load_history(
            fixture.storage, test_key(), fixture.root);
    });
    GatesSessionGuard guard{gates, worker};

    bool both_entered = false;
    {
        std::unique_lock lock(gates.mutex);
        both_entered =
            gates.cv.wait_for(lock, std::chrono::seconds(5), [&] {
                return gates.batch_entered && gates.head_entered;
            });
    }

    gates.release_all();
    worker.join();
    active_gates = nullptr;

    EXPECT_TRUE(both_entered);
    EXPECT_TRUE(gates.batch_entered);
    EXPECT_TRUE(gates.head_entered);
    EXPECT_EQ(gates.peak_in_flight, 2U);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
}

TEST(HistoryStorageTest, DeterministicErrorPrecedenceBatchOverHead) {
    auto fixture = make_test_history_fixture("history-precedence-batch");
    HistoryReadGates gates;
    gates.fail_batch = true;
    gates.fail_head = true;
    active_gates = &gates;
    fixture.storage.storage.get_batch = gated_fake_get_batch;
    fixture.storage.storage.get = gated_fake_get;

    kasumi::application::history_storage::LoadResult loaded;
    std::jthread worker([&] {
        loaded = kasumi::application::history_storage::load_history(
            fixture.storage, test_key(), fixture.root);
    });
    GatesSessionGuard guard{gates, worker};

    gates.release_all();
    worker.join();
    active_gates = nullptr;

    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(
        loaded.error().code,
        kasumi::application::history_storage::ErrorCode::TransportFailure);
    EXPECT_NE(loaded.error().detail.find("injected batch failure"),
              std::string::npos);
}

TEST(HistoryStorageTest, DeterministicErrorPrecedenceHeadWhenBatchSucceeds) {
    auto fixture = make_test_history_fixture("history-precedence-head");
    HistoryReadGates gates;
    gates.fail_batch = false;
    gates.fail_head = true;
    active_gates = &gates;
    fixture.storage.storage.get_batch = gated_fake_get_batch;
    fixture.storage.storage.get = gated_fake_get;

    kasumi::application::history_storage::LoadResult loaded;
    std::jthread worker([&] {
        loaded = kasumi::application::history_storage::load_history(
            fixture.storage, test_key(), fixture.root);
    });
    GatesSessionGuard guard{gates, worker};

    gates.release_all();
    worker.join();
    active_gates = nullptr;

    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(
        loaded.error().code,
        kasumi::application::history_storage::ErrorCode::TransportFailure);
    EXPECT_NE(loaded.error().detail.find("injected head failure"),
              std::string::npos);
}

TEST(HistoryStorageTest, DrainsAllLanesWhenOneFailsEarly) {
    auto fixture = make_test_history_fixture("history-drain-early-failure");
    HistoryReadGates gates;
    gates.fail_batch = true;
    gates.release_batch = true;
    gates.release_head = false;
    active_gates = &gates;
    fixture.storage.storage.get_batch = gated_fake_get_batch;
    fixture.storage.storage.get = gated_fake_get;

    kasumi::application::history_storage::LoadResult loaded;
    std::jthread worker([&] {
        loaded = kasumi::application::history_storage::load_history(
            fixture.storage, test_key(), fixture.root);
    });
    GatesSessionGuard guard{gates, worker};

    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    gates.release_all();
    worker.join();
    active_gates = nullptr;

    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(
        loaded.error().code,
        kasumi::application::history_storage::ErrorCode::TransportFailure);
}

TEST(HistoryStorageTest, RespectsGlobalCancellationAndDrains) {
    auto fixture = make_test_history_fixture("history-cancellation");
    HistoryReadGates gates;
    active_gates = &gates;
    fixture.storage.storage.get_batch = gated_fake_get_batch;
    fixture.storage.storage.get = gated_fake_get;

    kasumi::application::history_storage::LoadResult loaded;
    std::jthread worker([&] {
        loaded = kasumi::application::history_storage::load_history(
            fixture.storage, test_key(), fixture.root);
    });
    GatesSessionGuard guard{gates, worker};

    {
        std::unique_lock lock(gates.mutex);
        const bool entered =
            gates.cv.wait_for(lock, std::chrono::seconds(5), [&] {
                return gates.batch_entered || gates.head_entered;
            });
        ASSERT_TRUE(entered);
    }

    kasumi::platform::cancellation::request();
    gates.release_all();
    worker.join();
    active_gates = nullptr;
    kasumi::platform::cancellation::reset();

    ASSERT_FALSE(loaded.has_value());
}

TEST(HistoryStorageTest,
     GatesSequentialOrConcurrentRepeatedRunsPreserveIsolation) {
    for (int run = 0; run < 5; ++run) {
        auto fixture = make_test_history_fixture("history-repeated-isolation");
        HistoryReadGates gates;
        active_gates = &gates;
        fixture.storage.storage.get_batch = gated_fake_get_batch;
        fixture.storage.storage.get = gated_fake_get;

        kasumi::application::history_storage::LoadResult loaded;
        std::jthread worker([&] {
            loaded = kasumi::application::history_storage::load_history(
                fixture.storage, test_key(), fixture.root);
        });
        GatesSessionGuard guard{gates, worker};

        bool entered = false;
        {
            std::unique_lock lock(gates.mutex);
            entered = gates.cv.wait_for(lock, std::chrono::seconds(5), [&] {
                return gates.batch_entered && gates.head_entered;
            });
        }
        EXPECT_TRUE(entered) << "run=" << run;
        gates.release_all();
        worker.join();
        active_gates = nullptr;

        ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
        EXPECT_EQ(gates.peak_in_flight, 2U);
    }
}

TEST(HistoryStorageTest, PreservesSequentialPathWhenGetBatchIsNull) {
    auto fixture = make_test_history_fixture("history-no-get-batch");
    fixture.storage.storage.get_batch = nullptr;

    const auto loaded = kasumi::application::history_storage::load_history(
        fixture.storage, test_key(), fixture.root);

    ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
    EXPECT_EQ(loaded->commits.size(), 1U);

    const auto scoped =
        kasumi::application::history_storage::load_history_scoped(
            fixture.storage, test_key(), fixture.root);
    ASSERT_TRUE(scoped.has_value()) << scoped.error().detail;
    EXPECT_EQ(scoped->commits.size(), 1U);
    EXPECT_EQ(fixture.state->get_batch_count, 0U);
}

TEST(HistoryStorageTest, ScopedNoopValidatesHeadsAndReportsFailures) {
    for (const auto failure :
         {"none", "warm", "heads", "head", "corrupt", "cancel"}) {
        SCOPED_TRACE(failure);
        auto fixture = make_test_history_fixture("history-scoped-noop");
        const auto accepted_retention = make_test_retention_state(
            fixture.commit.history_root,
            commit_id(fixture.commit),
            fixture.commit.height);
        const auto verified_retention =
            kasumi::application::history_storage::retention::verify_retention(
                accepted_retention, test_key())
                .value();
        const kasumi::application::history_storage::KnownHistoryFrontier
            frontier{
                .anchors = {{.commit_id = commit_id(fixture.commit),
                             .height = fixture.commit.height,
                             .tree = fixture.commit.tree}},
                .history_root = fixture.commit.history_root,
                .accepted_retention = verified_retention.reference(),
            };
        const std::array trusted_heads{fixture.head_object_id};
        kasumi::application::history_storage::CommitCache cache;
        if (std::string_view{failure} == "warm") {
            ASSERT_TRUE(
                kasumi::application::history_storage::load_history_scoped(
                    fixture.storage,
                    test_key(),
                    fixture.root,
                    &frontier,
                    trusted_heads,
                    &cache));
        }
        if (std::string_view{failure} == "corrupt") {
            fixture.state->objects.at(fixture.head_object_id).front() ^= 0xff;
        }
        HistoryReadGates gates;
        gates.fail_heads = std::string_view{failure} == "heads";
        gates.fail_head = std::string_view{failure} == "head";
        active_gates = &gates;
        fixture.storage.storage.get_batch = nullptr;
        fixture.storage.storage.get = gated_fake_get;
        fixture.storage.storage.list_prefix = gated_fake_list_prefix;
        reset_remote_counts(*fixture.state);

        kasumi::application::history_storage::LoadResult loaded;
        std::jthread worker([&] {
            loaded = kasumi::application::history_storage::load_history_scoped(
                fixture.storage,
                test_key(),
                fixture.root,
                &frontier,
                trusted_heads,
                &cache);
        });
        GatesSessionGuard guard{gates, worker};
        {
            std::unique_lock lock(gates.mutex);
            const auto entered =
                gates.cv.wait_for(lock, std::chrono::seconds(5), [&] {
                    return gates.heads_entered;
                });
            ASSERT_TRUE(entered);
        }
        if (std::string_view{failure} == "cancel") {
            kasumi::platform::cancellation::request();
        }
        gates.release_all();
        worker.join();
        active_gates = nullptr;
        kasumi::platform::cancellation::reset();
        EXPECT_EQ(gates.current_in_flight, 0U);
        if (std::string_view{failure} == "none") {
            ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
            EXPECT_EQ(fixture.state->list_count, 1U);
            EXPECT_EQ(fixture.state->marker_get_count, 1U);
            EXPECT_EQ(fixture.state->commit_get_count, 0U);
            ASSERT_EQ(loaded->commits.size(), 1U);
            EXPECT_EQ(loaded->commits.front().commit.tree, fixture.commit.tree);
        } else if (std::string_view{failure} == "warm") {
            ASSERT_TRUE(loaded.has_value()) << loaded.error().detail;
            EXPECT_EQ(fixture.state->list_count, 1U);
            EXPECT_EQ(fixture.state->marker_get_count, 0U);
            EXPECT_EQ(fixture.state->commit_get_count, 0U);
        } else {
            ASSERT_FALSE(loaded.has_value());
            if (gates.fail_heads) {
                EXPECT_NE(loaded.error().detail.find("heads failure"),
                          std::string::npos);
            } else if (gates.fail_head) {
                EXPECT_NE(loaded.error().detail.find("head failure"),
                          std::string::npos);
            }
        }
    }
}

namespace {

std::mutex reobservation_reads_mutex;

kasumi::transport::Result
reobservation_locked_get(void* context,
                         std::string_view id,
                         const std::filesystem::path& destination) {
    std::lock_guard lock(reobservation_reads_mutex);
    return fake_get(context, id, destination);
}

kasumi::transport::ListingResult
reobservation_locked_list(void* context, std::string_view prefix) {
    std::lock_guard lock(reobservation_reads_mutex);
    return fake_list_prefix(context, prefix);
}

kasumi::transport::Result
reobservation_read_batch(void* context,
                         const kasumi::transport::GetBatch& batch) {
    std::lock_guard lock(reobservation_reads_mutex);
    ++fake_state(context)->get_batch_count;
    EXPECT_LE(batch.identifiers.size(), 8U);
    for (const auto& id : batch.identifiers) {
        auto result = fake_get(context,
                               batch.source_prefix + "/" + id,
                               batch.destination_root / id);
        if (!result) {
            return result;
        }
    }
    return {};
}

struct ReobservationChainFixture {
    TempWorkspace workspace =
        kasumi::test::make_temp_workspace("history-reobs");
    FakeState* state = nullptr;
    kasumi::transport::Transport storage = make_fake_transport(state);
    std::vector<Commit> commits;
    std::vector<HeadReference> references;
    kasumi::application::history_storage::retention::RetentionState retention;
    std::string head_object_id;
};

ReobservationChainFixture make_reobservation_chain(std::size_t count) {
    ReobservationChainFixture fixture;
    const auto root = kasumi::test::workspace_root(fixture.workspace);
    auto first = kasumi::history::make_bootstrap(default_test_history_root(),
                                                 make_tree("file", "base"),
                                                 0)
                     .value();
    fixture.commits.push_back(first);
    fixture.references.push_back(publish_object(
        fixture.storage, fixture.workspace, first, "initial", false));
    fixture.retention = make_test_retention_state(
        first.history_root, fixture.references.front().commit_id, 0);
    {
        auto sealed = seal_test_head(fixture.references.front(), fixture.retention);
        auto head = kasumi::application::history_storage::publish_head_scoped(
            fixture.storage, test_layout(), test_key(), sealed, root);
        EXPECT_TRUE(head.has_value());
        fixture.head_object_id = head->head_object_id;
    }
    for (std::size_t i = 1; i <= count; ++i) {
        auto commit = make_commit(i,
                                  {fixture.references.back().commit_id},
                                  "file",
                                  std::to_string(i))
                          .value();
        auto object =
            kasumi::application::history_storage::publish_commit_object_scoped(
                fixture.storage, test_layout(), test_key(), commit, root)
                .value();
        auto sealed = seal_test_head(object.head, fixture.retention);
        auto head = kasumi::application::history_storage::publish_head_scoped(
            fixture.storage, test_layout(), test_key(), sealed, root);
        EXPECT_TRUE(head.has_value());
        fixture.state->objects.erase(fixture.head_object_id);
        fixture.head_object_id = head->head_object_id;
        fixture.references.push_back(object.head);
        fixture.commits.push_back(std::move(commit));
    }
    reset_fake_traffic(*fixture.state);
    return fixture;
}

kasumi::application::history_storage::KnownHistoryFrontier
reobservation_frontier(const ReobservationChainFixture& fixture) {
    const auto verified =
        kasumi::application::history_storage::retention::verify_retention(
            fixture.retention, test_key())
            .value();
    return {.anchors = {{fixture.references.front().commit_id,
                         0,
                         fixture.commits.front().tree}},
            .history_root = fixture.retention.history_root,
            .accepted_retention = verified.reference()};
}

} // namespace

TEST(HistoryStorageTest,
     ReobservationRereadsInBoundedWindowsWithoutAncestorLists) {
    auto fixture = make_reobservation_chain(33);
    auto known = reobservation_frontier(fixture);
    const auto root = kasumi::test::workspace_root(fixture.workspace);
    auto first = kasumi::application::history_storage::load_history_scoped(
        fixture.storage, test_key(), root, &known);
    ASSERT_TRUE(first) << first.error().detail;
    known.observed_variants = first->authenticated_commit_variants;
    known.observed_head_identifiers = first->marked_head_identifiers;
    fixture.storage.storage.get = reobservation_locked_get;
    fixture.storage.storage.list_prefix = reobservation_locked_list;
    fixture.storage.storage.get_batch = reobservation_read_batch;
    reset_fake_traffic(*fixture.state);
    auto second = kasumi::application::history_storage::load_history_scoped(
        fixture.storage, test_key(), root, &known);
    ASSERT_TRUE(second) << second.error().detail;
    EXPECT_EQ(second->commits.size(), first->commits.size());
    EXPECT_EQ(fixture.state->prefix_list_count, 1U);
    EXPECT_EQ(fixture.state->get_batch_count, 4U);
    EXPECT_EQ(fixture.state->commit_get_count, 33U);
}

TEST(HistoryStorageTest, ReobservationDoesNotHideMissingOrReplacedVariants) {
    for (const bool replacement : {false, true}) {
        auto fixture = make_reobservation_chain(8);
        auto known = reobservation_frontier(fixture);
        const auto root = kasumi::test::workspace_root(fixture.workspace);
        auto first = kasumi::application::history_storage::load_history_scoped(
            fixture.storage, test_key(), root, &known);
        ASSERT_TRUE(first);
        known.observed_variants = first->authenticated_commit_variants;
        known.observed_head_identifiers = first->marked_head_identifiers;
        ASSERT_TRUE(kasumi::transport::remove(
            fixture.storage, object_path(fixture.references[4])));
        if (replacement) {
            publish_object(fixture.storage,
                           fixture.workspace,
                           fixture.commits[4],
                           "replacement",
                           false);
        }
        fixture.storage.storage.get = reobservation_locked_get;
        fixture.storage.storage.list_prefix = reobservation_locked_list;
        fixture.storage.storage.get_batch = reobservation_read_batch;
        auto second = kasumi::application::history_storage::load_history_scoped(
            fixture.storage, test_key(), root, &known);
        EXPECT_EQ(second.has_value(), replacement);
        if (second) {
            EXPECT_EQ(second->commits.size(), 9U);
        }
    }
}

TEST(HistoryStorageTest, ReobservationInvalidatesHintsWhenHeadOrRetentionChanges) {
    for (const bool retention_change : {true, false}) {
        auto fixture = make_reobservation_chain(8);
        auto known = reobservation_frontier(fixture);
        const auto root = kasumi::test::workspace_root(fixture.workspace);
        auto first = kasumi::application::history_storage::load_history_scoped(
            fixture.storage, test_key(), root, &known);
        ASSERT_TRUE(first);
        known.observed_variants = first->authenticated_commit_variants;
        known.observed_head_identifiers = first->marked_head_identifiers;
        if (retention_change) {
            const auto verified =
                kasumi::application::history_storage::retention::
                    verify_retention(fixture.retention, test_key())
                        .value();
            auto next_retention =
                kasumi::application::history_storage::retention::
                    advance_retention(
                        verified,
                        {{fixture.references.back().commit_id,
                          fixture.commits.back().height}},
                        test_key())
                        .value()
                        .state;
            auto sealed =
                seal_test_head(fixture.references.back(), next_retention);
            auto head =
                kasumi::application::history_storage::publish_head_scoped(
                    fixture.storage, test_layout(), test_key(), sealed, root);
            ASSERT_TRUE(head.has_value());
            fixture.state->objects.erase(fixture.head_object_id);
        } else {
            auto next = make_commit(9,
                                    {fixture.references.back().commit_id},
                                    "file",
                                    "new head")
                            .value();
            auto next_ref = publish_object(
                fixture.storage, fixture.workspace, next, "new-head", false);
            auto sealed = seal_test_head(next_ref, fixture.retention);
            auto head =
                kasumi::application::history_storage::publish_head_scoped(
                    fixture.storage, test_layout(), test_key(), sealed, root);
            ASSERT_TRUE(head.has_value());
            fixture.state->objects.erase(fixture.head_object_id);
        }
        fixture.storage.storage.get = reobservation_locked_get;
        fixture.storage.storage.list_prefix = reobservation_locked_list;
        fixture.storage.storage.get_batch = reobservation_read_batch;
        reset_fake_traffic(*fixture.state);
        auto second = kasumi::application::history_storage::load_history_scoped(
            fixture.storage, test_key(), root, &known);
        ASSERT_TRUE(second) << second.error().detail;
        // Single uncached HEAD uses direct transport::get; no commit
        // reobservation batches execute.
        EXPECT_EQ(fixture.state->get_batch_count, 0U);
        if (retention_change) {
            EXPECT_EQ(second->commits.size(), 1U);
            EXPECT_EQ(fixture.state->prefix_list_count, 1U);
        } else {
            EXPECT_EQ(second->commits.size(), 10U);
            EXPECT_GE(fixture.state->prefix_list_count, 2U);
        }
    }
}

TEST(HistoryStorageTest,
     CommitCacheReusesMemoryCommitsAndDownloadsOnlyNewOnes) {
    auto workspace = kasumi::test::make_temp_workspace("commit-cache-memory");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    const auto r0_state = make_test_retention_state(
        c0.history_root, commit_id(c0), c0.height);
    auto r0 = kasumi::application::history_storage::publish_commit(
                  storage, test_key(), c0, r0_state, root)
                  .value()
                  .head;
    auto c1 = make_commit(1, {r0.commit_id}, "b.txt", "beta").value();
    auto r1 = kasumi::application::history_storage::publish_commit(
                  storage, test_key(), c1, r0_state, root)
                  .value()
                  .head;

    kasumi::application::history_storage::CommitCache cache;
    reset_fake_traffic(*state);

    auto first = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_TRUE(first) << first.error().detail;
    EXPECT_EQ(first->commits.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 2U);
    EXPECT_EQ(state->commit_get_count, 0U);

    reset_fake_traffic(*state);
    auto second = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_TRUE(second) << second.error().detail;
    EXPECT_EQ(second->commits.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);

    auto c2 = make_commit(2, {r1.commit_id}, "c.txt", "gamma").value();
    static_cast<void>(kasumi::application::history_storage::publish_commit(
        storage, test_key(), c2, r0_state, root));
    reset_fake_traffic(*state);

    std::size_t downloaded_batch_items = 0;
    state->on_operation =
        [&](FakeState&, std::string_view op, std::string_view id) {
            if (op == "get" && id.starts_with(test_layout().commits_prefix)) {
                ++downloaded_batch_items;
            }
        };
    auto third = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    state->on_operation = nullptr;
    ASSERT_TRUE(third) << third.error().detail;
    EXPECT_EQ(third->commits.size(), 3U);
    EXPECT_EQ(state->get_batch_count, 2U);
    EXPECT_EQ(state->commit_get_count, 0U);
    // Only the 1 newly published commit object should have been fetched.
    EXPECT_EQ(downloaded_batch_items, 1U);
}

TEST(HistoryStorageTest,
     CommitCacheDiskCiphertextPersistsAndSelfHealsCorruption) {
    auto workspace = kasumi::test::make_temp_workspace("commit-cache-disk");
    const auto disk_root =
        kasumi::test::workspace_path(workspace, "disk-cache");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    const auto r0_state = make_test_retention_state(
        c0.history_root, commit_id(c0), c0.height);
    auto r0 = kasumi::application::history_storage::publish_commit(
                  storage, test_key(), c0, r0_state, root)
                  .value()
                  .head;
    auto c1 = make_commit(1, {r0.commit_id}, "b.txt", "beta").value();
    auto r1 = kasumi::application::history_storage::publish_commit(
                  storage, test_key(), c1, r0_state, root)
                  .value()
                  .head;

    {
        kasumi::application::history_storage::CommitCache writer_cache;
        writer_cache.disk_cache_root = disk_root;
        writer_cache.max_memory_bytes = 0;
        writer_cache.max_memory_entries = 0;
        auto first = kasumi::application::history_storage::load_history(
            storage, test_key(), root, &writer_cache);
        ASSERT_TRUE(first) << first.error().detail;
        EXPECT_EQ(first->commits.size(), 2U);
    }

    kasumi::application::history_storage::CommitCache reader_cache;
    reader_cache.disk_cache_root = disk_root;
    reader_cache.max_memory_bytes = 0;
    reader_cache.max_memory_entries = 0;
    reset_fake_traffic(*state);

    auto second = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &reader_cache);
    ASSERT_TRUE(second) << second.error().detail;
    EXPECT_EQ(second->commits.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);

    // Corrupt one cached ciphertext file on disk and verify automatic
    // self-heal.
    auto cached_file =
        kasumi::application::history_storage::lookup_cached_ciphertext_path(
            reader_cache, test_layout().commit_cache_prefix, r1);
    ASSERT_TRUE(cached_file.has_value());
    kasumi::test::write_text(*cached_file, "corrupted-ciphertext");

    reset_fake_traffic(*state);
    auto third = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &reader_cache);
    ASSERT_TRUE(third) << third.error().detail;
    EXPECT_EQ(third->commits.size(), 2U);
    // Remote fallback fetched r1 once and re-healed it on disk.
    EXPECT_EQ(state->commit_get_count, 1U);

    reset_fake_traffic(*state);
    auto fourth = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &reader_cache);
    ASSERT_TRUE(fourth) << fourth.error().detail;
    EXPECT_EQ(fourth->commits.size(), 2U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);
}

TEST(HistoryStorageTest,
     CommitCacheDoesNotHideDeletedCommitWithDanglingMarker) {
    auto workspace = kasumi::test::make_temp_workspace("commit-cache-dangling");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    auto r0 = publish(storage, workspace, c0).head;

    kasumi::application::history_storage::CommitCache cache;
    cache.disk_cache_root =
        kasumi::test::workspace_path(workspace, "disk-cache");

    auto first = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_TRUE(first) << first.error().detail;
    EXPECT_EQ(first->commits.size(), 1U);

    // Delete the remote commit object while leaving its head marker intact.
    ASSERT_TRUE(kasumi::transport::remove(storage, object_path(r0)));
    auto second = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_FALSE(second.has_value());
    EXPECT_EQ(second.error().code, ErrorCode::MissingCommit);
}

TEST(HistoryStorageTest, CommitCacheRespectsMemoryEvictionAndClear) {
    auto workspace = kasumi::test::make_temp_workspace("commit-cache-evict");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    const auto r0_state = make_test_retention_state(
        c0.history_root, commit_id(c0), c0.height);
    auto r0 = kasumi::application::history_storage::publish_commit(
                  storage, test_key(), c0, r0_state, root)
                  .value()
                  .head;
    auto c1 = make_commit(1, {r0.commit_id}, "b.txt", "beta").value();
    auto r1 = kasumi::application::history_storage::publish_commit(
                  storage, test_key(), c1, r0_state, root)
                  .value()
                  .head;

    kasumi::application::history_storage::CommitCache cache;
    cache.max_memory_entries = 1U;

    auto first = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_TRUE(first) << first.error().detail;
    EXPECT_EQ(cache.memory_entries.size(), 1U);

    // A different keyed namespace with identical commit/ciphertext IDs must not
    // collide with the cached entry.
    EXPECT_FALSE(kasumi::application::history_storage::lookup_cached_commit(
                     cache, "deadbeef/01234567/", r0)
                     .has_value());
    EXPECT_FALSE(kasumi::application::history_storage::lookup_cached_commit(
                     cache, "deadbeef/01234567/", r1)
                     .has_value());

    kasumi::application::history_storage::clear_memory_cache(cache);
    EXPECT_TRUE(cache.memory_entries.empty());
    EXPECT_EQ(cache.current_memory_bytes, 0U);
}

TEST(HistoryStorageTest, CommitCacheEvictsIdleMemoryEntriesWhileKeepingDisk) {
    auto workspace = kasumi::test::make_temp_workspace("commit-cache-idle");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    const auto disk_root = root / "disk-cache";
    std::filesystem::create_directories(disk_root);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    const auto r0_state = make_test_retention_state(
        c0.history_root, commit_id(c0), c0.height);
    const auto r0 = kasumi::application::history_storage::publish_commit(
                        storage, test_key(), c0, r0_state, root)
                        .value()
                        .head;

    kasumi::application::history_storage::CommitCache cache;
    cache.disk_cache_root = disk_root;

    auto first = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_TRUE(first) << first.error().detail;
    ASSERT_FALSE(cache.memory_entries.empty());
    ASSERT_FALSE(cache.head_entries.empty());

    const auto now = std::chrono::steady_clock::now();
    // Not yet expired: entries stay in RAM.
    kasumi::application::history_storage::evict_idle_memory_cache(
        cache, now, std::chrono::minutes{5});
    EXPECT_FALSE(cache.memory_entries.empty());

    // Past idle TTL: RAM cleared, disk cache preserved.
    kasumi::application::history_storage::evict_idle_memory_cache(
        cache, now + std::chrono::minutes{6}, std::chrono::minutes{5});
    EXPECT_TRUE(cache.memory_entries.empty());
    EXPECT_TRUE(cache.head_entries.empty());
    EXPECT_EQ(cache.current_memory_bytes, 0U);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    EXPECT_TRUE(
        kasumi::application::history_storage::has_cached_commit_or_ciphertext(
            cache, layout.commit_cache_prefix, r0));
}

TEST(HistoryStorageTest,
     CommitCacheLookupByIdFindsCachedCommitAcrossNamespaces) {
    auto workspace = kasumi::test::make_temp_workspace("commit-cache-by-id");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    auto r0 = publish(storage, workspace, c0).head;

    kasumi::application::history_storage::CommitCache cache;
    auto first = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &cache);
    ASSERT_TRUE(first) << first.error().detail;

    auto hit = kasumi::application::history_storage::lookup_cached_commit_by_id(
        cache, test_layout().commit_cache_prefix, r0.commit_id);
    ASSERT_TRUE(hit.has_value());
    EXPECT_EQ(hit->id, r0.commit_id);
    EXPECT_EQ(hit->commit.tree, c0.tree);

    EXPECT_FALSE(
        kasumi::application::history_storage::lookup_cached_commit_by_id(
            cache, "deadbeef/01234567/", r0.commit_id)
            .has_value());
    EXPECT_FALSE(
        kasumi::application::history_storage::lookup_cached_commit_by_id(
            cache, test_layout().commit_cache_prefix, "not-a-hex-id")
            .has_value());
}

TEST(HistoryStorageTest, CommitCacheReusesCachedHeadsAndSelfHealsCorruption) {
    auto workspace =
        kasumi::test::make_temp_workspace("commit-cache-head-cache");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    const auto r0_state = make_test_retention_state(
        c0.history_root, commit_id(c0), c0.height);
    auto pub0 = kasumi::application::history_storage::publish_commit(
                    storage, test_key(), c0, r0_state, root)
                    .value();
    auto r0 = pub0.head;
    auto c1 = make_commit(1, {r0.commit_id}, "b.txt", "beta").value();
    auto pub1 = kasumi::application::history_storage::publish_commit(
                    storage, test_key(), c1, r0_state, root)
                    .value();
    auto r1 = pub1.head;
    auto c2 = make_commit(2, {r1.commit_id}, "c.txt", "gamma").value();
    auto pub2 = kasumi::application::history_storage::publish_commit(
                    storage, test_key(), c2, r0_state, root)
                    .value();
    state->objects.erase(pub0.head_object_id);
    state->objects.erase(pub1.head_object_id);

    kasumi::application::history_storage::CommitCache warm_cache;
    warm_cache.disk_cache_root =
        kasumi::test::workspace_path(workspace, "disk-cache");

    reset_fake_traffic(*state);
    auto first = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &warm_cache);
    ASSERT_TRUE(first) << first.error().detail;
    EXPECT_EQ(first->commits.size(), 3U);
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->get_batch_count, 2U);

    // Warm in-memory cache skips both HEAD and commit downloads cleanly.
    reset_fake_traffic(*state);
    auto second = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &warm_cache);
    ASSERT_TRUE(second) << second.error().detail;
    EXPECT_EQ(second->commits.size(), 3U);
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);

    // Cold RAM with same disk cache still skips remote HEAD & commit downloads
    // by authenticating the cached sealed KHED and commit ciphertexts on disk.
    kasumi::application::history_storage::CommitCache disk_only_cache;
    disk_only_cache.disk_cache_root = warm_cache.disk_cache_root;
    reset_fake_traffic(*state);
    auto third = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &disk_only_cache);
    ASSERT_TRUE(third) << third.error().detail;
    EXPECT_EQ(third->commits.size(), 3U);
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->get_batch_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);

    // Corrupt the cached sealed HEAD file on disk and verify self-healing.
    const auto head_tag =
        pub2.head_object_id.substr(pub2.head_object_id.size() - 16U);
    std::filesystem::path cached_head_file;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(
             warm_cache.disk_cache_root)) {
        if (entry.is_regular_file() &&
            entry.path().filename().string().find(head_tag) !=
                std::string::npos) {
            cached_head_file = entry.path();
            break;
        }
    }
    ASSERT_FALSE(cached_head_file.empty());
    kasumi::test::write_text(cached_head_file, "corrupted-head-envelope");

    kasumi::application::history_storage::CommitCache corrupted_disk_cache;
    corrupted_disk_cache.disk_cache_root = warm_cache.disk_cache_root;
    reset_fake_traffic(*state);
    auto healed = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &corrupted_disk_cache);
    ASSERT_TRUE(healed) << healed.error().detail;
    EXPECT_EQ(state->marker_get_count, 1U);

    kasumi::application::history_storage::CommitCache after_heal_cache;
    after_heal_cache.disk_cache_root = warm_cache.disk_cache_root;
    reset_fake_traffic(*state);
    auto after_heal = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &after_heal_cache);
    ASSERT_TRUE(after_heal) << after_heal.error().detail;
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->get_batch_count, 0U);

    // Complete listing prunes deleted/absent remote commits (even pre-seeded
    // ones) from RAM CommitCache.
    auto orphan_commit = make_commit(0, {}, "orphan.txt", "orphan").value();
    const HeadReference orphan_ref{commit_id(orphan_commit),
                                   std::string(64, 'a')};
    kasumi::application::history_storage::store_cached_commit(
        warm_cache,
        test_layout().commit_cache_prefix,
        orphan_ref,
        kasumi::history::LoadedCommit{.id = orphan_ref.commit_id,
                                      .commit = orphan_commit});
    ASSERT_TRUE(
        kasumi::application::history_storage::lookup_cached_commit_by_id(
            warm_cache, test_layout().commit_cache_prefix, orphan_ref.commit_id)
            .has_value());

    reset_fake_traffic(*state);
    auto fourth = kasumi::application::history_storage::load_history(
        storage, test_key(), root, &warm_cache);
    ASSERT_TRUE(fourth) << fourth.error().detail;
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_FALSE(
        kasumi::application::history_storage::lookup_cached_commit_by_id(
            warm_cache, test_layout().commit_cache_prefix, orphan_ref.commit_id)
            .has_value());
}

TEST(HistoryStorageTest, HistoryRootMismatchAcrossDagFailsClosed) {
    auto storage = make_local_storage();
    const auto base =
        kasumi::history::make_empty_bootstrap(default_test_history_root())
            .value();
    const auto published_base = publish(storage, base);
    const std::string wrong_history_root(64, '2');
    const auto child = kasumi::history::make_commit(
                           wrong_history_root,
                           1,
                           {published_base.head.commit_id},
                           make_tree("bad.txt", "mismatch"))
                           .value();
    const auto child_obj =
        kasumi::application::history_storage::publish_commit_object_scoped(
            storage.transport,
            test_layout(),
            test_key(),
            child,
            kasumi::test::workspace_root(storage.workspace))
            .value();
    const auto retention = make_test_retention_state(
        base.history_root, child_obj.head.commit_id, child.height);
    const auto sealed = seal_test_head(child_obj.head, retention);
    ASSERT_TRUE(kasumi::application::history_storage::publish_head_scoped(
        storage.transport,
        test_layout(),
        test_key(),
        sealed,
        kasumi::test::workspace_root(storage.workspace)));
    ASSERT_TRUE(kasumi::transport::remove(storage.transport,
                                          published_base.head_object_id));

    const auto loaded = kasumi::application::history_storage::load_history(
        storage.transport,
        test_key(),
        kasumi::test::workspace_root(storage.workspace));
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error().code, ErrorCode::InvalidCommit);
}

TEST(HistoryStorageTest,
     ScopedLoadAvoidsBatchForSingleHeadAndReusesDiskHeadCache) {
    auto workspace =
        kasumi::test::make_temp_workspace("scoped-head-batch-threshold");
    FakeState* state = nullptr;
    auto storage = make_fake_transport(state);
    storage.storage.get_batch = safe_fake_get_batch;
    storage.storage.get = safe_fake_get;
    storage.storage.list_prefix = reobservation_locked_list;

    const auto root = kasumi::test::workspace_root(workspace);
    auto c0 = make_commit(0, {}, "a.txt", "alpha").value();
    const auto r0_state =
        make_test_retention_state(c0.history_root, commit_id(c0), c0.height);
    auto pub0 = kasumi::application::history_storage::publish_commit(
                    storage, test_key(), c0, r0_state, root)
                    .value();

    kasumi::application::history_storage::CommitCache cache1;
    cache1.disk_cache_root =
        kasumi::test::workspace_path(workspace, "disk-cache");

    reset_fake_traffic(*state);
    auto first = kasumi::application::history_storage::load_history_scoped(
        storage, test_key(), root, nullptr, {}, &cache1);
    ASSERT_TRUE(first) << first.error().detail;
    EXPECT_EQ(first->commits.size(), 1U);
    // 1 uncached HEAD in scoped mode uses direct get, not get_batch.
    EXPECT_EQ(state->marker_get_count, 1U);
    EXPECT_EQ(state->get_batch_count, 0U);

    const auto verified_retention =
        kasumi::application::history_storage::retention::verify_retention(
            r0_state, test_key())
            .value();
    kasumi::application::history_storage::KnownHistoryFrontier frontier;
    frontier.anchors.push_back({pub0.head.commit_id, c0.height, c0.tree});
    frontier.observed_variants = first->authenticated_commit_variants;
    frontier.observed_head_identifiers = first->marked_head_identifiers;
    frontier.history_root = c0.history_root;
    frontier.accepted_retention = verified_retention.reference();

    // A cold CommitCache pointing at the same disk cache skips remote HEAD
    // downloads completely.
    kasumi::application::history_storage::CommitCache cache2;
    cache2.disk_cache_root = cache1.disk_cache_root;
    reset_fake_traffic(*state);
    auto second = kasumi::application::history_storage::load_history_scoped(
        storage, test_key(), root, &frontier, {}, &cache2);
    ASSERT_TRUE(second) << second.error().detail;
    EXPECT_EQ(state->get_count, 0U);
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->commit_get_count, 0U);
    EXPECT_EQ(state->get_batch_count, 0U);

    // With 2 uncached concurrent HEADs in scoped mode, prefetch_head_batch runs.
    auto c1 = make_commit(1, {pub0.head.commit_id}, "b.txt", "beta").value();
    auto pub1 = kasumi::application::history_storage::publish_commit(
                    storage, test_key(), c1, r0_state, root)
                    .value();
    EXPECT_FALSE(pub1.head_object_id.empty());

    kasumi::application::history_storage::CommitCache cache3;
    cache3.disk_cache_root =
        kasumi::test::workspace_path(workspace, "disk-cache-multi");
    reset_fake_traffic(*state);
    auto third = kasumi::application::history_storage::load_history_scoped(
        storage, test_key(), root, nullptr, {}, &cache3);
    ASSERT_TRUE(third) << third.error().detail;
    EXPECT_EQ(state->marker_get_count, 0U);
    EXPECT_EQ(state->get_batch_count, 1U); // 1 HEAD batch.
}

} // namespace
