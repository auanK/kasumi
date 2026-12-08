#ifndef KASUMI_TEST_HISTORY_STORAGE_HELPERS_HPP
#define KASUMI_TEST_HISTORY_STORAGE_HELPERS_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/physical_hash.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "runtime/resolver.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using kasumi::Snapshot;
#ifndef KASUMI_TEST_HISTORY_STORAGE_NO_ERROR_CODE_ALIAS
using kasumi::application::history_storage::ErrorCode;
#endif
using kasumi::application::history_storage::HeadReference;
using kasumi::application::history_storage::LoadedHistory;
using kasumi::history::Commit;
using kasumi::history::CommitResult;
using kasumi::history::LoadedCommit;
using kasumi::history::Resolution;
using kasumi::test::TempWorkspace;

std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> test_key() {
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    for (std::size_t index = 0; index < key.size(); ++index) {
        key[index] = static_cast<std::uint8_t>(index + 1);
    }
    return key;
}

[[maybe_unused]] inline const kasumi::application::history_storage::
    RemoteLayout&
    test_layout() {
    static const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    return layout;
}

[[maybe_unused]] std::string test_key_hex() {
    return kasumi::hash_hex(std::bit_cast<kasumi::Hash>(test_key()));
}

[[maybe_unused]] kasumi::runtime::RuntimeData
runtime_data(TempWorkspace& workspace) {
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    EXPECT_TRUE(std::filesystem::create_directories(local));
    EXPECT_TRUE(std::filesystem::create_directories(profile));
    return kasumi::runtime::RuntimeData{
        .local_dir = local,
        .database_path = profile / "db.sqlite",
        .key_path = profile / "key.bin",
        .storage_location = "unused",
    };
}

Snapshot make_tree(std::string_view path, std::string_view contents) {
    Snapshot tree{
        .rows =
            {
                kasumi::NodeRow{.path = "",
                                .hash = {},
                                .size = 0,
                                .mtime = {},
                                .is_directory = true},
                kasumi::NodeRow{.path = std::string{path},
                                .hash = kasumi::hasher::hash_string(contents),
                                .size = contents.size(),
                                .mtime = {},
                                .is_directory = false},
            },
    };
    kasumi::finalize_snapshot(tree);
    return tree;
}

[[maybe_unused]] std::string default_test_history_root() {
    return std::string(64, '7');
}

[[maybe_unused]] kasumi::application::history_storage::retention::RetentionState
make_test_retention_state(
    std::string history_root,
    std::string genesis_commit_id,
    std::uint64_t genesis_height = 0,
    kasumi::application::history_storage::retention::RetentionPolicy policy =
        {}) {
    return kasumi::application::history_storage::retention::make_genesis_retention(
               std::move(history_root),
               policy,
               std::move(genesis_commit_id),
               genesis_height,
               test_key())
        .value()
        .state;
}

[[maybe_unused]] CommitResult
make_commit(std::uint64_t height,
            const std::vector<std::string>& parents,
            std::string_view path,
            std::string_view contents,
            std::string history_root = default_test_history_root()) {
    return kasumi::history::make_commit(
        std::move(history_root), height, parents, make_tree(path, contents));
}

[[maybe_unused]] std::string commit_id(const Commit& commit) {
    const auto canonical = kasumi::history::serialize(commit).value();
    return kasumi::crypto::commit_identifier(test_key(), canonical);
}

std::string object_path(const HeadReference& reference) {
    return kasumi::application::history_storage::commit_object(test_layout(),
                                                               reference);
}

[[maybe_unused]] kasumi::application::history_storage::retention::SealedHead
seal_test_head(
    const HeadReference& reference,
    const kasumi::application::history_storage::retention::RetentionState&
        retention_state) {
    const kasumi::application::history_storage::retention::HeadCertificate cert{
        .commit_id = reference.commit_id,
        .ciphertext_id = reference.ciphertext_id,
        .retention = retention_state,
    };
    return kasumi::application::history_storage::retention::seal_head(
               cert, test_key())
        .value();
}

[[maybe_unused]] kasumi::application::history_storage::retention::SealedHead
seal_test_head(const HeadReference& reference,
               std::uint64_t height = 0,
               std::string history_root = default_test_history_root()) {
    return seal_test_head(
        reference,
        make_test_retention_state(
            std::move(history_root), reference.commit_id, height));
}

struct LocalStorage {
    kasumi::transport::Transport transport;
    TempWorkspace workspace;
    std::optional<kasumi::application::history_storage::retention::RetentionState>
        retention_state = std::nullopt;
};

[[maybe_unused]] LocalStorage make_local_storage() {
    LocalStorage storage{.transport = {},
                         .workspace = kasumi::test::make_temp_workspace(
                             "history-storage-local")};
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(storage.workspace, "storage").string());
    EXPECT_TRUE(opened.has_value());
    if (opened) {
        storage.transport = std::move(*opened);
        EXPECT_TRUE(kasumi::transport::initialize(storage.transport));
    }
    return storage;
}

[[maybe_unused]] HeadReference publish_object(
    kasumi::transport::Transport& transport,
    TempWorkspace& workspace,
    std::string_view commit_identifier,
    std::span<const std::uint8_t> payload,
    std::string_view suffix,
    bool marker = true,
    std::optional<kasumi::application::history_storage::retention::RetentionState>
        retention_override = std::nullopt) {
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
    HeadReference reference{.commit_id = std::string{commit_identifier},
                            .ciphertext_id = kasumi::hash_hex(hash)};
    EXPECT_TRUE(
        kasumi::transport::put(transport, ciphertext, object_path(reference)));
    if (marker) {
        const auto ret =
            retention_override.value_or(make_test_retention_state(
                default_test_history_root(), std::string{commit_identifier}, 0));
        const auto sealed = seal_test_head(reference, ret);
        const auto marker_file =
            kasumi::test::workspace_path(workspace, prefix + ".head");
        kasumi::test::write_binary(marker_file,
                                   std::as_bytes(std::span{sealed.bytes}));
        EXPECT_TRUE(kasumi::transport::put(
            transport,
            marker_file,
            kasumi::application::history_storage::head_object(
                test_layout(), sealed.reference)));
    }
    return reference;
}

[[maybe_unused]] HeadReference publish_object(
    kasumi::transport::Transport& transport,
    TempWorkspace& workspace,
    std::span<const std::uint8_t> canonical,
    std::string_view suffix,
    bool marker = true,
    std::optional<kasumi::application::history_storage::retention::RetentionState>
        retention_override = std::nullopt) {
    return publish_object(
        transport,
        workspace,
        kasumi::crypto::commit_identifier(test_key(), canonical),
        canonical,
        suffix,
        marker,
        std::move(retention_override));
}

[[maybe_unused]] HeadReference
publish_object(kasumi::transport::Transport& transport,
               TempWorkspace& workspace,
               const Commit& commit,
               std::string_view suffix,
               bool marker = true) {
    const auto canonical = kasumi::history::serialize(commit).value();
    return publish_object(transport, workspace, canonical, suffix, marker);
}

[[maybe_unused]] HeadReference
add_variant_bytes(LocalStorage& storage,
                  std::span<const std::uint8_t> canonical) {
    return publish_object(storage.transport,
                          storage.workspace,
                          canonical,
                          "variant",
                          true,
                          storage.retention_state);
}

[[maybe_unused]] HeadReference add_variant(LocalStorage& storage,
                                           const Commit& commit) {
    const auto canonical = kasumi::history::serialize(commit).value();
    return add_variant_bytes(storage, canonical);
}

[[maybe_unused]] void put_object_bytes(kasumi::transport::Transport& transport,
                                       TempWorkspace& workspace,
                                       std::string_view identifier,
                                       std::span<const std::uint8_t> bytes,
                                       std::string_view suffix) {
    const auto path =
        kasumi::test::workspace_path(workspace, std::string{suffix} + ".bin");
    kasumi::test::write_binary(path, std::as_bytes(bytes));
    EXPECT_TRUE(kasumi::transport::put(transport, path, identifier));
}

[[maybe_unused]] std::string content_identifier(std::string_view contents) {
    return kasumi::application::history_storage::content_object(
        test_layout(),
        kasumi::crypto::content_identifier(
            test_key(), kasumi::hasher::hash_string(contents)));
}

[[maybe_unused]] std::string
put_content(kasumi::transport::Transport& transport,
            TempWorkspace& workspace,
            std::string_view contents,
            std::string_view suffix) {
    const auto identifier = content_identifier(contents);
    const auto plain =
        kasumi::test::workspace_path(workspace, std::string{suffix} + ".plain");
    const auto cipher =
        kasumi::test::workspace_path(workspace, std::string{suffix} + ".enc");
    kasumi::test::write_text(plain, contents);
    EXPECT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, test_key()));
    EXPECT_TRUE(kasumi::transport::put(transport, cipher, identifier));
    return identifier;
}

[[maybe_unused]] kasumi::application::history_storage::PublishedCommit
publish(kasumi::transport::Transport& transport,
        TempWorkspace& workspace,
        const Commit& commit) {
    auto key = test_key();
    const auto cid = commit_id(commit);
    const auto root = commit.history_root.empty() ? default_test_history_root()
                                                  : commit.history_root;
    const auto ret = make_test_retention_state(root, cid, commit.height);
    auto result = kasumi::application::history_storage::publish_commit(
        transport, key, commit, ret, kasumi::test::workspace_root(workspace));
    EXPECT_TRUE(result.has_value()) << (result ? "" : result.error().detail);
    return result ? *result
                  : kasumi::application::history_storage::PublishedCommit{};
}

[[maybe_unused]] kasumi::application::history_storage::PublishedCommit
publish(LocalStorage& storage, const Commit& commit) {
    auto key = test_key();
    const auto cid = commit_id(commit);
    const auto root = commit.history_root.empty() ? default_test_history_root()
                                                  : commit.history_root;
    if (!storage.retention_state ||
        storage.retention_state->history_root != root) {
        storage.retention_state =
            make_test_retention_state(root, cid, commit.height);
    }
    auto result = kasumi::application::history_storage::publish_commit(
        storage.transport,
        key,
        commit,
        *storage.retention_state,
        kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.has_value()) << (result ? "" : result.error().detail);
    return result ? *result
                  : kasumi::application::history_storage::PublishedCommit{};
}

[[maybe_unused]] kasumi::application::history_storage::PublishedCommit
publish_remote(kasumi::transport::Transport& transport,
               TempWorkspace& workspace,
               const Commit& commit) {
    return publish(transport, workspace, commit);
}

[[maybe_unused]] LoadedHistory load(LocalStorage& storage) {
    auto key = test_key();
    auto result = kasumi::application::history_storage::load_history(
        storage.transport,
        key,
        kasumi::test::workspace_root(storage.workspace));
    EXPECT_TRUE(result.has_value());
    return result ? *result : LoadedHistory{};
}

struct FakeState {
    // Test-only fault hook at transport boundaries.
    std::function<void(FakeState&, std::string_view, std::string_view)>
        on_operation;
    std::map<std::string, std::vector<std::uint8_t>> objects;
    std::map<std::string, std::vector<std::uint8_t>> hidden_objects;
    std::size_t list_count = 0;
    std::size_t full_list_count = 0;
    std::size_t list_metadata_count = 0;
    std::size_t full_list_identifier_count = 0;
    std::size_t prefix_list_count = 0;
    bool list_metadata_supported = false;
    std::map<std::string, std::optional<std::int64_t>> object_mtimes;
    std::optional<std::int64_t> default_object_mtime;
    std::size_t reveal_on_list_count = 0;
    std::size_t get_count = 0;
    std::size_t get_batch_count = 0;
    std::size_t presence_count = 0;
    std::size_t remove_count = 0;
    std::size_t put_count = 0;
    std::size_t put_batch_count = 0;
    std::size_t remove_batch_count = 0;
    std::size_t remove_batch_item_count = 0;
    std::size_t remove_batch_concurrency = 0;
    std::vector<std::size_t> remove_batch_sizes;
    std::vector<std::string> batch_lifecycle_events;
    std::size_t commit_put_count = 0;
    std::size_t marker_put_count = 0;
    std::size_t commit_get_count = 0;
    std::size_t marker_get_count = 0;
    std::size_t orphan_payload_get_count = 0;
    std::size_t orphan_payload_get_bytes = 0;
    std::size_t physical_hash_count = 0;
    std::size_t physical_hash_batch_count = 0;
    std::size_t barrier_verification_count = 0;
    std::map<std::string, std::string> physical_hashes;
    bool physical_hash_supported = false;
    bool physical_hash_mismatch = false;
    std::string physical_hash_mismatch_identifier;
    std::string physical_hash_unsupported_identifier;
    std::string physical_hash_failure_identifier;
    std::optional<std::string> physical_hash_override;
    std::size_t control_read_batch_count = 0;
    bool control_read_batch_supported = false;
    std::optional<kasumi::transport::ErrorCode> control_read_batch_failure;
    bool hide_writer_listing = false;
    bool publish_barrier_after_writer_list = false;
    bool fail_writer_list = false;
    std::size_t fail_list_at = 0;
    std::optional<kasumi::transport::ErrorCode> fail_list;
    bool fail_barrier_presence = false;
    std::string fail_presence_after_removal_identifier;
    bool fail_commit_put = false;
    bool persist_commit_on_put_failure = false;

    bool remove_batch_supported = false;
    std::optional<kasumi::transport::ErrorCode> remove_batch_failure;
    std::size_t remove_batch_fail_after_items = 0;
    bool remove_batch_reverse_report = false;
    bool remove_batch_incomplete_report = false;
    bool remove_batch_duplicate_report = false;
    bool remove_batch_unknown_item_report = false;
    std::optional<std::size_t> remove_batch_fail_single_index;
    std::optional<std::size_t> remove_batch_fail_at_batch_index;
    std::function<std::optional<kasumi::transport::RemoveBatchResult>(
        FakeState&, const kasumi::transport::RemoveBatch&)>
        remove_batch_hook;
    bool fail_commit_get = false;
    bool fail_content_get = false;
    bool fail_marker_put = false;
    bool persist_marker_on_put_failure = false;
    bool fail_marker_get = false;
    std::size_t fail_remove_at = 0;
    std::size_t fail_candidate_remove_at = 0;
    std::size_t candidate_remove_count = 0;
    std::size_t source_remove_count = 0;
    std::vector<std::string> remove_attempts;
    std::size_t replace_barrier_after_source_remove_count = 0;
    std::string fail_remove_identifier;
    std::optional<kasumi::transport::ErrorCode> fail_remove_code;
    std::string fail_get_identifier;
    std::string fail_put_identifier;
    std::string put_then_fail_identifier;
    kasumi::transport::ErrorCode put_then_fail_code =
        kasumi::transport::ErrorCode::Io;
    std::string remove_then_fail_identifier;
    int remove_failure_native_code = 0;
    std::string corrupt_get_identifier;
    bool directory_destination = false;
    bool reverse_listing = false;
    bool hide_probe_listing = false;
    bool fail_probe_listing = false;
    std::size_t probe_list_count = 0;

    bool replace_barrier_after_writer_list = false;
    std::string disappear_on_get;
    std::string observed_payload_identifier;
    std::set<std::string> observed_payload_identifiers;
    std::optional<kasumi::transport::ErrorCode> physical_hash_failure;
    int physical_hash_failure_native_code = 0;
    bool physical_hash_batch_supported = false;
    std::size_t physical_hash_batch_min_objects = 2;
    std::optional<kasumi::transport::ErrorCode> physical_hash_batch_failure;
    std::set<std::string> physical_hash_batch_mismatches;
    std::set<std::string> physical_hash_batch_missing;
    std::set<std::string> physical_hash_batch_errors;
    std::optional<kasumi::transport::PhysicalHashBatchReport>
        physical_hash_batch_override_report;
    std::set<std::string> physical_hash_batch_omitted;
    bool metadata_physical_hash_batch_unsupported = false;
    bool replace_barrier_after_metadata_verification = false;
    std::vector<std::string> remote_events;
    std::vector<std::string> gc_events;
};

void destroy_fake(void* context) noexcept {
    delete static_cast<FakeState*>(context);
}

FakeState* fake_state(void* context) {
    return static_cast<FakeState*>(context);
}

[[maybe_unused]] void reset_fake_traffic(FakeState& state) {
    state.list_count = state.full_list_count = state.list_metadata_count =
        state.prefix_list_count = 0;
    state.full_list_identifier_count = 0;
    state.get_count = state.get_batch_count = 0;
    state.presence_count = state.remove_count = state.put_count = 0;
    state.source_remove_count = 0;
    state.put_batch_count = state.commit_put_count = state.marker_put_count = 0;
    state.remove_batch_count = 0;
    state.remove_batch_item_count = 0;
    state.remove_batch_concurrency = 0;
    state.remove_batch_sizes.clear();
    state.batch_lifecycle_events.clear();
    state.commit_get_count = state.marker_get_count = 0;
    state.orphan_payload_get_count = 0;
    state.orphan_payload_get_bytes = 0;
    state.physical_hash_count = state.physical_hash_batch_count = 0;
    state.barrier_verification_count = 0;
    state.control_read_batch_count = 0;
    state.probe_list_count = 0;
    state.fail_list.reset();
    state.fail_list_at = 0;
    state.remote_events.clear();
    state.gc_events.clear();
}

bool is_commit(std::string_view identifier) {
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    return identifier.starts_with(layout.commits_prefix);
}

bool is_marker(std::string_view identifier) {
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    return identifier.starts_with(layout.heads_prefix);
}

inline std::string canonical_test_barrier_id(
    const kasumi::application::history_storage::RemoteLayout& layout) {
    return layout.barriers_prefix + "0123456789abcdef0123456789abcdef";
}

bool is_barrier(std::string_view identifier) {
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    return identifier.starts_with(layout.barriers_prefix);
}

bool target_matches(std::string_view target, std::string_view identifier) {
    if (target.empty()) {
        return false;
    }
    if (identifier == target) {
        return true;
    }
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    return (target == layout.barriers_prefix &&
            identifier.starts_with(layout.barriers_prefix)) ||
           (target == layout.heads_prefix &&
            identifier.starts_with(layout.heads_prefix));
}

std::optional<std::string> find_active_barrier(
    const FakeState& state,
    const kasumi::application::history_storage::RemoteLayout& layout) {
    for (const auto& [id, unused] : state.objects) {
        static_cast<void>(unused);
        if (id.starts_with(layout.barriers_prefix)) {
            return id;
        }
    }
    return std::nullopt;
}

void replace_barrier_contents(FakeState* state, std::string_view identifier) {
    std::vector<std::uint8_t> replacement{
        'r', 'e', 'p', 'l', 'a', 'c', 'e', 'd'};
    auto hash = kasumi::crypto::physical::sha256_init();
    kasumi::crypto::physical::sha256_update(hash, replacement);
    state->objects[std::string{identifier}] = replacement;
    state->physical_hashes[std::string{identifier}] =
        kasumi::crypto::physical::sha256_finish(hash);
}

kasumi::transport::Result fake_initialize(void*) {
    return {};
}

kasumi::transport::Result fake_put(void* context,
                                   const std::filesystem::path& source,
                                   std::string_view identifier) {
    auto* state = fake_state(context);
    const bool failed_target =
        target_matches(state->fail_put_identifier, identifier);
    const bool ambiguous_target =
        target_matches(state->put_then_fail_identifier, identifier);
    const bool failed_commit = is_commit(identifier) && state->fail_commit_put;
    const bool failed_marker = is_marker(identifier) && state->fail_marker_put;
    if ((failed_commit && !state->persist_commit_on_put_failure) ||
        (failed_marker && !state->persist_marker_on_put_failure) ||
        (failed_target && !ambiguous_target)) {
        if (failed_target) {
            state->fail_put_identifier.clear();
        }
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "injected put failure"});
    }
    ++state->put_count;
    if (is_commit(identifier)) {
        ++state->commit_put_count;
        state->remote_events.emplace_back("PutCommit");
    } else if (is_marker(identifier)) {
        ++state->marker_put_count;
        state->remote_events.emplace_back("PutHead");
    }
    auto physical_hash = kasumi::crypto::physical::hash_file(source, "sha256");
    if (!physical_hash) {
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = physical_hash.error()});
    }
    std::ifstream input(source, std::ios::binary);
    if (!input) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::ObjectNotFound,
            .message = "source missing"});
    }
    const auto size = std::filesystem::file_size(source);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    input.read(reinterpret_cast<char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
    state->objects[std::string{identifier}] = std::move(bytes);
    state->physical_hashes[std::string{identifier}] = std::move(*physical_hash);
    if (failed_commit || failed_marker || ambiguous_target) {
        if (ambiguous_target) {
            state->put_then_fail_identifier.clear();
        }
        return std::unexpected(kasumi::transport::Error{
            .code = ambiguous_target ? state->put_then_fail_code
                                     : kasumi::transport::ErrorCode::Io,
            .message = "injected put failure"});
    }
    return {};
}

inline kasumi::transport::Result
fake_put_batch(void* context, const kasumi::transport::PutBatch& batch) {
    auto* state = fake_state(context);
    ++state->put_batch_count;
    for (const auto& identifier : batch.identifiers) {
        auto result =
            fake_put(context, batch.source_root / identifier, identifier);
        if (!result) {
            return result;
        }
    }
    return {};
}

kasumi::transport::Result fake_get(void* context,
                                   std::string_view identifier,
                                   const std::filesystem::path& destination) {
    auto* state = fake_state(context);
    if (state->on_operation) {
        state->on_operation(*state, "get", identifier);
    }
    ++state->get_count;
    if (is_commit(identifier)) {
        ++state->commit_get_count;
        state->remote_events.emplace_back("GetCommit");
    } else if (is_marker(identifier)) {
        ++state->marker_get_count;
        state->remote_events.emplace_back("GetHead");
    }
    const bool observed_payload =
        identifier == state->observed_payload_identifier ||
        state->observed_payload_identifiers.contains(std::string{identifier});
    if (observed_payload) {
        ++state->orphan_payload_get_count;
    }
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    if (is_barrier(identifier)) {
        ++state->barrier_verification_count;
        state->gc_events.emplace_back("barrier:" + std::string{identifier});
    }
    const bool failed_target = identifier == state->fail_get_identifier;
    if ((is_commit(identifier) && state->fail_commit_get) ||
        (is_marker(identifier) && state->fail_marker_get) ||
        (!is_commit(identifier) && !is_marker(identifier) &&
         state->fail_content_get) ||
        failed_target) {
        if (failed_target) {
            state->fail_get_identifier.clear();
        }
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "injected get failure"});
    }
    if (identifier == state->disappear_on_get) {
        state->disappear_on_get.clear();
        state->objects.erase(std::string{identifier});
        state->physical_hashes.erase(std::string{identifier});
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::ObjectNotFound,
            .message = "object disappeared"});
    }
    const auto found = state->objects.find(std::string{identifier});
    if (found == state->objects.end()) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::ObjectNotFound,
            .message = "object missing"});
    }
    std::error_code error;
    if (state->directory_destination && is_commit(identifier)) {
        std::filesystem::create_directories(destination, error);
        return error ? kasumi::transport::
                           Result{std::unexpect,
                                  kasumi::transport::Error{
                                      .code = kasumi::transport::ErrorCode::Io,
                                      .message = "destination unavailable"}}
                     : kasumi::transport::Result{};
    }
    std::filesystem::create_directories(destination.parent_path(), error);
    std::ofstream output(destination, std::ios::binary | std::ios::trunc);
    if (error || !output) {
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "destination unavailable"});
    }
    auto bytes = found->second;
    if (identifier == state->corrupt_get_identifier && !bytes.empty()) {
        bytes.front() ^= 1U;
    }
    output.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
    output.flush();
    if (!output) {
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "write failed"});
    }
    if (observed_payload) {
        state->orphan_payload_get_bytes += found->second.size();
    }
    return {};
}

kasumi::transport::PresenceResult fake_presence(void* context,
                                                std::string_view identifier) {
    auto* state = fake_state(context);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    ++state->presence_count;
    if (state->on_operation) {
        state->on_operation(*state, "presence", identifier);
    }
    if (!state->fail_presence_after_removal_identifier.empty() &&
        identifier == state->fail_presence_after_removal_identifier &&
        !state->objects.contains(std::string{identifier})) {
        state->fail_presence_after_removal_identifier.clear();
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected post-removal presence failure"});
    }
    return state->objects.contains(std::string{identifier})
               ? kasumi::transport::Presence::Present
               : kasumi::transport::Presence::Absent;
}

kasumi::transport::ListingResult fake_list(void* context) {
    auto* state = fake_state(context);
    ++state->list_count;
    ++state->full_list_count;
    if (state->fail_list && (state->fail_list_at == 0 ||
                             state->fail_list_at == state->list_count)) {
        return std::unexpected(
            kasumi::transport::Error{.code = *state->fail_list,
                                     .message = "injected full list failure"});
    }
    if (state->reveal_on_list_count == state->list_count) {
        state->objects.merge(state->hidden_objects);
        state->reveal_on_list_count = 0;
    }
    std::vector<std::string> result;
    for (const auto& [identifier, unused] : state->objects) {
        static_cast<void>(unused);
        result.push_back(identifier);
    }
    if (state->reverse_listing) {
        std::ranges::reverse(result);
    }
    state->full_list_identifier_count += result.size();
    if (state->on_operation) {
        state->on_operation(*state, "after_list", {});
    }
    return result;
}

inline kasumi::transport::MetadataListingResult
fake_list_metadata(void* context) {
    auto* state = fake_state(context);
    if (!state->list_metadata_supported) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Unsupported,
            .message = "metadata listing unavailable"});
    }
    ++state->list_count;
    ++state->full_list_count;
    ++state->list_metadata_count;
    if (state->fail_list && (state->fail_list_at == 0 ||
                             state->fail_list_at == state->list_count)) {
        return std::unexpected(
            kasumi::transport::Error{.code = *state->fail_list,
                                     .message = "injected full list failure"});
    }
    if (state->reveal_on_list_count == state->list_count) {
        state->objects.merge(state->hidden_objects);
        state->reveal_on_list_count = 0;
    }
    std::vector<kasumi::transport::ObjectMetadata> result;
    result.reserve(state->objects.size());
    for (const auto& [identifier, bytes] : state->objects) {
        std::optional<std::int64_t> mtime = state->default_object_mtime;
        if (const auto it = state->object_mtimes.find(identifier);
            it != state->object_mtimes.end()) {
            mtime = it->second;
        }
        result.push_back(kasumi::transport::ObjectMetadata{
            .identifier = identifier,
            .modified_at_unix = mtime,
            .size = static_cast<std::uint64_t>(bytes.size()),
        });
    }
    if (state->reverse_listing) {
        std::ranges::reverse(result);
    }
    state->full_list_identifier_count += result.size();
    if (state->on_operation) {
        state->on_operation(*state, "after_list", {});
    }
    return result;
}

kasumi::transport::ListingResult fake_list_prefix(void* context,
                                                  std::string_view prefix) {
    auto* state = fake_state(context);
    ++state->list_count;
    ++state->prefix_list_count;
    if (state->fail_list && (state->fail_list_at == 0 ||
                             state->fail_list_at == state->list_count)) {
        return std::unexpected(kasumi::transport::Error{
            .code = *state->fail_list,
            .message = "injected prefix list failure"});
    }
    if (state->reveal_on_list_count == state->list_count) {
        state->objects.merge(state->hidden_objects);
        state->reveal_on_list_count = 0;
    }
    const auto test_layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    const auto barriers_dir =
        test_layout.barriers_prefix.ends_with('/')
            ? test_layout.barriers_prefix.substr(
                  0, test_layout.barriers_prefix.size() - 1)
            : test_layout.barriers_prefix;
    const auto probes_dir = test_layout.probes_prefix.ends_with('/')
                                ? test_layout.probes_prefix.substr(
                                      0, test_layout.probes_prefix.size() - 1)
                                : test_layout.probes_prefix;
    const auto writers_dir = test_layout.writers_prefix.ends_with('/')
                                 ? test_layout.writers_prefix.substr(
                                       0, test_layout.writers_prefix.size() - 1)
                                 : test_layout.writers_prefix;
    const bool is_barriers =
        prefix.ends_with("/barriers") || prefix == barriers_dir;
    const bool is_probes = prefix.ends_with("/probes") || prefix == probes_dir;
    const bool is_writers =
        prefix.ends_with("/writers") || prefix == writers_dir;

    if (is_barriers && state->fail_barrier_presence) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected barrier listing failure"});
    }

    if (is_probes) {
        ++state->probe_list_count;
        if (state->fail_probe_listing) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "injected probe listing failure"});
        }
    }

    if (state->hide_probe_listing && is_probes) {
        return std::vector<std::string>{};
    }
    if (state->fail_writer_list && is_writers) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected writer listing failure"});
    }
    const auto full_prefix = std::string{prefix} + "/";
    std::vector<std::string> result;
    for (const auto& [identifier, unused] : state->objects) {
        static_cast<void>(unused);
        if (!identifier.starts_with(full_prefix)) {
            continue;
        }
        const auto name = identifier.substr(full_prefix.size());
        if (name.find('/') == std::string::npos) {
            result.push_back(name);
        }
    }
    if (state->reverse_listing) {
        std::ranges::reverse(result);
    }
    if (state->hide_writer_listing && is_writers) {
        result.clear();
    }
    if (state->publish_barrier_after_writer_list && is_writers) {
        const std::string payload =
            "kasumi-gc-v1:barrier:0123456789abcdef0123456789abcdef";
        state->objects[canonical_test_barrier_id(test_layout)] =
            std::vector<std::uint8_t>(payload.begin(), payload.end());
    }
    if (state->replace_barrier_after_writer_list && is_writers) {
        state->replace_barrier_after_writer_list = false;
        const auto target_barrier =
            find_active_barrier(*state, test_layout)
                .value_or(canonical_test_barrier_id(test_layout));
        replace_barrier_contents(state, target_barrier);
    }
    if (state->on_operation) {
        state->on_operation(*state, "after_prefix_list", prefix);
    }
    return result;
}

kasumi::transport::RemovalResult fake_remove(void* context,
                                             std::string_view identifier) {
    auto* state = fake_state(context);
    ++state->remove_count;
    state->remove_attempts.emplace_back(identifier);
    const auto test_layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    const bool candidate_removal =
        !kasumi::application::history_storage::is_control_object(test_layout,
                                                                 identifier);
    if (candidate_removal) {
        ++state->candidate_remove_count;
    }
    if (state->on_operation) {
        state->on_operation(*state, "before_remove", identifier);
    }
    if (target_matches(state->remove_then_fail_identifier, identifier)) {
        state->remove_then_fail_identifier.clear();
        state->physical_hashes.erase(std::string{identifier});
        state->objects.erase(std::string{identifier});
        return std::unexpected(kasumi::transport::Error{
            .code = state->fail_remove_code.value_or(
                kasumi::transport::ErrorCode::Io),
            .message = "injected remove failure",
            .native_code = state->remove_failure_native_code});
    }
    if (state->fail_remove_at != 0 &&
        state->remove_count == state->fail_remove_at) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected remove failure",
            .native_code = state->remove_failure_native_code});
    }
    if (state->fail_candidate_remove_at != 0 && candidate_removal &&
        state->candidate_remove_count == state->fail_candidate_remove_at) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected candidate remove failure",
            .native_code = state->remove_failure_native_code});
    }
    if (target_matches(state->fail_remove_identifier, identifier)) {
        state->fail_remove_identifier.clear();
        return std::unexpected(kasumi::transport::Error{
            .code = state->fail_remove_code.value_or(
                kasumi::transport::ErrorCode::Io),
            .message = "injected remove failure",
            .native_code = state->remove_failure_native_code});
    }
    state->physical_hashes.erase(std::string{identifier});
    const bool removed = state->objects.erase(std::string{identifier}) != 0;
    if (removed) {
        state->gc_events.emplace_back("remove:" + std::string{identifier});
        const bool content_identifier =
            kasumi::application::history_storage::is_content_object(test_layout,
                                                                    identifier);
        if (content_identifier &&
            ++state->source_remove_count ==
                state->replace_barrier_after_source_remove_count) {
            state->replace_barrier_after_source_remove_count = 0;
            const auto target_barrier =
                find_active_barrier(*state, test_layout)
                    .value_or(canonical_test_barrier_id(test_layout));
            replace_barrier_contents(state, target_barrier);
        }
        if (state->on_operation) {
            state->on_operation(*state, "after_remove", identifier);
        }
    }
    return removed ? kasumi::transport::Removal::Removed
                   : kasumi::transport::Removal::AlreadyAbsent;
}

inline kasumi::transport::RemoveBatchResult
fake_remove_batch(void* context, const kasumi::transport::RemoveBatch& batch) {
    auto* state = fake_state(context);
    const std::size_t batch_idx = state->remove_batch_count++;
    const std::size_t batch_num = batch_idx + 1;
    state->batch_lifecycle_events.push_back(
        "batch_" + std::to_string(batch_num) + "_started");
    struct LifecycleGuard {
        FakeState* s;
        std::size_t num;
        ~LifecycleGuard() {
            s->batch_lifecycle_events.push_back("batch_" + std::to_string(num) +
                                                "_completed");
        }
    } lifecycle_guard{state, batch_num};
    state->remove_batch_item_count += batch.items.size();
    state->remove_batch_concurrency = batch.concurrency;
    state->remove_batch_sizes.push_back(batch.items.size());
    state->gc_events.emplace_back("remove_batch:" +
                                  std::to_string(batch.items.size()));
    if (state->on_operation) {
        state->on_operation(
            *state, "remove_batch", std::to_string(batch.items.size()));
    }
    if (state->remove_batch_hook) {
        if (auto custom = state->remove_batch_hook(*state, batch);
            custom.has_value()) {
            return std::move(*custom);
        }
    }
    if (!state->remove_batch_supported) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Unsupported,
            .message = "explicit remove batch unavailable"});
    }
    if (state->remove_batch_fail_at_batch_index &&
        batch_idx == *state->remove_batch_fail_at_batch_index &&
        state->remove_batch_failure &&
        state->remove_batch_fail_after_items == 0 &&
        !state->remove_batch_fail_single_index) {
        return std::unexpected(kasumi::transport::Error{
            .code = *state->remove_batch_failure,
            .message = "injected remove batch failure",
            .native_code = state->remove_failure_native_code});
    }
    if (state->remove_batch_failure &&
        !state->remove_batch_fail_at_batch_index &&
        state->remove_batch_fail_after_items == 0 &&
        !state->remove_batch_fail_single_index) {
        return std::unexpected(kasumi::transport::Error{
            .code = *state->remove_batch_failure,
            .message = "injected remove batch failure",
            .native_code = state->remove_failure_native_code});
    }
    kasumi::transport::RemoveBatchReport report;
    report.items.reserve(batch.items.size());
    for (std::size_t index = 0; index < batch.items.size(); ++index) {
        bool should_fail_item = false;
        if (state->remove_batch_failure) {
            const bool batch_matches =
                !state->remove_batch_fail_at_batch_index ||
                batch_idx == *state->remove_batch_fail_at_batch_index;
            if (batch_matches) {
                if (state->remove_batch_fail_single_index &&
                    index == *state->remove_batch_fail_single_index) {
                    should_fail_item = true;
                } else if (state->remove_batch_fail_after_items != 0 &&
                           index + 1 >= state->remove_batch_fail_after_items) {
                    should_fail_item = true;
                }
            }
        }
        if (should_fail_item) {
            report.items.push_back(kasumi::transport::RemoveBatchItemResult{
                .identifier = batch.items[index].identifier,
                .result = std::unexpected(kasumi::transport::Error{
                    .code = *state->remove_batch_failure,
                    .message = "injected remove batch item failure",
                    .native_code = state->remove_failure_native_code}),
            });
            continue;
        }
        auto result = fake_remove(context, batch.items[index].identifier);
        report.items.push_back(kasumi::transport::RemoveBatchItemResult{
            .identifier = batch.items[index].identifier,
            .result = result,
        });
    }
    if (state->remove_batch_reverse_report) {
        std::reverse(report.items.begin(), report.items.end());
    }
    if (state->remove_batch_incomplete_report && !report.items.empty()) {
        report.items.pop_back();
    }
    if (state->remove_batch_duplicate_report && report.items.size() >= 2) {
        report.items[1] = report.items[0];
    }
    if (state->remove_batch_unknown_item_report && !report.items.empty()) {
        report.items[0].identifier =
            "unknown-0000000000000000000000000000000000000000000000000000000000"
            "000000";
    }
    return report;
}

std::expected<std::string, kasumi::transport::Error> fake_physical_hash(
    void* context, std::string_view identifier, std::string_view algorithm) {
    auto* state = fake_state(context);
    ++state->physical_hash_count;
    state->gc_events.emplace_back("physical_hash:" + std::string{identifier});
    if (is_commit(identifier)) {
        state->remote_events.emplace_back("HashCommit");
    } else if (is_marker(identifier)) {
        state->remote_events.emplace_back("HashHead");
    }
    if (state->physical_hash_failure &&
        (state->physical_hash_failure_identifier.empty() ||
         target_matches(state->physical_hash_failure_identifier, identifier))) {
        return std::unexpected(kasumi::transport::Error{
            .code = *state->physical_hash_failure,
            .message = "injected physical hash failure",
            .native_code = state->physical_hash_failure_native_code});
    }
    if (!state->physical_hash_supported || algorithm != "sha256" ||
        target_matches(state->physical_hash_unsupported_identifier,
                       identifier)) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Unsupported,
            .message = "physical hash unavailable"});
    }
    if (state->physical_hash_override) {
        return *state->physical_hash_override;
    }
    const auto found = state->physical_hashes.find(std::string{identifier});
    if (found == state->physical_hashes.end()) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::ObjectNotFound,
            .message = "object missing"});
    }
    const bool mismatched =
        state->physical_hash_mismatch ||
        target_matches(state->physical_hash_mismatch_identifier, identifier);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(test_key());
    if (is_barrier(identifier)) {
        ++state->barrier_verification_count;
        state->gc_events.emplace_back("barrier:" + std::string{identifier});
    }
    auto response = mismatched ? std::string(64, '0') : found->second;
    if (state->on_operation) {
        state->on_operation(*state, "after_hash", identifier);
    }
    return response;
}

kasumi::transport::PhysicalHashBatchResult fake_physical_hash_batch(
    void* context, const kasumi::transport::PhysicalHashBatchRequest& request) {
    auto* state = fake_state(context);
    ++state->physical_hash_batch_count;
    if (state->physical_hash_batch_failure) {
        return std::unexpected(kasumi::transport::Error{
            .code = *state->physical_hash_batch_failure,
            .message = "injected physical hash batch failure"});
    }
    if (!state->physical_hash_batch_supported) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Unsupported,
            .message = "physical hash batch unavailable"});
    }
    const bool metadata_batch =
        !request.objects.empty() &&
        std::ranges::all_of(request.objects, [](const auto& object) {
            return object.identifier.ends_with(".meta");
        });
    if (metadata_batch && state->metadata_physical_hash_batch_unsupported) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Unsupported,
            .message = "metadata physical hash batch unavailable"});
    }
    if (state->physical_hash_batch_override_report) {
        return *state->physical_hash_batch_override_report;
    }
    kasumi::transport::PhysicalHashBatchReport report;
    for (const auto& object : request.objects) {
        if (state->physical_hash_batch_omitted.contains(object.identifier)) {
            continue;
        }
        if (state->physical_hash_batch_errors.contains(object.identifier)) {
            report.errors.push_back(object.identifier);
            continue;
        }
        if (state->physical_hash_batch_missing.contains(object.identifier)) {
            report.missing.push_back(object.identifier);
            continue;
        }
        if (state->physical_hash_mismatch ||
            object.identifier == state->physical_hash_mismatch_identifier ||
            state->physical_hash_batch_mismatches.contains(object.identifier)) {
            report.mismatched.push_back(object.identifier);
            continue;
        }
        const auto found = state->physical_hashes.find(object.identifier);
        if (found == state->physical_hashes.end()) {
            report.missing.push_back(object.identifier);
        } else if (found->second != object.expected_hash) {
            report.mismatched.push_back(object.identifier);
        } else {
            report.matched.push_back(object.identifier);
        }
    }
    std::string event = "batch";
    for (const auto& object : request.objects) {
        event += "|" + object.identifier;
    }
    state->gc_events.push_back(std::move(event));
    if (metadata_batch && state->replace_barrier_after_metadata_verification) {
        state->replace_barrier_after_metadata_verification = false;
        for (auto& [identifier, bytes] : state->objects) {
            constexpr std::string_view barrier_payload =
                "kasumi-gc-v1:barrier:";
            if (bytes.size() >= barrier_payload.size() &&
                std::ranges::equal(
                    barrier_payload,
                    std::span{bytes}.first(barrier_payload.size()))) {
                replace_barrier_contents(state, identifier);
                break;
            }
        }
    }
    return report;
}

kasumi::transport::ControlReadBatchResponse fake_control_read_batch(
    void* context, const kasumi::transport::ControlReadBatchRequest& request) {
    auto* state = fake_state(context);
    ++state->control_read_batch_count;
    if (state->control_read_batch_failure) {
        return std::unexpected(kasumi::transport::Error{
            .code = *state->control_read_batch_failure,
            .message = "injected control read batch failure"});
    }
    if (!state->control_read_batch_supported) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Unsupported,
            .message = "control read batch unavailable"});
    }
    kasumi::transport::ControlReadBatchResult result;
    for (const auto& prefix : request.list_prefixes) {
        auto listed = fake_list_prefix(context, prefix);
        if (!listed) {
            return std::unexpected(listed.error());
        }
        result.listings.push_back(std::move(*listed));
    }
    for (const auto& identifier : request.presence_identifiers) {
        auto presence = fake_presence(context, identifier);
        if (!presence) {
            return std::unexpected(presence.error());
        }
        result.presences.push_back(*presence);
    }
    return result;
}

[[maybe_unused]] inline void
enable_fake_remove_batch(kasumi::transport::Transport& transport,
                         FakeState& state) {
    state.remove_batch_supported = true;
    transport.storage.remove_batch = fake_remove_batch;
}

[[maybe_unused]] inline void
enable_fake_physical_hash_batch(kasumi::transport::Transport& transport,
                                FakeState& state,
                                std::size_t min_objects = 2) {
    state.physical_hash_batch_supported = true;
    state.physical_hash_batch_min_objects = min_objects;
    transport.storage.physical_hash_batch_min_objects = min_objects;
}

[[maybe_unused]] inline void reset_remote_counts(FakeState& state) {
    state.list_count = 0;
    state.get_count = 0;
    state.commit_get_count = 0;
    state.marker_get_count = 0;
    state.physical_hash_count = 0;
}

[[maybe_unused]] kasumi::transport::Transport
make_fake_transport(FakeState*& state) {
    state = new FakeState;
    return kasumi::transport::Transport{
        .state = kasumi::transport::TransportStateHandle{state, destroy_fake},
        .storage =
            kasumi::transport::StorageOperations{
                .initialize = fake_initialize,
                .put = fake_put,
                .get = fake_get,
                .presence = fake_presence,
                .list = fake_list,
                .list_metadata = fake_list_metadata,
                .list_prefix = fake_list_prefix,
                .physical_hash = fake_physical_hash,
                .physical_hash_batch = fake_physical_hash_batch,
                .control_read_batch = fake_control_read_batch,
                .remove = fake_remove,
                .remove_batch = nullptr,
            },
    };
}

} // namespace

#endif
