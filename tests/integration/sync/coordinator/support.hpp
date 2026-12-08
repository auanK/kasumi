#ifndef KASUMI_TEST_COORDINATOR_SUPPORT_HPP
#define KASUMI_TEST_COORDINATOR_SUPPORT_HPP

#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "core/history.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <gtest/gtest.h>
#include <initializer_list>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace kasumi::test::coordinator {

namespace coord = kasumi::application::sync::coordinator;
namespace sync_journal = kasumi::application::sync::journal;
namespace app_obs = kasumi::application::observation;
using CoordErrorCode = coord::ErrorCode;
using coord::RecoveryResult;

struct CoordinatorEnv {
    kasumi::test::TempWorkspace workspace;
    std::filesystem::path profile;
    std::filesystem::path local;
    std::filesystem::path storage_path;
    kasumi::runtime::RuntimeData runtime_data;
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
};

struct AmbiguousPublicationState {
    enum class UploadCorruption {
        None,
        Truncated,
        Altered,
        OtherContent,
        TooLarge,
        MissingOnGet,
        DecryptFailure,
        PlaintextSizeMismatch,
    };

    std::mutex mutex;
    std::map<std::string, std::vector<std::uint8_t>> objects;
    std::vector<std::uint8_t> replacement_object;
    std::size_t list_count = 0;
    std::size_t get_count = 0;
    std::size_t presence_count = 0;
    std::vector<std::string> presence_identifiers;
    std::size_t put_count = 0;
    std::vector<std::string> put_identifiers;
    std::size_t content_put_count = 0;
    std::size_t remove_count = 0;
    std::size_t fail_list_at = 0;
    bool fail_marker_put = false;
    bool persist_marker_on_failure = false;
    bool fail_marker_get = false;
    bool fail_content_put_after_store = false;
    std::size_t fail_content_put_at = 0;
    std::vector<std::vector<std::string>> scripted_head_listings;
    std::size_t scripted_head_listing_index = 0;
    std::string head_listing_prefix;
    bool fail_content_get = false;
    std::function<kasumi::transport::Result()> on_content_get;
    UploadCorruption upload_corruption = UploadCorruption::None;
    bool claim_present_after_upload = false;
    std::function<void()> on_head_verified;
    bool head_verified_callback_fired = false;
};

struct ReobserveTransportState {
    std::mutex mutex;
    std::condition_variable condition;
    kasumi::transport::Transport* base = nullptr;
    std::filesystem::path local_file;
    std::filesystem::path storage_root;
    std::vector<std::string> listed_prefixes;
    std::vector<std::string> events;
    std::vector<std::string> request_events;
    std::size_t remaining_mutations = 0;
    std::size_t next_value = 1;
    std::size_t initialize_count = 0;
    std::size_t put_count = 0;
    std::size_t get_count = 0;
    std::size_t presence_count = 0;
    std::size_t presence_batch_count = 0;
    std::size_t list_count = 0;
    std::size_t full_list_count = 0;
    std::size_t prefix_list_count = 0;
    std::size_t physical_hash_count = 0;
    std::size_t remove_count = 0;
    std::size_t marker_get_count = 0;
    std::size_t commit_get_count = 0;
    std::size_t missing_content_get_count = 0;
    std::string missing_get_identifier;
    kasumi::transport::ErrorCode missing_content_error =
        kasumi::transport::ErrorCode::ObjectNotFound;
    std::string forced_present_identifier;
    bool require_commit_overlap = false;
    bool commit_put_started = false;
    bool commit_verification_started = false;
    bool commit_overlap_timed_out = false;
    bool require_local_change_overlap = false;
    bool local_change_observed = false;
    bool local_change_overlap_timed_out = false;
    bool fail_commit_verification = false;
    bool fail_commit_put_ambiguous_absent = false;
    bool fail_head_verification = false;
    bool fail_head_verification_unknown = false;
    std::function<void()> on_commit_verified;
};

const kasumi::application::history_storage::RemoteLayout& test_remote_layout();

kasumi::TimestampNs canonical_mtime(kasumi::TimestampNs value);

kasumi::TimestampNs canonical_mtime(std::filesystem::file_time_type value);

kasumi::TimestampNs canonical_mtime(const std::filesystem::path& path);

std::string test_history_root(
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key);

kasumi::application::history_storage::retention::VerifiedRetention
set_test_genesis_retention(
    kasumi::transaction::Record& record,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key);

#ifdef _WIN32
bool create_test_junction(const std::filesystem::path& link,
                          const std::filesystem::path& target,
                          std::error_code& error);
#endif

std::string save_recovery_record(
    const std::filesystem::path& profile,
    kasumi::transaction::Phase phase,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    std::string commit_id = std::string(64, 'a'),
    std::string ciphertext_id = std::string(64, 'b'),
    std::vector<std::string> parent_ids = {},
    std::string head_object_id = {},
    std::string history_root = {},
    std::string retention_id = {},
    std::uint64_t retention_sequence = 0);

kasumi::runtime::RuntimeData make_runtime(const std::filesystem::path& profile,
                                          const std::filesystem::path& local,
                                          const std::filesystem::path& storage);

std::string
remote_content_id(std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
                  std::string_view plaintext_hash);

CoordinatorEnv make_coordinator_env(std::string_view label,
                                    bool create_profile = true,
                                    std::string_view storage_name = "storage");

std::optional<kasumi::transport::Transport>
open_initialized_storage(const std::filesystem::path& storage_path);

kasumi::transport::Transport
make_reobserve_transport(ReobserveTransportState& state);

kasumi::transport::Transport
make_ambiguous_transport(AmbiguousPublicationState*& state);

kasumi::reconciliation::Input empty_publication_input();

void add_reachable_head(kasumi::reconciliation::Input& input,
                        std::string head = std::string(64, 'a'));

void seed_reachable_head(
    kasumi::transport::Transport& storage,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace,
    kasumi::reconciliation::Input& input);

kasumi::NodeRow dir_row(std::string path, kasumi::TimestampNs mtime = 0);

kasumi::NodeRow file_row(std::string path,
                         const kasumi::Hash& hash,
                         std::uint64_t size,
                         kasumi::TimestampNs mtime = 0);

kasumi::Snapshot
make_snapshot(std::initializer_list<kasumi::NodeRow> rows = {});

[[nodiscard]] ::testing::AssertionResult
recover_expect(const kasumi::runtime::RuntimeData& runtime,
               kasumi::transport::Transport& storage,
               std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
               RecoveryResult expected);

[[nodiscard]] ::testing::AssertionResult recover_unavailable_expect(
    const kasumi::runtime::RuntimeData& runtime,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    RecoveryResult expected);

[[nodiscard]] ::testing::AssertionResult recover_error_expect(
    const kasumi::runtime::RuntimeData& runtime,
    kasumi::transport::Transport& storage,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    CoordErrorCode expected);

[[nodiscard]] ::testing::AssertionResult recover_unavailable_error_expect(
    const kasumi::runtime::RuntimeData& runtime,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    CoordErrorCode expected);

[[nodiscard]] ::testing::AssertionResult
init_and_save_state(const std::filesystem::path& db_path,
                    const kasumi::state_storage::StoredState& state);

kasumi::NodeRow text_row(std::string path,
                         std::string_view contents,
                         kasumi::TimestampNs mtime = 0);

kasumi::reconciliation::Input make_base_input(const kasumi::Snapshot& base);

kasumi::transport::Transport
make_initialized_ambiguous_storage(AmbiguousPublicationState*& state);

std::expected<void, coord::Error>
execute_at(const std::filesystem::path& profile,
           const std::filesystem::path& local,
           const std::filesystem::path& storage_path,
           kasumi::transport::Transport& storage,
           std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
           const kasumi::reconciliation::Input& input,
           const kasumi::reconciliation::Result& result);

void add_storage_object(kasumi::transport::Transport& storage,
                        const std::filesystem::path& source,
                        const kasumi::Hash& hash);

} // namespace kasumi::test::coordinator

#endif
