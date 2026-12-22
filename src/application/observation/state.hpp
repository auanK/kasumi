#ifndef KASUMI_APPLICATION_OBSERVATION_STATE_HPP
#define KASUMI_APPLICATION_OBSERVATION_STATE_HPP

#include "history_storage/history_storage.hpp"
#include "core/ignore.hpp"
#include "core/reconciliation/types.hpp"
#include "crypto/file_crypto.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kasumi::application {
struct ProgressMeter;
namespace history_storage {
struct CommitCache;
}
} // namespace kasumi::application

namespace kasumi::application::observation {

struct DatabaseMetadataStamp {
    bool present = false;
    std::uint64_t size = 0;
    std::int64_t mtime_ns = 0;
    std::uint64_t volume = 0;
    std::uint64_t file_low = 0;
    std::uint64_t file_high = 0;

    bool operator==(const DatabaseMetadataStamp&) const noexcept = default;
};

struct AcceptedFrontier {
    std::string head_object_id;
    std::string history_root;
    std::optional<history_storage::retention::RetentionReference> retention;
};

// State reused across local observations.
struct LocalObservationSession {
    // Database persisting reusable hash metadata.
    std::filesystem::path database_path;
    std::vector<state_storage::FileCacheRow> cache;
    bool cache_loaded = false;
    // Indicates that reusable data must be persisted.
    bool cache_dirty = false;
    std::string history_namespace;
    history_storage::KnownHistoryFrontier history_reads;
    std::optional<history_storage::retention::VerifiedRetention>
        observed_retention;
    std::vector<history_storage::retention::VerifiedHead> observed_heads;
    ProgressMeter* progress = nullptr;
    bool has_db_stamp = false;
    DatabaseMetadataStamp main_db_stamp{};
    DatabaseMetadataStamp wal_stamp{};
    DatabaseMetadataStamp journal_stamp{};
    // Validated against the main database and sidecar stamps above.
    std::optional<AcceptedFrontier> accepted_frontier;
};

bool warm_session_db_matches(
    const LocalObservationSession& session,
    const std::filesystem::path& database_path) noexcept;
void refresh_warm_session_db_stamp(
    LocalObservationSession& session,
    const std::filesystem::path& database_path) noexcept;

// Releases heavy observation buffers (file hash cache, history reads, verified
// heads/retention) while preserving database stamps and accepted_frontier so
// idle fast no-op polls continue without extra SQLite reads.
void release_idle_buffers(LocalObservationSession& session) noexcept;

// Managed snapshot and transient physical facts from the same local scan.
struct LocalTreeObservation {
    Snapshot snapshot;
    reconciliation::LocalPhysicalEvidence physical_evidence;
};

std::expected<LocalTreeObservation, std::string>
collect_local_observation(const std::filesystem::path& local_root,
                          const kasumi::ignore::IgnoreList& ignore_list);

std::expected<LocalTreeObservation, std::string>
collect_local_observation(const std::filesystem::path& local_root,
                          LocalObservationSession* session = nullptr);

std::expected<LocalTreeObservation, std::string>
collect_local_observation(const std::filesystem::path& local_root,
                          LocalObservationSession* session,
                          const kasumi::ignore::IgnoreList& ignore_list);

// Collects the local tree with full hashing or reusing session state when safe.
std::expected<Snapshot, std::string>
collect_local_tree(const std::filesystem::path& local_root,
                   LocalObservationSession* session = nullptr);

// Combines logical storage state with observed physical namespace snapshot.
struct StorageObservation {
    reconciliation::StorageState state;
    std::vector<std::string> physical_identifiers;
};

// Collects and validates the observed remote state along with the observed
// physical namespace snapshot.
std::expected<StorageObservation, std::string>
collect_storage_observation(transport::Transport& storage,
                            std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                            const std::filesystem::path& workspace_root,
                            bool audit_storage_objects);

// Collects and validates the observed remote state.
std::expected<reconciliation::StorageState, std::string>
collect_storage_state(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      bool audit_storage_objects);

// Combines local and remote observations for reconciliation.
std::expected<reconciliation::Input, reconciliation::Error>
collect_reconciliation_input(
    const runtime::RuntimeData& runtime_data,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    bool audit_storage_objects,
    std::span<const std::string> trusted_head_identifiers = {},
    LocalObservationSession* session = nullptr,
    const std::function<void()>& on_proven_local_change = {},
    history_storage::CommitCache* commit_cache = nullptr);

} // namespace kasumi::application::observation

#endif
