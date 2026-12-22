#ifndef KASUMI_TRANSPORT_TRANSPORT_HPP
#define KASUMI_TRANSPORT_TRANSPORT_HPP

#include "crypto/physical_hash.hpp"
#include "transport/types.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kasumi::transport {

struct TransferItemProgress {
    std::uint64_t bytes = 0;
    std::uint64_t total_bytes = 0;
};

struct TransferProgress {
    std::uint64_t bytes_transferred = 0;
    std::optional<std::uint64_t> total_bytes = std::nullopt;
    std::size_t objects_completed = 0;
    std::optional<std::size_t> total_objects = std::nullopt;
    std::optional<double> bytes_per_second = std::nullopt;
    std::optional<std::uint64_t> eta_seconds = std::nullopt;
    std::optional<TransferItemProgress> item = std::nullopt;
};

using TransportProgressCallback = std::function<void(const TransferProgress&)>;

// Reports a snapshot without letting an observer affect transport results.
void report_transfer(const TransportProgressCallback& callback,
                     const TransferProgress& progress) noexcept;

struct TransferCounters {
    std::atomic<std::uint64_t> bytes{0};
    std::atomic<std::uint64_t> objects{0};
    std::atomic<std::uint64_t> known_total_bytes{0};
    std::atomic<std::uint64_t> known_total_objects{0};
};

struct UploadVerificationCounters {
    std::atomic<std::uint64_t> remote_checksum_objects{0};
    std::atomic<std::uint64_t> filesystem_read_objects{0};
    std::atomic<std::uint64_t> readback_objects{0};
    std::atomic<std::uint64_t> readback_bytes{0};
};

struct TransferMetrics {
    TransferCounters upload;
    TransferCounters download;
    UploadVerificationCounters upload_verification;
};

// Function signature for implementation initialization.
using InitializeFunction = Result (*)(void* context);

// Function signature for uploading an object.
using PutFunction = Result (*)(void* context,
                               const std::filesystem::path& source,
                               std::string_view identifier);

// Function signature for downloading an object.
using GetFunction = Result (*)(void* context,
                               std::string_view identifier,
                               const std::filesystem::path& destination);

// Batch of objects for optimized download. Identifiers are relative to
// the remote prefix and local destination directory.
struct GetBatch {
    std::string source_prefix;
    std::filesystem::path destination_root;
    std::vector<std::string> identifiers;
    std::size_t max_parallel_transfers = 0;
    TransportProgressCallback on_progress{};
    // Limit total bytes written across this batch, when requested.
    std::optional<std::uint64_t> max_bytes{};
};

// Function signature for downloading a batch of objects.
using GetBatchFunction = Result (*)(void* context, const GetBatch& batch);

// Batch of objects for optimized upload.
struct PutBatch {
    std::filesystem::path source_root;
    std::vector<std::string> identifiers;
    std::size_t max_parallel_transfers = 0;
    TransportProgressCallback on_progress{};
    std::string_view progress_identifier{};
};

// Function signature for uploading a batch of objects.
using PutBatchFunction = Result (*)(void* context, const PutBatch& batch);

// Function signature for querying object existence.
using PresenceFunction = PresenceResult (*)(void* context,
                                            std::string_view identifier);

// Function signature for full storage listing.
using ListFunction = ListingResult (*)(void* context);

// Function signature for full storage listing with object timestamps and sizes.
using ListMetadataFunction = MetadataListingResult (*)(void* context);

// Function signature for direct listing under a validated relative prefix.
using ListPrefixFunction = ListingResult (*)(void* context,
                                             std::string_view prefix);

// Function signature for optional physical hash query.
using PhysicalHashFunction = std::expected<std::string, Error> (*)(
    void* context, std::string_view identifier, std::string_view algorithm);

// Expected physical hash for an object.
struct PhysicalHashExpectation {
    std::string identifier;
    std::string expected_hash;
};

// Batch physical hash verification request.
struct PhysicalHashBatchRequest {
    std::filesystem::path scratch_root;
    std::vector<PhysicalHashExpectation> objects;
    std::string algorithm;
    std::size_t max_parallel_checks = 1;
};

// Batch physical hash verification result.
struct PhysicalHashBatchReport {
    std::vector<std::string> matched;
    std::vector<std::string> mismatched;
    std::vector<std::string> missing;
    std::vector<std::string> errors;
    std::vector<std::string> unavailable{}; // Present, but no usable digest.
};

using PhysicalHashBatchResult = std::expected<PhysicalHashBatchReport, Error>;

// Optional function signature for native batch physical hash verification.
using PhysicalHashBatchFunction = PhysicalHashBatchResult (*)(
    void* context, const PhysicalHashBatchRequest& request);

// Control-plane reads executed in a single envelope. All listings
// must complete before any presence check begins.
struct ControlReadBatchRequest {
    std::vector<std::string> list_prefixes;
    std::vector<std::string> presence_identifiers;
};

struct ControlReadBatchResult {
    std::vector<std::vector<std::string>> listings;
    std::vector<Presence> presences;
};

using ControlReadBatchResponse = std::expected<ControlReadBatchResult, Error>;
using ControlReadBatchFunction = ControlReadBatchResponse (*)(
    void* context, const ControlReadBatchRequest& request);

// Function signature for idempotent object removal.
using RemoveFunction = RemovalResult (*)(void* context,
                                         std::string_view identifier);

// Explicit object deletions executed in one optional backend batch.
struct RemoveBatchItem {
    std::string identifier;
};

struct RemoveBatch {
    std::vector<RemoveBatchItem> items;
    std::size_t concurrency = 1;
};

struct RemoveBatchItemResult {
    std::string identifier;
    RemovalResult result;
};

struct RemoveBatchReport {
    std::vector<RemoveBatchItemResult> items;
};

using RemoveBatchResult = std::expected<RemoveBatchReport, Error>;

using RemoveBatchFunction = RemoveBatchResult (*)(void* context,
                                                  const RemoveBatch& batch);

// Function signature for checking backend health without mutating state.
using HealthCheckFunction = Result (*)(void* context);

// Operations table; prefix listing, batches, physical hash, and health check
// are optional.
struct StorageOperations {
    InitializeFunction initialize = nullptr;
    PutFunction put = nullptr;
    PutBatchFunction put_batch = nullptr;
    GetFunction get = nullptr;
    GetBatchFunction get_batch = nullptr;
    PresenceFunction presence = nullptr;
    ListFunction list = nullptr;
    ListMetadataFunction list_metadata = nullptr;
    ListPrefixFunction list_prefix = nullptr;
    // Derive another checksum only for newly staged, SHA-256-bound content.
    std::expected<crypto::physical::Digest, Error> (*upload_reference)(
        void*,
        const std::filesystem::path&,
        const crypto::physical::Digest&) = nullptr;
    PhysicalHashFunction physical_hash = nullptr;
    PhysicalHashBatchFunction physical_hash_batch = nullptr;
    ControlReadBatchFunction control_read_batch = nullptr;
    RemoveFunction remove = nullptr;
    RemoveBatchFunction remove_batch = nullptr;
    HealthCheckFunction health_check = nullptr;
    std::size_t physical_hash_batch_min_objects = 0;
    Result (*put_with_progress)(void*,
                                const std::filesystem::path&,
                                std::string_view,
                                const TransportProgressCallback&) = nullptr;
    Result (*get_with_progress)(void*,
                                std::string_view,
                                const std::filesystem::path&,
                                const TransportProgressCallback&) = nullptr;
    bool physical_hash_reads_filesystem = false;
    Result (*get_bounded)(void*, std::string_view,
                          const std::filesystem::path&, std::uint64_t) = nullptr;
};

// Function signature for releasing implementation state.
using DestroyTransportStateFunction = void (*)(void* state) noexcept;

// Owning handle for implementation state.
using TransportStateHandle =
    std::unique_ptr<void, DestroyTransportStateFunction>;

// Opened transport containing state and operations table.
struct Transport {
    TransportStateHandle state{nullptr, nullptr};
    StorageOperations storage;
    // Set before sharing the handle with workers. Only payload IDs are counted.
    TransferMetrics* metrics = nullptr;
};

// Validates only the storage location syntax.
Result validate_transport_location(std::string_view location);

// Validates a bandwidth limit specification passed to RCLONE_BWLIMIT.
Result validate_bandwidth_limit(std::string_view spec);

// Opaque handle managing a shared pool of rclone rcd child processes keyed by
// compatible process configuration (executable, config, bandwidth, working dir).
struct SharedRclonePoolState;
void destroy_shared_rclone_pool(SharedRclonePoolState* state) noexcept;

struct SharedRclonePool {
    std::unique_ptr<SharedRclonePoolState,
                    void (*)(SharedRclonePoolState*) noexcept>
        state{nullptr, &destroy_shared_rclone_pool};
};

SharedRclonePool create_shared_rclone_pool(
    std::chrono::milliseconds idle_ttl = std::chrono::seconds{60});

void evict_idle_rclone_processes(
    SharedRclonePool& pool,
    std::chrono::steady_clock::time_point now =
        std::chrono::steady_clock::now()) noexcept;

std::size_t active_rclone_process_count(const SharedRclonePool& pool) noexcept;

void shutdown_shared_rclone_pool(SharedRclonePool& pool) noexcept;

struct TransportOptions {
    std::filesystem::path forbidden_executable_root;
    std::optional<std::filesystem::path> rclone_config = std::nullopt;
    std::optional<std::string> bandwidth_limit = std::nullopt;
    std::optional<std::filesystem::path> rclone_working_dir = std::nullopt;
    SharedRclonePool* shared_rclone_pool = nullptr;
};

inline constexpr char rclone_start_directory_env[] = "KASUMI_RCLONE_START_DIR";
bool is_rclone_location(std::string_view location) noexcept;

struct RcloneVersion {
    int major = 0;
    int minor = 0;
    int patch = 0;
    std::string raw;

    bool operator==(const RcloneVersion&) const = default;
};

inline constexpr int minimum_rclone_major = 1;
inline constexpr int minimum_rclone_minor = 60;
inline constexpr int minimum_rclone_patch = 0;

struct RcloneProbeResult {
    bool found = false;
    std::filesystem::path executable;
    std::optional<RcloneVersion> version;
    bool meets_minimum = false;
    std::string detail;
};

// Parses a version string such as "rclone v1.75.1" or "v1.60.0".
std::optional<RcloneVersion>
parse_rclone_version(std::string_view text) noexcept;

// Checks whether the parsed rclone version meets the minimum requirement.
bool meets_minimum_rclone_version(const RcloneVersion& version) noexcept;

// Resolves and queries rclone executable/version without touching any remote.
RcloneProbeResult probe_rclone_installation(
    const std::filesystem::path& forbidden_executable_root = {});

struct RcloneRemotesResult {
    bool available = false;
    std::vector<std::string> remotes;
    std::string detail;
};

// Parses stdout from `rclone listremotes` into sorted, unique remote names
// without trailing colons.
std::vector<std::string> parse_rclone_listremotes(std::string_view text);

// Lists locally configured rclone remote names without contacting any remote
// backend.
RcloneRemotesResult list_rclone_remotes(
    const std::filesystem::path& forbidden_executable_root = {},
    const std::optional<std::filesystem::path>& rclone_config = std::nullopt);

// Opens the implementation indicated by location.
std::expected<Transport, Error>
open_transport(std::string_view location,
               const std::filesystem::path& forbidden_executable_root = {});

std::expected<Transport, Error> open_transport(std::string_view location,
                                               const TransportOptions& options);

// Confirms that state and mandatory operations are available.
bool valid(const Transport& transport) noexcept;

// Checks whether an opened transport session is alive and responsive.
Result check_health(Transport& transport);

// Creates a non-owning view of an opened transport whose lifetime remains owned
// by the caller (e.g. a daemon session pool). The caller must ensure owner
// outlives the borrowed handle and is not used concurrently across threads
// without external synchronization.
Transport borrow_transport(Transport& owner) noexcept;

// Initializes the opened storage.
Result initialize(Transport& transport);

// Uploads the local file to the given identifier.
Result put(Transport& transport,
           const std::filesystem::path& source,
           std::string_view identifier);

Result put_with_progress(Transport& transport,
                         const std::filesystem::path& source,
                         std::string_view identifier,
                         const TransportProgressCallback& callback);

// Uploads a batch of local files. Falls back to individual put() calls if
// unsupported natively by backend.
Result put_batch(Transport& transport, const PutBatch& batch);

// Downloads the object to the destination path.
Result get(Transport& transport,
           std::string_view identifier,
           const std::filesystem::path& destination);

Result get_with_progress(Transport& transport,
                         std::string_view identifier,
                         const std::filesystem::path& destination,
                         const TransportProgressCallback& callback);

// Downloads a batch of objects. Falls back to individual get() calls if
// unsupported natively by backend.
Result get_batch(Transport& transport, const GetBatch& batch);

Result get_bounded(Transport& transport,
                   std::string_view identifier,
                   const std::filesystem::path& destination,
                   std::uint64_t max_bytes);

// Queries whether an object exists.
PresenceResult presence(Transport& transport, std::string_view identifier);

// Lists all identifiers in storage.
ListingResult list(Transport& transport);

// Lists all identifiers in storage with optional object timestamps and sizes.
MetadataListingResult list_metadata(Transport& transport);

// Lists names directly under a validated relative prefix.
ListingResult list(Transport& transport, std::string_view prefix);

// Queries physical hash, when available.
std::expected<std::string, Error> physical_hash(Transport& transport,
                                                std::string_view identifier,
                                                std::string_view algorithm);

// Queries physical hashes for multiple objects when supported natively by
// the backend.
PhysicalHashBatchResult
physical_hash_batch(Transport& transport,
                    const PhysicalHashBatchRequest& request);

// Reports whether backend prefers native batch verification for this count.
bool prefers_physical_hash_batch(const Transport& transport,
                                 std::size_t object_count) noexcept;

// Executes ordered control reads within an optional single envelope.
ControlReadBatchResponse
control_read_batch(Transport& transport,
                   const ControlReadBatchRequest& request);

// Removes the object idempotently.
RemovalResult remove(Transport& transport, std::string_view identifier);

// Removes objects in one optional backend batch. Unsupported is returned
// when the transport has no native batch removal implementation.
RemoveBatchResult remove_batch(Transport& transport, const RemoveBatch& batch);

} // namespace kasumi::transport

#endif
