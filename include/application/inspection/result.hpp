#ifndef KASUMI_APPLICATION_INSPECTION_RESULT_HPP
#define KASUMI_APPLICATION_INSPECTION_RESULT_HPP

#include "application/inspection/request.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace kasumi::application {

enum class RemoteCommitOrigin : std::uint8_t {
    Unknown = 0,
    Sync = 1,
    Repack = 2,
    ResolveMissing = 3,
};

struct RemoteCommitAuthorship {
    RemoteCommitOrigin operation = RemoteCommitOrigin::Unknown;
    std::string machine_id_hex;
    std::string machine_name;

    bool operator==(const RemoteCommitAuthorship&) const = default;
};

struct RemoteHeadInfo {
    std::string commit_id;
    std::uint64_t height = 0;
    std::int64_t created_at = 0;
    std::vector<std::string> parent_ids;
    std::string root_hash;
    std::uint64_t file_count = 0;
    std::uint64_t directory_count = 0;
    std::uint64_t total_bytes = 0;
    std::optional<RemoteCommitAuthorship> authorship;
};

struct RemoteHeadsReport {
    bool history_present = false;
    std::uint64_t observed_height = 0;
    std::size_t physical_marker_count = 0;
    std::size_t ancestral_marker_count = 0;
    std::vector<RemoteHeadInfo> heads;
};

enum class RemoteTreeEntryType : std::uint8_t {
    File,
    Directory,
};

struct RemoteTreeEntry {
    std::string path;
    RemoteTreeEntryType type = RemoteTreeEntryType::File;
    std::string logical_hash;
    std::uint64_t size = 0;
};

struct RemoteTreeReport {
    bool history_present = false;
    std::string commit_id;
    std::uint64_t height = 0;
    std::int64_t created_at = 0;
    std::string root_hash;
    std::uint64_t total_bytes = 0;
    std::uint64_t file_count = 0;
    std::uint64_t directory_count = 0;
    std::vector<RemoteTreeEntry> entries;
};

struct RemoteCommitInfo {
    std::string commit_id;
    std::uint64_t height = 0;
    std::int64_t created_at = 0;
    std::vector<std::string> parent_ids;
    bool logical_head = false;
    bool physically_marked = false;
    bool ancestral_marked = false;
    std::string root_hash;
    std::uint64_t total_bytes = 0;
    std::uint64_t entry_count = 0;
    std::optional<RemoteCommitAuthorship> authorship;
};

struct RemoteCommitsReport {
    bool history_present = false;
    std::uint64_t observed_height = 0;
    std::vector<std::string> logical_head_ids;
    std::vector<RemoteCommitInfo> commits;
};

enum class RemoteActivityOperation : std::uint8_t {
    Fsck = 1,
    GarbageCollect = 2,
    RemoveWriter = 3,
    RemoveBarrier = 4,
};

enum class RemoteActivityOutcome : std::uint8_t {
    Succeeded = 1,
    IssuesFound = 2,
    Blocked = 3,
    Cancelled = 4,
    Failed = 5,
    Uncertain = 6,
};

struct RemoteActivityInfo {
    std::string event_id;
    RemoteActivityOperation operation = RemoteActivityOperation::Fsck;
    RemoteActivityOutcome outcome = RemoteActivityOutcome::Succeeded;
    std::string machine_id_hex;
    std::string machine_name;
    std::int64_t started_at = 0;
    std::int64_t finished_at = 0;
    std::uint64_t duration_ms = 0;
    std::uint64_t metric_primary = 0;
    std::uint64_t metric_secondary = 0;
    std::uint64_t metric_bytes = 0;
    std::uint32_t flags = 0;
    std::string stage;
    std::string detail;
};

inline constexpr std::uint32_t remote_activity_flag_analysis_only = 1U << 0U;
inline constexpr std::uint32_t remote_activity_flag_barrier_already_absent =
    1U << 1U;
inline constexpr std::uint32_t remote_activity_flag_barrier_release_failed =
    1U << 2U;
inline constexpr std::uint32_t remote_activity_flag_mutation_uncertain = 1U
                                                                         << 3U;

struct RemoteSpaceUsage {
    std::uint64_t current_content_bytes{};
    std::uint64_t retained_content_bytes{};
    std::uint64_t orphan_content_bytes{};
    std::size_t unknown_sizes{};
};

struct RemoteSummaryReport {
    bool history_present = false;
    std::uint64_t observed_height = 0;
    std::size_t reachable_commit_count = 0;
    std::size_t logical_head_count = 0;
    bool has_conflicts = false;
    std::size_t missing_content_count = 0;
    std::size_t orphan_content_count = 0;
    std::size_t active_writer_count = 0;
    std::vector<RemoteActivityInfo> recent_activities;
    std::size_t invalid_activity_count = 0;
    std::optional<RemoteSpaceUsage> space_usage = std::nullopt;
};

struct RemoteChunkInfo {
    std::string hash;
    std::uint32_t size;
};

struct RemoteStatReport {
    std::uint64_t observed_height = 0;
    bool has_conflicts = false;
    std::optional<std::string> commit_id;
    std::string path;
    RemoteTreeEntryType type = RemoteTreeEntryType::File;
    std::string logical_hash;
    std::uint64_t size = 0;
    std::int64_t modified_at_unix_nanoseconds = 0;
    std::optional<std::string> pack_hash = std::nullopt;
    std::vector<RemoteChunkInfo> chunks{};
};

enum class RemoteCommitVariantState : std::uint8_t {
    Valid,
    InvalidCiphertext,
    InvalidCommit,
};

struct RemoteCommitVariantInfo {
    std::string ciphertext_id;
    std::string object_identifier;
    RemoteCommitVariantState state = RemoteCommitVariantState::Valid;
};

struct RemoteCommitReport {
    RemoteCommitInfo commit;
    std::vector<RemoteCommitVariantInfo> variants;
};

struct RemoteFileReport {
    std::optional<std::string> commit_id;
    std::string path;
    std::string destination_path;
    std::string logical_hash;
    std::string content_id;
    std::uint64_t size = 0;
};

struct RemoteRetentionAnchorInfo {
    std::string commit_id;
    std::uint64_t height = 0;
};

struct RemoteRetentionStepInfo {
    std::uint64_t sequence = 0;
    std::string retention_id;
    std::uint32_t min_history_depth = 0;
    std::uint32_t min_history_age_hours = 0;
    std::string anchor_commitment;
};

struct RemoteRetentionReport {
    std::string history_root;
    std::uint64_t sequence = 0;
    std::string retention_id;
    std::uint32_t min_history_depth = 0;
    std::uint32_t min_history_age_hours = 0;
    std::size_t head_count = 0;
    std::vector<RemoteRetentionAnchorInfo> anchors;
    std::vector<RemoteRetentionStepInfo> steps;
};

enum class RemoteContentState : std::uint8_t {
    Present,
    Missing,
    Orphan,
    Valid,
    Invalid,
};

struct RemoteContentInfo {
    std::string content_id;
    std::string logical_hash;
    std::uint64_t size = 0;
    std::vector<std::string> paths;
    bool referenced = false;
    bool physically_present = false;
    bool current_tree = false;
    RemoteContentState state = RemoteContentState::Present;
    bool micro_pack = false;
};

struct RemoteContentsReport {
    bool audited = false;
    std::size_t referenced_count = 0;
    std::size_t physical_count = 0;
    std::size_t missing_count = 0;
    std::size_t orphan_count = 0;
    std::size_t valid_count = 0;
    std::size_t invalid_count = 0;
    std::vector<RemoteContentInfo> contents;
};

struct RemoteContentReport {
    RemoteContentInfo content;
};

enum class RemoteMarkerState : std::uint8_t {
    LogicalHead,
    Ancestral,
    InvalidPath,
    Missing,
    InvalidMarker,
    MissingCommit,
    InvalidCiphertext,
    InvalidCommit,
};

struct RemoteMarkerInfo {
    std::string object_identifier;
    std::string commit_id;
    std::string ciphertext_id;
    RemoteMarkerState state = RemoteMarkerState::InvalidPath;
};

struct RemoteMarkersReport {
    std::size_t logical_count = 0;
    std::size_t ancestral_count = 0;
    std::size_t invalid_count = 0;
    std::vector<RemoteMarkerInfo> markers;
};

enum class RemoteObjectCategory : std::uint8_t {
    Content,
    CommitVariant,
    HeadMarker,
    Writer,
    Barrier,
    Protocol,
    Activity,
    Unknown,
};

struct RemoteObjectInfo {
    std::string identifier;
    RemoteObjectCategory category = RemoteObjectCategory::Unknown;
    bool structurally_valid = false;
    std::string relation;
};

struct RemoteObjectsReport {
    std::size_t unknown_count = 0;
    std::vector<RemoteObjectInfo> objects;
};

enum class RemoteOrphanKind : std::uint8_t {
    Commit,
    CommitVariant,
    RedundantVariant,
    InvalidVariant,
    Content,
    Unknown,
};

struct RemoteOrphanInfo {
    std::string identifier;
    RemoteOrphanKind kind = RemoteOrphanKind::Unknown;
    bool removal_candidate = false;
};

struct RemoteOrphansReport {
    std::vector<RemoteOrphanInfo> objects;
};

enum class RemoteWriterState : std::uint8_t {
    Indeterminate,
    Invalid,
};

struct RemoteWriterInfo {
    std::string identifier;
    RemoteWriterState state = RemoteWriterState::Indeterminate;
    std::optional<std::string> machine_name = std::nullopt;
    std::optional<std::uint64_t> pid = std::nullopt;
    std::optional<std::int64_t> started_at_unix = std::nullopt;
};

struct RemoteBarrierInfo {
    std::string identifier;
    bool structurally_valid = true;
    std::optional<std::string> machine_name = std::nullopt;
    std::optional<std::uint64_t> pid = std::nullopt;
    std::optional<std::int64_t> started_at_unix = std::nullopt;
};

struct RemoteWritersReport {
    bool barrier_present = false;
    std::optional<std::string> barrier_identifier;
    bool maintenance_blocked = false;
    bool protocol_consistent = true;
    std::vector<RemoteBarrierInfo> barriers;
    std::vector<RemoteWriterInfo> writers;
};

enum class RemoteHealthState : std::uint8_t {
    Healthy,
    Degraded,
    Critical,
};

struct RemoteHealthReason {
    std::string code;
    std::string severity;
    std::size_t count = 0;
    std::uint32_t grace_hours = 0;
};

struct RemoteHealthReport {
    RemoteHealthState state = RemoteHealthState::Healthy;
    std::size_t marker_count = 0;
    std::size_t reachable_commit_count = 0;
    std::size_t orphan_count = 0;
    std::size_t missing_content_count = 0;
    std::size_t invalid_content_count = 0;
    std::size_t writer_count = 0;
    std::size_t unknown_object_count = 0;
    std::uint32_t gc_default_grace_hours = 0;
    std::size_t invalid_marker_count = 0;
    std::size_t missing_parent_count = 0;
    std::size_t invalid_parent_count = 0;
    bool barrier_present = false;
    bool maintenance_blocked = false;
    std::vector<std::string> reasons;
    std::vector<RemoteHealthReason> structured_reasons;
};

enum class RemotePathChangeKind : std::uint8_t {
    Added,
    Modified,
    Deleted,
    Observed,
};

struct RemoteLogEntry {
    std::string commit_id;
    std::uint64_t height = 0;
    std::int64_t created_at = 0;
    bool logical_head = false;
    RemotePathChangeKind change = RemotePathChangeKind::Modified;
    std::optional<RemoteTreeEntryType> type;
    std::string logical_hash;
    std::uint64_t size = 0;
    std::int64_t modified_at_unix_nanoseconds = 0;
    std::optional<RemoteCommitAuthorship> authorship;
};

struct RemoteLogReport {
    std::string path;
    std::uint64_t observed_height = 0;
    bool present_in_current_tree = false;
    std::vector<RemoteLogEntry> entries;
};

struct RemoteRestoreReport {
    bool dry_run = false;
    std::optional<std::string> commit_id;
    std::uint64_t observed_height = 0;
    std::string source_prefix;
    std::string destination_path;
    std::uint64_t file_count = 0;
    std::uint64_t directory_count = 0;
    std::uint64_t total_bytes = 0;
};

enum class OfflineRecoveryItemKind : std::uint8_t {
    LooseFile,
    PackMember,
    ChunkedAnchor,
};

struct OfflineRecoveryFileInfo {
    OfflineRecoveryItemKind kind = OfflineRecoveryItemKind::LooseFile;
    std::string object_identifier;
    std::string aux_filename;
    std::string output_relative_path;
    std::string logical_hash;
    std::uint64_t size = 0;
};

struct OfflineRecoveryIssue {
    std::string object_identifier;
    std::string kind;
    std::string detail;
    std::size_t missing_chunks = 0;
};

struct OfflineRecoveryReport {
    bool dry_run = false;
    std::string source_location;
    std::string destination_path;
    std::size_t objects_scanned = 0;
    std::size_t loose_files_recovered = 0;
    std::size_t pack_members_recovered = 0;
    std::size_t chunked_files_recovered = 0;
    std::size_t skipped_history_objects = 0;
    std::size_t skipped_non_vault_objects = 0;
    std::size_t duplicate_contents_deduplicated = 0;
    std::uint64_t total_recovered_bytes = 0;
    std::vector<OfflineRecoveryFileInfo> recovered_files;
    std::vector<OfflineRecoveryIssue> issues;
};

using InspectionPayload = std::variant<RemoteHeadsReport,
                                       RemoteTreeReport,
                                       RemoteCommitsReport,
                                       RemoteSummaryReport,
                                       RemoteStatReport,
                                       RemoteCommitReport,
                                       RemoteFileReport,
                                       RemoteRetentionReport,
                                       RemoteContentsReport,
                                       RemoteContentReport,
                                       RemoteMarkersReport,
                                       RemoteObjectsReport,
                                       RemoteOrphansReport,
                                       RemoteWritersReport,
                                       RemoteHealthReport,
                                       RemoteLogReport,
                                       RemoteRestoreReport>;

struct InspectionResponse {
    InspectionOperation operation = InspectionOperation::RemoteHeads;
    InspectionPayload payload = RemoteHeadsReport{};
};

enum class InspectionErrorCode {
    InvalidRequest,
    InvalidProfile,
    ProfileNotFound,
    RuntimeFailure,
    CredentialsRequired,
    CredentialFailure,
    RemoteObservationFailure,
    HeadSelectionRequired,
    RemoteHeadNotFound,
    RemotePathNotFound,
    RemoteCommitNotFound,
    RemotePathIsDirectory,
    RemoteContentNotFound,
    RemoteContentInvalid,
    DestinationFailure,
};

struct InspectionError {
    InspectionOperation operation = InspectionOperation::RemoteHeads;
    InspectionErrorCode code = InspectionErrorCode::RuntimeFailure;
    std::string detail;
    std::vector<std::string> candidate_ids;
};

} // namespace kasumi::application

#endif
