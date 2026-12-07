#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_RETENTION_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_RETENTION_HPP

#include "core/hasher.hpp"
#include "core/history.hpp"
#include "crypto/key_derivation.hpp"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kasumi::application::history_storage::retention {

inline constexpr std::uint32_t default_min_history_depth = 5;
inline constexpr std::uint32_t default_min_history_age_hours = 6;
inline constexpr std::size_t maximum_anchor_count = 64;
inline constexpr std::size_t maximum_retention_history_steps = 4096;
inline constexpr std::size_t maximum_head_encoded_size = 256U * 1024U;
inline constexpr std::uint8_t head_format_version = 2U;
inline constexpr std::uint8_t retention_format_version = 2U;
inline constexpr std::size_t ciphertext_tag_hex_size = 16U;

struct RetentionPolicy {
    std::uint32_t min_history_depth = default_min_history_depth;
    std::uint32_t min_history_age_hours = default_min_history_age_hours;

    bool operator==(const RetentionPolicy&) const noexcept = default;
    auto operator<=>(const RetentionPolicy&) const noexcept = default;
};

struct Anchor {
    std::string commit_id;
    std::uint64_t height = 0;

    bool operator==(const Anchor&) const noexcept = default;
    auto operator<=>(const Anchor&) const noexcept = default;
};

struct HistoricalStep {
    RetentionPolicy policy;
    std::array<std::uint8_t, HASH_SIZE> anchor_commitment{};

    bool operator==(const HistoricalStep&) const noexcept = default;
    auto operator<=>(const HistoricalStep&) const noexcept = default;
};

struct RetentionReference {
    std::uint64_t sequence = 0;
    std::string retention_id;

    bool operator==(const RetentionReference&) const noexcept = default;
    auto operator<=>(const RetentionReference&) const noexcept = default;
};

struct RetentionState {
    std::string history_root;
    RetentionPolicy policy;
    std::vector<HistoricalStep> previous_steps;
    std::vector<Anchor> current_frontier;

    bool operator==(const RetentionState&) const noexcept = default;
};

struct VerifiedRetention {
    RetentionState state;
    std::vector<std::string> retention_ids;
    std::array<std::uint8_t, HASH_SIZE> current_anchor_commitment{};

    [[nodiscard]] std::uint64_t sequence() const noexcept {
        return static_cast<std::uint64_t>(state.previous_steps.size());
    }

    [[nodiscard]] RetentionReference reference() const {
        return RetentionReference{
            .sequence = sequence(),
            .retention_id =
                retention_ids.empty() ? std::string{} : retention_ids.back(),
        };
    }

    bool operator==(const VerifiedRetention&) const noexcept = default;
};

struct PhysicalHeadReference {
    std::string head_id;
    std::string ciphertext_tag;

    bool operator==(const PhysicalHeadReference&) const noexcept = default;
    auto operator<=>(const PhysicalHeadReference&) const noexcept = default;
};

struct HeadCertificate {
    std::string commit_id;
    std::string ciphertext_id;
    RetentionState retention;

    bool operator==(const HeadCertificate&) const noexcept = default;
};

struct SealedHead {
    PhysicalHeadReference reference;
    std::vector<std::uint8_t> bytes;
};

struct VerifiedHead {
    std::string object_identifier;
    PhysicalHeadReference physical;
    HeadCertificate certificate;
    VerifiedRetention retention;

    bool operator==(const VerifiedHead&) const noexcept = default;
};

struct NoPrune {
    std::string reason;
    bool operator==(const NoPrune&) const noexcept = default;
};

struct PrunePlan {
    std::vector<Anchor> anchors;
    std::vector<std::string> prunable_commits;
    bool operator==(const PrunePlan&) const noexcept = default;
};

struct PruneOptions {
    std::optional<std::int64_t> reference_now_unix = std::nullopt;
    std::span<const std::string> marked_commit_ids = {};
    std::span<const Anchor> current_anchors = {};
    std::span<const std::string> protected_commit_ids = {};
};

using PruneResult = std::expected<PrunePlan, NoPrune>;

enum class ErrorCode {
    InvalidInput,
    LimitExceeded,
    InvalidEncoding,
    UnsupportedVersion,
    AuthenticationFailure,
    Conflict,
    NotFound,
    TransportFailure,
    WorkspaceFailure,
    VerificationFailure,
};

struct Error {
    ErrorCode code = ErrorCode::InvalidInput;
    std::string detail;
};

PruneResult plan_pruning(std::span<const kasumi::history::LoadedCommit> commits,
                         const RetentionPolicy& policy,
                         const PruneOptions& options = {});

bool valid_physical_head_reference(
    const PhysicalHeadReference& reference) noexcept;

std::string compute_ciphertext_tag(std::span<const std::uint8_t> encrypted);

std::expected<std::array<std::uint8_t, HASH_SIZE>, Error>
compute_anchor_commitment(
    std::span<const Anchor> anchors,
    std::span<const std::uint8_t, crypto::KEY_SIZE> master_key);

std::expected<VerifiedRetention, Error>
verify_retention(const RetentionState& state,
                 std::span<const std::uint8_t, crypto::KEY_SIZE> master_key);

std::expected<VerifiedRetention, Error> make_genesis_retention(
    std::string history_root,
    const RetentionPolicy& policy,
    std::string genesis_commit_id,
    std::uint64_t genesis_height,
    std::span<const std::uint8_t, crypto::KEY_SIZE> master_key);

std::expected<VerifiedRetention, Error>
advance_retention(const VerifiedRetention& current,
                  std::vector<Anchor> new_frontier,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> master_key,
                  std::optional<RetentionPolicy> new_policy = std::nullopt);

bool is_compatible_prefix(const VerifiedRetention& shorter,
                          const VerifiedRetention& longer) noexcept;

bool matches_checkpoint(const VerifiedRetention& verified,
                        std::string_view expected_history_root,
                        const RetentionReference& checkpoint) noexcept;

std::expected<std::vector<std::uint8_t>, Error>
encode_head(const HeadCertificate& certificate);

std::expected<HeadCertificate, Error>
decode_head(std::span<const std::uint8_t> bytes);

std::expected<SealedHead, Error>
seal_head(const HeadCertificate& certificate,
          std::span<const std::uint8_t, crypto::KEY_SIZE> master_key);

std::expected<VerifiedHead, Error>
open_head(std::span<const std::uint8_t> encrypted_bytes,
          const PhysicalHeadReference& expected_physical,
          std::span<const std::uint8_t, crypto::KEY_SIZE> master_key,
          std::string_view object_identifier = {});

std::expected<VerifiedRetention, Error> select_retention_consensus(
    std::span<const VerifiedHead> heads,
    std::optional<std::string_view> expected_history_root = std::nullopt,
    std::optional<RetentionReference> local_checkpoint = std::nullopt);

std::expected<std::vector<std::string>, Error> plan_safe_head_cleanup(
    std::span<const VerifiedHead> all_heads,
    const VerifiedRetention& consensus_retention,
    std::span<const std::string> surviving_active_commit_ids,
    const std::function<bool(std::string_view ancestor,
                             std::string_view descendant)>& is_strict_ancestor);

} // namespace kasumi::application::history_storage::retention

#endif
