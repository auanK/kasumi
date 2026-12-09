#include "history_storage/retention.hpp"

#include "core/wire.hpp"
#include "crypto/file_crypto.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <limits>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace kasumi::application::history_storage::retention {
namespace {

inline constexpr std::array<std::byte, 4> khed_magic{
    std::byte{'K'}, std::byte{'H'}, std::byte{'E'}, std::byte{'D'}};
inline constexpr std::array<std::byte, 4> kret_magic{
    std::byte{'K'}, std::byte{'R'}, std::byte{'E'}, std::byte{'T'}};

Error make_error(ErrorCode code, std::string detail) {
    return Error{.code = code, .detail = std::move(detail)};
}

template <typename Fn> auto guard_alloc(Fn&& fn) -> decltype(fn()) {
    try {
        return std::forward<Fn>(fn)();
    } catch (const std::bad_alloc&) {
        return std::unexpected(
            make_error(ErrorCode::LimitExceeded, "allocation failed"));
    }
}

bool valid_policy(const RetentionPolicy& policy) noexcept {
    return policy.min_history_depth != 0 &&
           policy.min_history_depth <= history::maximum_graph_depth &&
           policy.min_history_age_hours != 0;
}

bool valid_anchors(std::span<const Anchor> anchors,
                   std::string* error_detail = nullptr) {
    if (anchors.empty()) {
        if (error_detail != nullptr) {
            *error_detail = "retention frontier has no anchors";
        }
        return false;
    }
    if (anchors.size() > maximum_anchor_count) {
        if (error_detail != nullptr) {
            *error_detail = "retention frontier exceeds maximum anchor count";
        }
        return false;
    }
    std::string_view previous;
    for (const auto& anchor : anchors) {
        if (!history::valid_commit_id(anchor.commit_id)) {
            if (error_detail != nullptr) {
                *error_detail = "invalid anchor commit ID";
            }
            return false;
        }
        if (!previous.empty() && anchor.commit_id <= previous) {
            if (error_detail != nullptr) {
                *error_detail = "anchors are not strictly ordered";
            }
            return false;
        }
        previous = anchor.commit_id;
    }
    return true;
}

std::expected<void, Error> validate_retention_state(const RetentionState& state) {
    if (!history::valid_commit_id(state.history_root)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, "invalid history_root"));
    }
    if (!valid_policy(state.policy)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, "invalid retention policy"));
    }
    if (state.previous_steps.size() > maximum_retention_history_steps) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "retention previous_steps exceeds maximum supported depth"));
    }
    for (const auto& step : state.previous_steps) {
        if (!valid_policy(step.policy)) {
            return std::unexpected(make_error(
                ErrorCode::InvalidInput, "invalid historical step policy"));
        }
    }
    if (state.current_frontier.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidInput,
                                          "retention frontier has no anchors"));
    }
    if (state.current_frontier.size() > maximum_anchor_count) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            "retention frontier exceeds maximum anchor count"));
    }
    std::string detail;
    if (!valid_anchors(state.current_frontier, &detail)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, std::move(detail)));
    }
    return {};
}

std::expected<void, Error> validate_certificate(const HeadCertificate& cert) {
    if (!history::valid_commit_id(cert.commit_id) ||
        !history::valid_commit_id(cert.ciphertext_id)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidInput, "invalid commit reference in head"));
    }
    return validate_retention_state(cert.retention);
}

void write_id(wire::Writer& writer, std::string_view hex_id) {
    wire::write_array(writer, hash_from_hex(hex_id).value());
}

std::expected<std::string, Error> read_id(wire::Reader& reader) {
    auto value = wire::read_array<HASH_SIZE>(reader);
    if (!value) {
        return std::unexpected(
            make_error(ErrorCode::InvalidEncoding, "truncated identifier"));
    }
    return hash_hex(*value);
}

std::vector<std::uint8_t> to_u8(std::span<const std::byte> bytes) {
    std::vector<std::uint8_t> out(bytes.size());
    std::transform(bytes.begin(), bytes.end(), out.begin(), [](std::byte b) {
        return std::to_integer<std::uint8_t>(b);
    });
    return out;
}

std::array<std::uint8_t, HASH_SIZE> to_u8_array(const Hash& hash) noexcept {
    std::array<std::uint8_t, HASH_SIZE> out{};
    std::memcpy(out.data(), hash.data(), HASH_SIZE);
    return out;
}

} // namespace

bool valid_physical_head_reference(
    const PhysicalHeadReference& reference) noexcept {
    return history::valid_commit_id(reference.head_id) &&
           reference.ciphertext_tag.size() == ciphertext_tag_hex_size &&
           kasumi::is_lowercase_hex(reference.ciphertext_tag);
}

std::string compute_ciphertext_tag(std::span<const std::uint8_t> encrypted) {
    const auto full =
        hasher::hash_bytes(encrypted.data(), encrypted.size());
    return hash_hex(full).substr(0, ciphertext_tag_hex_size);
}

std::expected<std::array<std::uint8_t, HASH_SIZE>, Error>
compute_anchor_commitment(
    std::span<const Anchor> anchors,
    std::span<const std::uint8_t, crypto::KEY_SIZE> master_key) {
    if (anchors.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidInput,
                                          "anchor commitment requires anchors"));
    }
    if (anchors.size() > maximum_anchor_count) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded, "anchor count exceeds limit"));
    }
    std::string detail;
    if (!valid_anchors(anchors, &detail)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, std::move(detail)));
    }
    return guard_alloc(
        [&]() -> std::expected<std::array<std::uint8_t, HASH_SIZE>, Error> {
            wire::Writer writer;
            wire::write(writer, static_cast<std::uint32_t>(anchors.size()));
            for (const auto& anchor : anchors) {
                write_id(writer, anchor.commit_id);
                wire::write(writer, anchor.height);
            }
            const auto payload = to_u8(writer.buffer);
            const auto commitment =
                crypto::retention_anchor_commitment(master_key, payload);
            return to_u8_array(commitment);
        });
}

std::expected<VerifiedRetention, Error>
verify_retention(const RetentionState& state,
                 std::span<const std::uint8_t, crypto::KEY_SIZE> master_key) {
    if (auto valid = validate_retention_state(state); !valid) {
        return std::unexpected(valid.error());
    }
    auto current_commitment =
        compute_anchor_commitment(state.current_frontier, master_key);
    if (!current_commitment) {
        return std::unexpected(current_commitment.error());
    }
    return guard_alloc([&]() -> std::expected<VerifiedRetention, Error> {
        const auto root_hash = hash_from_hex(state.history_root).value();
        const std::size_t step_count = state.previous_steps.size();
        std::vector<std::string> ids;
        ids.reserve(step_count + 1U);

        std::array<std::byte, HASH_SIZE> prev_id_bytes{};
        for (std::size_t i = 0; i <= step_count; ++i) {
            const RetentionPolicy& step_policy =
                i < step_count ? state.previous_steps[i].policy : state.policy;
            const std::array<std::uint8_t, HASH_SIZE>& step_anchor_commitment =
                i < step_count ? state.previous_steps[i].anchor_commitment
                               : *current_commitment;

            wire::Writer writer;
            wire::write_array(writer, kret_magic);
            wire::write(writer, retention_format_version);
            wire::write_array(writer, root_hash);
            wire::write(writer, step_policy.min_history_depth);
            wire::write(writer, step_policy.min_history_age_hours);
            wire::write(writer, static_cast<std::uint64_t>(i));
            if (i == 0U) {
                wire::write(writer, std::uint8_t{0});
            } else {
                wire::write(writer, std::uint8_t{1});
                wire::write_array(writer, prev_id_bytes);
            }
            wire::write_bytes(
                writer,
                std::as_bytes(std::span<const std::uint8_t, HASH_SIZE>{
                    step_anchor_commitment}));

            const auto step_bytes = to_u8(writer.buffer);
            prev_id_bytes =
                crypto::retention_state_identifier(master_key, step_bytes);
            ids.push_back(hash_hex(prev_id_bytes));
        }

        return VerifiedRetention{
            .state = state,
            .retention_ids = std::move(ids),
            .current_anchor_commitment = *current_commitment,
        };
    });
}

std::expected<VerifiedRetention, Error>
make_genesis_retention(std::string history_root,
                       const RetentionPolicy& policy,
                       std::string genesis_commit_id,
                       std::uint64_t genesis_height,
                       std::span<const std::uint8_t, crypto::KEY_SIZE>
                           master_key) {
    RetentionState state{
        .history_root = std::move(history_root),
        .policy = policy,
        .previous_steps = {},
        .current_frontier =
            {Anchor{.commit_id = std::move(genesis_commit_id),
                    .height = genesis_height}},
    };
    return verify_retention(state, master_key);
}

std::expected<VerifiedRetention, Error>
advance_retention(const VerifiedRetention& current,
                  std::vector<Anchor> new_frontier,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> master_key,
                  std::optional<RetentionPolicy> new_policy) {
    if (auto verified_current = verify_retention(current.state, master_key);
        !verified_current || *verified_current != current) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput,
                       "current retention state failed self-verification"));
    }
    if (current.state.previous_steps.size() >= maximum_retention_history_steps) {
        return std::unexpected(
            make_error(ErrorCode::LimitExceeded,
                       "retention history reached maximum step limit"));
    }
    std::ranges::sort(new_frontier);
    new_frontier.erase(std::ranges::unique(new_frontier).begin(),
                       new_frontier.end());
    RetentionState next = current.state;
    next.previous_steps.push_back(HistoricalStep{
        .policy = current.state.policy,
        .anchor_commitment = current.current_anchor_commitment,
    });
    if (new_policy.has_value()) {
        next.policy = *new_policy;
    }
    next.current_frontier = std::move(new_frontier);
    return verify_retention(next, master_key);
}

bool is_compatible_prefix(const VerifiedRetention& shorter,
                          const VerifiedRetention& longer) noexcept {
    if (shorter.retention_ids.empty() || longer.retention_ids.empty()) {
        return false;
    }
    if (shorter.state.history_root != longer.state.history_root) {
        return false;
    }
    const auto seq = shorter.sequence();
    if (seq > longer.sequence() || seq >= longer.retention_ids.size()) {
        return false;
    }
    return longer.retention_ids[static_cast<std::size_t>(seq)] ==
           shorter.retention_ids.back();
}

bool matches_checkpoint(const VerifiedRetention& verified,
                        std::string_view expected_history_root,
                        const RetentionReference& checkpoint) noexcept {
    if (verified.retention_ids.empty() ||
        verified.state.history_root != expected_history_root) {
        return false;
    }
    if (checkpoint.sequence > verified.sequence() ||
        checkpoint.sequence >= verified.retention_ids.size()) {
        return false;
    }
    return verified.retention_ids[static_cast<std::size_t>(
               checkpoint.sequence)] == checkpoint.retention_id;
}

std::expected<std::vector<std::uint8_t>, Error>
encode_head(const HeadCertificate& certificate) {
    if (auto valid = validate_certificate(certificate); !valid) {
        return std::unexpected(valid.error());
    }
    try {
        wire::Writer writer;
        wire::write_array(writer, khed_magic);
        wire::write(writer, head_format_version);
        write_id(writer, certificate.commit_id);
        write_id(writer, certificate.ciphertext_id);
        write_id(writer, certificate.retention.history_root);
        wire::write(writer, certificate.retention.policy.min_history_depth);
        wire::write(writer,
                    certificate.retention.policy.min_history_age_hours);
        wire::write(
            writer,
            static_cast<std::uint32_t>(
                certificate.retention.previous_steps.size()));
        for (const auto& step : certificate.retention.previous_steps) {
            wire::write(writer, step.policy.min_history_depth);
            wire::write(writer, step.policy.min_history_age_hours);
            wire::write_bytes(
                writer,
                std::as_bytes(std::span<const std::uint8_t, HASH_SIZE>{
                    step.anchor_commitment}));
        }
        wire::write(
            writer,
            static_cast<std::uint32_t>(
                certificate.retention.current_frontier.size()));
        for (const auto& anchor : certificate.retention.current_frontier) {
            write_id(writer, anchor.commit_id);
            wire::write(writer, anchor.height);
        }
        if (writer.buffer.size() > maximum_head_encoded_size) {
            return std::unexpected(
                make_error(ErrorCode::LimitExceeded,
                           "encoded HEAD certificate exceeds maximum size"));
        }
        return to_u8(writer.buffer);
    } catch (const std::exception& exception) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            std::string{"failed to encode HEAD certificate: "} +
                exception.what()));
    }
}

std::expected<HeadCertificate, Error>
decode_head(std::span<const std::uint8_t> bytes) {
    if (bytes.size() > maximum_head_encoded_size) {
        return std::unexpected(
            make_error(ErrorCode::LimitExceeded,
                       "HEAD certificate exceeds maximum size"));
    }
    try {
        wire::Reader reader{std::as_bytes(bytes)};
        auto magic = wire::read_array<khed_magic.size()>(reader);
        if (!magic || *magic != khed_magic) {
            return std::unexpected(make_error(
                ErrorCode::InvalidEncoding, "invalid HEAD certificate magic"));
        }
        auto version = wire::read<std::uint8_t>(reader);
        if (!version) {
            return std::unexpected(make_error(
                ErrorCode::InvalidEncoding, "missing HEAD format version"));
        }
        if (*version != head_format_version) {
            return std::unexpected(make_error(
                ErrorCode::UnsupportedVersion, "unsupported HEAD version"));
        }
        auto commit_id = read_id(reader);
        auto ciphertext_id = read_id(reader);
        auto history_root = read_id(reader);
        auto depth = wire::read<std::uint32_t>(reader);
        auto age = wire::read<std::uint32_t>(reader);
        auto prev_count = wire::read<std::uint32_t>(reader);
        if (!commit_id || !ciphertext_id || !history_root || !depth || !age ||
            !prev_count) {
            return std::unexpected(
                make_error(ErrorCode::InvalidEncoding, "truncated HEAD header"));
        }
        if (*prev_count > maximum_retention_history_steps) {
            return std::unexpected(make_error(
                ErrorCode::LimitExceeded,
                "HEAD retention step count exceeds maximum limit"));
        }

        HeadCertificate cert{
            .commit_id = std::move(*commit_id),
            .ciphertext_id = std::move(*ciphertext_id),
            .retention =
                RetentionState{
                    .history_root = std::move(*history_root),
                    .policy = {.min_history_depth = *depth,
                               .min_history_age_hours = *age},
                    .previous_steps = {},
                    .current_frontier = {},
                },
        };
        cert.retention.previous_steps.reserve(*prev_count);
        for (std::uint32_t i = 0; i < *prev_count; ++i) {
            auto s_depth = wire::read<std::uint32_t>(reader);
            auto s_age = wire::read<std::uint32_t>(reader);
            auto s_commit = wire::read_array<HASH_SIZE>(reader);
            if (!s_depth || !s_age || !s_commit) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidEncoding,
                    "truncated retention previous step"));
            }
            HistoricalStep step{
                .policy = {.min_history_depth = *s_depth,
                           .min_history_age_hours = *s_age},
                .anchor_commitment = to_u8_array(*s_commit),
            };
            cert.retention.previous_steps.push_back(step);
        }

        auto anchor_count = wire::read<std::uint32_t>(reader);
        if (!anchor_count) {
            return std::unexpected(make_error(
                ErrorCode::InvalidEncoding, "missing HEAD anchor count"));
        }
        if (*anchor_count == 0 || *anchor_count > maximum_anchor_count) {
            return std::unexpected(make_error(
                *anchor_count == 0 ? ErrorCode::InvalidEncoding
                                   : ErrorCode::LimitExceeded,
                "HEAD frontier anchor count is out of bounds"));
        }
        cert.retention.current_frontier.reserve(*anchor_count);
        for (std::uint32_t i = 0; i < *anchor_count; ++i) {
            auto anchor_commit_id = read_id(reader);
            auto height = wire::read<std::uint64_t>(reader);
            if (!anchor_commit_id || !height) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidEncoding, "truncated HEAD anchor"));
            }
            cert.retention.current_frontier.push_back(Anchor{
                .commit_id = std::move(*anchor_commit_id),
                .height = *height,
            });
        }
        if (!reader.data.empty()) {
            return std::unexpected(make_error(
                ErrorCode::InvalidEncoding,
                "residual trailing bytes after HEAD certificate"));
        }
        if (auto valid = validate_certificate(cert); !valid) {
            return std::unexpected(make_error(ErrorCode::InvalidEncoding,
                                              valid.error().detail));
        }
        return cert;
    } catch (const std::exception& exception) {
        return std::unexpected(make_error(
            ErrorCode::LimitExceeded,
            std::string{"failed to decode HEAD certificate: "} +
                exception.what()));
    }
}

std::expected<SealedHead, Error>
seal_head(const HeadCertificate& certificate,
          std::span<const std::uint8_t, crypto::KEY_SIZE> master_key) {
    auto canonical = encode_head(certificate);
    if (!canonical) {
        return std::unexpected(canonical.error());
    }
    auto verified = verify_retention(certificate.retention, master_key);
    if (!verified) {
        return std::unexpected(verified.error());
    }
    return guard_alloc([&]() -> std::expected<SealedHead, Error> {
        const auto head_id = crypto::head_identifier(master_key, *canonical);
        auto encrypted = crypto::encrypt_bytes(
            *canonical, master_key, crypto::FilePurpose::Head);
        if (!encrypted) {
            return std::unexpected(
                make_error(ErrorCode::InvalidInput,
                           "failed to encrypt HEAD certificate"));
        }
        const auto ct_tag = compute_ciphertext_tag(*encrypted);
        return SealedHead{
            .reference =
                PhysicalHeadReference{
                    .head_id = head_id,
                    .ciphertext_tag = ct_tag,
                },
            .bytes = std::move(*encrypted),
        };
    });
}

std::expected<VerifiedHead, Error>
open_head(std::span<const std::uint8_t> encrypted_bytes,
          const PhysicalHeadReference& expected_physical,
          std::span<const std::uint8_t, crypto::KEY_SIZE> master_key,
          std::string_view object_identifier) {
    if (!valid_physical_head_reference(expected_physical)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidInput, "invalid physical HEAD reference"));
    }
    if (encrypted_bytes.size() <= crypto::FILE_HEADER_SIZE) {
        return std::unexpected(make_error(
            ErrorCode::InvalidEncoding, "encrypted HEAD object too small"));
    }
    const auto actual_tag = compute_ciphertext_tag(encrypted_bytes);
    if (actual_tag != expected_physical.ciphertext_tag) {
        return std::unexpected(make_error(
            ErrorCode::AuthenticationFailure,
            "encrypted HEAD ciphertext tag mismatch"));
    }
    auto plaintext = crypto::decrypt_bytes(
        encrypted_bytes, master_key, crypto::FilePurpose::Head);
    if (!plaintext) {
        return std::unexpected(make_error(
            ErrorCode::AuthenticationFailure,
            "encrypted HEAD authentication or decryption failed"));
    }
    const auto actual_head_id =
        crypto::head_identifier(master_key, *plaintext);
    if (actual_head_id != expected_physical.head_id) {
        return std::unexpected(make_error(
            ErrorCode::AuthenticationFailure,
            "decrypted HEAD identifier mismatch"));
    }
    auto cert = decode_head(*plaintext);
    if (!cert) {
        return std::unexpected(cert.error());
    }
    auto verified_ret = verify_retention(cert->retention, master_key);
    if (!verified_ret) {
        return std::unexpected(verified_ret.error());
    }
    return VerifiedHead{
        .object_identifier = std::string{object_identifier},
        .physical = expected_physical,
        .certificate = std::move(*cert),
        .retention = std::move(*verified_ret),
    };
}

std::expected<VerifiedRetention, Error> select_retention_consensus(
    std::span<const VerifiedHead> heads,
    std::optional<std::string_view> expected_history_root,
    std::optional<RetentionReference> local_checkpoint) {
    if (heads.empty()) {
        return std::unexpected(
            make_error(ErrorCode::NotFound, "no authenticated HEADs found"));
    }
    if (expected_history_root.has_value() &&
        !history::valid_commit_id(*expected_history_root)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, "invalid expected history_root"));
    }
    const std::string& consensus_history_root =
        heads.front().certificate.retention.history_root;
    if (expected_history_root.has_value() &&
        consensus_history_root != *expected_history_root) {
        return std::unexpected(
            make_error(ErrorCode::Conflict,
                       "remote HEAD history_root does not match local vault"));
    }
    for (const auto& head : heads) {
        if (head.retention.retention_ids.empty() ||
            head.certificate.retention.history_root != consensus_history_root) {
            return std::unexpected(make_error(
                ErrorCode::Conflict,
                "remote HEADs belong to different history_root identities"));
        }
    }

    const VerifiedHead* max_head = &heads.front();
    for (const auto& head : heads) {
        if (head.retention.sequence() > max_head->retention.sequence()) {
            max_head = &head;
        }
    }
    const std::uint64_t max_sequence = max_head->retention.sequence();
    const std::string& max_retention_id =
        max_head->retention.retention_ids.back();

    for (const auto& head : heads) {
        if (head.retention.sequence() == max_sequence) {
            if (head.retention.retention_ids.back() != max_retention_id ||
                head.retention.state != max_head->retention.state) {
                return std::unexpected(make_error(
                    ErrorCode::Conflict,
                    "divergent retention state at maximum sequence"));
            }
        } else if (!is_compatible_prefix(head.retention, max_head->retention)) {
            return std::unexpected(make_error(
                ErrorCode::Conflict,
                "remote HEAD carries an incompatible retention fork"));
        }
    }

    if (local_checkpoint.has_value() &&
        !matches_checkpoint(
            max_head->retention, consensus_history_root, *local_checkpoint)) {
        return std::unexpected(make_error(
            ErrorCode::Conflict,
            "remote retention regressed or forked from local checkpoint"));
    }

    return max_head->retention;
}

std::expected<std::vector<std::string>, Error> plan_safe_head_cleanup(
    std::span<const VerifiedHead> all_heads,
    const VerifiedRetention& consensus_retention,
    std::span<const std::string> surviving_active_commit_ids,
    const std::function<bool(std::string_view ancestor,
                             std::string_view descendant)>&
        is_strict_ancestor) {
    if (all_heads.empty()) {
        return std::vector<std::string>{};
    }
    for (const auto& id : surviving_active_commit_ids) {
        if (!history::valid_commit_id(id)) {
            return std::unexpected(make_error(
                ErrorCode::InvalidInput, "invalid active commit ID"));
        }
    }
    for (const auto& head : all_heads) {
        if (!is_compatible_prefix(head.retention, consensus_retention)) {
            return std::unexpected(make_error(
                ErrorCode::Conflict,
                "cannot clean up HEADs across incompatible retention states"));
        }
    }

    std::unordered_set<std::string_view> active_set;
    active_set.reserve(surviving_active_commit_ids.size());
    for (const auto& id : surviving_active_commit_ids) {
        active_set.insert(id);
    }

    std::vector<const VerifiedHead*> ordered;
    ordered.reserve(all_heads.size());
    for (const auto& head : all_heads) {
        if (head.object_identifier.empty()) {
            return std::unexpected(make_error(
                ErrorCode::InvalidInput,
                "HEAD object_identifier is required for cleanup"));
        }
        ordered.push_back(&head);
    }
    std::ranges::sort(ordered, [](const VerifiedHead* a, const VerifiedHead* b) {
        return a->object_identifier < b->object_identifier;
    });

    const auto r_max_ref = consensus_retention.reference();
    std::unordered_map<std::string_view, std::vector<const VerifiedHead*>>
        by_commit;
    for (const auto* head : ordered) {
        by_commit[head->certificate.commit_id].push_back(head);
    }

    // Never remove a HEAD required to keep an active commit represented, and
    // never remove the last surviving bearer of R_max.
    std::vector<bool> remove_flag(ordered.size(), false);
    std::size_t surviving_r_max = 0;
    std::unordered_map<std::string_view, std::size_t> surviving_active_counts;
    for (const auto* head : ordered) {
        if (head->retention.reference() == r_max_ref) {
            ++surviving_r_max;
        }
        if (active_set.contains(head->certificate.commit_id)) {
            ++surviving_active_counts[head->certificate.commit_id];
        }
    }

    // Track the canonical representative kept for each active commit: highest
    // retention sequence, breaking ties by keeping the earliest object_identifier
    // (preferring R_max bearer if tied).
    std::unordered_map<std::string_view, const VerifiedHead*> best_active_head;
    for (const auto& [commit_id, group] : by_commit) {
        if (!active_set.contains(commit_id)) {
            continue;
        }
        const VerifiedHead* best = group.front();
        for (const auto* candidate : group) {
            if (candidate->retention.sequence() > best->retention.sequence() ||
                (candidate->retention.sequence() == best->retention.sequence() &&
                 candidate->retention.reference() == r_max_ref &&
                 best->retention.reference() != r_max_ref)) {
                best = candidate;
            }
        }
        best_active_head[commit_id] = best;
    }

    std::vector<std::string> to_remove;
    for (std::size_t idx = 0; idx < ordered.size(); ++idx) {
        const VerifiedHead* head = ordered[idx];
        const bool is_r_max_bearer = (head->retention.reference() == r_max_ref);
        if (is_r_max_bearer && surviving_r_max <= 1U) {
            continue;
        }

        const auto commit_id = std::string_view{head->certificate.commit_id};
        bool safe = false;
        if (active_set.contains(commit_id)) {
            const VerifiedHead* best = best_active_head.at(commit_id);
            const auto& active_count = surviving_active_counts.at(commit_id);
            if (head != best && active_count > 1U &&
                (best->retention.sequence() > head->retention.sequence() ||
                 best->retention.reference() == head->retention.reference())) {
                safe = true;
            }
        } else {
            // Non-active commit HEAD: safe to remove iff covered by a surviving
            // active descendant whose retention sequence is >= head's sequence.
            for (const auto& [active_id, covering_head] : best_active_head) {
                if (covering_head->retention.sequence() >=
                        head->retention.sequence() &&
                    is_strict_ancestor(commit_id, active_id)) {
                    safe = true;
                    break;
                }
            }
        }

        if (safe) {
            remove_flag[idx] = true;
            if (is_r_max_bearer) {
                --surviving_r_max;
            }
            if (active_set.contains(commit_id)) {
                --surviving_active_counts[commit_id];
            }
            to_remove.push_back(head->object_identifier);
        }
    }

    // Fail-closed post-condition check.
    if (surviving_r_max == 0U) {
        return std::vector<std::string>{};
    }
    for (const auto active_id : active_set) {
        if (by_commit.contains(active_id) &&
            surviving_active_counts[active_id] == 0U) {
            return std::vector<std::string>{};
        }
    }
    std::ranges::sort(to_remove);
    to_remove.erase(std::ranges::unique(to_remove).begin(), to_remove.end());
    return to_remove;
}

PruneResult plan_pruning(std::span<const kasumi::history::LoadedCommit> commits,
                         const RetentionPolicy& policy,
                         const PruneOptions& options) {
    if (commits.size() > kasumi::history::maximum_loaded_commit_count) {
        return std::unexpected(NoPrune{"defensive limit exceeded"});
    }
    if (!valid_policy(policy)) {
        return std::unexpected(NoPrune{"invalid retention policy"});
    }
    if (commits.empty()) {
        return std::unexpected(NoPrune{"no commits reached retention limits"});
    }

    std::unordered_map<std::string_view, const kasumi::history::LoadedCommit*>
        by_id;
    std::unordered_map<std::string_view,
                       std::vector<const kasumi::history::LoadedCommit*>>
        children_by_id;
    by_id.reserve(commits.size());
    children_by_id.reserve(commits.size());
    for (const auto& c : commits) {
        by_id[c.id] = &c;
        for (const auto& p : c.commit.parents) {
            children_by_id[p].push_back(&c);
        }
    }

    std::vector<std::string_view> logical_heads;
    std::int64_t newest_authenticated_head = 0;
    for (const auto& c : commits) {
        for (const auto& parent : c.commit.parents) {
            if (const auto it = by_id.find(parent);
                it != by_id.end() &&
                it->second->commit.created_at > c.commit.created_at) {
                return std::unexpected(
                    NoPrune{"timestamp regression detected"});
            }
        }
        if (const auto child_it = children_by_id.find(c.id);
            child_it == children_by_id.end() || child_it->second.empty()) {
            newest_authenticated_head =
                std::max(newest_authenticated_head, c.commit.created_at);
            logical_heads.push_back(c.id);
        }
    }
    if (newest_authenticated_head <= 0) {
        return std::unexpected(NoPrune{"no authenticated commit timestamp"});
    }
    std::int64_t effective_now = newest_authenticated_head;
    if (options.reference_now_unix.has_value()) {
        if (*options.reference_now_unix <= 0) {
            return std::unexpected(NoPrune{"no trusted reference clock"});
        }
        effective_now = *options.reference_now_unix;
    }

    std::unordered_set<std::string_view> marked_set;
    marked_set.reserve(options.marked_commit_ids.size());
    for (const auto& id : options.marked_commit_ids) {
        if (by_id.contains(id)) {
            marked_set.insert(id);
        }
    }
    std::unordered_set<std::string_view> protected_set;
    protected_set.reserve(options.protected_commit_ids.size());
    for (const auto& id : options.protected_commit_ids) {
        if (by_id.contains(id)) {
            protected_set.insert(id);
        }
    }
    std::unordered_set<std::string_view> current_anchor_set;
    current_anchor_set.reserve(options.current_anchors.size());
    for (const auto& anchor : options.current_anchors) {
        if (by_id.contains(anchor.commit_id)) {
            current_anchor_set.insert(anchor.commit_id);
        }
    }

    std::unordered_map<std::string_view, std::uint64_t> shortest_depth;
    shortest_depth.reserve(commits.size());
    std::vector<const kasumi::history::LoadedCommit*> queue;
    queue.reserve(commits.size());
    const auto seed_root = [&](std::string_view root_id) {
        if (auto [it, inserted] = shortest_depth.try_emplace(root_id, 0);
            inserted) {
            if (const auto found = by_id.find(root_id); found != by_id.end()) {
                queue.push_back(found->second);
            }
        }
    };
    for (const auto head_id : logical_heads) {
        seed_root(head_id);
    }
    for (const auto marked_id : marked_set) {
        seed_root(marked_id);
    }
    for (std::size_t head_ptr = 0; head_ptr < queue.size(); ++head_ptr) {
        const auto* current = queue[head_ptr];
        const auto next_depth = shortest_depth[current->id] + 1;
        for (const auto& p : current->commit.parents) {
            if (auto [it, inserted] = shortest_depth.try_emplace(p, next_depth);
                inserted || it->second > next_depth) {
                it->second = next_depth;
                if (const auto parent_it = by_id.find(p);
                    parent_it != by_id.end()) {
                    queue.push_back(parent_it->second);
                }
            }
        }
    }

    std::unordered_set<std::string_view> merge_closure;
    if (logical_heads.size() > 1) {
        const auto collect_ancestors = [&](std::string_view start) {
            std::unordered_set<std::string_view> visited;
            std::vector<std::string_view> stack{start};
            visited.insert(start);
            while (!stack.empty()) {
                const auto cur = stack.back();
                stack.pop_back();
                const auto found = by_id.find(cur);
                if (found == by_id.end()) {
                    continue;
                }
                for (const auto& parent : found->second->commit.parents) {
                    if (by_id.contains(parent) &&
                        visited.insert(parent).second) {
                        stack.push_back(parent);
                    }
                }
            }
            return visited;
        };

        std::vector<std::string_view> bases = logical_heads;
        std::ranges::sort(bases);
        bases.erase(std::ranges::unique(bases).begin(), bases.end());
        std::size_t ancestor_visits = 0;
        std::size_t layer_count = 0;
        while (bases.size() > 1) {
            if (bases.size() > kasumi::history::maximum_parent_count ||
                layer_count >= kasumi::history::maximum_graph_depth) {
                return std::unexpected(
                    NoPrune{"virtual merge base limit exceeded"});
            }
            ++layer_count;
            std::unordered_set<std::string_view> common;
            for (std::size_t i = 0; i < bases.size(); ++i) {
                auto ancestors = collect_ancestors(bases[i]);
                ancestor_visits += ancestors.size();
                if (ancestor_visits >
                    kasumi::history::maximum_virtual_base_ancestor_visits) {
                    return std::unexpected(
                        NoPrune{"virtual merge base limit exceeded"});
                }
                if (i == 0) {
                    common = std::move(ancestors);
                } else {
                    std::erase_if(common, [&](std::string_view id) {
                        return !ancestors.contains(id);
                    });
                }
            }
            if (common.empty()) {
                return std::unexpected(
                    NoPrune{"cannot prune across disconnected branch roots"});
            }
            std::unordered_set<std::string_view> dominated;
            for (const auto candidate : common) {
                const auto found = by_id.find(candidate);
                if (found == by_id.end()) {
                    continue;
                }
                std::vector<std::string_view> walk;
                for (const auto& p : found->second->commit.parents) {
                    if (common.contains(p) && dominated.insert(p).second) {
                        walk.push_back(p);
                    }
                }
                while (!walk.empty()) {
                    const auto cur = walk.back();
                    walk.pop_back();
                    const auto cur_it = by_id.find(cur);
                    if (cur_it == by_id.end()) {
                        continue;
                    }
                    for (const auto& p : cur_it->second->commit.parents) {
                        if (common.contains(p) && dominated.insert(p).second) {
                            walk.push_back(p);
                        }
                    }
                }
            }
            std::vector<std::string_view> next_bases;
            for (const auto candidate : common) {
                if (!dominated.contains(candidate)) {
                    next_bases.push_back(candidate);
                }
            }
            if (next_bases.empty()) {
                return std::unexpected(
                    NoPrune{"cannot prune across disconnected branch roots"});
            }
            std::ranges::sort(next_bases);
            bases = std::move(next_bases);
        }

        const auto common_root = bases.front();
        std::unordered_set<std::string_view> from_heads;
        std::vector<std::string_view> up_stack = logical_heads;
        for (const auto h : up_stack) {
            from_heads.insert(h);
        }
        while (!up_stack.empty()) {
            const auto cur = up_stack.back();
            up_stack.pop_back();
            if (cur == common_root) {
                continue;
            }
            const auto found = by_id.find(cur);
            if (found == by_id.end()) {
                continue;
            }
            for (const auto& p : found->second->commit.parents) {
                if (by_id.contains(p) && from_heads.insert(p).second) {
                    up_stack.push_back(p);
                }
            }
        }
        std::vector<std::string_view> down_stack{common_root};
        merge_closure.insert(common_root);
        while (!down_stack.empty()) {
            const auto cur = down_stack.back();
            down_stack.pop_back();
            const auto child_it = children_by_id.find(cur);
            if (child_it == children_by_id.end()) {
                continue;
            }
            for (const auto* child : child_it->second) {
                if (from_heads.contains(child->id) &&
                    merge_closure.insert(child->id).second) {
                    down_stack.push_back(child->id);
                }
            }
        }
    }

    std::unordered_set<std::string_view> prunable;
    const auto age_limit_seconds =
        static_cast<std::int64_t>(policy.min_history_age_hours) * 3600LL;
    for (const auto& c : commits) {
        if (merge_closure.contains(c.id) || protected_set.contains(c.id) ||
            marked_set.contains(c.id)) {
            continue;
        }
        const auto depth_it = shortest_depth.find(c.id);
        if (depth_it == shortest_depth.end() ||
            depth_it->second < policy.min_history_depth) {
            continue;
        }
        const auto child_it = children_by_id.find(c.id);
        if (child_it == children_by_id.end() || child_it->second.empty()) {
            continue;
        }
        if (c.commit.created_at <= 0) {
            continue;
        }
        std::int64_t superseded_at = 0;
        bool valid_children_time = true;
        for (const auto* child : child_it->second) {
            if (child->commit.created_at <= 0) {
                valid_children_time = false;
                break;
            }
            superseded_at = std::max(superseded_at, child->commit.created_at);
        }
        if (!valid_children_time || superseded_at > effective_now ||
            (effective_now - superseded_at) < age_limit_seconds) {
            continue;
        }
        prunable.insert(c.id);
    }
    if (prunable.empty()) {
        return std::unexpected(NoPrune{"no commits reached retention limits"});
    }

    std::unordered_set<std::string_view> retained;
    std::map<std::string_view, std::uint64_t> anchor_heights;
    std::vector<std::string_view> frontier_walk;
    for (const auto head_id : logical_heads) {
        if (retained.insert(head_id).second) {
            frontier_walk.push_back(head_id);
        }
    }
    for (const auto marked_id : marked_set) {
        if (retained.insert(marked_id).second) {
            frontier_walk.push_back(marked_id);
        }
    }
    while (!frontier_walk.empty()) {
        const auto cur_id = frontier_walk.back();
        frontier_walk.pop_back();
        const auto cur_it = by_id.find(cur_id);
        if (cur_it == by_id.end()) {
            continue;
        }
        const auto& cur = *cur_it->second;
        if (current_anchor_set.contains(cur.id)) {
            anchor_heights.emplace(cur.id, cur.commit.height);
            continue;
        }
        const bool all_parents_prunable =
            !cur.commit.parents.empty() &&
            std::ranges::all_of(cur.commit.parents, [&](std::string_view p) {
                return prunable.contains(p);
            });
        if (all_parents_prunable) {
            anchor_heights.emplace(cur.id, cur.commit.height);
            continue;
        }
        for (const auto& p : cur.commit.parents) {
            if (prunable.contains(p)) {
                if (const auto parent_it = by_id.find(p);
                    parent_it != by_id.end()) {
                    retained.insert(p);
                    anchor_heights.emplace(p, parent_it->second->commit.height);
                }
            } else if (by_id.contains(p) && retained.insert(p).second) {
                frontier_walk.push_back(p);
            }
        }
    }

    PrunePlan plan;
    for (const auto& c : commits) {
        if (!retained.contains(c.id)) {
            plan.prunable_commits.push_back(c.id);
        }
    }
    if (plan.prunable_commits.empty() || anchor_heights.empty()) {
        return std::unexpected(NoPrune{"no commits reached retention limits"});
    }
    if (anchor_heights.size() > maximum_anchor_count) {
        return std::unexpected(
            NoPrune{"planned anchor count exceeds retention limit"});
    }
    std::ranges::sort(plan.prunable_commits);
    plan.anchors.reserve(anchor_heights.size());
    for (const auto& [id, height] : anchor_heights) {
        plan.anchors.push_back(
            Anchor{.commit_id = std::string{id}, .height = height});
    }
    return plan;
}

} // namespace kasumi::application::history_storage::retention
