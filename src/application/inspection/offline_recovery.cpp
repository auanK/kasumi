#include "application/inspection/inspect.hpp"

#include "application/detail.hpp"
#include "application/inspection/content.hpp"
#include "application/inspection/destination.hpp"
#include "application/inspection/error.hpp"
#include "application/progress.hpp"
#include "core/hasher.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/pack.hpp"
#include "crypto/secure_memory.hpp"
#include "history_storage/remote_layout.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "platform/random.hpp"
#include "platform/workspace.hpp"
#include "runtime/vault.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <blake3.h>
#include <cctype>
#include <format>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace kasumi::application {
namespace {

constexpr auto kRecoveryOp = InspectionOperation::RemoteRestore;
constexpr std::size_t kMaximumRecoveryObjects = 1'000'000;

bool recovery_cancelled(std::stop_token stop_token) noexcept {
    return stop_token.stop_requested() || platform::cancellation::requested();
}

std::expected<runtime::vault::KeyBytes, InspectionError>
resolve_offline_credentials(const Credentials& credentials) {
    runtime::vault::KeyBytes key{};
    if (std::holds_alternative<NoCredentials>(credentials)) {
        return inspection::fail(
            kRecoveryOp,
            InspectionErrorCode::CredentialsRequired,
            "credentials are required for offline vault recovery");
    }
    if (const auto* hex = std::get_if<MasterKeyHex>(&credentials)) {
        auto decoded = runtime::vault::decode_hex(hex->value);
        if (!decoded) {
            return inspection::fail(kRecoveryOp,
                                    InspectionErrorCode::CredentialFailure,
                                    decoded.error().detail);
        }
        key = *decoded;
        crypto::secure_memory::wipe(decoded->data(), decoded->size());
        return key;
    }
    if (const auto* raw = std::get_if<MasterKeyBytes>(&credentials)) {
        key = raw->bytes;
        return key;
    }
    if (const auto* pair = std::get_if<PasswordPair>(&credentials)) {
        auto derived =
            runtime::vault::derive(pair->password, pair->salt_password);
        if (!derived) {
            return inspection::fail(kRecoveryOp,
                                    InspectionErrorCode::CredentialFailure,
                                    derived.error().detail);
        }
        key = *derived;
        crypto::secure_memory::wipe(derived->data(), derived->size());
        return key;
    }
    return inspection::fail(
        kRecoveryOp,
        InspectionErrorCode::CredentialsRequired,
        "unsupported credential variant");
}

std::string ascii_lower(std::string_view value) {
    std::string out(value);
    for (char& ch : out) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch + ('a' - 'A'));
        }
    }
    return out;
}

bool is_windows_reserved_stem(std::string_view name) noexcept {
    const auto dot = name.find('.');
    const auto stem = ascii_lower(
        dot == std::string_view::npos ? name : name.substr(0, dot));
    static constexpr std::array<std::string_view, 22> kReserved = {
        "con",  "prn",  "aux",  "nul",  "com1", "com2", "com3", "com4",
        "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3",
        "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    };
    return std::ranges::find(kReserved, stem) != kReserved.end();
}

std::string sanitize_recovery_basename(std::string_view raw_name) {
    auto cleaned = crypto::sanitize_aux_filename(raw_name);
    for (char& ch : cleaned) {
        switch (ch) {
            case '<':
            case '>':
            case ':':
            case '"':
            case '/':
            case '\\':
            case '|':
            case '?':
            case '*':
                ch = '_';
                break;
            default:
                break;
        }
    }
    while (!cleaned.empty() &&
           (cleaned.back() == ' ' || cleaned.back() == '\t' ||
            cleaned.back() == '.')) {
        cleaned.pop_back();
    }
    while (!cleaned.empty() &&
           (cleaned.front() == ' ' || cleaned.front() == '\t')) {
        cleaned.erase(cleaned.begin());
    }
    if (cleaned.empty() || cleaned == "." || cleaned == "..") {
        return {};
    }
    if (is_windows_reserved_stem(cleaned)) {
        cleaned.insert(cleaned.begin(), '_');
    }
    if (cleaned.size() > 240U) {
        cleaned.resize(240U);
        while (!cleaned.empty() &&
               (static_cast<unsigned char>(cleaned.back()) & 0xC0U) == 0x80U) {
            cleaned.pop_back();
        }
    }
    return cleaned;
}

std::string_view item_kind_tag(OfflineRecoveryItemKind kind) noexcept {
    switch (kind) {
        case OfflineRecoveryItemKind::LooseFile:
            return "loose";
        case OfflineRecoveryItemKind::PackMember:
            return "pack";
        case OfflineRecoveryItemKind::ChunkedAnchor:
            return "anchor";
    }
    return "object";
}

std::string truncate_utf8_prefix(std::string_view text,
                                 std::size_t max_bytes) {
    if (text.size() <= max_bytes) {
        return std::string{text};
    }
    std::size_t end = max_bytes;
    while (end > 0 &&
           (static_cast<unsigned char>(text[end - 1U]) & 0xC0U) == 0x80U) {
        --end;
    }
    if (end > 0 &&
        (static_cast<unsigned char>(text[end - 1U]) & 0x80U) != 0U) {
        const auto lead = static_cast<unsigned char>(text[end - 1U]);
        if ((lead & 0xE0U) == 0xC0U || (lead & 0xF0U) == 0xE0U ||
            (lead & 0xF8U) == 0xF0U) {
            --end;
        }
    }
    return std::string{text.substr(0, end)};
}

std::string disambiguate_filename(std::string_view base_name,
                                  std::string_view hash_hex,
                                  std::size_t suffix_len,
                                  std::size_t attempt) {
    const auto suffix_tag =
        "__" + std::string{hash_hex.substr(0, std::min(suffix_len, hash_hex.size()))} +
        (attempt > 0 ? "-" + std::to_string(attempt) : std::string{});
    const auto path_obj = platform::path::from_utf8(base_name);
    auto stem = platform::path::to_utf8(path_obj.stem());
    auto ext = platform::path::to_utf8(path_obj.extension());
    if (stem.empty()) {
        stem = std::string{base_name};
        ext.clear();
    }
    const std::size_t max_stem =
        240U > suffix_tag.size() + ext.size()
            ? 240U - suffix_tag.size() - ext.size()
            : 32U;
    stem = truncate_utf8_prefix(stem, max_stem);
    return stem + suffix_tag + ext;
}

struct RecoveryOutputTracker {
    std::set<std::pair<std::string, std::string>> seen_hash_and_base;
    std::unordered_set<std::string> claimed_paths_lower;
    bool destination_ready = false;

    std::optional<std::string> reserve_relative_path(
        OfflineRecoveryItemKind kind,
        std::string_view aux_filename,
        std::string_view logical_hash_hex,
        std::size_t& duplicate_count) {
        const auto sanitized = sanitize_recovery_basename(aux_filename);
        if (sanitized.empty()) {
            std::string candidate =
                std::string{"unnamed/"} + std::string{item_kind_tag(kind)} + "_" +
                std::string{logical_hash_hex.substr(
                    0, std::min<std::size_t>(16U, logical_hash_hex.size()))} +
                ".bin";
            const auto key =
                std::pair<std::string, std::string>{std::string{logical_hash_hex},
                                                    ascii_lower(candidate)};
            if (!seen_hash_and_base.insert(key).second) {
                ++duplicate_count;
                return std::nullopt;
            }
            std::size_t attempt = 0;
            while (!claimed_paths_lower.insert(ascii_lower(candidate)).second) {
                ++attempt;
                candidate =
                    std::string{"unnamed/"} + std::string{item_kind_tag(kind)} +
                    "_" +
                    std::string{logical_hash_hex.substr(
                        0, std::min<std::size_t>(16U, logical_hash_hex.size()))} +
                    "_" + std::to_string(attempt) + ".bin";
            }
            return candidate;
        }

        const auto dedup_key =
            std::pair<std::string, std::string>{std::string{logical_hash_hex},
                                                ascii_lower(sanitized)};
        if (!seen_hash_and_base.insert(dedup_key).second) {
            ++duplicate_count;
            return std::nullopt;
        }

        std::string candidate = sanitized;
        if (!claimed_paths_lower.insert(ascii_lower(candidate)).second) {
            candidate =
                disambiguate_filename(sanitized, logical_hash_hex, 8U, 0U);
            if (!claimed_paths_lower.insert(ascii_lower(candidate)).second) {
                std::size_t attempt = 0;
                do {
                    candidate = disambiguate_filename(
                        sanitized, logical_hash_hex, 16U, attempt++);
                } while (!claimed_paths_lower.insert(ascii_lower(candidate)).second);
            }
        }
        return candidate;
    }
};

std::expected<void, InspectionError>
ensure_destination_tree(const std::filesystem::path& destination,
                        const std::filesystem::path& target_parent,
                        bool& destination_ready) {
    if (!destination_ready) {
        std::error_code ec;
        if (!std::filesystem::exists(destination, ec) &&
            !std::filesystem::create_directory(destination, ec)) {
            return inspection::dest_fail(
                kRecoveryOp,
                "failed to create offline recovery destination directory");
        }
        const auto st = std::filesystem::symlink_status(destination, ec);
        if (ec || std::filesystem::is_symlink(st) ||
            platform::private_storage::is_reparse_or_symlink(destination) ||
            !std::filesystem::is_directory(st)) {
            return inspection::dest_fail(
                kRecoveryOp,
                "offline recovery destination is not a safe directory");
        }
        destination_ready = true;
    }

    if (target_parent != destination) {
        std::error_code ec;
        std::filesystem::create_directories(target_parent, ec);
        const auto st = std::filesystem::symlink_status(target_parent, ec);
        if (ec || std::filesystem::is_symlink(st) ||
            platform::private_storage::is_reparse_or_symlink(target_parent) ||
            !std::filesystem::is_directory(st)) {
            return inspection::dest_fail(
                kRecoveryOp,
                "offline recovery output subdirectory is not safe");
        }
    }
    return {};
}

bool is_path_within_destination(const std::filesystem::path& destination,
                                const std::filesystem::path& candidate) {
    const auto norm_dest = destination.lexically_normal();
    const auto norm_cand = candidate.lexically_normal();
    auto it = norm_cand.begin();
    for (auto d = norm_dest.begin(); d != norm_dest.end(); ++d, ++it) {
        if (it == norm_cand.end() || *it != *d) {
            return false;
        }
    }
    return it != norm_cand.end();
}

std::expected<void, InspectionError> install_recovered_bytes(
    const std::filesystem::path& destination,
    const std::filesystem::path& target,
    std::span<const std::uint8_t> bytes,
    bool& destination_ready) {
    if (!is_path_within_destination(destination, target)) {
        return inspection::dest_fail(
            kRecoveryOp, "recovered path escapes destination directory");
    }
    if (auto ready = ensure_destination_tree(
            destination, target.parent_path(), destination_ready);
        !ready) {
        return std::unexpected(ready.error());
    }
    const std::string_view view{
        reinterpret_cast<const char*>(bytes.data()), bytes.size()};
    if (auto wrote =
            platform::private_storage::write_atomically_without_overwrite(
                target, view);
        !wrote) {
        return inspection::dest_fail(kRecoveryOp, wrote.error().message);
    }
    return {};
}

std::expected<void, InspectionError> install_recovered_file(
    const std::filesystem::path& destination,
    const std::filesystem::path& staged_plain,
    const std::filesystem::path& target,
    bool& destination_ready) {
    if (!is_path_within_destination(destination, target)) {
        return inspection::dest_fail(
            kRecoveryOp, "recovered path escapes destination directory");
    }
    if (auto ready = ensure_destination_tree(
            destination, target.parent_path(), destination_ready);
        !ready) {
        return std::unexpected(ready.error());
    }
    return inspection::install_remote_file(staged_plain, target, kRecoveryOp);
}

struct PendingAnchor {
    std::string object_identifier;
    crypto::pack::AnchorMetadata metadata;
};

struct CandidateScanResult {
    std::vector<std::string> candidates;
    std::size_t skipped_history = 0;
    bool saw_foreign_k2_namespace = false;
};

std::expected<CandidateScanResult, InspectionError>
discover_candidates(transport::Transport& storage,
                    const history_storage::RemoteLayout& layout) {
    CandidateScanResult result;
    std::string_view trimmed_objects = layout.objects_prefix;
    while (trimmed_objects.ends_with('/')) {
        trimmed_objects.remove_suffix(1U);
    }
    if (!trimmed_objects.empty() && storage.storage.list_prefix != nullptr) {
        auto listed = transport::list(storage, trimmed_objects);
        if (listed) {
            if (listed->size() > kMaximumRecoveryObjects) {
                return inspection::obs_fail(
                    kRecoveryOp,
                    "remote objects exceed defensive recovery limit");
            }
            for (auto& id : *listed) {
                if (history_storage::is_content_object(layout, id)) {
                    result.candidates.push_back(std::move(id));
                } else if (history_storage::valid_hex_hash(id)) {
                    result.candidates.push_back(
                        history_storage::content_object(layout, id));
                }
            }
            std::ranges::sort(result.candidates);
            result.candidates.erase(
                std::ranges::unique(result.candidates).begin(),
                result.candidates.end());
        }
    }

    if (!result.candidates.empty()) {
        return result;
    }

    auto full_list = transport::list(storage);
    if (!full_list) {
        if (full_list.error().code == transport::ErrorCode::StorageNotFound) {
            return result;
        }
        return inspection::obs_fail(
            kRecoveryOp,
            "failed to list offline recovery source: " +
                transport::describe(full_list.error()));
    }
    if (full_list->size() > kMaximumRecoveryObjects) {
        return inspection::obs_fail(
            kRecoveryOp, "remote listing exceeds defensive recovery limit");
    }
    std::ranges::sort(*full_list);
    full_list->erase(std::ranges::unique(*full_list).begin(),
                     full_list->end());

    for (auto& id : *full_list) {
        if (history_storage::is_history_object(layout, id) ||
            history_storage::is_control_object(layout, id) ||
            history_storage::is_activity_object(layout, id)) {
            ++result.skipped_history;
            continue;
        }
        if (history_storage::is_content_object(layout, id)) {
            result.candidates.push_back(std::move(id));
            continue;
        }
        if (id.starts_with(layout.root_prefix) &&
            !id.starts_with(layout.objects_prefix)) {
            result.saw_foreign_k2_namespace = true;
            continue;
        }
        result.candidates.push_back(std::move(id));
    }
    return result;
}

} // namespace

std::expected<void, InspectionError>
validate_offline_recovery_destination(std::string_view destination_path,
                                      std::string_view source_location) {
    std::optional<std::filesystem::path> overlap_root;
    if (!source_location.empty() &&
        !transport::is_rclone_location(source_location)) {
        overlap_root = platform::path::from_utf8(source_location);
    }
    auto resolved = inspection::resolve_empty_destination_path(
        destination_path, overlap_root, kRecoveryOp);
    if (!resolved) {
        return std::unexpected(resolved.error());
    }
    return {};
}

std::expected<OfflineRecoveryReport, InspectionError>
recover_offline_vault(OfflineRecoveryInput input) {
    crypto::secure_memory::WipeGuard creds_guard{input.credentials};
    if (input.request.source_location.empty()) {
        wipe_credentials(input.credentials);
        return inspection::fail(kRecoveryOp,
                                InspectionErrorCode::InvalidRequest,
                                "offline recovery source is required");
    }
    if (auto valid_loc =
            transport::validate_transport_location(input.request.source_location);
        !valid_loc) {
        wipe_credentials(input.credentials);
        return inspection::fail(kRecoveryOp,
                                InspectionErrorCode::InvalidRequest,
                                valid_loc.error().message);
    }

    std::optional<std::filesystem::path> overlap_root;
    if (!transport::is_rclone_location(input.request.source_location)) {
        overlap_root = platform::path::from_utf8(input.request.source_location);
    }
    auto destination = inspection::resolve_empty_destination_path(
        input.request.destination_path, overlap_root, kRecoveryOp);
    if (!destination) {
        wipe_credentials(input.credentials);
        return std::unexpected(destination.error());
    }

    auto key = resolve_offline_credentials(input.credentials);
    wipe_credentials(input.credentials);
    if (!key) {
        return std::unexpected(key.error());
    }
    crypto::secure_memory::WipeGuard key_guard{*key};

    const auto layout = history_storage::derive_remote_layout(*key);

    auto storage = transport::open_transport(
        input.request.source_location,
        transport::TransportOptions{
            .forbidden_executable_root = *destination,
            .rclone_config = input.request.rclone_config,
            .bandwidth_limit = input.request.bandwidth_limit,
        });
    if (!storage) {
        return inspection::fail(
            kRecoveryOp,
            InspectionErrorCode::RuntimeFailure,
            "failed to open offline recovery source: " +
                transport::describe(storage.error()));
    }

    auto workspace = platform::create_workspace("offline-recovery");
    if (!workspace) {
        return inspection::dest_fail(
            kRecoveryOp, "failed to create offline recovery scratch workspace");
    }
    struct WorkspaceGuard {
        platform::Workspace& ws;
        ~WorkspaceGuard() noexcept {
            platform::cleanup_workspace(ws);
        }
    } ws_guard{*workspace};

    ProgressMeter progress{input.on_progress, *storage};
    begin_progress_phase(progress, Activity::Listing, 0);

    auto discovered = discover_candidates(*storage, layout);
    if (!discovered) {
        return std::unexpected(discovered.error());
    }

    OfflineRecoveryReport report{
        .dry_run = input.request.dry_run,
        .source_location = input.request.source_location,
        .destination_path = platform::path::to_utf8(*destination),
        .skipped_history_objects = discovered->skipped_history,
    };

    if (discovered->candidates.empty() && discovered->saw_foreign_k2_namespace) {
        return inspection::fail(
            kRecoveryOp,
            InspectionErrorCode::CredentialFailure,
            "provided master key or passphrase does not match K2 objects in "
            "source");
    }

    RecoveryOutputTracker tracker;
    std::unordered_map<std::string, std::string> chunk_map;
    std::vector<PendingAnchor> pending_anchors;
    bool any_k2_header_seen = discovered->saw_foreign_k2_namespace;
    bool any_authenticated_object = false;

    const auto staged_enc = workspace->root / "object.enc";
    const auto staged_plain = workspace->root / "object.plain";
    const auto remove_staged = [&] {
        std::error_code ec;
        std::filesystem::remove(staged_enc, ec);
        std::filesystem::remove(staged_plain, ec);
    };

    begin_progress_phase(
        progress, Activity::Downloading, discovered->candidates.size());

    for (const auto& id : discovered->candidates) {
        if (recovery_cancelled(input.stop_token)) {
            return inspection::obs_fail(kRecoveryOp,
                                        "offline recovery cancelled by user");
        }
        remove_staged();
        ++report.objects_scanned;

        auto got = transport::get(*storage, id, staged_enc);
        if (!got) {
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = id,
                .kind = "io_error",
                .detail = "failed to download object: " +
                          transport::describe(got.error()),
            });
            progress_add(progress.work);
            continue;
        }

        const auto hdr = crypto::inspect_file_header(staged_enc, *key);
        if (!hdr) {
            ++report.skipped_non_vault_objects;
            remove_staged();
            progress_add(progress.work);
            continue;
        }
        if (!hdr->authenticated) {
            any_k2_header_seen = true;
            if (history_storage::is_content_object(layout, id)) {
                report.issues.push_back(OfflineRecoveryIssue{
                    .object_identifier = id,
                    .kind = "corrupted_object",
                    .detail =
                        "object header failed cryptographic authentication",
                });
            } else {
                ++report.skipped_non_vault_objects;
            }
            remove_staged();
            progress_add(progress.work);
            continue;
        }

        any_authenticated_object = true;

        switch (hdr->purpose) {
            case crypto::FilePurpose::History:
            case crypto::FilePurpose::Head:
            case crypto::FilePurpose::Activity:
                ++report.skipped_history_objects;
                break;

            case crypto::FilePurpose::Chunk: {
                if (auto cid = history_storage::parse_content_object(layout, id)) {
                    chunk_map.emplace(std::move(*cid), id);
                } else {
                    blake3_hasher hasher;
                    blake3_hasher_init(&hasher);
                    crypto::secure_memory::WipeGuard hg{hasher};
                    const bool ok = crypto::decrypt_file_to_sink(
                        staged_enc,
                        *key,
                        [&](std::span<const std::uint8_t> slab) {
                            if (!slab.empty()) {
                                blake3_hasher_update(
                                    &hasher, slab.data(), slab.size());
                            }
                            return true;
                        },
                        crypto::FilePurpose::Chunk);
                    if (!ok) {
                        report.issues.push_back(OfflineRecoveryIssue{
                            .object_identifier = id,
                            .kind = "corrupted_object",
                            .detail = "chunk failed cryptographic authentication",
                        });
                    } else {
                        Hash chunk_hash{};
                        blake3_hasher_finalize(
                            &hasher,
                            reinterpret_cast<std::uint8_t*>(chunk_hash.data()),
                            chunk_hash.size());
                        chunk_map.emplace(
                            crypto::content_identifier(*key, chunk_hash), id);
                    }
                }
                break;
            }

            case crypto::FilePurpose::LooseFile: {
                std::optional<platform::private_storage::PrivateOutputFile> out;
                if (!input.request.dry_run) {
                    auto created =
                        platform::private_storage::create_private_file(
                            staged_plain);
                    if (!created) {
                        remove_staged();
                        return inspection::dest_fail(
                            kRecoveryOp,
                            "failed to open temporary recovery staging file");
                    }
                    out = std::move(*created);
                }

                blake3_hasher hasher;
                blake3_hasher_init(&hasher);
                crypto::secure_memory::WipeGuard hg{hasher};
                std::uint64_t plain_size = 0;
                std::string aux_name;
                bool write_failed = false;

                const bool ok = crypto::decrypt_file_to_sink(
                    staged_enc,
                    *key,
                    [&](std::span<const std::uint8_t> slab) {
                        if (!slab.empty()) {
                            blake3_hasher_update(
                                &hasher, slab.data(), slab.size());
                            plain_size += slab.size();
                            if (out &&
                                !platform::private_storage::write_private_file(
                                    *out, slab.data(), slab.size())) {
                                write_failed = true;
                                return false;
                            }
                        }
                        return true;
                    },
                    crypto::FilePurpose::LooseFile,
                    std::nullopt,
                    nullptr,
                    &aux_name);

                if (out) {
                    if (!ok || write_failed ||
                        !platform::private_storage::flush_and_close_private_file(
                            *out)) {
                        static_cast<void>(platform::private_storage::
                                              remove_private_file_if_owned(*out));
                        if (write_failed) {
                            remove_staged();
                            return inspection::dest_fail(
                                kRecoveryOp,
                                "failed to write recovered loose file");
                        }
                        report.issues.push_back(OfflineRecoveryIssue{
                            .object_identifier = id,
                            .kind = "corrupted_object",
                            .detail =
                                "loose file failed cryptographic authentication",
                        });
                        break;
                    }
                } else if (!ok) {
                    report.issues.push_back(OfflineRecoveryIssue{
                        .object_identifier = id,
                        .kind = "corrupted_object",
                        .detail =
                            "loose file failed cryptographic authentication",
                    });
                    break;
                }

                Hash digest{};
                blake3_hasher_finalize(
                    &hasher,
                    reinterpret_cast<std::uint8_t*>(digest.data()),
                    digest.size());
                const auto lhex = hash_hex(digest);
                const auto rel_path = tracker.reserve_relative_path(
                    OfflineRecoveryItemKind::LooseFile,
                    aux_name,
                    lhex,
                    report.duplicate_contents_deduplicated);
                if (!rel_path) {
                    break;
                }
                if (!input.request.dry_run) {
                    const auto target =
                        *destination / platform::path::from_utf8(*rel_path);
                    if (auto installed = install_recovered_file(
                            *destination,
                            staged_plain,
                            target,
                            tracker.destination_ready);
                        !installed) {
                        remove_staged();
                        return std::unexpected(installed.error());
                    }
                }
                ++report.loose_files_recovered;
                report.total_recovered_bytes += plain_size;
                report.recovered_files.push_back(OfflineRecoveryFileInfo{
                    .kind = OfflineRecoveryItemKind::LooseFile,
                    .object_identifier = id,
                    .aux_filename = std::move(aux_name),
                    .output_relative_path = *rel_path,
                    .logical_hash = lhex,
                    .size = plain_size,
                });
                break;
            }

            case crypto::FilePurpose::Pack: {
                auto pack = crypto::pack::load_verified_pack(
                    staged_enc, *key, std::nullopt);
                if (!pack) {
                    report.issues.push_back(OfflineRecoveryIssue{
                        .object_identifier = id,
                        .kind = "corrupted_object",
                        .detail = pack.error(),
                    });
                    break;
                }
                for (const auto& member : pack->members) {
                    const auto slice = crypto::pack::find_verified_pack_member(
                        *pack, member.hash);
                    if (!slice || slice->size() != member.size) {
                        report.issues.push_back(OfflineRecoveryIssue{
                            .object_identifier = id,
                            .kind = "corrupted_object",
                            .detail = "pack member failed verification",
                        });
                        continue;
                    }
                    const auto lhex = hash_hex(member.hash);
                    const auto rel_path = tracker.reserve_relative_path(
                        OfflineRecoveryItemKind::PackMember,
                        member.aux_filename,
                        lhex,
                        report.duplicate_contents_deduplicated);
                    if (!rel_path) {
                        continue;
                    }
                    if (!input.request.dry_run) {
                        const auto target =
                            *destination / platform::path::from_utf8(*rel_path);
                        if (auto installed = install_recovered_bytes(
                                *destination,
                                target,
                                *slice,
                                tracker.destination_ready);
                            !installed) {
                            remove_staged();
                            return std::unexpected(installed.error());
                        }
                    }
                    ++report.pack_members_recovered;
                    report.total_recovered_bytes += member.size;
                    report.recovered_files.push_back(OfflineRecoveryFileInfo{
                        .kind = OfflineRecoveryItemKind::PackMember,
                        .object_identifier = id,
                        .aux_filename = member.aux_filename,
                        .output_relative_path = *rel_path,
                        .logical_hash = lhex,
                        .size = member.size,
                    });
                }
                break;
            }

            case crypto::FilePurpose::Anchor: {
                auto anchor = crypto::pack::load_verified_anchor(
                    staged_enc, *key, std::nullopt);
                if (!anchor) {
                    report.issues.push_back(OfflineRecoveryIssue{
                        .object_identifier = id,
                        .kind = "corrupted_object",
                        .detail = anchor.error(),
                    });
                    break;
                }
                pending_anchors.push_back(PendingAnchor{
                    .object_identifier = id,
                    .metadata = std::move(anchor->metadata),
                });
                break;
            }
        }

        remove_staged();
        progress_add(progress.work);
    }

    if (!any_authenticated_object && any_k2_header_seen) {
        return inspection::fail(
            kRecoveryOp,
            InspectionErrorCode::CredentialFailure,
            "provided master key or passphrase does not match encrypted "
            "objects in source");
    }

    if (!pending_anchors.empty()) {
        begin_progress_phase(
            progress, Activity::Installing, pending_anchors.size());
    }

    for (const auto& anchor_item : pending_anchors) {
        if (recovery_cancelled(input.stop_token)) {
            return inspection::obs_fail(kRecoveryOp,
                                        "offline recovery cancelled by user");
        }
        const auto& meta = anchor_item.metadata;
        std::size_t missing_chunks = 0;
        std::vector<std::string> chunk_object_ids(meta.chunks.size());
        for (std::size_t ci = 0; ci < meta.chunks.size(); ++ci) {
            if (ci == meta.anchor_index) {
                continue;
            }
            const auto cid =
                crypto::content_identifier(*key, meta.chunks[ci].hash);
            const auto it = chunk_map.find(cid);
            if (it == chunk_map.end()) {
                ++missing_chunks;
            } else {
                chunk_object_ids[ci] = it->second;
            }
        }

        if (missing_chunks > 0) {
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = anchor_item.object_identifier,
                .kind = "incomplete_anchor",
                .detail = std::format(
                    "missing {} of {} FastCDC chunks for '{}'",
                    missing_chunks,
                    meta.chunks.size(),
                    meta.aux_filename.empty() ? anchor_item.object_identifier
                                              : meta.aux_filename),
                .missing_chunks = missing_chunks,
            });
            progress_add(progress.work);
            continue;
        }

        const auto fhex = hash_hex(meta.file_hash);
        const auto rel_path = tracker.reserve_relative_path(
            OfflineRecoveryItemKind::ChunkedAnchor,
            meta.aux_filename,
            fhex,
            report.duplicate_contents_deduplicated);
        if (!rel_path) {
            progress_add(progress.work);
            continue;
        }

        if (input.request.dry_run) {
            ++report.chunked_files_recovered;
            report.total_recovered_bytes += meta.file_size;
            report.recovered_files.push_back(OfflineRecoveryFileInfo{
                .kind = OfflineRecoveryItemKind::ChunkedAnchor,
                .object_identifier = anchor_item.object_identifier,
                .aux_filename = meta.aux_filename,
                .output_relative_path = *rel_path,
                .logical_hash = fhex,
                .size = meta.file_size,
            });
            progress_add(progress.work);
            continue;
        }

        remove_staged();
        if (auto got = transport::get(
                *storage, anchor_item.object_identifier, staged_enc);
            !got) {
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = anchor_item.object_identifier,
                .kind = "io_error",
                .detail = "failed to re-fetch FastCDC anchor: " +
                          transport::describe(got.error()),
            });
            progress_add(progress.work);
            continue;
        }
        auto anchor = crypto::pack::load_verified_anchor(
            staged_enc, *key, meta.file_hash);
        remove_staged();
        if (!anchor) {
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = anchor_item.object_identifier,
                .kind = "corrupted_object",
                .detail = anchor.error(),
            });
            progress_add(progress.work);
            continue;
        }
        const auto anchor_bytes = crypto::pack::anchor_payload(*anchor);
        if (!anchor_bytes) {
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = anchor_item.object_identifier,
                .kind = "corrupted_object",
                .detail = "invalid FastCDC anchor payload bounds",
            });
            progress_add(progress.work);
            continue;
        }

        auto assembled =
            platform::private_storage::create_private_file(staged_plain);
        if (!assembled) {
            return inspection::dest_fail(
                kRecoveryOp, "failed to open temporary recovery assembly file");
        }
        const auto cleanup_assembled = [&] {
            static_cast<void>(
                platform::private_storage::remove_private_file_if_owned(
                    *assembled));
        };

        blake3_hasher file_hasher;
        blake3_hasher_init(&file_hasher);
        crypto::secure_memory::WipeGuard fg{file_hasher};
        std::uint64_t total_written = 0;
        bool assembly_failed = false;
        std::string failure_kind = "corrupted_object";
        std::string failure_detail;
        bool fatal_io_error = false;

        for (std::size_t ci = 0; ci < meta.chunks.size(); ++ci) {
            if (recovery_cancelled(input.stop_token)) {
                cleanup_assembled();
                return inspection::obs_fail(
                    kRecoveryOp, "offline recovery cancelled by user");
            }
            const auto& chunk_desc = meta.chunks[ci];
            if (ci == meta.anchor_index) {
                if (!anchor_bytes->empty()) {
                    blake3_hasher_update(
                        &file_hasher,
                        anchor_bytes->data(),
                        anchor_bytes->size());
                    if (!platform::private_storage::write_private_file(
                            *assembled,
                            anchor_bytes->data(),
                            anchor_bytes->size())) {
                        fatal_io_error = true;
                        assembly_failed = true;
                        break;
                    }
                    total_written += anchor_bytes->size();
                }
                continue;
            }

            if (auto got_chunk = transport::get(
                    *storage, chunk_object_ids[ci], staged_enc);
                !got_chunk) {
                assembly_failed = true;
                failure_kind = "io_error";
                failure_detail = "failed to download FastCDC chunk: " +
                                 transport::describe(got_chunk.error());
                break;
            }

            bool write_err = false;
            const bool chunk_ok = crypto::decrypt_file_to_sink(
                staged_enc,
                *key,
                [&](std::span<const std::uint8_t> slab) {
                    if (!slab.empty()) {
                        blake3_hasher_update(
                            &file_hasher, slab.data(), slab.size());
                        if (!platform::private_storage::write_private_file(
                                *assembled, slab.data(), slab.size())) {
                            write_err = true;
                            return false;
                        }
                        total_written += slab.size();
                    }
                    return true;
                },
                crypto::FilePurpose::Chunk,
                chunk_desc.size,
                &chunk_desc.hash);
            {
                std::error_code ec;
                std::filesystem::remove(staged_enc, ec);
            }

            if (write_err) {
                fatal_io_error = true;
                assembly_failed = true;
                break;
            }
            if (!chunk_ok) {
                assembly_failed = true;
                failure_kind = "corrupted_object";
                failure_detail = std::format(
                    "FastCDC chunk {} failed cryptographic authentication", ci);
                break;
            }
        }

        if (fatal_io_error) {
            cleanup_assembled();
            return inspection::dest_fail(
                kRecoveryOp, "failed to write reconstructed chunked file");
        }
        if (assembly_failed) {
            cleanup_assembled();
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = anchor_item.object_identifier,
                .kind = std::move(failure_kind),
                .detail = std::move(failure_detail),
            });
            progress_add(progress.work);
            continue;
        }

        Hash actual_hash{};
        blake3_hasher_finalize(
            &file_hasher,
            reinterpret_cast<std::uint8_t*>(actual_hash.data()),
            actual_hash.size());
        if (actual_hash != meta.file_hash || total_written != meta.file_size) {
            cleanup_assembled();
            report.issues.push_back(OfflineRecoveryIssue{
                .object_identifier = anchor_item.object_identifier,
                .kind = "corrupted_object",
                .detail =
                    "reconstructed file digest or size does not match anchor",
            });
            progress_add(progress.work);
            continue;
        }

        if (!platform::private_storage::flush_and_close_private_file(
                *assembled)) {
            cleanup_assembled();
            remove_staged();
            return inspection::dest_fail(
                kRecoveryOp, "failed to flush reconstructed chunked file");
        }

        const auto target = *destination / platform::path::from_utf8(*rel_path);
        if (auto installed = install_recovered_file(
                *destination,
                staged_plain,
                target,
                tracker.destination_ready);
            !installed) {
            remove_staged();
            return std::unexpected(installed.error());
        }
        remove_staged();

        ++report.chunked_files_recovered;
        report.total_recovered_bytes += meta.file_size;
        report.recovered_files.push_back(OfflineRecoveryFileInfo{
            .kind = OfflineRecoveryItemKind::ChunkedAnchor,
            .object_identifier = anchor_item.object_identifier,
            .aux_filename = meta.aux_filename,
            .output_relative_path = *rel_path,
            .logical_hash = fhex,
            .size = meta.file_size,
        });
        progress_add(progress.work);
    }

    if (!input.request.dry_run && !tracker.destination_ready) {
        static_cast<void>(ensure_destination_tree(
            *destination, *destination, tracker.destination_ready));
    }

    return report;
}

} // namespace kasumi::application
