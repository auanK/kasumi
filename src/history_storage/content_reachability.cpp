#include "history_storage/content_reachability.hpp"

#include "history_storage/detail.hpp"
#include "history_storage/remote_layout.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/pack.hpp"
#include "platform/private_storage.hpp"

#include <algorithm>
#include <map>
#include <new>
#include <set>
#include <utility>

namespace kasumi::application::history_storage {
namespace {

constexpr std::size_t maximum_content_object_count = 1'000'000;

struct ReferencedContent {
    std::string remote_id;
    std::string plaintext_hash;
    ContentObjectKind kind = ContentObjectKind::LooseFile;
    std::uint64_t size = 0;
    std::vector<ContentReference> references;
};

std::unexpected<Error> ws_fail(std::string detail) {
    return std::unexpected(
        detail::error(ErrorCode::WorkspaceFailure, std::move(detail)));
}

std::expected<void, Error> check_temp_file(const std::filesystem::path& path,
                                           bool remove_if_present,
                                           std::string_view detail) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if ((remove_if_present && error == std::errc::no_such_file_or_directory) ||
        status.type() == std::filesystem::file_type::not_found) {
        return remove_if_present ? std::expected<void, Error>{}
                                 : ws_fail(std::string{detail});
    }
    if (error || std::filesystem::is_symlink(status) ||
        !std::filesystem::is_regular_file(status)) {
        return ws_fail(error ? std::string{detail} + ": " + error.message()
                             : std::string{detail});
    }
    if (remove_if_present && !std::filesystem::remove(path, error) && error) {
        return ws_fail("failed to remove temporary file: " + error.message());
    }
    return {};
}

std::expected<void, Error>
remove_temp_pair(const std::filesystem::path& enc,
                 const std::filesystem::path& plain) {
    for (const auto& path : {enc, plain}) {
        std::error_code error;
        std::filesystem::remove(path, error);
        if (error) {
            return ws_fail("failed to remove temporary file: " +
                           error.message());
        }
    }
    return {};
}

ContentObjectKind kind_from_purpose(crypto::FilePurpose purpose) noexcept {
    switch (purpose) {
        case crypto::FilePurpose::LooseFile:
            return ContentObjectKind::LooseFile;
        case crypto::FilePurpose::Chunk:
            return ContentObjectKind::Chunk;
        case crypto::FilePurpose::Anchor:
            return ContentObjectKind::Anchor;
        case crypto::FilePurpose::Pack:
            return ContentObjectKind::Pack;
        case crypto::FilePurpose::History:
        case crypto::FilePurpose::Head:
        case crypto::FilePurpose::Activity:
            return ContentObjectKind::Any;
    }
    return ContentObjectKind::Any;
}

} // namespace

std::expected<ContentAuditResult, Error>
audit_content_object(transport::Transport& storage,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     std::string_view content_id,
                     std::optional<std::string_view> expected_plaintext_hash,
                     std::optional<std::uint64_t> expected_size,
                     const std::filesystem::path& workspace,
                     std::size_t sequence,
                     ContentObjectKind expected_kind,
                     const std::filesystem::path* retain_plaintext_at) {
    const auto encrypted =
        workspace / ("content-" + std::to_string(sequence) + ".enc");
    const auto plaintext =
        retain_plaintext_at != nullptr
            ? *retain_plaintext_at
            : workspace / ("content-" + std::to_string(sequence) + ".plain");
    for (const auto& path : {encrypted, plaintext}) {
        if (auto ok =
                check_temp_file(path, true, "temporary file has invalid type");
            !ok) {
            return std::unexpected(ok.error());
        }
    }

    const auto downloaded = transport::get(storage, content_id, encrypted);
    if (!downloaded) {
        if (auto cleaned = remove_temp_pair(encrypted, plaintext); !cleaned) {
            return std::unexpected(cleaned.error());
        }
        if (downloaded.error().code == transport::ErrorCode::ObjectNotFound) {
            return ContentAuditResult{.state = ContentObjectState::Missing};
        }
        return std::unexpected(detail::transport_error(downloaded.error()));
    }
    if (auto ok =
            check_temp_file(encrypted, false, "invalid temporary download");
        !ok) {
        return std::unexpected(ok.error());
    }

    const auto layout = derive_remote_layout(key);
    ContentAuditResult result{.state = ContentObjectState::Corrupt};
    const auto header_info = crypto::inspect_file_header(encrypted, key);
    if (header_info && header_info->authenticated) {
        const auto detected = kind_from_purpose(header_info->purpose);
        result.detected_kind = detected;
        const bool kind_allowed =
            detected != ContentObjectKind::Any &&
            (expected_kind == ContentObjectKind::Any ||
             expected_kind == detected);
        if (kind_allowed) {
            std::optional<Hash> expected_hash_parsed;
            bool hash_syntax_ok = true;
            if (expected_plaintext_hash) {
                auto parsed = hash_from_hex(*expected_plaintext_hash);
                if (!parsed) {
                    hash_syntax_ok = false;
                } else {
                    expected_hash_parsed = *parsed;
                }
            }

            if (hash_syntax_ok &&
                (detected == ContentObjectKind::LooseFile ||
                 detected == ContentObjectKind::Chunk)) {
                if (crypto::decrypt_file(
                        encrypted, plaintext, key, header_info->purpose)) {
                    if (auto ok = check_temp_file(
                            plaintext,
                            false,
                            "file is not regular for verification");
                        !ok) {
                        return std::unexpected(ok.error());
                    }
                    std::error_code plain_size_error;
                    const auto plain_size =
                        std::filesystem::file_size(plaintext, plain_size_error);
                    if (plain_size_error) {
                        return ws_fail("could not read file size: " +
                                       plain_size_error.message());
                    }
                    const auto actual_hash =
                        crypto::content::hash_file(plaintext);
                    if (!actual_hash) {
                        return ws_fail(actual_hash.error());
                    }
                    const auto actual_hex = hash_hex(*actual_hash);
                    const auto expected_remote_id = content_object(
                        layout, crypto::content_identifier(key, *actual_hash));
                    if ((!expected_size || plain_size == *expected_size) &&
                        (!expected_plaintext_hash ||
                         actual_hex == *expected_plaintext_hash) &&
                        expected_remote_id == content_id) {
                        result.state = ContentObjectState::Present;
                        result.plaintext_hash = actual_hex;
                        result.size = plain_size;
                    }
                }
            } else if (hash_syntax_ok && detected == ContentObjectKind::Pack) {
                Hash actual_pack_hash{};
                auto verified = crypto::pack::decrypt_and_verify_pack(
                    encrypted,
                    key,
                    expected_hash_parsed,
                    nullptr,
                    &actual_pack_hash);
                if (verified &&
                    content_object(
                        layout, crypto::pack_identifier(key, actual_pack_hash)) ==
                        content_id) {
                    std::uint64_t member_sum = 0;
                    for (const auto& member : *verified) {
                        member_sum += member.size;
                    }
                    result.state = ContentObjectState::Present;
                    result.plaintext_hash = hash_hex(actual_pack_hash);
                    result.size = member_sum;
                }
            } else if (hash_syntax_ok &&
                       detected == ContentObjectKind::Anchor) {
                auto verified = crypto::pack::load_verified_anchor(
                    encrypted, key, expected_hash_parsed);
                if (verified &&
                    (!expected_size ||
                     verified->metadata.file_size == *expected_size) &&
                    content_object(
                        layout,
                        crypto::anchor_identifier(
                            key, verified->metadata.file_hash)) == content_id) {
                    if (retain_plaintext_at != nullptr) {
                        const auto anchor_slice =
                            std::span<const std::uint8_t>{verified->plaintext}
                                .subspan(verified->payload_offset);
                        const std::string_view anchor_bytes{
                            reinterpret_cast<const char*>(anchor_slice.data()),
                            anchor_slice.size()};
                        auto written =
                            platform::private_storage::write_atomically(
                                plaintext, anchor_bytes);
                        if (!written) {
                            return std::unexpected(ws_fail(
                                "failed to write retained anchor payload: " +
                                written.error()));
                        }
                    }
                    result.state = ContentObjectState::Present;
                    result.plaintext_hash =
                        hash_hex(verified->metadata.file_hash);
                    result.size = verified->metadata.file_size;
                }
            }
        }
    }

    const bool keep_retained =
        retain_plaintext_at != nullptr &&
        result.state == ContentObjectState::Present &&
        (result.detected_kind == ContentObjectKind::LooseFile ||
         result.detected_kind == ContentObjectKind::Chunk ||
         result.detected_kind == ContentObjectKind::Anchor);
    const auto cleaned =
        keep_retained
            ? check_temp_file(encrypted, true, "invalid temporary download")
            : remove_temp_pair(encrypted, plaintext);
    if (!cleaned) {
        return std::unexpected(cleaned.error());
    }
    return result;
}

namespace {

ContentReachabilityResult
inventory_impl(transport::Transport& storage,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               std::optional<std::span<const std::string>> identifiers,
               const ReachabilityInventory& history_inventory,
               const std::filesystem::path& workspace_root,
               bool audit_payloads,
               bool include_references) {
    return detail::guard_alloc([&]() -> ContentReachabilityResult {
        if (!transport::valid(storage)) {
            return std::unexpected(
                detail::error(ErrorCode::InvalidInput, "invalid transport"));
        }
        detail::TemporaryWorkspace temporary{nullptr, detail::remove_workspace};
        if (audit_payloads) {
            auto ws = detail::make_workspace(workspace_root);
            if (!ws) {
                return std::unexpected(ws.error());
            }
            temporary = std::move(*ws);
        }

        const auto layout = derive_remote_layout(key);
        std::map<std::string, ReferencedContent> by_remote_id;
        for (const auto& commit : history_inventory.commits) {
            if (!commit.valid || !commit.reachable) {
                continue;
            }
            if (!commit.tree.has_value() ||
                !kasumi::valid_snapshot(commit.tree->tree, false)) {
                return std::unexpected(
                    detail::error(ErrorCode::InvalidCommit,
                                  "reachable commit has no valid tree"));
            }
            const auto record_object =
                [&](const std::string& remote_id,
                    const Hash& obj_hash,
                    ContentObjectKind kind,
                    std::string_view logical_path,
                    std::uint64_t ref_size) -> std::expected<void, Error> {
                auto [it, inserted] = by_remote_id.try_emplace(remote_id);
                auto& content = it->second;
                if (inserted) {
                    if (by_remote_id.size() > maximum_content_object_count) {
                        return std::unexpected(
                            detail::error(ErrorCode::LimitExceeded,
                                          "too many unique content objects"));
                    }
                    content.remote_id = remote_id;
                    content.plaintext_hash = hash_hex(obj_hash);
                    content.kind = kind;
                    content.size = ref_size;
                } else if (content.kind != kind ||
                           (kind != ContentObjectKind::Pack &&
                            content.size != ref_size)) {
                    return std::unexpected(
                        detail::error(ErrorCode::VerificationFailure,
                                      "content reference kind/sizes conflict"));
                }
                auto& refs = content.references;
                if (include_references &&
                    (refs.empty() ||
                     refs.back().commit_id != commit.commit_id ||
                     refs.back().path != logical_path ||
                     refs.back().size != ref_size)) {
                    refs.push_back(ContentReference{
                        .commit_id = commit.commit_id,
                        .path = std::string{logical_path},
                        .size = ref_size,
                    });
                }
                return {};
            };
            for (const auto& row : commit.tree->tree.rows) {
                if (row.is_directory) {
                    continue;
                }
                if (const auto* packed = history::find_packed_blob(
                        commit.tree->storage, row.hash)) {
                    const auto remote_id = content_object(
                        layout, crypto::pack_identifier(key, packed->pack_hash));
                    if (auto ok = record_object(remote_id,
                                                packed->pack_hash,
                                                ContentObjectKind::Pack,
                                                row.path,
                                                row.size);
                        !ok) {
                        return std::unexpected(ok.error());
                    }
                } else if (const auto* chunked = history::find_chunked_file(
                               commit.tree->storage, row.hash)) {
                    std::vector<crypto::pack::AnchorChunkDescriptor>
                        descriptors;
                    descriptors.reserve(chunked->chunks.size());
                    for (const auto& chunk : chunked->chunks) {
                        descriptors.push_back(
                            crypto::pack::AnchorChunkDescriptor{
                                .hash = chunk.hash,
                                .size = chunk.size,
                            });
                    }
                    const auto anchor_idx =
                        crypto::pack::select_anchor_chunk_index(descriptors);
                    if (!anchor_idx.has_value()) {
                        return std::unexpected(detail::error(
                            ErrorCode::InvalidCommit,
                            "chunked file manifest has no valid chunks"));
                    }
                    const auto anchor_remote_id = content_object(
                        layout, crypto::anchor_identifier(key, row.hash));
                    if (auto ok = record_object(anchor_remote_id,
                                                row.hash,
                                                ContentObjectKind::Anchor,
                                                row.path,
                                                row.size);
                        !ok) {
                        return std::unexpected(ok.error());
                    }
                    for (std::size_t idx = 0; idx < chunked->chunks.size();
                         ++idx) {
                        if (idx == *anchor_idx) {
                            continue;
                        }
                        const auto& chunk = chunked->chunks[idx];
                        const auto remote_id = content_object(
                            layout, crypto::content_identifier(key, chunk.hash));
                        if (auto ok = record_object(remote_id,
                                                    chunk.hash,
                                                    ContentObjectKind::Chunk,
                                                    row.path,
                                                    chunk.size);
                            !ok) {
                            return std::unexpected(ok.error());
                        }
                    }
                } else {
                    const auto remote_id = content_object(
                        layout, crypto::content_identifier(key, row.hash));
                    if (auto ok = record_object(remote_id,
                                                row.hash,
                                                ContentObjectKind::LooseFile,
                                                row.path,
                                                row.size);
                        !ok) {
                        return std::unexpected(ok.error());
                    }
                }
            }
        }

        std::vector<ReferencedContent> references;
        references.reserve(by_remote_id.size());
        for (auto& [unused, entry] : by_remote_id) {
            static_cast<void>(unused);
            references.push_back(std::move(entry));
        }

        std::vector<std::string> fallback_listing;
        if (!identifiers) {
            auto listing = detail::list_identifiers(storage);
            if (!listing) {
                return std::unexpected(listing.error());
            }
            fallback_listing = std::move(*listing);
        }
        const std::span<const std::string> listing_span =
            identifiers ? *identifiers
                        : std::span<const std::string>{fallback_listing};

        std::vector<std::string> physical;
        std::vector<std::string> unknown;
        if (!listing_span.empty()) {
            std::size_t object_count = 0;
            physical.reserve(listing_span.size());
            for (const auto& identifier : listing_span) {
                if (is_history_object(layout, identifier) ||
                    is_control_object(layout, identifier) ||
                    is_activity_object(layout, identifier)) {
                    continue;
                }
                if (++object_count > maximum_content_object_count) {
                    return std::unexpected(
                        detail::error(ErrorCode::LimitExceeded,
                                      "too many content storage objects"));
                }
                if (is_content_object(layout, identifier)) {
                    physical.push_back(identifier);
                } else {
                    unknown.push_back(identifier);
                }
            }
        }
        detail::sort_unique(physical);

        const auto is_referenced = [&](std::string_view id) {
            const auto it = std::ranges::lower_bound(
                references, id, {}, &ReferencedContent::remote_id);
            return it != references.end() && it->remote_id == id;
        };

        ContentReachabilityInventory result;
        result.reachable_content_ids.reserve(references.size());
        result.contents.reserve(references.size() + physical.size());

        std::size_t sequence = 0;
        auto audit =
            [&](std::string_view id,
                std::optional<std::string_view> plaintext_hash,
                std::optional<std::uint64_t> expected_size,
                ContentObjectKind expected_kind)
            -> std::expected<ContentObjectState, Error> {
            if (!audit_payloads) {
                return ContentObjectState::Present;
            }
            auto audited = audit_content_object(storage,
                                                key,
                                                id,
                                                plaintext_hash,
                                                expected_size,
                                                temporary->workspace.root,
                                                sequence++,
                                                expected_kind);
            if (!audited) {
                return std::unexpected(audited.error());
            }
            return audited->state;
        };

        for (auto& content : references) {
            auto& refs = content.references;
            std::ranges::sort(refs);
            refs.erase(std::ranges::unique(refs).begin(), refs.end());
            auto state = ContentObjectState::Missing;
            if (std::ranges::binary_search(physical, content.remote_id)) {
                auto audited =
                    audit(content.remote_id,
                          content.plaintext_hash,
                          content.kind == ContentObjectKind::Pack
                              ? std::nullopt
                              : std::optional<std::uint64_t>{content.size},
                          content.kind);
                if (!audited) {
                    return std::unexpected(audited.error());
                }
                state = *audited;
            }
            result.reachable_content_ids.push_back(content.remote_id);
            if (state == ContentObjectState::Missing) {
                result.missing_content_ids.push_back(content.remote_id);
            } else if (state == ContentObjectState::Corrupt) {
                result.corrupt_content_ids.push_back(content.remote_id);
            }
            result.contents.push_back(
                ContentEntry{.content_id = content.remote_id,
                             .state = state,
                             .reachable = true,
                             .references = std::move(content.references)});
        }

        for (const auto& content_id : physical) {
            if (is_referenced(content_id)) {
                continue;
            }
            result.orphan_content_ids.push_back(content_id);
            auto audited = audit(content_id,
                                 std::nullopt,
                                 std::nullopt,
                                 ContentObjectKind::Any);
            if (!audited) {
                return std::unexpected(audited.error());
            }
            if (*audited == ContentObjectState::Corrupt) {
                result.corrupt_content_ids.push_back(content_id);
            }
            result.contents.push_back(ContentEntry{.content_id = content_id,
                                                   .state = *audited,
                                                   .reachable = false,
                                                   .references = {}});
        }

        detail::sort_unique(unknown);
        detail::sort_unique(result.reachable_content_ids);
        detail::sort_unique(result.missing_content_ids);
        detail::sort_unique(result.corrupt_content_ids);
        detail::sort_unique(result.orphan_content_ids);
        result.unknown_storage_objects = std::move(unknown);
        std::ranges::sort(result.contents, {}, &ContentEntry::content_id);
        return result;
    });
}

} // namespace

ContentReachabilityResult inventory_content_reachability(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const ReachabilityInventory& history_inventory,
    const std::filesystem::path& workspace_root,
    bool audit_payloads,
    bool include_references) {
    return inventory_impl(storage,
                          key,
                          std::nullopt,
                          history_inventory,
                          workspace_root,
                          audit_payloads,
                          include_references);
}

ContentReachabilityResult inventory_content_reachability(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    std::span<const std::string> identifiers,
    const ReachabilityInventory& history_inventory,
    const std::filesystem::path& workspace_root,
    bool audit_payloads,
    bool include_references) {
    return inventory_impl(storage,
                          key,
                          identifiers,
                          history_inventory,
                          workspace_root,
                          audit_payloads,
                          include_references);
}

} // namespace kasumi::application::history_storage
