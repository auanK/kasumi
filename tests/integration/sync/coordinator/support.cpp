#include "support.hpp"

#include "history_storage/history_storage.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/observation/state.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/coordinator/detail.hpp"
#include "application/sync/journal.hpp"
#include "core/hasher.hpp"
#include "core/history.hpp"
#include "core/node.hpp"
#include "core/operation.hpp"
#include "core/reconciliation/plan.hpp"
#include "core/transaction/types.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/physical_hash.hpp"
#include "kasumi/test/counting_transport.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/metadata.hpp"
#include "platform/path.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <map>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace kasumi::test::coordinator {
namespace {

void set_persisted_base(kasumi::reconciliation::Input& input,
                        const kasumi::Snapshot& base) {
    input.base_tree = base;
    input.base_commit_id = std::string(64, 'a');
    input.base_state_present = true;
    input.local_generation = 7;
    input.storage.tree = base;
    input.storage.generation = 7;
    input.storage.history_present = true;
    input.storage.history_root = std::string(64, 'e');
    input.storage.retention_id = std::string(64, 'd');
    input.storage.retention_sequence = 0;
    input.storage.retention_policy = kasumi::reconciliation::RetentionPolicy{
        .min_history_depth = 5, .min_history_age_hours = 6};
    input.storage.retention_anchors = {
        {.commit_id = input.base_commit_id, .height = input.local_generation}};
    input.storage.logical_heads = {input.base_commit_id};
    input.storage.reachable_commits = {kasumi::history::LoadedCommit{
        .id = input.base_commit_id,
        .commit = kasumi::history::Commit{.history_root = input.storage.history_root,
                                          .height = input.local_generation,
                                          .parents = {},
                                          .tree = base}}};
}

bool is_k2_head_id(std::string_view identifier) noexcept {
    return identifier.find("/heads/") != std::string_view::npos;
}

bool is_k2_commit_id(std::string_view identifier) noexcept {
    return identifier.find("/commits/") != std::string_view::npos;
}

std::expected<kasumi::TimestampNs, std::string>
read_canonical_mtime(const std::filesystem::path& path) {
    const auto mtime = kasumi::platform::metadata::last_write_time(path);
    if (!mtime) {
        return std::unexpected(mtime.error());
    }
    const auto ns = kasumi::platform::metadata::unix_nanoseconds(*mtime);
    if (!ns) {
        return std::unexpected(
            "timestamp outside representable unix nanosecond range");
    }
    return *ns;
}

void destroy_reobserve_state(void*) noexcept {
}

ReobserveTransportState* reobserve_state(void* context) {
    return static_cast<ReobserveTransportState*>(context);
}

kasumi::transport::Result reobserve_initialize(void* context) {
    auto* state = reobserve_state(context);
    {
        std::lock_guard lock(state->mutex);
        ++state->initialize_count;
        state->request_events.emplace_back("INITIALIZE");
    }
    return kasumi::transport::initialize(*state->base);
}

kasumi::transport::Result reobserve_put(void* context,
                                        const std::filesystem::path& source,
                                        std::string_view identifier) {
    auto* state = reobserve_state(context);
    const bool marker = is_k2_head_id(identifier);
    const bool commit = is_k2_commit_id(identifier);
    {
        std::unique_lock lock(state->mutex);
        ++state->put_count;
        state->request_events.emplace_back("PUT " + std::string{identifier});
        state->events.push_back(commit   ? "commit PUT"
                                : marker ? "head PUT"
                                         : "content PUT");
        if (commit) {
            if (state->fail_commit_put_ambiguous_absent) {
                return std::unexpected(kasumi::transport::Error{
                    .code = kasumi::transport::ErrorCode::Io,
                    .message =
                        "injected ambiguous commit put failure (absent)"});
            }
            state->commit_put_started = true;
            state->condition.notify_all();
        } else if (!marker && state->require_commit_overlap &&
                   !state->condition.wait_for(
                       lock, std::chrono::seconds{2}, [&] {
                           return state->commit_put_started;
                       })) {
            state->commit_overlap_timed_out = true;
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Timeout,
                .message = "commit upload did not overlap content upload"});
        }
    }
    return kasumi::transport::put(*state->base, source, identifier);
}

kasumi::transport::Result
reobserve_get(void* context,
              std::string_view identifier,
              const std::filesystem::path& destination) {
    auto* state = reobserve_state(context);
    {
        std::lock_guard lock(state->mutex);
        ++state->get_count;
        state->request_events.emplace_back("GET " + std::string{identifier});
        if (identifier == state->missing_get_identifier) {
            ++state->missing_content_get_count;
            return std::unexpected(kasumi::transport::Error{
                .code = state->missing_content_error,
                .message = "injected content GET failure"});
        }
        if (is_k2_head_id(identifier)) {
            ++state->marker_get_count;
            if (state->fail_head_verification_unknown) {
                return std::unexpected(kasumi::transport::Error{
                    .code = kasumi::transport::ErrorCode::Io,
                    .message = "injected unknown head readback failure"});
            }
            if (state->fail_head_verification) {
                return std::unexpected(kasumi::transport::Error{
                    .code = kasumi::transport::ErrorCode::Io,
                    .message = "injected head verification readback failure"});
            }
        } else if (is_k2_commit_id(identifier)) {
            ++state->commit_get_count;
            if (state->fail_commit_verification) {
                return std::unexpected(kasumi::transport::Error{
                    .code = kasumi::transport::ErrorCode::Io,
                    .message =
                        "injected commit verification readback failure"});
            }
        }
    }
    return kasumi::transport::get(*state->base, identifier, destination);
}

kasumi::transport::PresenceResult
reobserve_presence(void* context, std::string_view identifier) {
    auto* state = reobserve_state(context);
    {
        std::lock_guard lock(state->mutex);
        ++state->presence_count;
        state->request_events.emplace_back("PRESENCE " +
                                           std::string{identifier});
        if (identifier == state->forced_present_identifier) {
            return kasumi::transport::Presence::Present;
        }
    }
    return kasumi::transport::presence(*state->base, identifier);
}

kasumi::transport::ListingResult reobserve_list_prefix(void* context,
                                                       std::string_view prefix);

kasumi::transport::ControlReadBatchResponse reobserve_control_read_batch(
    void* context, const kasumi::transport::ControlReadBatchRequest& request) {
    auto* state = reobserve_state(context);
    kasumi::transport::ControlReadBatchResult result;
    for (const auto& prefix : request.list_prefixes) {
        auto listing = reobserve_list_prefix(context, prefix);
        if (!listing) {
            if (listing.error().code ==
                kasumi::transport::ErrorCode::StorageNotFound) {
                result.listings.emplace_back();
                continue;
            }
            return std::unexpected(listing.error());
        }
        result.listings.push_back(std::move(*listing));
    }

    std::string forced_present;
    {
        std::lock_guard lock(state->mutex);
        ++state->presence_batch_count;
        state->presence_count += request.presence_identifiers.size();
        state->request_events.emplace_back("PRESENCE BATCH");
        forced_present = state->forced_present_identifier;
    }
    result.presences.reserve(request.presence_identifiers.size());
    for (const auto& identifier : request.presence_identifiers) {
        if (!forced_present.empty() && identifier == forced_present) {
            result.presences.push_back(kasumi::transport::Presence::Present);
            continue;
        }
        auto presence = kasumi::transport::presence(*state->base, identifier);
        if (!presence) {
            return std::unexpected(presence.error());
        }
        result.presences.push_back(*presence);
    }
    return result;
}

kasumi::transport::ListingResult reobserve_list(void* context) {
    auto* state = reobserve_state(context);
    std::optional<std::size_t> mutation;
    {
        std::lock_guard lock(state->mutex);
        ++state->list_count;
        ++state->full_list_count;
        state->request_events.emplace_back("LIST <root>");
        if (state->remaining_mutations != 0) {
            --state->remaining_mutations;
            mutation = state->next_value++;
        }
    }
    if (mutation) {
        kasumi::test::write_text(state->local_file, std::to_string(*mutation));
    }
    return kasumi::transport::list(*state->base);
}

kasumi::transport::ListingResult
reobserve_list_prefix(void* context, std::string_view prefix) {
    auto* state = reobserve_state(context);
    std::optional<std::size_t> mutation;
    {
        std::unique_lock lock(state->mutex);
        ++state->list_count;
        ++state->prefix_list_count;
        state->listed_prefixes.emplace_back(prefix);
        state->request_events.emplace_back("LIST " + std::string{prefix});
        if (state->remaining_mutations != 0) {
            --state->remaining_mutations;
            mutation = state->next_value++;
        }
        const auto& layout = test_remote_layout();
        const auto heads_prefix =
            layout.heads_prefix.ends_with('/')
                ? layout.heads_prefix.substr(0, layout.heads_prefix.size() - 1)
                : layout.heads_prefix;
        const bool is_heads = prefix == heads_prefix;
        if (is_heads && state->require_local_change_overlap &&
            !state->condition.wait_for(lock, std::chrono::seconds{30}, [&] {
                return state->local_change_observed;
            })) {
            state->local_change_overlap_timed_out = true;
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Timeout,
                .message =
                    "local change was not observed during remote observation"});
        }
    }
    if (mutation) {
        kasumi::test::write_text(state->local_file, std::to_string(*mutation));
    }
    return kasumi::transport::list(*state->base, prefix);
}

std::expected<std::string, kasumi::transport::Error> reobserve_physical_hash(
    void* context, std::string_view identifier, std::string_view algorithm) {
    auto* state = reobserve_state(context);
    {
        std::unique_lock lock(state->mutex);
        ++state->physical_hash_count;
        state->request_events.emplace_back("HASH " + std::string{identifier});
        const bool is_head = is_k2_head_id(identifier);
        const bool is_commit = is_k2_commit_id(identifier);
        state->events.push_back(is_commit ? "commit verified"
                                : is_head ? "head verified"
                                          : "content verified");
        if (is_commit && state->fail_commit_verification) {
            return std::string("mismatched_commit_physical_hash");
        }
        if (is_head && state->fail_head_verification_unknown) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "injected unknown head hash failure"});
        }
        if (is_head && state->fail_head_verification) {
            return std::string("mismatched_head_physical_hash");
        }
        if (is_commit && state->on_commit_verified) {
            state->on_commit_verified();
        }
        if (is_commit) {
            state->commit_verification_started = true;
            state->condition.notify_all();
        } else if (!is_commit && !is_head && state->require_commit_overlap &&
                   !state->condition.wait_for(
                       lock, std::chrono::seconds{2}, [&] {
                           return state->commit_verification_started;
                       })) {
            state->commit_overlap_timed_out = true;
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Timeout,
                .message = "commit verification did not overlap content "
                           "verification"});
        }
    }
    if (!state->storage_root.empty()) {
        auto hash = kasumi::crypto::physical::hash_file(
            state->storage_root / std::filesystem::path{identifier}, algorithm);
        if (hash) {
            return *hash;
        }
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io, .message = hash.error()});
    }
    return kasumi::transport::physical_hash(
        *state->base, identifier, algorithm);
}

kasumi::transport::RemovalResult reobserve_remove(void* context,
                                                  std::string_view identifier) {
    auto* state = reobserve_state(context);
    {
        std::lock_guard lock(state->mutex);
        ++state->remove_count;
        state->request_events.emplace_back("DELETE " + std::string{identifier});
        state->events.emplace_back("parent marker DELETE");
    }
    return kasumi::transport::remove(*state->base, identifier);
}

void destroy_ambiguous_state(void* context) noexcept {
    delete static_cast<AmbiguousPublicationState*>(context);
}

AmbiguousPublicationState* ambiguous_state(void* context) {
    return static_cast<AmbiguousPublicationState*>(context);
}

bool ambiguous_marker(std::string_view identifier) {
    return is_k2_head_id(identifier);
}

bool ambiguous_content(std::string_view identifier) {
    return kasumi::test::is_content_identifier(identifier);
}

kasumi::transport::Result ambiguous_initialize(void*) {
    return {};
}

kasumi::transport::Result ambiguous_put(void* context,
                                        const std::filesystem::path& source,
                                        std::string_view identifier) {
    auto* state = ambiguous_state(context);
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
    if (!input && !bytes.empty()) {
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "source read failed"});
    }
    std::lock_guard lock(state->mutex);
    ++state->put_count;
    state->put_identifiers.emplace_back(identifier);
    if (ambiguous_content(identifier)) {
        ++state->content_put_count;
    }
    if (ambiguous_marker(identifier) && state->fail_marker_put) {
        if (state->persist_marker_on_failure) {
            state->objects[std::string{identifier}] = std::move(bytes);
        }
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected marker publication failure"});
    }
    if (ambiguous_content(identifier)) {
        switch (state->upload_corruption) {
            case AmbiguousPublicationState::UploadCorruption::Truncated:
                bytes.resize(bytes.size() / 2);
                break;
            case AmbiguousPublicationState::UploadCorruption::Altered:
                if (!bytes.empty()) {
                    bytes[bytes.size() / 2] ^= 0x80U;
                }
                break;
            case AmbiguousPublicationState::UploadCorruption::DecryptFailure:
                if (!bytes.empty()) {
                    bytes[bytes.size() / 2] ^= 0x40U;
                }
                break;
            case AmbiguousPublicationState::UploadCorruption::OtherContent:
                bytes = state->replacement_object;
                break;
            case AmbiguousPublicationState::UploadCorruption::TooLarge:
                bytes.push_back(0xA5U);
                break;
            case AmbiguousPublicationState::UploadCorruption::MissingOnGet:
                break;
            case AmbiguousPublicationState::UploadCorruption::
                PlaintextSizeMismatch:
                bytes = state->replacement_object;
                break;
            case AmbiguousPublicationState::UploadCorruption::None:
                break;
        }
    }
    state->objects[std::string{identifier}] = std::move(bytes);
    if (ambiguous_content(identifier) &&
        state->upload_corruption ==
            AmbiguousPublicationState::UploadCorruption::MissingOnGet) {
        state->objects.erase(std::string{identifier});
    }
    if (ambiguous_content(identifier) &&
        (std::exchange(state->fail_content_put_after_store, false) ||
         (state->fail_content_put_at != 0 &&
          state->content_put_count >= state->fail_content_put_at))) {
        state->fail_content_put_at = 0;
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected ambiguous content put"});
    }
    return {};
}

kasumi::transport::Result
ambiguous_get(void* context,
              std::string_view identifier,
              const std::filesystem::path& destination) {
    auto* state = ambiguous_state(context);
    std::vector<std::uint8_t> bytes;
    std::function<void()> head_verified_callback;
    std::function<kasumi::transport::Result()> content_callback;
    {
        std::lock_guard lock(state->mutex);
        ++state->get_count;
        if (ambiguous_marker(identifier) && state->fail_marker_get) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "injected marker readback failure"});
        }
        if (ambiguous_content(identifier) && state->fail_content_get) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::Io,
                .message = "injected content read failure"});
        }
        const auto found = state->objects.find(std::string{identifier});
        if (found == state->objects.end()) {
            return std::unexpected(kasumi::transport::Error{
                .code = kasumi::transport::ErrorCode::ObjectNotFound,
                .message = "object missing"});
        }
        bytes = found->second;
        if (ambiguous_content(identifier)) {
            content_callback = state->on_content_get;
        }
        if (ambiguous_marker(identifier) && state->on_head_verified &&
            !state->head_verified_callback_fired) {
            state->head_verified_callback_fired = true;
            head_verified_callback = state->on_head_verified;
        }
    }
    std::error_code error;
    std::filesystem::create_directories(destination.parent_path(), error);
    std::ofstream output(destination, std::ios::binary | std::ios::trunc);
    if (error || !output) {
        return std::unexpected(
            kasumi::transport::Error{.code = kasumi::transport::ErrorCode::Io,
                                     .message = "destination unavailable"});
    }
    output.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
    output.close();
    if (output && content_callback) {
        auto called = content_callback();
        if (!called)
            return called;
    }
    if (output && head_verified_callback) {
        head_verified_callback();
    }
    return output ? kasumi::transport::Result{}
                  : kasumi::transport::Result{
                        std::unexpect,
                        kasumi::transport::Error{
                            .code = kasumi::transport::ErrorCode::Io,
                            .message = "destination write failed"}};
}

kasumi::transport::PresenceResult
ambiguous_presence(void* context, std::string_view identifier) {
    auto* state = ambiguous_state(context);
    std::lock_guard lock(state->mutex);
    ++state->presence_count;
    state->presence_identifiers.emplace_back(identifier);
    return (state->claim_present_after_upload ||
            state->objects.contains(std::string{identifier}))
               ? kasumi::transport::Presence::Present
               : kasumi::transport::Presence::Absent;
}

kasumi::transport::ListingResult ambiguous_list(void* context) {
    auto* state = ambiguous_state(context);
    std::lock_guard lock(state->mutex);
    ++state->list_count;
    if (state->fail_list_at != 0 && state->list_count == state->fail_list_at) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected reachability inspection failure"});
    }
    std::vector<std::string> identifiers;
    for (const auto& [identifier, unused] : state->objects) {
        static_cast<void>(unused);
        identifiers.push_back(identifier);
    }
    return identifiers;
}

kasumi::transport::ListingResult
ambiguous_list_prefix(void* context, std::string_view prefix) {
    auto* state = ambiguous_state(context);
    std::lock_guard lock(state->mutex);
    ++state->list_count;
    if (state->fail_list_at != 0 && state->list_count == state->fail_list_at) {
        return std::unexpected(kasumi::transport::Error{
            .code = kasumi::transport::ErrorCode::Io,
            .message = "injected reachability inspection failure"});
    }
    const bool is_head = !state->head_listing_prefix.empty() &&
                         prefix == state->head_listing_prefix;
    if (is_head && state->scripted_head_listing_index <
                       state->scripted_head_listings.size()) {
        return state
            ->scripted_head_listings[state->scripted_head_listing_index++];
    }
    const auto full_prefix = std::string{prefix} + "/";
    std::vector<std::string> identifiers;
    for (const auto& [identifier, unused] : state->objects) {
        static_cast<void>(unused);
        if (identifier.starts_with(full_prefix)) {
            const auto name = identifier.substr(full_prefix.size());
            if (name.find('/') == std::string::npos) {
                identifiers.push_back(name);
            }
        }
    }
    return identifiers;
}

kasumi::transport::RemovalResult ambiguous_remove(void* context,
                                                  std::string_view identifier) {
    auto* state = ambiguous_state(context);
    std::lock_guard lock(state->mutex);
    ++state->remove_count;
    return state->objects.erase(std::string{identifier})
               ? kasumi::transport::Removal::Removed
               : kasumi::transport::Removal::AlreadyAbsent;
}

} // namespace

const kasumi::application::history_storage::RemoteLayout& test_remote_layout() {
    static const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    static const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    return layout;
}

kasumi::TimestampNs canonical_mtime(kasumi::TimestampNs value) {
    return value;
}

kasumi::TimestampNs canonical_mtime(std::filesystem::file_time_type value) {
    const auto ns = kasumi::platform::metadata::unix_nanoseconds(value);
    if (!ns) {
        throw std::runtime_error(
            "timestamp outside representable unix nanosecond range");
    }
    return *ns;
}

kasumi::TimestampNs canonical_mtime(const std::filesystem::path& path) {
    const auto res = read_canonical_mtime(path);
    if (!res) {
        throw std::runtime_error("failed to read canonical mtime for " +
                                 path.string() + ": " + res.error());
    }
    return *res;
}

std::string test_history_root(
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key) {
    constexpr std::string_view label = "test.coordinator.vault";
    return kasumi::hash_hex(kasumi::crypto::derive_identifier(
        key,
        kasumi::crypto::IdentifierPurpose::Namespace,
        std::span<const std::uint8_t>{
            reinterpret_cast<const std::uint8_t*>(label.data()),
            label.size()}));
}

kasumi::application::history_storage::retention::VerifiedRetention
set_test_genesis_retention(
    kasumi::transaction::Record& record,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key) {
    record.history_root = test_history_root(key);
    record.retention_min_history_depth = kasumi::application::history_storage::
        retention::default_min_history_depth;
    record.retention_min_history_age_hours = kasumi::application::
        history_storage::retention::default_min_history_age_hours;
    auto created = kasumi::application::history_storage::retention::
        make_genesis_retention(
            record.history_root,
            {.min_history_depth = record.retention_min_history_depth,
             .min_history_age_hours = record.retention_min_history_age_hours},
            record.commit_id,
            0,
            key);
    EXPECT_TRUE(created.has_value());
    if (!created) {
        return {};
    }
    record.retention_id = created->reference().retention_id;
    record.retention_sequence = 0;
    return *created;
}

#ifdef _WIN32

bool create_test_junction(const std::filesystem::path& link,
                          const std::filesystem::path& target,
                          std::error_code& error) {
    struct MountPointData {
        DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
        WORD data_length = 0;
        WORD reserved = 0;
        WORD substitute_offset = 0;
        WORD substitute_length = 0;
        WORD print_offset = 0;
        WORD print_length = 0;
        std::array<wchar_t, 2048> path_buffer{};
    } data;

    if (!CreateDirectoryW(link.c_str(), nullptr)) {
        error = std::error_code{static_cast<int>(GetLastError()),
                                std::system_category()};
        return false;
    }
    const auto substitute = std::wstring{L"\\??\\"} + target.wstring();
    const auto printed = target.wstring();
    const auto substitute_bytes = substitute.size() * sizeof(wchar_t);
    const auto print_bytes = printed.size() * sizeof(wchar_t);
    if (substitute_bytes + print_bytes + 2 * sizeof(wchar_t) >
        data.path_buffer.size() * sizeof(wchar_t)) {
        RemoveDirectoryW(link.c_str());
        error = std::make_error_code(std::errc::filename_too_long);
        return false;
    }
    data.substitute_length = static_cast<WORD>(substitute_bytes);
    data.print_offset = static_cast<WORD>(substitute_bytes + sizeof(wchar_t));
    data.print_length = static_cast<WORD>(print_bytes);
    data.data_length = static_cast<WORD>(
        8 + substitute_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t));
    std::memcpy(data.path_buffer.data(), substitute.data(), substitute_bytes);
    std::memcpy(reinterpret_cast<std::byte*>(data.path_buffer.data()) +
                    data.print_offset,
                printed.data(),
                print_bytes);

    const auto handle =
        CreateFileW(link.c_str(),
                    GENERIC_WRITE,
                    0,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = std::error_code{static_cast<int>(GetLastError()),
                                std::system_category()};
        RemoveDirectoryW(link.c_str());
        return false;
    }
    DWORD returned = 0;
    const auto configured =
        DeviceIoControl(handle,
                        FSCTL_SET_REPARSE_POINT,
                        &data,
                        static_cast<DWORD>(8 + data.data_length),
                        nullptr,
                        0,
                        &returned,
                        nullptr);
    const auto code = configured ? ERROR_SUCCESS : GetLastError();
    CloseHandle(handle);
    if (!configured) {
        RemoveDirectoryW(link.c_str());
        error = std::error_code{static_cast<int>(code), std::system_category()};
        return false;
    }
    error.clear();
    return true;
}

#endif

std::string save_recovery_record(
    const std::filesystem::path& profile,
    kasumi::transaction::Phase phase,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    std::string commit_id,
    std::string ciphertext_id,
    std::vector<std::string> parent_ids,
    std::string head_object_id,
    std::string history_root,
    std::string retention_id,
    std::uint64_t retention_sequence) {
    if (!std::filesystem::exists(profile) &&
        !std::filesystem::create_directories(profile)) {
        ADD_FAILURE() << "could not create profile";
        return {};
    }
    if (!std::filesystem::exists(profile / ".transactions") &&
        !std::filesystem::create_directories(profile / ".transactions")) {
        ADD_FAILURE() << "could not create transactions directory";
        return {};
    }
    auto record = kasumi::application::sync::journal::create_record(
        0, 0, kasumi::make_sync_plan({}, 0));
    EXPECT_TRUE(record.has_value());
    if (!record)
        return {};
    record->phase = phase;
    if (phase >= kasumi::transaction::Phase::CommitPrepared) {
        record->commit_id = std::move(commit_id);
        record->parent_ids = std::move(parent_ids);
        if (!history_root.empty() && !retention_id.empty()) {
            record->history_root = std::move(history_root);
            record->retention_id = std::move(retention_id);
            record->retention_sequence = retention_sequence;
            record->retention_min_history_depth =
                kasumi::application::history_storage::retention::
                    default_min_history_depth;
            record->retention_min_history_age_hours =
                kasumi::application::history_storage::retention::
                    default_min_history_age_hours;
            if (phase >= kasumi::transaction::Phase::CommitUploaded) {
                record->ciphertext_id = std::move(ciphertext_id);
            }
            if (phase >= kasumi::transaction::Phase::CommitVerified) {
                if (!head_object_id.empty()) {
                    record->head_object_id = std::move(head_object_id);
                } else {
                    const auto verified = set_test_genesis_retention(*record, key);
                    auto sealed = kasumi::application::history_storage::
                        retention::seal_head(
                            {.commit_id = record->commit_id,
                             .ciphertext_id = record->ciphertext_id,
                             .retention = verified.state},
                            key);
                    EXPECT_TRUE(sealed.has_value());
                    if (sealed) {
                        record->head_object_id = kasumi::application::
                            history_storage::head_object(
                                kasumi::application::history_storage::
                                    derive_remote_layout(key),
                                sealed->reference);
                    }
                }
            }
        } else {
            const auto verified = set_test_genesis_retention(*record, key);
            if (phase >= kasumi::transaction::Phase::CommitUploaded) {
                record->ciphertext_id = std::move(ciphertext_id);
            }
            if (phase >= kasumi::transaction::Phase::CommitVerified) {
                if (!head_object_id.empty()) {
                    record->head_object_id = std::move(head_object_id);
                } else {
                    auto sealed = kasumi::application::history_storage::
                        retention::seal_head(
                            {.commit_id = record->commit_id,
                             .ciphertext_id = record->ciphertext_id,
                             .retention = verified.state},
                            key);
                    EXPECT_TRUE(sealed.has_value());
                    if (sealed) {
                        record->head_object_id = kasumi::application::
                            history_storage::head_object(
                                kasumi::application::history_storage::
                                    derive_remote_layout(key),
                                sealed->reference);
                    }
                }
            }
        }
    }
    const auto paths = kasumi::application::sync::journal::make_paths(profile);
    EXPECT_TRUE(paths.has_value());
    if (!paths)
        return {};
    const auto saved =
        kasumi::application::sync::journal::save(*paths, *record, key);
    if (!saved) {
        ADD_FAILURE() << saved.error();
        return {};
    }
    auto workspace = kasumi::application::sync::coordinator::detail::
        create_transaction_workspace(profile, record->operation_id, key);
    EXPECT_TRUE(workspace.has_value())
        << (workspace ? "" : workspace.error().detail);
    if (!workspace) {
        return {};
    }
    return record->operation_id;
}

kasumi::runtime::RuntimeData
make_runtime(const std::filesystem::path& profile,
             const std::filesystem::path& local,
             const std::filesystem::path& storage) {
    return {.local_dir = local,
            .database_path = profile / "state.db",
            .key_path = profile / "key.bin",
            .storage_location = kasumi::platform::path::to_utf8(storage)};
}

std::string
remote_content_id(std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
                  std::string_view plaintext_hash) {
    return kasumi::application::history_storage::content_object(
        kasumi::application::history_storage::derive_remote_layout(key),
        kasumi::crypto::content_identifier(
            key, kasumi::hash_from_hex(plaintext_hash).value()));
}

CoordinatorEnv make_coordinator_env(std::string_view label,
                                    bool create_profile,
                                    std::string_view storage_name) {
    auto workspace = kasumi::test::make_temp_workspace(label);
    const auto profile = kasumi::test::workspace_path(workspace, "profile");
    const auto local = kasumi::test::workspace_path(workspace, "local");
    const auto storage_path =
        kasumi::test::workspace_path(workspace, storage_name);
    if (create_profile) {
        std::filesystem::create_directories(profile);
    }
    std::filesystem::create_directories(local);
    auto runtime_data = make_runtime(profile, local, storage_path);
    return {.workspace = std::move(workspace),
            .profile = profile,
            .local = local,
            .storage_path = storage_path,
            .runtime_data = std::move(runtime_data)};
}

std::optional<kasumi::transport::Transport>
open_initialized_storage(const std::filesystem::path& storage_path) {
    auto storage = kasumi::transport::open_transport(
        kasumi::platform::path::to_utf8(storage_path));
    if (!storage || !kasumi::transport::initialize(*storage)) {
        return std::nullopt;
    }
    return std::move(*storage);
}

kasumi::transport::Transport
make_reobserve_transport(ReobserveTransportState& state) {
    kasumi::transport::Transport result;
    result.state = {&state, destroy_reobserve_state};
    result.storage = {.initialize = reobserve_initialize,
                      .put = reobserve_put,
                      .get = reobserve_get,
                      .presence = reobserve_presence,
                      .list = reobserve_list,
                      .list_prefix = reobserve_list_prefix,
                      .physical_hash = reobserve_physical_hash,
                      .control_read_batch = reobserve_control_read_batch,
                      .remove = reobserve_remove};
    return result;
}

kasumi::transport::Transport
make_ambiguous_transport(AmbiguousPublicationState*& state) {
    state = new AmbiguousPublicationState;
    return kasumi::transport::Transport{
        .state =
            kasumi::transport::TransportStateHandle{state,
                                                    destroy_ambiguous_state},
        .storage = kasumi::transport::StorageOperations{
            .initialize = ambiguous_initialize,
            .put = ambiguous_put,
            .get = ambiguous_get,
            .presence = ambiguous_presence,
            .list = ambiguous_list,
            .list_prefix = ambiguous_list_prefix,
            .remove = ambiguous_remove}};
}

kasumi::reconciliation::Input empty_publication_input() {
    kasumi::Snapshot local_tree{
        .rows = {kasumi::NodeRow{.path = "", .is_directory = true}}};
    kasumi::finalize_snapshot(local_tree);
    return {.local_tree = local_tree,
            .base_tree = {},
            .base_commit_id = {},
            .base_state_present = false,
            .storage = {.tree = {},
                        .object_identifiers = {},
                        .reachable_commits = {},
                        .reachable_commit_ids = {},
                        .marked_heads = {},
                        .marked_head_identifiers = {},
                        .logical_heads = {},
                        .ancestral_marked_heads = {},
                        .generation = 0,
                        .history_present = false,
                        .history_has_conflicts = false},
            .local_generation = 0,
            .audit_storage_objects = false};
}

void add_reachable_head(kasumi::reconciliation::Input& input,
                        std::string head) {
    const auto hroot = std::string(64, 'e');
    input.storage.history_present = true;
    input.storage.generation = 1;
    input.storage.history_root = hroot;
    input.storage.retention_id = std::string(64, 'd');
    input.storage.retention_sequence = 0;
    input.storage.retention_policy = kasumi::reconciliation::RetentionPolicy{
        .min_history_depth = 5, .min_history_age_hours = 6};
    input.storage.retention_anchors = {{.commit_id = head, .height = 1}};
    input.storage.logical_heads = {head};
    input.storage.reachable_commits = {kasumi::history::LoadedCommit{
        .id = head,
        .commit = kasumi::history::Commit{.history_root = hroot,
                                          .height = 1,
                                          .parents = {},
                                          .tree = input.storage.tree}}};
}

void seed_reachable_head(
    kasumi::transport::Transport& storage,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace,
    kasumi::reconciliation::Input& input) {
    const auto hroot = test_history_root(key);
    auto commit = kasumi::history::make_bootstrap(hroot, input.storage.tree, 0, 100);
    ASSERT_TRUE(commit.has_value()) << commit.error().detail;
    auto canonical = kasumi::history::serialize(*commit);
    ASSERT_TRUE(canonical.has_value()) << canonical.error().detail;
    const auto cid = kasumi::crypto::commit_identifier(key, *canonical);
    auto g0 = kasumi::application::history_storage::retention::
        make_genesis_retention(hroot, {}, cid, 0, key);
    ASSERT_TRUE(g0.has_value()) << g0.error().detail;
    auto pub = kasumi::application::history_storage::publish_commit(
        storage, key, *commit, g0->state, workspace);
    ASSERT_TRUE(pub.has_value()) << pub.error().detail;

    input.storage.history_present = true;
    input.storage.generation = 0;
    input.storage.history_root = hroot;
    input.storage.retention_id = g0->reference().retention_id;
    input.storage.retention_sequence = g0->reference().sequence;
    input.storage.retention_policy = kasumi::reconciliation::RetentionPolicy{
        .min_history_depth = g0->state.policy.min_history_depth,
        .min_history_age_hours = g0->state.policy.min_history_age_hours};
    input.storage.retention_anchors = {{.commit_id = cid, .height = 0}};
    input.storage.logical_heads = {cid};
    input.storage.marked_heads = {cid};
    input.storage.marked_head_identifiers = {pub->head_object_id};
    input.storage.reachable_commits = {
        kasumi::history::LoadedCommit{.id = cid, .commit = std::move(*commit)}};
    input.storage.reachable_commit_ids = {cid};
    if (input.base_state_present) {
        input.base_commit_id = cid;
        input.base_ciphertext_id = pub->head.ciphertext_id;
        input.local_generation = 0;
    }
}

kasumi::NodeRow dir_row(std::string path, kasumi::TimestampNs mtime) {
    return kasumi::NodeRow{
        .path = std::move(path), .mtime = mtime, .is_directory = true};
}

kasumi::NodeRow file_row(std::string path,
                         const kasumi::Hash& hash,
                         std::uint64_t size,
                         kasumi::TimestampNs mtime) {
    return kasumi::NodeRow{.path = std::move(path),
                           .hash = hash,
                           .size = size,
                           .mtime = mtime,
                           .is_directory = false};
}

kasumi::Snapshot
make_snapshot(std::initializer_list<kasumi::NodeRow> rows) {
    kasumi::Snapshot snapshot;
    if (rows.size() == 0 || !rows.begin()->path.empty()) {
        snapshot.rows.push_back(
            kasumi::NodeRow{.path = "", .is_directory = true});
    }
    snapshot.rows.insert(snapshot.rows.end(), rows.begin(), rows.end());
    kasumi::finalize_snapshot(snapshot);
    return snapshot;
}

[[nodiscard]] ::testing::AssertionResult
recover_expect(const kasumi::runtime::RuntimeData& runtime,
               kasumi::transport::Transport& storage,
               std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
               RecoveryResult expected) {
    const auto recovered = coord::recover_if_needed(runtime, storage, key);
    if (!recovered.has_value()) {
        return ::testing::AssertionFailure() << recovered.error().detail;
    }
    if (*recovered != expected) {
        return ::testing::AssertionFailure() << "unexpected recovery result";
    }
    return ::testing::AssertionSuccess();
}

[[nodiscard]] ::testing::AssertionResult recover_unavailable_expect(
    const kasumi::runtime::RuntimeData& runtime,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    RecoveryResult expected) {
    kasumi::transport::Transport unavailable{};
    return recover_expect(runtime, unavailable, key, expected);
}

[[nodiscard]] ::testing::AssertionResult recover_error_expect(
const kasumi::runtime::RuntimeData& runtime,
    kasumi::transport::Transport& storage,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    CoordErrorCode expected) {
    const auto recovered = coord::recover_if_needed(runtime, storage, key);
    if (recovered.has_value()) {
        return ::testing::AssertionFailure()
               << "expected recovery error, succeeded instead";
    }
    if (recovered.error().code != expected) {
        return ::testing::AssertionFailure()
               << "unexpected error detail: " << recovered.error().detail;
    }
    return ::testing::AssertionSuccess();
}

[[nodiscard]] ::testing::AssertionResult recover_unavailable_error_expect(
const kasumi::runtime::RuntimeData& runtime,
    std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
    CoordErrorCode expected) {
    kasumi::transport::Transport unavailable{};
    return recover_error_expect(runtime, unavailable, key, expected);
}

[[nodiscard]] ::testing::AssertionResult
init_and_save_state(const std::filesystem::path& db_path,
                    const kasumi::state_storage::StoredState& state) {
    if (!kasumi::state_storage::initialize(db_path)) {
        return ::testing::AssertionFailure() << "failed to initialize state db";
    }
    if (!kasumi::state_storage::save_state(db_path, state)) {
        return ::testing::AssertionFailure() << "failed to save initial state";
    }
    return ::testing::AssertionSuccess();
}

kasumi::NodeRow text_row(std::string path,
                         std::string_view contents,
                         kasumi::TimestampNs mtime) {
    return file_row(std::move(path),
                    kasumi::hasher::hash_string(contents),
                    contents.size(),
                    mtime);
}

kasumi::reconciliation::Input make_base_input(const kasumi::Snapshot& base) {
    auto input = empty_publication_input();
    set_persisted_base(input, base);
    return input;
}

kasumi::transport::Transport
make_initialized_ambiguous_storage(AmbiguousPublicationState*& state) {
    auto storage = make_ambiguous_transport(state);
    if (!kasumi::transport::initialize(storage)) {
        ADD_FAILURE() << "failed to initialize ambiguous transport";
    }
    return storage;
}

std::expected<void, coord::Error> execute_at(const std::filesystem::path& profile,
                const std::filesystem::path& local,
                const std::filesystem::path& storage_path,
                kasumi::transport::Transport& storage,
                std::span<const std::uint8_t, kasumi::crypto::KEY_SIZE> key,
                const kasumi::reconciliation::Input& input,
                const kasumi::reconciliation::Result& result) {
    return coord::execute(make_runtime(profile, local, storage_path),
                          storage,
                          key,
                          input,
                          result);
}

void add_storage_object(kasumi::transport::Transport& storage,
                        const std::filesystem::path& source,
                        const kasumi::Hash& hash) {
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto encrypted = kasumi::platform::path::temporary_sibling_path(
        source, "", ".encrypted");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(source, encrypted, key));
    ASSERT_TRUE(kasumi::transport::put(
        storage,
        encrypted,
        kasumi::application::history_storage::content_object(
            kasumi::application::history_storage::derive_remote_layout(key),
            kasumi::crypto::content_identifier(key, hash))));
}

} // namespace kasumi::test::coordinator
