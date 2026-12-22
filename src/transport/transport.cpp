#include "transport/transport.hpp"

#include "detail.hpp"
#include "platform/path.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <unordered_set>
#include <utility>
#include <variant>

namespace kasumi::transport {

namespace {

using detail::make_error;

bool forbidden_character(char character) noexcept {
    const auto byte = static_cast<unsigned char>(character);
    return byte <= 0x1fU || byte == 0x7fU;
}

bool outer_whitespace(std::string_view value) noexcept {
    return !value.empty() &&
           (std::isspace(static_cast<unsigned char>(value.front())) != 0 ||
            std::isspace(static_cast<unsigned char>(value.back())) != 0);
}

bool windows_drive_path(std::string_view location) noexcept {
    return location.size() >= 3 &&
           std::isalpha(static_cast<unsigned char>(location[0])) != 0 &&
           location[1] == ':' && (location[2] == '/' || location[2] == '\\');
}

bool valid_remote_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 128) {
        return false;
    }
    const auto is_alnum = [](char ch) noexcept {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9');
    };
    if (!is_alnum(name.front())) {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [&](char ch) noexcept {
        return is_alnum(ch) || ch == '.' || ch == '_' || ch == '-';
    });
}

bool valid_remote_root(std::string_view root) noexcept {
    if (root.empty() || root.front() == '/' || root.front() == '\\' ||
        root.back() == '/' || root.find('\\') != std::string_view::npos ||
        std::any_of(root.begin(), root.end(), forbidden_character)) {
        return false;
    }

    std::size_t begin = 0;
    while (begin <= root.size()) {
        const auto end = root.find('/', begin);
        const auto component = root.substr(
            begin,
            end == std::string_view::npos ? root.size() - begin : end - begin);
        if (component.empty() || component == "." || component == "..") {
            return false;
        }
        if (end == std::string_view::npos) {
            break;
        }
        begin = end + 1;
    }
    return true;
}

std::expected<void, Error> validate_location_text(std::string_view location) {
    if (location.empty()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext, "storage location is empty"));
    }
    if (std::any_of(location.begin(), location.end(), forbidden_character)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "storage location contains invalid characters"));
    }
    if (outer_whitespace(location)) {
        return std::unexpected(make_error(ErrorCode::InvalidContext,
                                          "storage location cannot begin or "
                                          "end with whitespace"));
    }
    return {};
}

Error invalid_transport_error() {
    return make_error(ErrorCode::InvalidContext,
                      "incomplete transport operations table");
}

bool valid_storage_operations(const StorageOperations& operations) noexcept {
    return operations.initialize != nullptr && operations.put != nullptr &&
           operations.get != nullptr && operations.presence != nullptr &&
           operations.list != nullptr && operations.remove != nullptr;
}

using BackendConfiguration =
    std::variant<detail::LocalConfiguration, detail::RcloneConfiguration>;

Result validate_rclone_config_path(const std::filesystem::path& config_path) {
    if (config_path.empty()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "rclone configuration path cannot be empty"));
    }
    const auto utf8 = platform::path::to_utf8(config_path);
    if (utf8.empty() ||
        std::any_of(utf8.begin(), utf8.end(), forbidden_character) ||
        outer_whitespace(utf8) || !config_path.is_absolute()) {
        return std::unexpected(make_error(
            ErrorCode::InvalidContext,
            "rclone configuration path must be a valid absolute path"));
    }
    return {};
}

std::expected<BackendConfiguration, Error>
parse_backend_configuration(std::string_view location,
                            const TransportOptions& options) {
    if (const auto valid_text = validate_location_text(location); !valid_text) {
        return std::unexpected(valid_text.error());
    }
    if (options.rclone_config) {
        if (const auto valid_cfg =
                validate_rclone_config_path(*options.rclone_config);
            !valid_cfg) {
            return std::unexpected(valid_cfg.error());
        }
    }
    if (options.bandwidth_limit) {
        if (const auto valid_bw =
                validate_bandwidth_limit(*options.bandwidth_limit);
            !valid_bw) {
            return std::unexpected(valid_bw.error());
        }
    }

    if (!is_rclone_location(location)) {
        const auto root = platform::path::from_utf8(location);
        if (!root.is_absolute()) {
            return std::unexpected(
                make_error(ErrorCode::InvalidContext,
                           "local destination must use an absolute path"));
        }
        return detail::LocalConfiguration{
            .root = root,
        };
    }

    const auto separator = location.find(':');
    const auto remote_name = location.substr(0, separator);
    const auto remote_root = location.substr(separator + 1);
    if (!valid_remote_name(remote_name)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidIdentifier,
                       "only previously configured remotes are permitted"));
    }
    if (!valid_remote_root(remote_root)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidIdentifier, "remote root is invalid"));
    }
    auto working_directory = options.rclone_working_dir;
    if (!working_directory) {
        working_directory =
            platform::path::environment_value(rclone_start_directory_env);
    }
    if (working_directory && !working_directory->is_absolute()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "rclone working directory must be an absolute path"));
    }

    return detail::RcloneConfiguration{
        .remote_name = std::string{remote_name},
        .remote_root = std::string{remote_root},
        .executable = std::filesystem::path{"rclone"},
        .config_path = options.rclone_config,
        .forbidden_executable_root = options.forbidden_executable_root,
        .bandwidth_limit = options.bandwidth_limit,
        .working_directory = std::move(working_directory),
        .shared_pool = options.shared_rclone_pool,
    };
}

void* state_pointer(Transport& transport) noexcept {
    return transport.state.get();
}

std::expected<Transport, Error> accept_backend_transport(Transport transport) {
    if (!valid(transport)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "backend returned an incomplete transport"));
    }
    return transport;
}

template <typename Range, typename Proj>
std::expected<std::unordered_set<std::string>, Error>
validate_unique_identifiers(const Range& items,
                            Proj proj,
                            std::string_view error_message,
                            bool check_forbidden = false) {
    std::unordered_set<std::string> seen;
    for (const auto& item : items) {
        const auto& id = proj(item);
        if (!detail::valid_relative_identifier(id, true) ||
            (check_forbidden && std::ranges::any_of(id, forbidden_character)) ||
            !seen.insert(std::string{id}).second) {
            return std::unexpected(make_error(ErrorCode::InvalidIdentifier,
                                              std::string{error_message}));
        }
    }
    return seen;
}

std::expected<void, Error> validate_batch(const PutBatch& batch) {
    std::error_code error;
    if (!std::filesystem::is_directory(batch.source_root, error)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidContext, "source_root is not a valid directory"));
    }
    if (std::filesystem::is_symlink(batch.source_root, error)) {
        return std::unexpected(make_error(ErrorCode::InvalidContext,
                                          "source_root cannot be a symlink"));
    }

    const auto unique_identifiers = validate_unique_identifiers(
        batch.identifiers,
        [](const std::string& id) -> const std::string& {
            return id;
        },
        "duplicate or invalid identifier in batch");
    if (!unique_identifiers) {
        return std::unexpected(unique_identifiers.error());
    }
    for (const auto& identifier : batch.identifiers) {
        auto path = batch.source_root / platform::path::from_utf8(identifier);
        if (std::filesystem::is_symlink(path, error)) {
            return std::unexpected(make_error(
                ErrorCode::InvalidContext, "batch files cannot be symlinks"));
        }
        if (!std::filesystem::is_regular_file(path, error)) {
            return std::unexpected(
                make_error(ErrorCode::ObjectNotFound,
                           "batch file does not exist or is not regular"));
        }
    }

    auto iterator = std::filesystem::recursive_directory_iterator(
        batch.source_root, std::filesystem::directory_options::none, error);
    if (error) {
        return std::unexpected(
            make_error(ErrorCode::Io, "failed to access source_root"));
    }

    for (const std::filesystem::recursive_directory_iterator end;
         iterator != end;
         iterator.increment(error)) {
        if (error) {
            return std::unexpected(
                make_error(ErrorCode::Io, "failed to iterate source_root"));
        }
        if (iterator->is_symlink(error)) {
            return std::unexpected(make_error(ErrorCode::InvalidContext,
                                              "symlinks found in staging"));
        }
        if (iterator->is_regular_file(error)) {
            auto relative = std::filesystem::relative(
                iterator->path(), batch.source_root, error);
            if (error) {
                return std::unexpected(
                    make_error(ErrorCode::Io,
                               "failed to compute relative path in staging"));
            }
            if (!unique_identifiers->contains(
                    platform::path::to_logical_utf8(relative))) {
                return std::unexpected(make_error(
                    ErrorCode::InvalidContext,
                    "staging contains files not specified in manifest"));
            }
        }
    }

    return {};
}

std::expected<void, Error> validate_remove_batch(const RemoveBatch& batch) {
    if (batch.items.empty()) {
        return {};
    }
    if (batch.concurrency == 0) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "remove batch concurrency must be positive"));
    }
    const auto ids = validate_unique_identifiers(
        batch.items,
        [](const RemoveBatchItem& item) -> const std::string& {
            return item.identifier;
        },
        "invalid or duplicate remove batch identifier",
        true);
    return ids ? std::expected<void, Error>{} : std::unexpected(ids.error());
}

std::expected<void, Error> validate_batch(const GetBatch& batch) {
    std::error_code error;
    if (!batch.source_prefix.empty() &&
        !detail::valid_relative_identifier(batch.source_prefix, true)) {
        return std::unexpected(make_error(ErrorCode::InvalidIdentifier,
                                          "invalid prefix in batch"));
    }
    if (!std::filesystem::is_directory(batch.destination_root, error) ||
        std::filesystem::is_symlink(batch.destination_root, error)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "destination_root is not a valid directory"));
    }
    const auto ids = validate_unique_identifiers(
        batch.identifiers,
        [](const std::string& id) -> const std::string& {
            return id;
        },
        "duplicate or invalid identifier in batch");
    return ids ? std::expected<void, Error>{} : std::unexpected(ids.error());
}

std::expected<void, Error>
validate_physical_hash_batch_request(const PhysicalHashBatchRequest& request) {
    if (request.scratch_root.empty() || request.algorithm.empty()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "incomplete batch physical hash request"));
    }
    if (request.objects.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidIdentifier,
                                          "empty batch physical hash request"));
    }
    const auto ids = validate_unique_identifiers(
        request.objects,
        [](const PhysicalHashExpectation& object) -> const std::string& {
            return object.identifier;
        },
        "invalid or duplicate identifier in physical hash request",
        true);
    if (!ids) {
        return std::unexpected(ids.error());
    }
    for (const auto& object : request.objects) {
        if (object.expected_hash.empty()) {
            return std::unexpected(
                make_error(ErrorCode::InvalidIdentifier,
                           "empty expected hash in physical hash request"));
        }
    }
    return {};
}

std::expected<void, Error>
validate_physical_hash_batch_report(const PhysicalHashBatchReport& report,
                                    const PhysicalHashBatchRequest& request) {
    std::unordered_set<std::string> requested;
    requested.reserve(request.objects.size());
    for (const auto& object : request.objects) {
        requested.insert(object.identifier);
    }

    std::unordered_set<std::string> seen;
    seen.reserve(request.objects.size());

    const std::vector<const std::vector<std::string>*> categories = {
        &report.matched,
        &report.unavailable,
        &report.mismatched,
        &report.missing,
        &report.errors};

    for (const auto* list : categories) {
        for (const auto& identifier : *list) {
            if (identifier.empty() ||
                identifier.find_first_of("\r\n") != std::string_view::npos) {
                return std::unexpected(make_error(
                    ErrorCode::ProtocolFailure,
                    "invalid identifier in physical hash batch report"));
            }
            if (!requested.contains(identifier)) {
                return std::unexpected(make_error(
                    ErrorCode::ProtocolFailure,
                    "unexpected identifier in physical hash batch report: " +
                        identifier));
            }
            if (!seen.insert(identifier).second) {
                return std::unexpected(make_error(
                    ErrorCode::ProtocolFailure,
                    "duplicate identifier in physical hash batch report: " +
                        identifier));
            }
        }
    }

    if (seen.size() != requested.size()) {
        return std::unexpected(make_error(
            ErrorCode::ProtocolFailure,
            "incomplete physical hash batch report: expected " +
                std::to_string(requested.size()) + " objects, but classified " +
                std::to_string(seen.size())));
    }

    return {};
}

std::expected<void, Error>
validate_control_read_batch_request(const ControlReadBatchRequest& request) {
    if (request.list_prefixes.empty() && request.presence_identifiers.empty()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext, "empty control read batch"));
    }
    const auto prefixes = validate_unique_identifiers(
        request.list_prefixes,
        [](const std::string& p) -> const std::string& {
            return p;
        },
        "duplicate or invalid prefix in control batch");
    if (!prefixes) {
        return std::unexpected(prefixes.error());
    }
    const auto ids = validate_unique_identifiers(
        request.presence_identifiers,
        [](const std::string& id) -> const std::string& {
            return id;
        },
        "duplicate or invalid identifier in control batch");
    return ids ? std::expected<void, Error>{} : std::unexpected(ids.error());
}

template <typename Fn, typename... Args>
auto call_required(Transport& transport, Fn fn, Args&&... args)
    -> decltype(fn(state_pointer(transport), std::forward<Args>(args)...)) {
    auto* state = state_pointer(transport);
    if (state == nullptr || fn == nullptr) {
        return std::unexpected(invalid_transport_error());
    }
    return fn(state, std::forward<Args>(args)...);
}

template <typename Fn, typename... Args>
auto call_optional(Transport& transport,
                   Fn fn,
                   std::string_view unsupported_message,
                   Args&&... args)
    -> decltype(fn(state_pointer(transport), std::forward<Args>(args)...)) {
    auto* state = state_pointer(transport);
    if (state == nullptr) {
        return std::unexpected(invalid_transport_error());
    }
    if (fn == nullptr) {
        return std::unexpected(make_error(ErrorCode::Unsupported,
                                          std::string{unsupported_message}));
    }
    return fn(state, std::forward<Args>(args)...);
}

} // namespace

bool is_rclone_location(std::string_view location) noexcept {
    return !windows_drive_path(location) && !location.starts_with("\\\\") &&
           location.find(':') != std::string_view::npos;
}

Result validate_transport_location(std::string_view location) {
    const auto configuration =
        parse_backend_configuration(location, TransportOptions{});
    if (!configuration) {
        return std::unexpected(configuration.error());
    }
    return {};
}

Result validate_bandwidth_limit(std::string_view spec) {
    const auto fail_bw = []() -> Result {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "bandwidth limit specification is invalid"));
    };
    const auto ascii_lower = [](std::string_view s) {
        std::string out;
        out.reserve(s.size());
        for (const char raw : s) {
            unsigned char ch = static_cast<unsigned char>(raw);
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<unsigned char>(ch - 'A' + 'a');
            }
            out.push_back(static_cast<char>(ch));
        }
        return out;
    };
    const auto valid_token = [&](std::string_view token) {
        if (token.empty()) {
            return false;
        }
        const auto lower = ascii_lower(token);
        if (lower == "off") {
            return true;
        }
        std::size_t idx = 0;
        bool saw_digit = false;
        while (idx < lower.size() && lower[idx] >= '0' && lower[idx] <= '9') {
            saw_digit = true;
            ++idx;
        }
        if (idx < lower.size() && lower[idx] == '.') {
            ++idx;
            bool saw_frac = false;
            while (idx < lower.size() && lower[idx] >= '0' &&
                   lower[idx] <= '9') {
                saw_frac = true;
                ++idx;
            }
            if (!saw_frac) {
                return false;
            }
        }
        if (!saw_digit) {
            return false;
        }
        const std::string_view suffix = std::string_view{lower}.substr(idx);
        constexpr std::array<std::string_view, 16> valid_suffixes{"",
                                                                  "b",
                                                                  "k",
                                                                  "m",
                                                                  "g",
                                                                  "t",
                                                                  "p",
                                                                  "kb",
                                                                  "mb",
                                                                  "gb",
                                                                  "tb",
                                                                  "pb",
                                                                  "ki",
                                                                  "mi",
                                                                  "gi",
                                                                  "ti"};
        return std::ranges::find(valid_suffixes, suffix) !=
               valid_suffixes.end();
    };

    if (spec.empty() || spec.size() > 256 || outer_whitespace(spec) ||
        !std::ranges::all_of(spec, [](unsigned char ch) noexcept {
            return ch > 0x20U && ch <= 0x7eU;
        })) {
        return fail_bw();
    }
    const auto colon = spec.find(':');
    if (colon == std::string_view::npos) {
        return valid_token(spec) ? Result{} : fail_bw();
    }
    const auto second = spec.find(':', colon + 1);
    if (second != std::string_view::npos) {
        return fail_bw();
    }
    return (valid_token(spec.substr(0, colon)) &&
            valid_token(spec.substr(colon + 1)))
               ? Result{}
               : fail_bw();
}

std::expected<Transport, Error>
open_transport(std::string_view location,
               const std::filesystem::path& forbidden_executable_root) {
    return open_transport(location,
                          TransportOptions{.forbidden_executable_root =
                                               forbidden_executable_root});
}

std::expected<Transport, Error>
open_transport(std::string_view location, const TransportOptions& options) {
    const auto configuration = parse_backend_configuration(location, options);
    if (!configuration) {
        return std::unexpected(configuration.error());
    }

    auto transport =
        std::holds_alternative<detail::LocalConfiguration>(*configuration)
            ? detail::open_local_backend(
                  std::get<detail::LocalConfiguration>(*configuration))
            : detail::open_rclone_backend(
                  std::get<detail::RcloneConfiguration>(*configuration));
    if (!transport) {
        return std::unexpected(transport.error());
    }
    return accept_backend_transport(std::move(*transport));
}

bool valid(const Transport& transport) noexcept {
    return transport.state.get() != nullptr &&
           transport.state.get_deleter() != nullptr &&
           valid_storage_operations(transport.storage);
}

Result initialize(Transport& transport) {
    return call_required(transport, transport.storage.initialize);
}

void report_transfer(const TransportProgressCallback& callback,
                     const TransferProgress& progress) noexcept {
    if (callback) {
        try {
            callback(progress);
        } catch (...) {
        }
    }
}

namespace {

bool is_lowercase_hex(std::string_view value) noexcept {
    return std::ranges::all_of(value, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool is_objects_prefix(std::string_view prefix) noexcept {
    return prefix == "objects" || prefix == "objects/";
}

bool payload_id(std::string_view id) noexcept {
    if (id.size() == 64U) {
        return is_lowercase_hex(id);
    }
    return id.size() == 72U && id.starts_with("objects/") &&
           is_lowercase_hex(id.substr(8U, 64U));
}

auto transfer_reporter(TransferCounters* counters,
                       const TransportProgressCallback& callback,
                       bool& observed) {
    return [=, &callback, &observed, previous = TransferProgress{}](
               const TransferProgress& progress) mutable noexcept {
        observed = true;
        const auto accumulate = [](auto& counter, auto& prior, auto current) {
            if (current > prior) {
                counter.fetch_add(current - prior, std::memory_order_relaxed);
                prior = current;
            }
        };
        if (counters != nullptr) {
            accumulate(counters->bytes,
                       previous.bytes_transferred,
                       progress.bytes_transferred);
            accumulate(counters->objects,
                       previous.objects_completed,
                       progress.objects_completed);
            auto total_bytes = previous.total_bytes.value_or(0);
            auto total_objects = previous.total_objects.value_or(0);
            accumulate(counters->known_total_bytes,
                       total_bytes,
                       progress.total_bytes.value_or(0));
            accumulate(counters->known_total_objects,
                       total_objects,
                       progress.total_objects.value_or(0));
            previous.total_bytes = total_bytes;
            previous.total_objects = total_objects;
        }
        report_transfer(callback, progress);
    };
}

std::uint64_t
transferred_file_size(const std::filesystem::path& path) noexcept {
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    return error ? 0 : size;
}

template <typename Batch, typename BatchFn, typename SingleFn>
Result run_transfer_batch(Transport& transport,
                          const Batch& batch,
                          BatchFn batch_fn,
                          const std::filesystem::path& local_root,
                          TransferCounters* counters,
                          SingleFn single_fn,
                          std::string_view progress_identifier = {}) {
    if (auto v = validate_batch(batch); !v) {
        return v;
    }
    if (batch.identifiers.empty()) {
        return {};
    }
    auto* state = state_pointer(transport);
    if (state == nullptr) {
        return std::unexpected(invalid_transport_error());
    }
    if (!std::ranges::all_of(batch.identifiers, payload_id)) {
        counters = nullptr;
    }
    if (!batch.on_progress && counters == nullptr) {
        if (batch_fn != nullptr) {
            return batch_fn(state, batch);
        }
        for (const auto& identifier : batch.identifiers) {
            if (auto result = single_fn(identifier, {}); !result) {
                return result;
            }
        }
        return {};
    }

    bool observed = false;
    auto report = transfer_reporter(counters, batch.on_progress, observed);
    if (batch_fn != nullptr) {
        auto request = batch;
        request.on_progress = report;
        auto result = batch_fn(state, request);
        if (result && !observed) {
            std::uint64_t bytes = 0;
            for (const auto& id : batch.identifiers) {
                bytes += transferred_file_size(local_root /
                                               platform::path::from_utf8(id));
            }
            report_transfer(request.on_progress,
                            {.bytes_transferred = bytes,
                             .total_bytes = bytes,
                             .objects_completed = batch.identifiers.size(),
                             .total_objects = batch.identifiers.size()});
        }
        return result;
    }

    std::uint64_t bytes = 0;
    std::size_t objects = 0;
    TransferProgress latest;
    for (const auto& identifier : batch.identifiers) {
        auto result =
            single_fn(identifier, [&](const TransferProgress& progress) {
                latest = progress;
                auto combined = progress;
                combined.bytes_transferred += bytes;
                combined.total_bytes = std::nullopt;
                combined.objects_completed += objects;
                combined.total_objects = batch.identifiers.size();
                combined.item.reset();
                if (identifier == progress_identifier && progress.total_bytes &&
                    *progress.total_bytes > 0 &&
                    progress.bytes_transferred <= *progress.total_bytes) {
                    combined.item = TransferItemProgress{
                        progress.bytes_transferred, *progress.total_bytes};
                }
                report(combined);
            });
        if (!result) {
            return result;
        }
        bytes += latest.bytes_transferred;
        ++objects;
    }
    report({.bytes_transferred = bytes,
            .total_bytes = bytes,
            .objects_completed = objects,
            .total_objects = objects});
    return {};
}

template <typename Run>
Result report_single_transfer(const std::filesystem::path& local_path,
                              TransferCounters* counters,
                              const TransportProgressCallback& callback,
                              Run run) {
    if (counters == nullptr && !callback) {
        return run(TransportProgressCallback{});
    }
    bool observed = false;
    TransportProgressCallback report =
        transfer_reporter(counters, callback, observed);
    auto result = run(report);
    if (result && !observed) {
        const auto bytes = transferred_file_size(local_path);
        report_transfer(report,
                        {.bytes_transferred = bytes,
                         .total_bytes = bytes,
                         .objects_completed = 1,
                         .total_objects = 1});
    }
    return result;
}

} // namespace

Result put_with_progress(Transport& transport,
                         const std::filesystem::path& source,
                         std::string_view identifier,
                         const TransportProgressCallback& callback) {
    return report_single_transfer(
        source,
        transport.metrics && payload_id(identifier) ? &transport.metrics->upload
                                                    : nullptr,
        callback,
        [&](const TransportProgressCallback& progress) {
            if (progress && transport.storage.put_with_progress) {
                return call_required(transport,
                                     transport.storage.put_with_progress,
                                     source,
                                     identifier,
                                     progress);
            }
            return call_required(
                transport, transport.storage.put, source, identifier);
        });
}

Result put(Transport& transport,
           const std::filesystem::path& source,
           std::string_view identifier) {
    return put_with_progress(transport, source, identifier, {});
}

Result put_batch(Transport& transport, const PutBatch& batch) {
    return run_transfer_batch(
        transport,
        batch,
        transport.storage.put_batch,
        batch.source_root,
        transport.metrics ? &transport.metrics->upload : nullptr,
        [&](const auto& id, const TransportProgressCallback& callback) {
            const auto source =
                batch.source_root / platform::path::from_utf8(id);
            return report_single_transfer(
                source, nullptr, callback, [&](const auto& progress) {
                    if (progress && transport.storage.put_with_progress) {
                        return call_required(
                            transport,
                            transport.storage.put_with_progress,
                            source,
                            id,
                            progress);
                    }
                    return call_required(
                        transport, transport.storage.put, source, id);
                });
        },
        batch.progress_identifier);
}

Result get_with_progress(Transport& transport,
                         std::string_view identifier,
                         const std::filesystem::path& destination,
                         const TransportProgressCallback& callback) {
    return report_single_transfer(
        destination,
        transport.metrics && payload_id(identifier)
            ? &transport.metrics->download
            : nullptr,
        callback,
        [&](const TransportProgressCallback& progress) {
            if (progress && transport.storage.get_with_progress) {
                return call_required(transport,
                                     transport.storage.get_with_progress,
                                     identifier,
                                     destination,
                                     progress);
            }
            return call_required(
                transport, transport.storage.get, identifier, destination);
        });
}

Result get(Transport& transport,
           std::string_view identifier,
           const std::filesystem::path& destination) {
    return get_with_progress(transport, identifier, destination, {});
}

Result get_bounded(Transport& transport,
                   std::string_view identifier,
                   const std::filesystem::path& destination,
                   std::uint64_t max_bytes) {
    if (transport.storage.get_bounded) {
        return call_required(transport, transport.storage.get_bounded,
                             identifier, destination, max_bytes);
    }
    // Compatibility for injected storage implementations. The built-in
    // transports enforce the limit during transfer.
    auto result = get(transport, identifier, destination);
    if (!result) {
        return result;
    }
    std::error_code ec;
    if (std::filesystem::file_size(destination, ec) > max_bytes && !ec) {
        std::filesystem::remove(destination, ec);
        return std::unexpected(
            make_error(ErrorCode::SizeLimitExceeded, "object exceeds byte limit"));
    }
    return {};
}

Result get_batch(Transport& transport, const GetBatch& batch) {
    auto* counters =
        transport.metrics && (batch.source_prefix.empty() ||
                              is_objects_prefix(batch.source_prefix))
            ? &transport.metrics->download
            : nullptr;
    std::uint64_t remaining = batch.max_bytes.value_or(0);
    return run_transfer_batch(
        transport,
        batch,
        transport.storage.get_batch,
        batch.destination_root,
        counters,
        [&](const auto& id, const TransportProgressCallback& callback) {
            const auto source = batch.source_prefix.empty()
                                    ? id
                                    : batch.source_prefix + "/" + id;
            const auto destination =
                batch.destination_root / platform::path::from_utf8(id);
            if (batch.max_bytes) {
                return report_single_transfer(
                    destination, nullptr, callback, [&](const auto&) -> Result {
                        auto result = get_bounded(
                            transport, source, destination, remaining);
                        if (!result) {
                            return result;
                        }
                        const auto size = transferred_file_size(destination);
                        if (size > remaining) {
                            return std::unexpected(make_error(
                                ErrorCode::SizeLimitExceeded,
                                "download exceeds byte limit"));
                        }
                        remaining -= size;
                        return {};
                    });
            }
            return report_single_transfer(
                destination, nullptr, callback, [&](const auto& progress) {
                    if (progress && transport.storage.get_with_progress) {
                        return call_required(
                            transport,
                            transport.storage.get_with_progress,
                            source,
                            destination,
                            progress);
                    }
                    return call_required(
                        transport, transport.storage.get, source, destination);
                });
        });
}

PresenceResult presence(Transport& transport, std::string_view identifier) {
    return call_required(transport, transport.storage.presence, identifier);
}

ListingResult list(Transport& transport) {
    return call_required(transport, transport.storage.list);
}

MetadataListingResult list_metadata(Transport& transport) {
    if (!valid(transport)) {
        return std::unexpected(invalid_transport_error());
    }
    return call_optional(transport,
                         transport.storage.list_metadata,
                         "transport does not support metadata listing");
}

ListingResult list(Transport& transport, std::string_view prefix) {
    if (!detail::valid_relative_identifier(prefix, true)) {
        return std::unexpected(
            make_error(ErrorCode::InvalidIdentifier, "invalid listing prefix"));
    }
    return call_required(transport, transport.storage.list_prefix, prefix);
}

std::expected<std::string, Error> physical_hash(Transport& transport,
                                                std::string_view identifier,
                                                std::string_view algorithm) {
    return call_optional(transport,
                         transport.storage.physical_hash,
                         "transport does not support remote physical hash",
                         identifier,
                         algorithm);
}

PhysicalHashBatchResult
physical_hash_batch(Transport& transport,
                    const PhysicalHashBatchRequest& request) {
    if (!valid(transport)) {
        return std::unexpected(invalid_transport_error());
    }
    if (auto v = validate_physical_hash_batch_request(request); !v) {
        return std::unexpected(v.error());
    }
    auto result =
        call_optional(transport,
                      transport.storage.physical_hash_batch,
                      "transport does not support batch remote physical hash",
                      request);
    if (!result) {
        return result;
    }
    if (auto v = validate_physical_hash_batch_report(*result, request); !v) {
        return std::unexpected(v.error());
    }
    return result;
}

bool prefers_physical_hash_batch(const Transport& transport,
                                 std::size_t object_count) noexcept {
    return valid(transport) &&
           transport.storage.physical_hash_batch != nullptr &&
           transport.storage.physical_hash_batch_min_objects != 0 &&
           object_count >= transport.storage.physical_hash_batch_min_objects;
}

ControlReadBatchResponse
control_read_batch(Transport& transport,
                   const ControlReadBatchRequest& request) {
    if (!valid(transport)) {
        return std::unexpected(invalid_transport_error());
    }
    if (auto v = validate_control_read_batch_request(request); !v) {
        return std::unexpected(v.error());
    }
    return call_optional(transport,
                         transport.storage.control_read_batch,
                         "transport does not support control read batch",
                         request);
}

RemovalResult remove(Transport& transport, std::string_view identifier) {
    // A removal failure is ambiguous: the backend may have applied the effect
    // before reporting an error. Do not probe and reinterpret it as success,
    // because callers must stop on uncertain mutation. Exactly one REMOVE
    // attempt is made and the original error (including native_code) is kept.
    return call_required(transport, transport.storage.remove, identifier);
}

RemoveBatchResult remove_batch(Transport& transport, const RemoveBatch& batch) {
    if (auto v = validate_remove_batch(batch); !v) {
        return std::unexpected(v.error());
    }
    if (batch.items.empty()) {
        return RemoveBatchReport{};
    }
    return call_optional(transport,
                         transport.storage.remove_batch,
                         "transport does not support explicit remove batch",
                         batch);
}

namespace {
void noop_destroy_transport_state(void*) noexcept {
}
} // namespace

Result check_health(Transport& transport) {
    if (!valid(transport)) {
        return std::unexpected(invalid_transport_error());
    }
    if (transport.storage.health_check != nullptr) {
        return transport.storage.health_check(state_pointer(transport));
    }
    return {};
}

Transport borrow_transport(Transport& owner) noexcept {
    return Transport{
        .state = TransportStateHandle{owner.state.get(),
                                      &noop_destroy_transport_state},
        .storage = owner.storage,
        .metrics = nullptr,
    };
}

namespace detail {

bool valid_relative_identifier(std::string_view identifier,
                               bool require_normal) noexcept {
    if (identifier.empty() || identifier.find('\\') != std::string_view::npos ||
        std::any_of(
            identifier.begin(), identifier.end(), forbidden_character)) {
        return false;
    }
    const auto path = platform::path::from_utf8(identifier);
    if (path.empty() || path.is_absolute() || path.has_root_name() ||
        path.has_root_directory()) {
        return false;
    }
    for (const auto& component : path) {
        if (component == "." || component == "..") {
            return false;
        }
    }
    const auto normalized = path.lexically_normal();
    if (require_normal) {
        return normalized == path;
    }
    return !normalized.empty() && normalized != "." &&
           !normalized.is_absolute() && !normalized.has_root_name() &&
           !normalized.has_root_directory();
}

} // namespace detail

} // namespace kasumi::transport
