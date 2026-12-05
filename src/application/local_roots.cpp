#include "application/local_roots.hpp"

#include "platform/private_storage.hpp"

#include <algorithm>
#include <iterator>
#include <system_error>

namespace kasumi::application {

namespace {

bool path_not_found(const std::error_code& error) noexcept {
    return error == std::errc::no_such_file_or_directory ||
           error == std::errc::not_a_directory;
}

LocalPathError make_local_path_error(LocalPathErrorCode code,
                                     std::string detail,
                                     const std::filesystem::path& path) {
    return {.code = code, .detail = std::move(detail), .path = path};
}

} // namespace

std::expected<std::filesystem::file_status, LocalPathError>
read_local_path_status(const std::filesystem::path& path) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (path_not_found(error)) {
        return std::filesystem::file_status{
            std::filesystem::file_type::not_found};
    }

    if (error) {
        return std::unexpected(
            make_local_path_error(LocalPathErrorCode::Io,
                                  "failed to query path: " + error.message(),
                                  path));
    }
    return status;
}

std::expected<std::filesystem::path, LocalPathError>
resolve_local_path(const std::filesystem::path& local_root,
                   const std::filesystem::path& relative,
                   const std::function<bool(const std::filesystem::path&)>&
                       allow_blocked_parent) {
    if (relative.empty() || relative == "." || relative.is_absolute() ||
        relative.has_root_name() || relative.has_root_directory() ||
        std::ranges::find(relative, std::filesystem::path{".."}) !=
            relative.end()) {
        return std::unexpected(make_local_path_error(
            LocalPathErrorCode::UnsafePath, "invalid relative path", relative));
    }

    auto root_status = read_local_path_status(local_root);
    if (!root_status) {
        return std::unexpected(root_status.error());
    }
    if (std::filesystem::is_symlink(*root_status) ||
        platform::private_storage::is_reparse_or_symlink(local_root)) {
        return std::unexpected(
            make_local_path_error(LocalPathErrorCode::UnsafePath,
                                  "local root is a symlink",
                                  local_root));
    }
    if (!std::filesystem::is_directory(*root_status)) {
        return std::unexpected(
            make_local_path_error(LocalPathErrorCode::Io,
                                  "local root is not a directory",
                                  local_root));
    }

    auto normalized_root = local_root.lexically_normal();
#if !defined(_WIN32)
    if (normalized_root.filename().empty()) {
        const auto root_link = normalized_root.parent_path();
        auto link_status = read_local_path_status(root_link);
        if (!link_status) {
            return std::unexpected(link_status.error());
        }
        if (std::filesystem::is_symlink(*link_status)) {
            std::error_code error;
            auto physical_root =
                std::filesystem::canonical(normalized_root, error);
            if (error) {
                return std::unexpected(make_local_path_error(
                    LocalPathErrorCode::UnsafePath,
                    "configured root symlink could not be resolved: " +
                        error.message(),
                    local_root));
            }
            auto physical_status = read_local_path_status(physical_root);
            if (!physical_status) {
                return std::unexpected(physical_status.error());
            }
            if (std::filesystem::is_symlink(*physical_status) ||
                !std::filesystem::is_directory(*physical_status)) {
                return std::unexpected(make_local_path_error(
                    LocalPathErrorCode::UnsafePath,
                    "configured root does not resolve to a physical directory",
                    local_root));
            }
            normalized_root = std::move(physical_root);
        }
    }
#endif
    const auto candidate = (normalized_root / relative).lexically_normal();
    const auto relative_candidate =
        candidate.lexically_relative(normalized_root);
    if (relative_candidate.empty() || relative_candidate.is_absolute() ||
        relative_candidate.has_root_name() ||
        relative_candidate.has_root_directory() ||
        std::ranges::find(relative_candidate, std::filesystem::path{".."}) !=
            relative_candidate.end()) {
        return std::unexpected(
            make_local_path_error(LocalPathErrorCode::UnsafePath,
                                  "path escapes local root",
                                  relative));
    }

    auto current = normalized_root;
    const auto component_count = static_cast<std::size_t>(
        std::distance(relative.begin(), relative.end()));
    std::size_t component_index = 0;
    for (const auto& component : relative) {
        current /= component;
        auto status = read_local_path_status(current);
        if (!status) {
            return std::unexpected(status.error());
        }
        if (status->type() == std::filesystem::file_type::not_found) {
            break;
        }
        if (std::filesystem::is_symlink(*status) ||
            platform::private_storage::is_reparse_or_symlink(current)) {
            return std::unexpected(
                make_local_path_error(LocalPathErrorCode::UnsafePath,
                                      "path contains a symlink",
                                      current));
        }
        const bool is_last = component_index + 1 == component_count;
        if (!is_last && !std::filesystem::is_directory(*status)) {
            if (!allow_blocked_parent ||
                !allow_blocked_parent(
                    current.lexically_relative(normalized_root))) {
                return std::unexpected(make_local_path_error(
                    LocalPathErrorCode::Io,
                    "intermediate component is not a directory",
                    current));
            }
        }
        ++component_index;
    }

    return candidate;
}

} // namespace kasumi::application
