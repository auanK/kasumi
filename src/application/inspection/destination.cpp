#include "application/inspection/destination.hpp"

#include "application/inspection/error.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace kasumi::application::inspection {
namespace {

bool path_components_equal(const std::filesystem::path& left,
                           const std::filesystem::path& right) noexcept {
#if defined(_WIN32)
    const auto l = left.wstring();
    const auto r = right.wstring();
    return CompareStringOrdinal(l.c_str(), -1, r.c_str(), -1, TRUE) ==
           CSTR_EQUAL;
#else
    return left == right;
#endif
}

bool is_path_prefix(const std::filesystem::path& prefix,
                    const std::filesystem::path& target) {
    auto target_it = target.begin();
    for (auto prefix_it = prefix.begin(); prefix_it != prefix.end();
         ++prefix_it, ++target_it) {
        if (target_it == target.end() ||
            !path_components_equal(*prefix_it, *target_it)) {
            return false;
        }
    }
    return true;
}

bool paths_overlap(const std::filesystem::path& left,
                   const std::filesystem::path& right) {
    std::error_code ec;
    const auto norm_left = std::filesystem::weakly_canonical(
        std::filesystem::absolute(left, ec), ec);
    if (ec) {
        return true;
    }
    const auto norm_right = std::filesystem::weakly_canonical(
        std::filesystem::absolute(right, ec), ec);
    if (ec) {
        return true;
    }
    return is_path_prefix(norm_left, norm_right) ||
           is_path_prefix(norm_right, norm_left);
}

} // namespace

std::expected<std::filesystem::path, InspectionError>
resolve_destination_path(const std::filesystem::path& raw_destination,
                         InspectionOperation operation) {
    if (raw_destination.empty()) {
        return fail(operation,
                    InspectionErrorCode::InvalidRequest,
                    "requested destination is invalid");
    }
    std::error_code filesystem_error;
    auto destination =
        std::filesystem::absolute(raw_destination, filesystem_error)
            .lexically_normal();
    if (filesystem_error || destination.filename().empty()) {
        return dest_fail(operation, "failed to resolve destination");
    }
    const auto parent = destination.parent_path();
    const auto parent_status =
        std::filesystem::symlink_status(parent, filesystem_error);
    if (filesystem_error || std::filesystem::is_symlink(parent_status) ||
        platform::private_storage::is_reparse_or_symlink(parent) ||
        !std::filesystem::is_directory(parent_status)) {
        return dest_fail(
            operation,
            "destination parent directory does not exist or is not safe");
    }
    const auto destination_status =
        std::filesystem::symlink_status(destination, filesystem_error);
    if (filesystem_error == std::errc::no_such_file_or_directory) {
        return destination;
    }
    if (filesystem_error) {
        return dest_fail(operation, "failed to inspect destination");
    }
    if (destination_status.type() != std::filesystem::file_type::not_found) {
        return dest_fail(operation, "destination already exists");
    }
    return destination;
}

std::expected<std::filesystem::path, InspectionError>
resolve_download_destination(const InspectionRequest& request,
                             const std::filesystem::path& local_dir,
                             InspectionOperation operation) {
    const auto requested = request.destination_path.value_or("");
    if (requested.empty()) {
        return fail(operation,
                    InspectionErrorCode::InvalidRequest,
                    "requested destination is invalid");
    }
    auto destination = resolve_destination_path(
        platform::path::from_utf8(requested), operation);
    if (!destination) {
        return destination;
    }
    if (paths_overlap(*destination, local_dir)) {
        return dest_fail(operation,
                         "download destination cannot overlap the profile "
                         "synchronized directory");
    }
    return destination;
}

std::expected<std::filesystem::path, InspectionError>
resolve_empty_destination_path(
    std::string_view requested_destination,
    std::optional<std::filesystem::path> forbidden_overlap_root,
    InspectionOperation operation) {
    if (requested_destination.empty()) {
        return fail(operation,
                    InspectionErrorCode::InvalidRequest,
                    "requested destination is invalid");
    }
    std::error_code ec;
    auto destination =
        std::filesystem::absolute(
            platform::path::from_utf8(requested_destination), ec)
            .lexically_normal();
    if (ec || destination.empty()) {
        return dest_fail(operation, "failed to resolve restore destination");
    }
    if (!destination.has_filename() && destination != destination.root_path()) {
        destination = destination.parent_path();
    }
    if (destination.empty() || destination == destination.root_path() ||
        !destination.has_filename()) {
        return dest_fail(operation, "restore destination cannot be root path");
    }
    if (forbidden_overlap_root && !forbidden_overlap_root->empty() &&
        paths_overlap(destination, *forbidden_overlap_root)) {
        return dest_fail(
            operation,
            "restore destination cannot overlap the profile synchronized "
            "directory");
    }

    const auto dst_status = std::filesystem::symlink_status(destination, ec);
    if (ec == std::errc::no_such_file_or_directory) {
        ec.clear();
        const auto parent = destination.parent_path();
        const auto parent_status = std::filesystem::symlink_status(parent, ec);
        if (ec || std::filesystem::is_symlink(parent_status) ||
            platform::private_storage::is_reparse_or_symlink(parent) ||
            !std::filesystem::is_directory(parent_status)) {
            return dest_fail(
                operation,
                "restore destination parent directory does not exist or is "
                "not safe");
        }
        return destination;
    }
    if (ec || std::filesystem::is_symlink(dst_status) ||
        platform::private_storage::is_reparse_or_symlink(destination) ||
        !std::filesystem::is_directory(dst_status)) {
        return dest_fail(operation,
                         "restore destination is not a safe empty directory");
    }
    std::filesystem::directory_iterator dir_it(destination, ec);
    if (ec || dir_it != std::filesystem::directory_iterator{}) {
        return dest_fail(operation,
                         "restore destination directory must be empty");
    }
    return destination;
}

std::expected<std::filesystem::path, InspectionError>
resolve_restore_destination(const InspectionRequest& request,
                            const std::filesystem::path& local_dir,
                            InspectionOperation operation) {
    return resolve_empty_destination_path(
        request.destination_path.value_or(""), local_dir, operation);
}

} // namespace kasumi::application::inspection
