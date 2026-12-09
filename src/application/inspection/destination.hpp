#pragma once

#include "application/inspection/request.hpp"
#include "application/inspection/result.hpp"

#include <expected>
#include <filesystem>

namespace kasumi::application::inspection {

std::expected<std::filesystem::path, InspectionError>
resolve_destination_path(const std::filesystem::path& raw_destination,
                         InspectionOperation operation);

std::expected<std::filesystem::path, InspectionError>
resolve_download_destination(const InspectionRequest& request,
                             const std::filesystem::path& local_dir,
                             InspectionOperation operation);

std::expected<std::filesystem::path, InspectionError>
resolve_restore_destination(const InspectionRequest& request,
                            const std::filesystem::path& local_dir,
                            InspectionOperation operation);

std::expected<std::filesystem::path, InspectionError>
resolve_empty_destination_path(std::string_view requested_destination,
                               std::optional<std::filesystem::path> forbidden_overlap_root,
                               InspectionOperation operation);

} // namespace kasumi::application::inspection
