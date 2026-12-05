#pragma once

#include "application/inspection/context.hpp"
#include "platform/private_storage.hpp"

namespace kasumi::application::inspection {

std::expected<void, InspectionError> install_remote_file(
    const std::filesystem::path& plaintext,
    const std::filesystem::path& destination,
    InspectionOperation operation,
    std::optional<platform::private_storage::FileSlice> slice = std::nullopt);

std::expected<RemoteFileReport, InspectionError>
download_remote_file(const InspectionRequest& request,
                     const observation::history::StorageView& observed,
                     InspectionContext& context,
                     InspectionOperation operation);

} // namespace kasumi::application::inspection
