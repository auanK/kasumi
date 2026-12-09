#pragma once

#include "application/inspection/context.hpp"

namespace kasumi::application::inspection {

std::expected<RemoteRestoreReport, InspectionError>
restore_remote_tree(const InspectionRequest& request,
                    const observation::history::StorageView& observed,
                    InspectionContext& context,
                    InspectionOperation operation);

} // namespace kasumi::application::inspection
