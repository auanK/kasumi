#pragma once

#include "application/inspection/result.hpp"

#include <expected>
#include <utility>

namespace kasumi::application::inspection {

inline InspectionError error(InspectionOperation operation,
                             InspectionErrorCode code,
                             std::string detail,
                             std::vector<std::string> candidate_ids = {}) {
    return InspectionError{.operation = operation,
                           .code = code,
                           .detail = std::move(detail),
                           .candidate_ids = std::move(candidate_ids)};
}

inline std::unexpected<InspectionError>
fail(InspectionOperation operation,
     InspectionErrorCode code,
     std::string detail,
     std::vector<std::string> candidate_ids = {}) {
    return std::unexpected(
        error(operation, code, std::move(detail), std::move(candidate_ids)));
}

inline std::unexpected<InspectionError> obs_fail(InspectionOperation operation,
                                                 std::string detail) {
    return fail(operation,
                InspectionErrorCode::RemoteObservationFailure,
                std::move(detail));
}

inline std::unexpected<InspectionError> dest_fail(InspectionOperation operation,
                                                  std::string detail) {
    return fail(
        operation, InspectionErrorCode::DestinationFailure, std::move(detail));
}

} // namespace kasumi::application::inspection
