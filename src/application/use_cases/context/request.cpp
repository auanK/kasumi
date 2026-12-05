#include "application/request.hpp"

#include "application/concurrency.hpp"
#include "application/use_cases/context/preparation.hpp"
#include "transport/transport.hpp"

#include <string>
#include <string_view>

namespace kasumi::application::detail {

std::expected<void, Error> validate_execution_request(const Request& request) {
    const auto operation = request.operation;
    const auto invalid_request = [&](std::string_view detail) {
        return std::unexpected(Error{
            .operation = operation,
            .code = ErrorCode::RuntimeFailure,
            .detail = std::string{detail},
        });
    };
    if (request.initial && operation != Operation::Sync) {
        return invalid_request("--initial is only valid for sync");
    }
    if (request.audit_inventory && operation != Operation::Sync) {
        return invalid_request("--audit-inventory is only valid for sync");
    }
    if (request.repair && operation != Operation::Sync) {
        return invalid_request("--repair is only valid for sync");
    }
    if (request.allow_empty_local && operation != Operation::Sync) {
        return invalid_request("--allow-empty-local is only valid for sync");
    }
    if (request.allow_empty_local && request.initial) {
        return invalid_request(
            "--allow-empty-local cannot be combined with --initial");
    }
    if (request.allow_empty_local && request.repair) {
        return invalid_request(
            "--allow-empty-local cannot be combined with --repair");
    }
    if (request.audit_inventory && request.initial) {
        return invalid_request(
            "--audit-inventory cannot be combined with --initial");
    }
    if (request.repair && request.initial) {
        return invalid_request("--repair cannot be combined with --initial");
    }
    if (request.dry_run && operation != Operation::Repack &&
        operation != Operation::GarbageCollect &&
        operation != Operation::ResolveMissing) {
        return invalid_request(
            "--dry-run is only valid for repack, gc, and resolve-missing");
    }
    if (request.confirm && operation != Operation::ResolveMissing) {
        return invalid_request("--confirm is only valid for resolve-missing");
    }
    if (request.confirm && request.dry_run) {
        return invalid_request("--confirm cannot be combined with --dry-run");
    }
    if (request.reclaim_dirty && operation != Operation::Repack) {
        return invalid_request("--reclaim-dirty is only valid for repack");
    }
    if (request.transfer_concurrency.has_value() &&
        (*request.transfer_concurrency < 1U ||
         *request.transfer_concurrency >
             maximum_experimental_content_concurrency)) {
        return invalid_request("--concurrency must be between 1 and 16");
    }
    if (request.bandwidth_limit.has_value()) {
        if (const auto valid_bw =
                transport::validate_bandwidth_limit(*request.bandwidth_limit);
            !valid_bw) {
            return invalid_request(valid_bw.error().message);
        }
    }
    if (request.gc_min_age_hours.has_value()) {
        if (operation != Operation::GarbageCollect) {
            return invalid_request("--min-age is only valid for gc");
        }
        if (*request.gc_min_age_hours > 8760U) {
            return invalid_request(
                "--min-age must be between 0 and 8760 hours");
        }
    }
    if (operation == Operation::RemoveBarrier && !request.confirm_abandoned) {
        return invalid_request(
            "--confirm-abandoned is required to remove a maintenance barrier");
    }
    return {};
}

} // namespace kasumi::application::detail
