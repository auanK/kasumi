#include "application/integrity/maintenance/unknown_objects.hpp"

#include "application/detail.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "platform/cancellation.hpp"

#include <algorithm>
#include <chrono>
#include <set>
#include <utility>

namespace kasumi::application::integrity {
namespace {

namespace protocol = history_storage::maintenance_protocol;
using remote_access::Error;
using remote_access::ErrorCode;

std::unexpected<Error> failure(ErrorCode code, std::string detail) {
    return std::unexpected(Error{code, std::move(detail)});
}

} // namespace

std::expected<UnknownObjectsRemovalReport, remote_access::Error>
remove_unknown_objects(const RemoveUnknownObjectsRequest& request,
                       Credentials credentials,
                       const ExecutionEnvironment& environment,
                       std::stop_token stop,
                       transport::Transport* transport_cache,
                       transport::SharedRclonePool* shared_rclone_pool) {
    struct CredentialWiper {
        Credentials& credentials;
        ~CredentialWiper() {
            wipe_credentials(credentials);
        }
    } wipe{credentials};
    const platform::cancellation::ScopedStopToken stop_scope{stop};

    try {
        if (!request.confirmed || request.identifiers.empty() ||
            request.identifiers.size() > 100U ||
            std::ranges::any_of(request.identifiers,
                                [](const auto& id) {
                                    return id.empty() ||
                                           id.find('\0') != std::string::npos;
                                }) ||
            std::set(request.identifiers.begin(), request.identifiers.end())
                    .size() != request.identifiers.size()) {
            return failure(
                ErrorCode::InvalidRequest,
                "confirm removal of one to 100 distinct unknown objects");
        }

        auto runtime_data =
            remote_access::resolve_runtime(environment, request.profile_name);
        if (!runtime_data) {
            return std::unexpected(std::move(runtime_data.error()));
        }
        detail::WipedBytes<runtime::vault::KEY_SIZE> key;
        auto layout =
            remote_access::resolve_layout(credentials, *runtime_data, key.data);
        if (!layout) {
            return std::unexpected(std::move(layout.error()));
        }
        auto storage = remote_access::borrow_or_open_transport(
            transport_cache, *runtime_data, std::nullopt, shared_rclone_pool);
        if (!storage) {
            return std::unexpected(std::move(storage.error()));
        }
        auto initial_listing =
            remote_access::list_identifiers(*storage, true, "objects");
        if (!initial_listing) {
            return failure(ErrorCode::ObservationFailure,
                           std::move(initial_listing.error()));
        }
        const auto is_other_control =
            [](const std::vector<std::string>& listing,
               std::string_view own_barrier) {
                return std::ranges::any_of(listing, [&](const auto& id) {
                    return id != own_barrier &&
                           (history_storage::valid_writer_identifier(id) ||
                            history_storage::valid_barrier_identifier(id));
                });
            };
        if (is_other_control(*initial_listing, {})) {
            return failure(ErrorCode::ObservationFailure,
                           "remote writers or maintenance controls are active");
        }
        const std::set<std::string_view> listed(initial_listing->begin(),
                                                initial_listing->end());
        for (const auto& id : request.identifiers) {
            if (!history_storage::is_unknown_physical_object(*layout, id) ||
                !listed.contains(id)) {
                return failure(
                    ErrorCode::InvalidRequest,
                    "selected object is no longer in the unknown inventory");
            }
        }

        auto barrier = protocol::establish_barrier(
            *storage,
            *layout,
            runtime_data->database_path.parent_path(),
            protocol::BarrierOptions{.settle_delay =
                                         std::chrono::milliseconds{500}});
        if (!barrier) {
            return failure(ErrorCode::ObservationFailure,
                           barrier.error().detail);
        }
        struct ReleaseBarrier {
            protocol::RegistrationState& registration;
            ~ReleaseBarrier() noexcept {
                if (protocol::registration_active(registration)) {
                    try {
                        static_cast<void>(
                            protocol::release_registration(registration));
                    } catch (...) {
                    }
                }
            }
        } cleanup{*barrier};

        UnknownObjectsRemovalReport report;
        report.removed.reserve(request.identifiers.size());
        for (const auto& id : request.identifiers) {
            if (platform::cancellation::requested()) {
                report.stopped_reason = "operation cancelled";
                break;
            }
            const auto current =
                remote_access::list_identifiers(*storage, true, "objects");
            if (!current) {
                report.stopped_reason = current.error();
                break;
            }
            if (is_other_control(*current, barrier->identifier) ||
                !std::ranges::contains(*current, id)) {
                report.stopped_reason = "remote listing changed during removal";
                break;
            }
            if (auto exclusive =
                    protocol::verify_barrier_exclusivity(*barrier, *layout);
                !exclusive) {
                report.stopped_reason = exclusive.error().detail;
                break;
            }
            auto removed = transport::remove(*storage, id);
            if (!removed) {
                report.stopped_reason = transport::describe(removed.error());
                break;
            }
            report.removed.push_back(id);
        }
        if (auto released = protocol::release_registration(*barrier);
            !released) {
            if (!report.stopped_reason.empty())
                report.stopped_reason += ". ";
            report.stopped_reason += released.error().detail;
        }
        return report;
    } catch (...) {
        return failure(ErrorCode::RuntimeFailure,
                       "exception during remote inspection");
    }
}

} // namespace kasumi::application::integrity
