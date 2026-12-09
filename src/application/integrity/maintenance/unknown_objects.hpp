#pragma once

#include "application/remote_access.hpp"

#include <stop_token>

namespace kasumi::application::integrity {

struct RemoveUnknownObjectsRequest {
    std::string profile_name;
    std::vector<std::string> identifiers;
    bool confirmed = false;
};

struct UnknownObjectsRemovalReport {
    std::vector<std::string> removed;
    std::string stopped_reason;
};

// The caller holds the local profile lock. This operation owns the remote
// maintenance barrier and may borrow the caller's transport.
std::expected<UnknownObjectsRemovalReport, remote_access::Error>
remove_unknown_objects(const RemoveUnknownObjectsRequest& request,
                       Credentials credentials,
                       const ExecutionEnvironment& environment,
                       std::stop_token stop,
                       transport::Transport* transport_cache);

} // namespace kasumi::application::integrity
