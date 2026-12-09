#pragma once

#include "application/inspection/result.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace kasumi::application::history_storage {
struct ContentReachabilityInventory;
struct ReachabilityInventory;
struct RemoteLayout;
} // namespace kasumi::application::history_storage

namespace kasumi::application::inspection {

RemoteObjectsReport
make_objects_report(const history_storage::RemoteLayout& layout,
                    std::vector<std::string> identifiers);

RemoteMarkersReport
make_markers_report(const history_storage::ReachabilityInventory& inventory);

RemoteOrphansReport make_orphans_report(
    const history_storage::RemoteLayout& layout,
    const history_storage::ReachabilityInventory& history_inventory,
    const history_storage::ContentReachabilityInventory& content_inventory);

RemoteWritersReport
make_writers_report(const history_storage::RemoteLayout& layout,
                    const std::vector<std::string>& identifiers);

} // namespace kasumi::application::inspection
