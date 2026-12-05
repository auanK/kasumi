#include "application/inspection/inventory_reports.hpp"

#include "history_storage/activity.hpp"
#include "history_storage/content_reachability.hpp"
#include "history_storage/epoch.hpp"
#include "history_storage/reachability.hpp"
#include "history_storage/remote_layout.hpp"
#include "core/history.hpp"

#include <algorithm>
#include <set>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace kasumi::application::inspection {
namespace {

RemoteObjectInfo classify_object(const history_storage::RemoteLayout& layout,
                                 std::string identifier) {
    RemoteObjectInfo result{.identifier = std::move(identifier),
                            .relation = "not audited"};
    const auto& id = result.identifier;
    if (history::valid_commit_id(id)) {
        result.category = RemoteObjectCategory::Content;
        result.structurally_valid = true;
    } else if (history_storage::parse_commit_object(layout, id)) {
        result.category = RemoteObjectCategory::CommitVariant;
        result.structurally_valid = true;
    } else if (id.starts_with(layout.heads_prefix)) {
        result.category = RemoteObjectCategory::HeadMarker;
        result.structurally_valid =
            history_storage::parse_marker_object(layout, id).has_value();
    } else if (id.starts_with(layout.epochs_prefix)) {
        result.category = RemoteObjectCategory::Epoch;
        result.structurally_valid =
            history_storage::epoch::parse_object_identifier(layout, id)
                .has_value();
    } else if (id.starts_with(layout.barriers_prefix)) {
        result.category = RemoteObjectCategory::Barrier;
        result.structurally_valid =
            history_storage::valid_barrier_identifier(layout, id);
        result.relation = "maintenance barrier";
    } else if (id.starts_with(layout.writers_prefix)) {
        result.category = RemoteObjectCategory::Writer;
        result.structurally_valid =
            history_storage::valid_writer_identifier(layout, id);
        result.relation = "blocks maintenance while present";
    } else if (id.starts_with(layout.probes_prefix)) {
        result.category = RemoteObjectCategory::Protocol;
        result.structurally_valid = true;
    } else if (history_storage::is_activity_object(layout, id)) {
        result.category = RemoteObjectCategory::Activity;
        result.structurally_valid =
            history_storage::activity::parse_object_identifier(layout, id)
                .has_value();
        result.relation = "operational activity record";
    } else if (id.starts_with(layout.gc_prefix)) {
        result.category = RemoteObjectCategory::Protocol;
    }
    return result;
}

std::set<std::string_view>
ancestral_markers(const history_storage::ReachabilityInventory& inventory) {
    std::unordered_map<std::string_view,
                       const history_storage::ReachabilityCommit*>
        commits;
    commits.reserve(inventory.commits.size());
    for (const auto& commit : inventory.commits) {
        commits.emplace(commit.commit_id, &commit);
    }
    std::set<std::string_view> marked;
    for (const auto& marker : inventory.markers) {
        if (marker.state == history_storage::ReachabilityMarkerState::Valid &&
            marker.reference) {
            marked.insert(marker.reference->commit_id);
        }
    }
    std::set<std::string_view> visited;
    std::set<std::string_view> ancestral;
    std::vector<std::string_view> pending;
    for (const auto root : marked) {
        if (const auto found = commits.find(root); found != commits.end()) {
            pending.insert(pending.end(),
                           found->second->parents.begin(),
                           found->second->parents.end());
        }
        while (!pending.empty()) {
            const auto current = pending.back();
            pending.pop_back();
            if (!visited.insert(current).second) {
                continue;
            }
            if (marked.contains(current)) {
                ancestral.insert(current);
            }
            if (const auto parent = commits.find(current);
                parent != commits.end()) {
                pending.insert(pending.end(),
                               parent->second->parents.begin(),
                               parent->second->parents.end());
            }
        }
    }
    return ancestral;
}

RemoteMarkerState marker_state(history_storage::ReachabilityMarkerState state,
                               bool ancestral) {
    using S = history_storage::ReachabilityMarkerState;
    using R = RemoteMarkerState;
    if (state == S::Valid) {
        return ancestral ? R::Ancestral : R::LogicalHead;
    }
    static constexpr std::pair<S, R> kMap[] = {
        {S::InvalidPath, R::InvalidPath},
        {S::Missing, R::Missing},
        {S::InvalidMarker, R::InvalidMarker},
        {S::MissingCommit, R::MissingCommit},
        {S::InvalidCiphertext, R::InvalidCiphertext},
        {S::InvalidCommit, R::InvalidCommit},
    };
    for (const auto& [src, dst] : kMap) {
        if (src == state) {
            return dst;
        }
    }
    return R::InvalidMarker;
}

} // namespace

RemoteObjectsReport
make_objects_report(const history_storage::RemoteLayout& layout,
                    std::vector<std::string> identifiers) {
    RemoteObjectsReport report;
    report.objects.reserve(identifiers.size());
    for (auto& identifier : identifiers) {
        auto object = classify_object(layout, std::move(identifier));
        if (object.category == RemoteObjectCategory::Unknown ||
            !object.structurally_valid) {
            ++report.unknown_count;
        }
        report.objects.push_back(std::move(object));
    }
    return report;
}

RemoteMarkersReport
make_markers_report(const history_storage::ReachabilityInventory& inventory) {
    const auto ancestral = ancestral_markers(inventory);
    RemoteMarkersReport report;
    report.markers.reserve(inventory.markers.size());
    for (const auto& marker : inventory.markers) {
        const bool is_ancestral =
            marker.reference && ancestral.contains(marker.reference->commit_id);
        const auto state = marker_state(marker.state, is_ancestral);
        report.logical_count +=
            state == RemoteMarkerState::LogicalHead ? 1U : 0U;
        report.ancestral_count +=
            state == RemoteMarkerState::Ancestral ? 1U : 0U;
        report.invalid_count += state != RemoteMarkerState::LogicalHead &&
                                        state != RemoteMarkerState::Ancestral
                                    ? 1U
                                    : 0U;
        report.markers.push_back(RemoteMarkerInfo{
            .object_identifier = marker.identifier,
            .commit_id =
                marker.reference ? marker.reference->commit_id : std::string{},
            .ciphertext_id = marker.reference ? marker.reference->ciphertext_id
                                              : std::string{},
            .state = state});
    }
    return report;
}

RemoteOrphansReport make_orphans_report(
    const history_storage::RemoteLayout& layout,
    const history_storage::ReachabilityInventory& history_inventory,
    const history_storage::ContentReachabilityInventory& content_inventory) {
    RemoteOrphansReport report;
    std::set<std::string> marked_variants;
    for (const auto& marker : history_inventory.markers) {
        if (marker.state == history_storage::ReachabilityMarkerState::Valid &&
            marker.reference) {
            marked_variants.insert(
                history_storage::commit_object(layout, *marker.reference));
        }
    }
    for (const auto& commit : history_inventory.commits) {
        if (commit.valid && !commit.reachable) {
            report.objects.push_back(
                RemoteOrphanInfo{.identifier = commit.commit_id,
                                 .kind = RemoteOrphanKind::Commit,
                                 .removal_candidate = true});
        }
        const auto valid_variants =
            std::ranges::count_if(commit.variants, [](const auto& variant) {
                return variant.state == history_storage::VariantState::Valid;
            });
        for (const auto& variant : commit.variants) {
            if (variant.identifier.empty()) {
                continue;
            }
            const bool invalid =
                variant.state ==
                    history_storage::VariantState::InvalidCiphertext ||
                variant.state == history_storage::VariantState::InvalidCommit;
            const bool redundant =
                commit.reachable && valid_variants > 1 &&
                variant.state == history_storage::VariantState::Valid &&
                !marked_variants.contains(variant.identifier);
            if (invalid || !commit.reachable || redundant) {
                report.objects.push_back(RemoteOrphanInfo{
                    .identifier = variant.identifier,
                    .kind = invalid     ? RemoteOrphanKind::InvalidVariant
                            : redundant ? RemoteOrphanKind::RedundantVariant
                                        : RemoteOrphanKind::CommitVariant,
                    .removal_candidate = true});
            }
        }
    }
    for (const auto& identifier : content_inventory.orphan_content_ids) {
        report.objects.push_back(
            RemoteOrphanInfo{.identifier = identifier,
                             .kind = RemoteOrphanKind::Content,
                             .removal_candidate = true});
    }
    for (const auto& identifier : history_inventory.orphan_epochs) {
        report.objects.push_back(
            RemoteOrphanInfo{.identifier = identifier,
                             .kind = RemoteOrphanKind::ProtectedEpoch,
                             .removal_candidate = false});
    }
    std::set<std::string> unknown{
        history_inventory.unknown_history_objects.begin(),
        history_inventory.unknown_history_objects.end()};
    unknown.insert(content_inventory.unknown_storage_objects.begin(),
                   content_inventory.unknown_storage_objects.end());
    for (const auto& identifier : unknown) {
        report.objects.push_back(
            RemoteOrphanInfo{.identifier = identifier,
                             .kind = RemoteOrphanKind::Unknown,
                             .removal_candidate = false});
    }
    std::ranges::sort(report.objects, [](const auto& left, const auto& right) {
        return std::tie(left.identifier, left.kind) <
               std::tie(right.identifier, right.kind);
    });
    return report;
}

RemoteWritersReport
make_writers_report(const history_storage::RemoteLayout& layout,
                    const std::vector<std::string>& identifiers) {
    RemoteWritersReport report;
    for (const auto& identifier : identifiers) {
        if (identifier.starts_with(layout.barriers_prefix)) {
            const bool valid =
                history_storage::valid_barrier_identifier(layout, identifier);
            report.protocol_consistent &= valid;
            report.barriers.push_back(RemoteBarrierInfo{
                .identifier = identifier,
                .structurally_valid = valid,
            });
        } else if (identifier.starts_with(layout.writers_prefix)) {
            const auto state =
                history_storage::valid_writer_identifier(layout, identifier)
                    ? RemoteWriterState::Indeterminate
                    : RemoteWriterState::Invalid;
            report.protocol_consistent &= state != RemoteWriterState::Invalid;
            report.writers.push_back(
                RemoteWriterInfo{.identifier = identifier, .state = state});
        } else if (identifier.starts_with(layout.gc_prefix) &&
                   !identifier.starts_with(layout.barriers_prefix) &&
                   !identifier.starts_with(layout.probes_prefix)) {
            report.protocol_consistent = false;
        }
    }
    report.barrier_present = !report.barriers.empty();
    if (!report.barriers.empty()) {
        report.barrier_identifier = report.barriers.front().identifier;
    }
    report.maintenance_blocked =
        report.barrier_present || !report.writers.empty();
    return report;
}

} // namespace kasumi::application::inspection
