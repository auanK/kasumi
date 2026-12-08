#include "cli/presentation/format.hpp"
#include "cli/presenter.hpp"
#include "platform/clock.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <print>
#include <set>
#include <variant>
#include <vector>

namespace kasumi::cli {
namespace {

std::string_view entry_name(std::string_view path) {
    const auto separator = path.rfind('/');
    return separator == std::string_view::npos ? path
                                               : path.substr(separator + 1);
}

std::size_t entry_depth(std::string_view path) {
    return 1 + static_cast<std::size_t>(std::ranges::count(path, '/'));
}

template <typename Range, typename Fn>
void render_indexed(const Range& items,
                    Fn&& render,
                    std::string_view prefix = "\n") {
    for (std::size_t index = 0; index < items.size(); ++index) {
        std::println("{}[{}]", prefix, index + 1);
        render(items[index]);
    }
}

template <typename Range, typename Extract>
std::set<std::string> colliding_machine_names(const Range& items,
                                              Extract&& extract) {
    std::map<std::string, std::set<std::string>> ids_by_name;
    for (const auto& item : items) {
        const auto [name, id] = extract(item);
        if (!name.empty() && !id.empty()) {
            ids_by_name[std::string{name}].insert(std::string{id});
        }
    }
    std::set<std::string> colliding;
    for (const auto& [name, ids] : ids_by_name) {
        if (ids.size() > 1) {
            colliding.insert(name);
        }
    }
    return colliding;
}

void present_commit_authorship(
    const std::optional<application::RemoteCommitAuthorship>& authorship,
    const std::set<std::string>& colliding_names,
    bool always_show_id) {
    if (!authorship) {
        i18n::println(i18n::Key::FieldOrigin,
                      i18n::tr(i18n::Key::LabelUnknown));
        i18n::println(i18n::Key::FieldMachine,
                      i18n::tr(i18n::Key::LabelUnknown));
        return;
    }
    i18n::println(
        i18n::Key::FieldOrigin,
        commit_origin_label(static_cast<std::uint8_t>(authorship->operation)));
    const bool show_id =
        always_show_id || colliding_names.contains(authorship->machine_name);
    i18n::println(i18n::Key::FieldMachine,
                  format_machine_label(authorship->machine_name,
                                       authorship->machine_id_hex,
                                       show_id,
                                       false));
}

template <typename Item>
void present_activity_item(const Item& item,
                           const std::set<std::string>& colliding_names,
                           bool full) {
    const auto op_raw = static_cast<std::uint8_t>(item.operation);
    const auto out_raw = static_cast<std::uint8_t>(item.outcome);
    const auto ts = platform::clock::format_local_timestamp(item.finished_at);
    const auto op = activity_operation_label(op_raw);
    const auto outcome = activity_outcome_label(out_raw);
    const bool show_id = full || colliding_names.contains(item.machine_name);
    const auto machine = format_machine_label(
        item.machine_name, item.machine_id_hex, show_id, full);
    const auto metrics = format_activity_metrics(op_raw,
                                                 item.metric_primary,
                                                 item.metric_secondary,
                                                 item.metric_bytes,
                                                 item.flags);
    const auto flags = format_activity_flags(item.flags);
    std::string extra;
    if (!metrics.empty()) {
        extra += metrics;
    }
    if (!flags.empty()) {
        if (!extra.empty()) {
            extra += ", ";
        }
        extra += flags;
    }
    if (full) {
        const auto dur =
            format_duration(std::chrono::milliseconds(item.duration_ms));
        if (extra.empty()) {
            std::println(
                "  {} | {:<17} | {} | {} | {}", ts, op, outcome, dur, machine);
        } else {
            std::println("  {} | {:<17} | {} | {} | {} ({})",
                         ts,
                         op,
                         outcome,
                         dur,
                         machine,
                         extra);
        }
        if (!item.stage.empty() || !item.detail.empty()) {
            std::string note;
            if (!item.stage.empty()) {
                note = sanitize_terminal_text(item.stage);
            }
            if (!item.detail.empty()) {
                if (!note.empty()) {
                    note += ": ";
                }
                note += sanitize_terminal_text(item.detail);
            }
            std::println("    {}", note);
        }
    } else {
        if (item.outcome != application::RemoteActivityOutcome::Succeeded &&
            !item.stage.empty()) {
            if (!extra.empty()) {
                extra += ", ";
            }
            extra += sanitize_terminal_text(item.stage);
        }
        if (extra.empty()) {
            std::println("  {:<17} {} | {} | {}", op, ts, outcome, machine);
        } else {
            std::println(
                "  {:<17} {} | {} | {} ({})", op, ts, outcome, machine, extra);
        }
    }
}

template <typename Report>
int present_remote_report(const Report& report) = delete;

int present_remote_report(const application::RemoteHeadsReport& report) {
    if (report.heads.empty()) {
        i18n::println(i18n::Key::RemoteHeadsNone);
        return 0;
    }

    const auto colliding = colliding_machine_names(
        report.heads,
        [](const application::RemoteHeadInfo& h)
            -> std::pair<std::string_view, std::string_view> {
            if (!h.authorship) {
                return {};
            }
            return {h.authorship->machine_name, h.authorship->machine_id_hex};
        });

    i18n::println(i18n::Key::RemoteHeadsHeader, report.heads.size());
    render_indexed(report.heads, [&](const auto& head) {
        i18n::println(i18n::Key::FieldCommit, single_line_text(head.commit_id));
        i18n::println(i18n::Key::FieldHeight, head.height);
        i18n::println(i18n::Key::FieldCreatedAt,
                      platform::clock::format_local_timestamp(head.created_at));
        present_commit_authorship(head.authorship, colliding, false);
        i18n::println(i18n::Key::FieldParents, head.parent_ids.size());
        i18n::println(i18n::Key::FieldFiles, head.file_count);
        i18n::println(i18n::Key::FieldDirectories, head.directory_count);
        i18n::println(i18n::Key::FieldSize, format_size(head.total_bytes));
        i18n::println(i18n::Key::FieldRoot, single_line_text(head.root_hash));
    });
    return 0;
}

int present_remote_report(const application::RemoteTreeReport& report) {
    if (!report.history_present) {
        i18n::println(i18n::Key::RemoteTreeNone);
        return 0;
    }

    i18n::println(i18n::Key::RemoteTreeHead,
                  single_line_text(report.commit_id));
    i18n::println(i18n::Key::RemoteTreeHeight, report.height);
    i18n::println(i18n::Key::RemoteTreeFiles, report.file_count);
    i18n::println(i18n::Key::RemoteTreeDirectories, report.directory_count);
    i18n::println(i18n::Key::RemoteTreeSize, format_size(report.total_bytes));
    std::println("\n/");
    for (const auto& entry : report.entries) {
        const auto indent = std::string(entry_depth(entry.path) * 2, ' ');
        const auto name = single_line_text(entry_name(entry.path));
        if (entry.type == application::RemoteTreeEntryType::Directory) {
            std::println("{}{}/", indent, name);
        } else {
            std::println("{}{}  {}", indent, name, format_size(entry.size));
        }
    }
    return 0;
}

int present_remote_report(const application::RemoteCommitsReport& report) {
    if (!report.history_present) {
        i18n::println(i18n::Key::RemoteCommitsNone);
        return 0;
    }

    const auto colliding = colliding_machine_names(
        report.commits,
        [](const application::RemoteCommitInfo& c)
            -> std::pair<std::string_view, std::string_view> {
            if (!c.authorship) {
                return {};
            }
            return {c.authorship->machine_name, c.authorship->machine_id_hex};
        });

    i18n::println(i18n::Key::RemoteCommitsHeader, report.commits.size());
    for (std::size_t index = 0; index < report.commits.size(); ++index) {
        const auto& commit = report.commits[index];
        const auto label = commit.logical_head ? "HEAD"
                           : commit.ancestral_marked
                               ? i18n::tr(i18n::Key::LabelAncestralMarker)
                               : i18n::tr(i18n::Key::LabelAncestral);
        std::println("\n[{}] {}", index + 1, label);
        i18n::println(i18n::Key::FieldCommit,
                      single_line_text(commit.commit_id));
        i18n::println(i18n::Key::FieldHeight, commit.height);
        i18n::println(
            i18n::Key::FieldCreatedAt,
            platform::clock::format_local_timestamp(commit.created_at));
        present_commit_authorship(commit.authorship, colliding, false);
        i18n::println(i18n::Key::FieldParents, commit.parent_ids.size());
        i18n::println(i18n::Key::FieldEntries, commit.entry_count);
        i18n::println(i18n::Key::FieldSize, format_size(commit.total_bytes));
    }
    return 0;
}

std::string_view yes_no(bool value) {
    return value ? i18n::tr(i18n::Key::LabelYes) : i18n::tr(i18n::Key::LabelNo);
}

std::string_view dash_or(std::string_view value) {
    return value.empty() ? "-" : value;
}

int present_remote_report(const application::RemoteSummaryReport& report,
                          bool full = false) {
    i18n::println(i18n::Key::RemoteSummaryHeader);
    i18n::println(i18n::Key::FieldHistory,
                  report.history_present
                      ? i18n::tr(i18n::Key::RemoteSummaryHistoryPresent)
                      : i18n::tr(i18n::Key::RemoteSummaryHistoryAbsent));
    i18n::println(i18n::Key::FieldHeight, report.observed_height);
    i18n::println(i18n::Key::FieldReachableCommits,
                  report.reachable_commit_count);
    i18n::println(i18n::Key::FieldLogicalHeads, report.logical_head_count);
    i18n::println(i18n::Key::FieldConflicts, yes_no(report.has_conflicts));
    i18n::println(i18n::Key::FieldMissingContents,
                  report.missing_content_count);
    i18n::println(i18n::Key::FieldOrphanContents, report.orphan_content_count);
    i18n::println(i18n::Key::FieldActiveWriters, report.active_writer_count);
    if (report.invalid_activity_count > 0) {
        i18n::println(i18n::Key::FieldInvalidActivities,
                      report.invalid_activity_count);
    }
    if (report.recent_activities.empty()) {
        i18n::println(i18n::Key::RemoteSummaryNoActivity);
        return 0;
    }

    std::vector<const application::RemoteActivityInfo*> sorted;
    sorted.reserve(report.recent_activities.size());
    for (const auto& item : report.recent_activities) {
        sorted.push_back(&item);
    }
    std::ranges::sort(sorted, [](const auto* a, const auto* b) {
        if (a->finished_at != b->finished_at) {
            return a->finished_at > b->finished_at;
        }
        return a->started_at > b->started_at;
    });
    const auto colliding = colliding_machine_names(
        report.recent_activities,
        [](const application::RemoteActivityInfo& item)
            -> std::pair<std::string_view, std::string_view> {
            return {item.machine_name, item.machine_id_hex};
        });

    std::vector<const application::RemoteActivityInfo*> selected;
    if (full) {
        selected = sorted;
    } else {
        std::set<std::uint8_t> seen_ops;
        for (const auto* item : sorted) {
            const auto op = static_cast<std::uint8_t>(item->operation);
            if (seen_ops.insert(op).second) {
                selected.push_back(item);
            }
        }
    }
    i18n::println(i18n::Key::RemoteSummaryActivityHeader, selected.size());
    for (const auto* item : selected) {
        present_activity_item(*item, colliding, full);
    }
    if (!full && sorted.size() > selected.size()) {
        i18n::println(i18n::Key::RemoteSummaryActivityMoreHint, sorted.size());
    }
    return 0;
}

int present_remote_report(const application::RemoteStatReport& report) {
    i18n::println(i18n::Key::RemoteStatHeader);
    if (report.commit_id) {
        i18n::println(i18n::Key::FieldCommit,
                      single_line_text(*report.commit_id));
    } else {
        i18n::println(i18n::Key::RemoteStatView);
    }
    i18n::println(i18n::Key::FieldHeight, report.observed_height);
    i18n::println(i18n::Key::FieldConflicts, yes_no(report.has_conflicts));
    i18n::println(i18n::Key::FieldPath, single_line_text(report.path));
    i18n::println(i18n::Key::FieldType,
                  report.type == application::RemoteTreeEntryType::Directory
                      ? i18n::tr(i18n::Key::RemoteStatDirectory)
                      : i18n::tr(i18n::Key::RemoteStatFile));
    i18n::println(i18n::Key::FieldLogicalHash,
                  single_line_text(report.logical_hash));
    i18n::println(i18n::Key::FieldSize, format_size(report.size));
    i18n::println(i18n::Key::FieldModifiedAt,
                  report.modified_at_unix_nanoseconds);
    return 0;
}

std::string_view variant_state(application::RemoteCommitVariantState state) {
    using S = application::RemoteCommitVariantState;
    static constexpr std::array<std::pair<S, i18n::Key>, 3> kTable{{
        {S::Valid, i18n::Key::VariantValid},
        {S::InvalidCiphertext, i18n::Key::VariantInvalidCiphertext},
        {S::InvalidCommit, i18n::Key::VariantInvalidCommit},
    }};
    return enum_tr(state, kTable, i18n::Key::VariantInvalid);
}

int present_remote_report(const application::RemoteCommitReport& report) {
    const auto& commit = report.commit;
    i18n::println(i18n::Key::RemoteCommitHeader);
    i18n::println(i18n::Key::FieldCommit, single_line_text(commit.commit_id));
    i18n::println(i18n::Key::FieldHeight, commit.height);
    i18n::println(i18n::Key::FieldCreatedAt,
                  platform::clock::format_local_timestamp(commit.created_at));
    present_commit_authorship(commit.authorship, {}, true);
    i18n::println(i18n::Key::FieldLogicalHead, yes_no(commit.logical_head));
    i18n::println(i18n::Key::FieldPhysicalMarker,
                  yes_no(commit.physically_marked));
    i18n::println(i18n::Key::FieldAncestralMarker,
                  yes_no(commit.ancestral_marked));
    i18n::println(i18n::Key::FieldRoot, single_line_text(commit.root_hash));
    i18n::println(i18n::Key::FieldEntries, commit.entry_count);
    i18n::println(i18n::Key::FieldSize, format_size(commit.total_bytes));
    i18n::println(i18n::Key::FieldParentsCount, commit.parent_ids.size());
    for (const auto& parent : commit.parent_ids) {
        std::println("    {}", single_line_text(parent));
    }
    i18n::println(i18n::Key::FieldPhysicalVariants, report.variants.size());
    render_indexed(
        report.variants,
        [](const auto& variant) {
            i18n::println(i18n::Key::FieldCiphertext,
                          single_line_text(variant.ciphertext_id));
            i18n::println(i18n::Key::FieldObject,
                          single_line_text(variant.object_identifier));
            i18n::println(i18n::Key::FieldState, variant_state(variant.state));
        },
        "\n  ");
    return 0;
}

int present_remote_report(const application::RemoteFileReport& report) {
    i18n::println(i18n::Key::RemoteFileSavedHeader);
    if (report.commit_id) {
        i18n::println(i18n::Key::FieldCommit,
                      single_line_text(*report.commit_id));
    }
    i18n::println(i18n::Key::FieldPath, single_line_text(report.path));
    i18n::println(i18n::Key::FieldDestination,
                  single_line_text(report.destination_path));
    i18n::println(i18n::Key::FieldLogicalHash,
                  single_line_text(report.logical_hash));
    i18n::println(i18n::Key::FieldSize, format_size(report.size));
    return 0;
}

int present_remote_report(const application::RemoteLogReport& report,
                          bool full) {
    const auto colliding = colliding_machine_names(
        report.entries,
        [](const application::RemoteLogEntry& e)
            -> std::pair<std::string_view, std::string_view> {
            if (!e.authorship) {
                return {};
            }
            return {e.authorship->machine_name, e.authorship->machine_id_hex};
        });
    const auto change_label =
        [](application::RemotePathChangeKind kind) -> std::string_view {
        using K = application::RemotePathChangeKind;
        switch (kind) {
            case K::Added:
                return i18n::tr(i18n::Key::RemoteLogChangeAdded);
            case K::Modified:
                return i18n::tr(i18n::Key::RemoteLogChangeModified);
            case K::Deleted:
                return i18n::tr(i18n::Key::RemoteLogChangeDeleted);
            case K::Observed:
                return i18n::tr(i18n::Key::RemoteLogChangeObserved);
        }
        return i18n::tr(i18n::Key::RemoteLogChangeObserved);
    };

    i18n::println(i18n::Key::RemoteLogHeader,
                  single_line_text(report.path),
                  report.entries.size(),
                  report.observed_height);
    render_indexed(report.entries, [&](const auto& entry) {
        std::println("  [{}] {} | #{} | {}",
                     change_label(entry.change),
                     single_line_text(entry.commit_id),
                     entry.height,
                     platform::clock::format_local_timestamp(entry.created_at));
        if (entry.change != application::RemotePathChangeKind::Deleted) {
            if (entry.type == application::RemoteTreeEntryType::Directory) {
                i18n::println(i18n::Key::RemoteStatDirectory);
            } else {
                std::println("  {}", format_size(entry.size));
                if (full && !entry.logical_hash.empty()) {
                    i18n::println(i18n::Key::FieldLogicalHash,
                                  single_line_text(entry.logical_hash));
                }
            }
        }
        present_commit_authorship(entry.authorship, colliding, full);
    });
    return 0;
}

int present_remote_report(const application::RemoteRestoreReport& report) {
    if (report.dry_run) {
        i18n::println(i18n::Key::RemoteRestoreDryRunHeader,
                      single_line_text(report.source_prefix));
    } else {
        i18n::println(i18n::Key::RemoteRestoreHeader,
                      single_line_text(report.source_prefix));
    }
    if (report.commit_id) {
        i18n::println(i18n::Key::FieldCommit,
                      single_line_text(*report.commit_id));
    }
    i18n::println(i18n::Key::FieldHeight, report.observed_height);
    i18n::println(i18n::Key::RemoteRestoreSource,
                  single_line_text(report.source_prefix));
    i18n::println(i18n::Key::FieldDestination,
                  single_line_text(report.destination_path));
    i18n::println(i18n::Key::FieldFiles, report.file_count);
    i18n::println(i18n::Key::FieldDirectories, report.directory_count);
    i18n::println(i18n::Key::FieldSize, format_size(report.total_bytes));
    return 0;
}

int present_remote_report(const application::RemoteRetentionReport& report) {
    i18n::println(i18n::Key::RemoteRetentionHeader);
    i18n::println(i18n::Key::FieldHistoryRoot,
                  single_line_text(dash_or(report.history_root)));
    i18n::println(i18n::Key::FieldSequence, report.sequence);
    i18n::println(i18n::Key::FieldRetentionId,
                  single_line_text(dash_or(report.retention_id)));
    i18n::println(i18n::Key::FieldMinRetention,
                  report.min_history_depth,
                  report.min_history_age_hours);
    i18n::println(i18n::Key::FieldHeadsCount, report.head_count);
    i18n::println(i18n::Key::FieldAnchors, report.anchors.size());
    for (const auto& anchor : report.anchors) {
        std::println("    {}",
                     i18n::format(i18n::Key::FieldAnchorItem,
                                  single_line_text(anchor.commit_id),
                                  anchor.height));
    }
    i18n::println(i18n::Key::FieldRetentionSteps, report.steps.size());
    for (const auto& step : report.steps) {
        std::println("{}",
                     i18n::format(i18n::Key::FieldRetentionStepItem,
                                  step.sequence,
                                  single_line_text(step.retention_id),
                                  step.min_history_depth,
                                  step.min_history_age_hours,
                                  single_line_text(step.anchor_commitment)));
    }
    return 0;
}

std::string_view content_state(application::RemoteContentState state) {
    using S = application::RemoteContentState;
    static constexpr std::array<std::pair<S, i18n::Key>, 5> kTable{{
        {S::Present, i18n::Key::ContentStatePresent},
        {S::Missing, i18n::Key::ContentStateMissing},
        {S::Orphan, i18n::Key::ContentStateOrphan},
        {S::Valid, i18n::Key::ContentStateValid},
        {S::Invalid, i18n::Key::ContentStateInvalid},
    }};
    return enum_tr(state, kTable, i18n::Key::ContentStateUnknown);
}

void present_content_info(const application::RemoteContentInfo& content) {
    i18n::println(content.micro_pack ? i18n::Key::FieldMicroPackId
                                     : i18n::Key::FieldContentId,
                  single_line_text(content.content_id));
    i18n::println(i18n::Key::FieldState, content_state(content.state));
    i18n::println(i18n::Key::FieldReferenced, yes_no(content.referenced));
    i18n::println(i18n::Key::FieldPhysicallyPresent,
                  yes_no(content.physically_present));
    i18n::println(i18n::Key::FieldCurrentTree, yes_no(content.current_tree));
    i18n::println(content.micro_pack ? i18n::Key::FieldMicroPackHash
                                     : i18n::Key::FieldLogicalHash,
                  single_line_text(dash_or(content.logical_hash)));
    if (!content.micro_pack) {
        i18n::println(i18n::Key::FieldLogicalSize, content.size);
    }
    i18n::println(i18n::Key::FieldPathsCount, content.paths.size());
    for (const auto& path : content.paths) {
        std::println("    {}", single_line_text(path));
    }
}

int present_remote_report(const application::RemoteContentsReport& report) {
    std::println("{}",
                 i18n::format(i18n::Key::RemoteContentsHeader,
                              report.audited
                                  ? i18n::tr(i18n::Key::RemoteContentsDeepAudit)
                                  : ""));
    i18n::println(i18n::Key::FieldReferenced, report.referenced_count);
    i18n::println(i18n::Key::FieldPhysicalCount, report.physical_count);
    i18n::println(i18n::Key::FieldMissingCount, report.missing_count);
    i18n::println(i18n::Key::FieldOrphanCount, report.orphan_count);
    if (report.audited) {
        i18n::println(i18n::Key::FieldValidCount, report.valid_count);
        i18n::println(i18n::Key::FieldInvalidCount, report.invalid_count);
    }
    render_indexed(report.contents, present_content_info);
    return 0;
}

int present_remote_report(const application::RemoteContentReport& report) {
    i18n::println(i18n::Key::RemoteContentHeader);
    present_content_info(report.content);
    return 0;
}

std::string_view marker_state(application::RemoteMarkerState state) {
    using S = application::RemoteMarkerState;
    static constexpr std::array<std::pair<S, i18n::Key>, 8> kTable{{
        {S::LogicalHead, i18n::Key::MarkerStateLogicalHead},
        {S::Ancestral, i18n::Key::MarkerStateAncestral},
        {S::InvalidPath, i18n::Key::MarkerStateInvalidPath},
        {S::Missing, i18n::Key::MarkerStateMissing},
        {S::InvalidMarker, i18n::Key::MarkerStateInvalidMarker},
        {S::MissingCommit, i18n::Key::MarkerStateMissingCommit},
        {S::InvalidCiphertext, i18n::Key::MarkerStateInvalidCiphertext},
        {S::InvalidCommit, i18n::Key::MarkerStateInvalidCommit},
    }};
    return enum_tr(state, kTable, i18n::Key::MarkerStateInvalid);
}

int present_remote_report(const application::RemoteMarkersReport& report) {
    i18n::println(i18n::Key::RemoteMarkersHeader, report.markers.size());
    i18n::println(i18n::Key::FieldLogicalHeads, report.logical_count);
    i18n::println(i18n::Key::FieldAncestralsCount, report.ancestral_count);
    i18n::println(i18n::Key::FieldInvalidCount, report.invalid_count);
    render_indexed(report.markers, [](const auto& marker) {
        i18n::println(i18n::Key::FieldObject,
                      single_line_text(marker.object_identifier));
        i18n::println(i18n::Key::FieldCommit,
                      single_line_text(dash_or(marker.commit_id)));
        i18n::println(i18n::Key::FieldCiphertext,
                      single_line_text(dash_or(marker.ciphertext_id)));
        i18n::println(i18n::Key::FieldState, marker_state(marker.state));
    });
    return 0;
}

std::string_view object_category(application::RemoteObjectCategory category) {
    using C = application::RemoteObjectCategory;
    static constexpr std::array<std::pair<C, i18n::Key>, 7> kTable{{
        {C::Content, i18n::Key::ObjectCategoryContent},
        {C::CommitVariant, i18n::Key::ObjectCategoryCommitVariant},
        {C::HeadMarker, i18n::Key::ObjectCategoryHeadMarker},
        {C::Writer, i18n::Key::ObjectCategoryWriter},
        {C::Barrier, i18n::Key::ObjectCategoryBarrier},
        {C::Protocol, i18n::Key::ObjectCategoryProtocol},
        {C::Activity, i18n::Key::ObjectCategoryActivity},
    }};
    return enum_tr(category, kTable, i18n::Key::ObjectCategoryUnknown);
}

int present_remote_report(const application::RemoteObjectsReport& report) {
    i18n::println(i18n::Key::RemoteObjectsHeader, report.objects.size());
    i18n::println(i18n::Key::FieldUnknownOrInvalid, report.unknown_count);
    render_indexed(report.objects, [](const auto& object) {
        i18n::println(i18n::Key::FieldIdentifier,
                      single_line_text(object.identifier));
        i18n::println(i18n::Key::FieldCategory,
                      object_category(object.category));
        i18n::println(i18n::Key::FieldStructure,
                      object.structurally_valid
                          ? i18n::tr(i18n::Key::FieldStructureValid)
                          : i18n::tr(i18n::Key::FieldStructureInvalid));
        i18n::println(i18n::Key::FieldRelation,
                      single_line_text(object.relation));
    });
    return 0;
}

std::string_view orphan_kind(application::RemoteOrphanKind kind) {
    using K = application::RemoteOrphanKind;
    static constexpr std::array<std::pair<K, i18n::Key>, 5> kTable{{
        {K::Commit, i18n::Key::OrphanKindCommit},
        {K::CommitVariant, i18n::Key::OrphanKindCommitVariant},
        {K::RedundantVariant, i18n::Key::OrphanKindRedundantVariant},
        {K::InvalidVariant, i18n::Key::OrphanKindInvalidVariant},
        {K::Content, i18n::Key::OrphanKindContent},
    }};
    return enum_tr(kind, kTable, i18n::Key::OrphanKindUnknown);
}

int present_remote_report(const application::RemoteOrphansReport& report) {
    i18n::println(i18n::Key::RemoteOrphansHeader, report.objects.size());
    i18n::println(i18n::Key::RemoteOrphansReadOnlyHint);
    render_indexed(report.objects, [](const auto& object) {
        i18n::println(i18n::Key::FieldIdentifier,
                      single_line_text(object.identifier));
        i18n::println(i18n::Key::FieldClassification, orphan_kind(object.kind));
        i18n::println(i18n::Key::FieldStructuralCandidate,
                      yes_no(object.removal_candidate));
    });
    return 0;
}

int present_remote_report(const application::RemoteWritersReport& report) {
    const auto print_marker_metadata =
        [](const std::optional<std::string>& machine_name,
           const std::optional<std::uint64_t>& pid,
           const std::optional<std::int64_t>& started_at_unix) {
            if (machine_name.has_value()) {
                i18n::println(i18n::Key::FieldMachine,
                              single_line_text(*machine_name));
            }
            if (pid.has_value()) {
                i18n::println(i18n::Key::FieldPid, *pid);
            }
            if (started_at_unix.has_value()) {
                i18n::println(
                    i18n::Key::FieldStartedAt,
                    platform::clock::format_local_timestamp(*started_at_unix));
            }
        };
    i18n::println(i18n::Key::RemoteWritersHeader, report.writers.size());
    i18n::println(i18n::Key::FieldBarrier,
                  report.barrier_present ? i18n::tr(i18n::Key::FieldPresent)
                                         : i18n::tr(i18n::Key::FieldAbsent));
    if (report.barriers.empty() && report.barrier_identifier.has_value()) {
        i18n::println(i18n::Key::FieldIdentifier,
                      single_line_text(*report.barrier_identifier));
    } else if (report.barriers.size() == 1) {
        const auto& barrier = report.barriers.front();
        i18n::println(i18n::Key::FieldIdentifier,
                      single_line_text(barrier.identifier));
        print_marker_metadata(
            barrier.machine_name, barrier.pid, barrier.started_at_unix);
    } else if (report.barriers.size() > 1) {
        i18n::println(i18n::Key::FieldBarriers, report.barriers.size());
        render_indexed(report.barriers, [&](const auto& barrier) {
            i18n::println(i18n::Key::FieldIdentifier,
                          single_line_text(barrier.identifier));
            print_marker_metadata(
                barrier.machine_name, barrier.pid, barrier.started_at_unix);
        });
    }
    i18n::println(i18n::Key::FieldMaintenanceBlocked,
                  yes_no(report.maintenance_blocked));
    i18n::println(i18n::Key::FieldProtocolConsistent,
                  yes_no(report.protocol_consistent));
    render_indexed(report.writers, [&](const auto& writer) {
        i18n::println(i18n::Key::FieldIdentifier,
                      single_line_text(writer.identifier));
        i18n::println(i18n::Key::FieldState,
                      writer.state == application::RemoteWriterState::Invalid
                          ? i18n::tr(i18n::Key::WriterStateInvalid)
                          : i18n::tr(i18n::Key::WriterStateIndeterminate));
        print_marker_metadata(
            writer.machine_name, writer.pid, writer.started_at_unix);
    });
    return 0;
}

std::string_view health_state(application::RemoteHealthState state) {
    using S = application::RemoteHealthState;
    static constexpr std::array<std::pair<S, i18n::Key>, 2> kTable{{
        {S::Healthy, i18n::Key::HealthStateHealthy},
        {S::Degraded, i18n::Key::HealthStateDegraded},
    }};
    return enum_tr(state, kTable, i18n::Key::HealthStateCritical);
}

int present_remote_report(const application::RemoteHealthReport& report) {
    i18n::println(i18n::Key::RemoteHealthHeader, health_state(report.state));
    i18n::println(i18n::Key::FieldMarkers, report.marker_count);
    i18n::println(i18n::Key::FieldReachableCommits,
                  report.reachable_commit_count);
    i18n::println(i18n::Key::FieldUnreachableObjects, report.orphan_count);
    i18n::println(i18n::Key::FieldMissingContents,
                  report.missing_content_count);
    i18n::println(i18n::Key::FieldInvalidContents,
                  report.invalid_content_count);
    i18n::println(i18n::Key::FieldWriters, report.writer_count);
    i18n::println(i18n::Key::FieldUnknownObjects, report.unknown_object_count);
    i18n::println(i18n::Key::FieldReasons, report.reasons.size());
    for (const auto& reason : report.reasons) {
        std::println("    {}", single_line_text(reason));
    }
    return 0;
}

bool inspection_op_matches(
    const application::InspectionResponse& response) noexcept {
    using Op = application::InspectionOperation;
    // Keep this table in InspectionPayload variant order.
    constexpr std::array operations{Op::RemoteHeads,
                                    Op::RemoteTree,
                                    Op::RemoteCommits,
                                    Op::RemoteSummary,
                                    Op::RemoteStat,
                                    Op::RemoteCommit,
                                    Op::RemoteGet,
                                    Op::RemoteRetention,
                                    Op::RemoteContents,
                                    Op::RemoteContent,
                                    Op::RemoteMarkers,
                                    Op::RemoteObjects,
                                    Op::RemoteOrphans,
                                    Op::RemoteWriters,
                                    Op::RemoteHealth,
                                    Op::RemoteLog,
                                    Op::RemoteRestore};
    static_assert(operations.size() ==
                  std::variant_size_v<application::InspectionPayload>);
    return response.operation == operations[response.payload.index()] ||
           (response.operation == Op::RemoteContentsAudit &&
            std::holds_alternative<application::RemoteContentsReport>(
                response.payload));
}

int present_remote_dispatch(const application::RemoteSummaryReport& report,
                            bool full) {
    return present_remote_report(report, full);
}

int present_remote_dispatch(const application::RemoteLogReport& report,
                            bool full) {
    return present_remote_report(report, full);
}

template <typename Report>
int present_remote_dispatch(const Report& report, bool) {
    return present_remote_report(report);
}

} // namespace

std::string
format_compact_summary(const application::InspectionResponse& response) {
    if (const auto* s =
            std::get_if<application::RemoteSummaryReport>(&response.payload)) {
        std::string out = std::format("height={}, heads={}, commits={}",
                                      s->observed_height,
                                      s->logical_head_count,
                                      s->reachable_commit_count);
        if (s->has_conflicts) {
            out += ", conflicts";
        }
        if (s->missing_content_count > 0) {
            out += std::format(", missing={}", s->missing_content_count);
        }
        return out;
    }
    if (const auto* l =
            std::get_if<application::RemoteLogReport>(&response.payload)) {
        return std::format("{} entry/entries (height={})",
                           l->entries.size(),
                           l->observed_height);
    }
    if (const auto* r =
            std::get_if<application::RemoteRestoreReport>(&response.payload)) {
        return std::format("{}{} file(s) ({})",
                           r->dry_run ? "dry-run: " : "",
                           r->file_count,
                           format_size(r->total_bytes));
    }
    return "ok";
}

int present(const application::InspectionResponse& response, bool full) {
    return std::visit(
        [&](const auto& report) -> int {
            if (inspection_op_matches(response)) {
                return present_remote_dispatch(report, full);
            }
            print_error_line(i18n::tr(i18n::Key::ErrorInconsistentInspection));
            return 1;
        },
        response.payload);
}

int present(const application::InspectionError& error) {
    print_error_line(error.detail);
    if (error.code == application::InspectionErrorCode::HeadSelectionRequired ||
        (error.code == application::InspectionErrorCode::RemoteHeadNotFound &&
         !error.candidate_ids.empty())) {
        i18n::println(i18n::Key::ErrorAvailableHeads);
        for (const auto& id : error.candidate_ids) {
            std::println("  {}", sanitize_terminal_text(id));
        }
        if (error.code ==
            application::InspectionErrorCode::HeadSelectionRequired) {
            i18n::println(i18n::Key::ErrorUseRemoteTreeHead);
        }
    }
    return 1;
}

std::string
format_compact_summary(const application::OfflineRecoveryReport& report) {
    const auto files = report.loose_files_recovered +
                       report.pack_members_recovered +
                       report.chunked_files_recovered;
    return std::format("{}{} file(s) ({}), {} issue(s)",
                       report.dry_run ? "dry-run: " : "",
                       files,
                       format_size(report.total_recovered_bytes),
                       report.issues.size());
}

int present(const application::OfflineRecoveryReport& report,
            bool full,
            bool quiet) {
    if (quiet) {
        return 0;
    }
    i18n::println(report.dry_run ? i18n::Key::RecoveryDryRunHeader
                                 : i18n::Key::RecoveryHeader);
    i18n::println(i18n::Key::RecoverySource,
                  single_line_text(report.source_location));
    i18n::println(i18n::Key::RecoveryDestination,
                  single_line_text(report.destination_path));
    i18n::println(i18n::Key::RecoveryScanned, report.objects_scanned);
    i18n::println(i18n::Key::RecoveryLoose, report.loose_files_recovered);
    i18n::println(i18n::Key::RecoveryPack, report.pack_members_recovered);
    i18n::println(i18n::Key::RecoveryAnchor, report.chunked_files_recovered);
    if (report.duplicate_contents_deduplicated > 0 || full) {
        i18n::println(i18n::Key::RecoveryDeduplicated,
                      report.duplicate_contents_deduplicated);
    }
    i18n::println(i18n::Key::RecoveryBytes,
                  format_size(report.total_recovered_bytes));
    if (report.recovered_files.empty()) {
        i18n::println(i18n::Key::RecoveryNoFiles);
    } else if (full) {
        for (const auto& f : report.recovered_files) {
            std::println("    {} ({})",
                         single_line_text(f.output_relative_path),
                         format_size(f.size));
        }
    }
    if (!report.issues.empty()) {
        i18n::println(i18n::Key::RecoveryIssuesHeader, report.issues.size());
        for (const auto& issue : report.issues) {
            std::println("{}",
                         i18n::format(i18n::Key::RecoveryIssueItem,
                                      single_line_text(issue.kind),
                                      single_line_text(issue.object_identifier),
                                      single_line_text(issue.detail)));
        }
    }
    return 0;
}

} // namespace kasumi::cli
