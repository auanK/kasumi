#include "application/inspection/inspect.hpp"

#include "application/concurrency.hpp"
#include "history_storage/activity.hpp"
#include "history_storage/commit_cache.hpp"
#include "history_storage/content_reachability.hpp"
#include "history_storage/history_storage.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/reachability.hpp"
#include "history_storage/remote_layout.hpp"
#include "history_storage/retention.hpp"
#include "application/inspection/content.hpp"
#include "application/inspection/destination.hpp"
#include "application/inspection/error.hpp"
#include "application/inspection/inventory_reports.hpp"
#include "application/inspection/restore.hpp"
#include "application/observation/history.hpp"
#include "application/progress.hpp"
#include "application/remote_access.hpp"
#include "core/ignore.hpp"
#include "core/node.hpp"
#include "crypto/content.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/pack.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "platform/perf_trace.hpp"
#include "platform/workspace.hpp"
#include "runtime/resolver.hpp"
#include "runtime/vault.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <format>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace kasumi::application {
namespace {

using inspection::dest_fail;
using inspection::error;
using inspection::fail;
using inspection::finish_inspection;
using inspection::InspectionContext;
using inspection::inspection_access_error;
using inspection::install_remote_file;
using inspection::obs_fail;
using inspection::prepare_inspection_storage;
using inspection::resolve_active_commit_cache;
using inspection::resolve_commit_target;
using inspection::valid_commit_snapshot;

bool requires_complete_history(InspectionOperation operation) noexcept {
    return operation == InspectionOperation::RemoteCommits ||
           operation == InspectionOperation::RemoteSummary ||
           operation == InspectionOperation::RemoteCommit ||
           operation == InspectionOperation::RemoteContents ||
           operation == InspectionOperation::RemoteContentsAudit ||
           operation == InspectionOperation::RemoteContent ||
           operation == InspectionOperation::RemoteLog;
}

template <typename PayloadT>
InspectionResponse make_response(InspectionOperation operation,
                                 PayloadT&& payload) {
    return InspectionResponse{.operation = operation,
                              .payload = std::forward<PayloadT>(payload)};
}

template <typename PayloadT>
std::expected<InspectionResponse, InspectionError>
make_response(InspectionOperation operation,
              std::expected<PayloadT, InspectionError> payload) {
    if (!payload) {
        return std::unexpected(payload.error());
    }
    return make_response(operation, std::move(*payload));
}

using ObservedCommitIndex =
    std::unordered_map<std::string_view, const kasumi::history::LoadedCommit*>;

std::expected<ObservedCommitIndex, InspectionError> index_observed_commits(
    const std::vector<kasumi::history::LoadedCommit>& commits,
    InspectionOperation operation) {
    ObservedCommitIndex result;
    result.reserve(commits.size());
    for (const auto& commit : commits) {
        if (!result.emplace(commit.id, &commit).second) {
            return obs_fail(operation,
                            "remote history contains duplicate commit");
        }
    }
    return result;
}

bool higher_head_first(std::uint64_t left_height,
                       std::string_view left_id,
                       std::uint64_t right_height,
                       std::string_view right_id) noexcept {
    return left_height != right_height ? left_height > right_height
                                       : left_id < right_id;
}

void count_tree_entries(const Snapshot& tree,
                        std::uint64_t& directories,
                        std::uint64_t& files) noexcept {
    for (std::size_t index = 1; index < tree.rows.size(); ++index) {
        ++(tree.rows[index].is_directory ? directories : files);
    }
}

std::string
encode_machine_id_hex(std::span<const std::uint8_t, 16> machine_id) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(32U);
    for (const auto byte : machine_id) {
        out.push_back(kHex[(byte >> 4U) & 0x0FU]);
        out.push_back(kHex[byte & 0x0FU]);
    }
    return out;
}

std::optional<RemoteCommitAuthorship>
make_remote_authorship(const kasumi::history::CommitAuthorship& authorship) {
    if (!kasumi::history::has_commit_authorship(authorship)) {
        return std::nullopt;
    }
    RemoteCommitOrigin origin = RemoteCommitOrigin::Unknown;
    switch (authorship.operation) {
        case kasumi::history::CommitOriginOperation::Unknown:
            origin = RemoteCommitOrigin::Unknown;
            break;
        case kasumi::history::CommitOriginOperation::Sync:
            origin = RemoteCommitOrigin::Sync;
            break;
        case kasumi::history::CommitOriginOperation::Repack:
            origin = RemoteCommitOrigin::Repack;
            break;
        case kasumi::history::CommitOriginOperation::ResolveMissing:
            origin = RemoteCommitOrigin::ResolveMissing;
            break;
    }
    return RemoteCommitAuthorship{
        .operation = origin,
        .machine_id_hex = encode_machine_id_hex(authorship.machine_id),
        .machine_name = authorship.machine_name,
    };
}

std::expected<RemoteHeadInfo, InspectionError>
make_head_info(std::string_view id,
               const ObservedCommitIndex& commits,
               InspectionOperation operation) {
    const auto observed = commits.find(id);
    if (observed == commits.end() ||
        !valid_commit_snapshot(*observed->second)) {
        return obs_fail(operation,
                        "logical head does not have a valid observed commit");
    }
    const auto* match = observed->second;
    const auto& tree = match->commit.tree;
    RemoteHeadInfo result{.commit_id = match->id,
                          .height = match->commit.height,
                          .created_at = match->commit.created_at,
                          .parent_ids = match->commit.parents,
                          .root_hash = hash_hex(tree.rows.front().hash),
                          .total_bytes = tree.rows.front().size,
                          .authorship =
                              make_remote_authorship(match->commit.authorship)};
    count_tree_entries(tree, result.directory_count, result.file_count);
    return result;
}

std::expected<std::vector<RemoteHeadInfo>, InspectionError>
make_head_infos(const observation::history::StorageView& observed,
                InspectionOperation operation) {
    auto commits =
        index_observed_commits(observed.reachable_commits, operation);
    if (!commits) {
        return std::unexpected(commits.error());
    }
    std::vector<RemoteHeadInfo> result;
    result.reserve(observed.logical_heads.size());
    for (const auto& id : observed.logical_heads) {
        auto head = make_head_info(id, *commits, operation);
        if (!head) {
            return std::unexpected(head.error());
        }
        result.push_back(std::move(*head));
    }
    std::ranges::sort(result, [](const auto& left, const auto& right) {
        return higher_head_first(
            left.height, left.commit_id, right.height, right.commit_id);
    });
    return result;
}

std::vector<std::string> head_ids(const std::vector<RemoteHeadInfo>& heads) {
    std::vector<std::string> result;
    result.reserve(heads.size());
    for (const auto& head : heads) {
        result.push_back(head.commit_id);
    }
    return result;
}

std::expected<RemoteTreeReport, InspectionError>
make_tree_report_from_commit(const kasumi::history::LoadedCommit& loaded,
                             InspectionOperation operation) {
    if (!valid_commit_snapshot(loaded)) {
        return obs_fail(operation,
                        "logical head does not have a valid observed commit");
    }
    const auto& tree = loaded.commit.tree;
    const auto& root = tree.rows.front();
    RemoteTreeReport report{
        .history_present = true,
        .commit_id = loaded.id,
        .height = loaded.commit.height,
        .created_at = loaded.commit.created_at,
        .root_hash = hash_hex(root.hash),
        .total_bytes = root.size,
    };
    report.entries.reserve(tree.rows.size() - 1);
    for (std::size_t index = 1; index < tree.rows.size(); ++index) {
        const auto& row = tree.rows[index];
        report.entries.push_back(RemoteTreeEntry{
            .path = row.path,
            .type = row.is_directory ? RemoteTreeEntryType::Directory
                                     : RemoteTreeEntryType::File,
            .logical_hash = hash_hex(row.hash),
            .size = row.size,
        });
    }
    count_tree_entries(tree, report.directory_count, report.file_count);
    return report;
}

std::expected<RemoteTreeReport, InspectionError>
make_tree_report(const InspectionRequest& request,
                 const observation::history::StorageView& observed,
                 const std::vector<RemoteHeadInfo>& heads,
                 InspectionOperation operation) {
    RemoteTreeReport report{.history_present = observed.history_present};
    if (!observed.history_present) {
        if (request.commit_id)
            return fail(operation,
                        InspectionErrorCode::RemoteCommitNotFound,
                        "commit is not reachable");
        if (request.head_commit_id) {
            return fail(operation,
                        InspectionErrorCode::RemoteHeadNotFound,
                        "requested head is not among current logical heads");
        }
        return report;
    }

    if (heads.empty()) {
        return obs_fail(operation,
                        "remote history has no observed logical head");
    }

    std::string selected_id;
    if (request.commit_id) {
        selected_id = *request.commit_id;
    } else if (request.head_commit_id) {
        const auto selected =
            std::ranges::find(observed.logical_heads, *request.head_commit_id);
        if (selected == observed.logical_heads.end()) {
            return fail(operation,
                        InspectionErrorCode::RemoteHeadNotFound,
                        "requested head is not among current logical heads",
                        head_ids(heads));
        }
        selected_id = *selected;
    } else if (heads.size() > 1) {
        return fail(operation,
                    InspectionErrorCode::HeadSelectionRequired,
                    "Remote history has multiple logical heads.",
                    head_ids(heads));
    } else {
        selected_id = heads.front().commit_id;
    }

    const auto selected = std::ranges::find(
        observed.reachable_commits, selected_id, &history::LoadedCommit::id);
    if (selected == observed.reachable_commits.end() && request.commit_id)
        return fail(operation,
                    InspectionErrorCode::RemoteCommitNotFound,
                    "commit is not reachable");
    if (selected == observed.reachable_commits.end()) {
        return obs_fail(operation,
                        "logical head does not have a valid observed commit");
    }
    auto built = make_tree_report_from_commit(*selected, operation);
    if (built) {
        built->history_present = observed.history_present;
    }
    return built;
}

RemoteCommitInfo make_commit_info(const kasumi::history::LoadedCommit& loaded,
                                  bool logical_head,
                                  bool physically_marked,
                                  bool ancestral_marked) {
    const auto& rows = loaded.commit.tree.rows;
    return RemoteCommitInfo{
        .commit_id = loaded.id,
        .height = loaded.commit.height,
        .created_at = loaded.commit.created_at,
        .parent_ids = loaded.commit.parents,
        .logical_head = logical_head,
        .physically_marked = physically_marked,
        .ancestral_marked = ancestral_marked,
        .root_hash = hash_hex(rows.front().hash),
        .total_bytes = rows.front().size,
        .entry_count = static_cast<std::uint64_t>(rows.size() - 1),
        .authorship = make_remote_authorship(loaded.commit.authorship),
    };
}

std::expected<RemoteCommitsReport, InspectionError>
make_commits_report(const observation::history::StorageView& observed,
                    InspectionOperation operation) {
    RemoteCommitsReport report{.history_present = observed.history_present,
                               .observed_height = observed.observed_height};
    if (!observed.history_present) {
        return report;
    }
    if (observed.reachable_commits.empty()) {
        return obs_fail(operation,
                        "remote history has no observed reachable commits");
    }

    const std::unordered_set<std::string_view> logical_head_ids(
        observed.logical_heads.begin(), observed.logical_heads.end());
    const std::unordered_set<std::string_view> marked_head_ids(
        observed.marked_heads.begin(), observed.marked_heads.end());
    const std::unordered_set<std::string_view> ancestral_marked_head_ids(
        observed.ancestral_marked_heads.begin(),
        observed.ancestral_marked_heads.end());

    report.commits.reserve(observed.reachable_commits.size());
    std::vector<std::pair<std::uint64_t, std::string>> logical_heads;
    logical_heads.reserve(observed.logical_heads.size());
    for (const auto& loaded : observed.reachable_commits) {
        if (loaded.commit.tree.rows.empty()) {
            return obs_fail(operation,
                            "remote history contains commit without tree");
        }

        const bool logical_head = logical_head_ids.contains(loaded.id);
        if (logical_head) {
            logical_heads.emplace_back(loaded.commit.height, loaded.id);
        }
        report.commits.push_back(
            make_commit_info(loaded,
                             logical_head,
                             marked_head_ids.contains(loaded.id),
                             ancestral_marked_head_ids.contains(loaded.id)));
    }

    if (logical_heads.size() != observed.logical_heads.size()) {
        return obs_fail(operation,
                        "remote resolution references unreachable head");
    }
    std::ranges::sort(logical_heads, [](const auto& left, const auto& right) {
        return higher_head_first(
            left.first, left.second, right.first, right.second);
    });
    report.logical_head_ids.reserve(logical_heads.size());
    for (const auto& logical_head : logical_heads) {
        report.logical_head_ids.push_back(logical_head.second);
    }

    std::ranges::sort(report.commits, [](const auto& left, const auto& right) {
        return std::tie(right.height, right.created_at, left.commit_id) <
               std::tie(left.height, left.created_at, right.commit_id);
    });
    return report;
}

bool valid_logical_path(std::string_view path) {
    return path == "/" || kasumi::valid_logical_path(path);
}

std::expected<RemoteStatReport, InspectionError>
make_stat_report(const InspectionRequest& request,
                 const observation::history::StorageView& observed,
                 InspectionOperation operation) {
    auto target = resolve_commit_target(request, observed, operation);
    if (!target) {
        return std::unexpected(target.error());
    }
    const auto requested = request.logical_path.value_or("");
    const auto canonical = requested == "/" ? std::string_view{} : requested;
    const bool tree_available =
        observed.history_present && target->tree != nullptr;
    const auto* row =
        tree_available ? find_row(*target->tree, canonical) : nullptr;
    if (row == nullptr) {
        return fail(operation,
                    InspectionErrorCode::RemotePathNotFound,
                    target->commit_id
                        ? "path does not exist in requested remote commit"
                        : "path does not exist in remote logical tree");
    }
    RemoteStatReport report{
        .observed_height = target->observed_height,
        .has_conflicts = target->has_conflicts,
        .commit_id = target->commit_id,
        .path = row->path.empty() ? "/" : row->path,
        .type = row->is_directory ? RemoteTreeEntryType::Directory
                                  : RemoteTreeEntryType::File,
        .logical_hash = hash_hex(row->hash),
        .size = row->size,
        .modified_at_unix_nanoseconds = row->mtime,
    };
    if (target->manifest && !row->is_directory) {
        if (auto* packed =
                history::find_packed_blob(*target->manifest, row->hash))
            report.pack_hash = hash_hex(packed->pack_hash);
        if (auto* layout =
                history::find_chunked_file(*target->manifest, row->hash)) {
            for (const auto& chunk : layout->chunks)
                report.chunks.push_back({hash_hex(chunk.hash), chunk.size});
        }
    }
    return report;
}

bool same_node_version(const NodeRow* left, const NodeRow* right) noexcept {
    if (left == nullptr || right == nullptr) {
        return left == right;
    }
    if (left->is_directory != right->is_directory) {
        return false;
    }
    if (left->is_directory) {
        return true;
    }
    return left->hash == right->hash && left->size == right->size;
}

std::expected<RemoteLogReport, InspectionError>
make_log_report(const InspectionRequest& request,
                const observation::history::StorageView& observed,
                InspectionOperation operation) {
    const auto requested = request.logical_path.value_or("");
    const auto path =
        requested == "/" ? std::string_view{} : std::string_view{requested};
    if (!observed.history_present) {
        return fail(operation,
                    InspectionErrorCode::RemotePathNotFound,
                    "path was not found in reachable remote history");
    }

    auto commits =
        index_observed_commits(observed.reachable_commits, operation);
    if (!commits) {
        return std::unexpected(commits.error());
    }
    const std::unordered_set<std::string_view> logical_head_ids(
        observed.logical_heads.begin(), observed.logical_heads.end());

    RemoteLogReport report{
        .path = path.empty() ? "/" : std::string{path},
        .observed_height = observed.observed_height,
        .present_in_current_tree =
            find_row(observed.effective_tree, path) != nullptr,
    };

    for (const auto& loaded : observed.reachable_commits) {
        if (!valid_commit_snapshot(loaded)) {
            return obs_fail(operation,
                            "remote commit does not have a valid tree");
        }
        const auto* curr = find_row(loaded.commit.tree, path);
        std::optional<RemotePathChangeKind> change;
        if (loaded.commit.parents.empty()) {
            if (curr != nullptr) {
                change = RemotePathChangeKind::Added;
            }
        } else {
            std::vector<const NodeRow*> parent_nodes;
            std::size_t missing_parents = 0;
            for (const auto& parent_id : loaded.commit.parents) {
                const auto it = commits->find(parent_id);
                if (it == commits->end()) {
                    ++missing_parents;
                } else {
                    parent_nodes.push_back(
                        find_row(it->second->commit.tree, path));
                }
            }
            if (parent_nodes.empty()) {
                if (curr != nullptr) {
                    change = RemotePathChangeKind::Observed;
                }
            } else if (missing_parents == 0 &&
                       std::ranges::all_of(
                           parent_nodes, [&](const NodeRow* parent_row) {
                               return same_node_version(parent_row, curr);
                           })) {
                change = std::nullopt;
            } else if (curr == nullptr) {
                if (std::ranges::any_of(parent_nodes,
                                        [](const NodeRow* parent_row) {
                                            return parent_row != nullptr;
                                        })) {
                    change = RemotePathChangeKind::Deleted;
                }
            } else if (missing_parents == 0 &&
                       std::ranges::all_of(parent_nodes,
                                           [](const NodeRow* parent_row) {
                                               return parent_row == nullptr;
                                           })) {
                change = RemotePathChangeKind::Added;
            } else if (std::ranges::any_of(
                           parent_nodes, [&](const NodeRow* parent_row) {
                               return !same_node_version(parent_row, curr);
                           })) {
                change = RemotePathChangeKind::Modified;
            } else {
                change = RemotePathChangeKind::Observed;
            }
        }

        if (!change.has_value()) {
            continue;
        }
        report.entries.push_back(RemoteLogEntry{
            .commit_id = loaded.id,
            .height = loaded.commit.height,
            .created_at = loaded.commit.created_at,
            .logical_head = logical_head_ids.contains(loaded.id),
            .change = *change,
            .type =
                curr == nullptr
                    ? std::nullopt
                    : std::optional<
                          RemoteTreeEntryType>{curr->is_directory
                                                   ? RemoteTreeEntryType::
                                                         Directory
                                                   : RemoteTreeEntryType::File},
            .logical_hash = (curr == nullptr || curr->is_directory)
                                ? std::string{}
                                : hash_hex(curr->hash),
            .size = curr == nullptr ? 0ULL : curr->size,
            .modified_at_unix_nanoseconds = curr == nullptr ? 0LL : curr->mtime,
            .authorship = make_remote_authorship(loaded.commit.authorship),
        });
    }

    if (report.entries.empty() && !report.present_in_current_tree) {
        return fail(operation,
                    InspectionErrorCode::RemotePathNotFound,
                    "path was not found in reachable remote history");
    }

    std::ranges::sort(report.entries, [](const auto& left, const auto& right) {
        return std::tie(right.height, right.created_at, left.commit_id) <
               std::tie(left.height, left.created_at, right.commit_id);
    });
    return report;
}

std::string bytes32_hex(std::span<const std::uint8_t, 32> bytes) {
    Hash out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::byte>(bytes[i]);
    }
    return hash_hex(out);
}

std::expected<InspectionResponse, InspectionError>
inspect_retention(InspectionContext& context, InspectionOperation operation) {
    auto loaded = history_storage::load_history(
        context.storage, context.key, context.workspace->root);
    if (!loaded) {
        return obs_fail(operation, "failed to authenticate K2 retention state");
    }
    RemoteRetentionReport report;
    report.history_root = loaded->history_root;
    report.head_count = loaded->verified_heads.size();
    if (!loaded->verified_heads.empty() && loaded->retention) {
        const auto& verified = *loaded->retention;
        const auto ref = verified.reference();
        report.sequence = ref.sequence;
        report.retention_id = ref.retention_id;
        report.min_history_depth = verified.state.policy.min_history_depth;
        report.min_history_age_hours =
            verified.state.policy.min_history_age_hours;
        report.anchors.reserve(verified.state.current_frontier.size());
        for (const auto& anchor : verified.state.current_frontier) {
            report.anchors.push_back(RemoteRetentionAnchorInfo{
                .commit_id = anchor.commit_id, .height = anchor.height});
        }
        report.steps.reserve(verified.state.previous_steps.size() + 1U);
        for (std::size_t i = 0; i < verified.state.previous_steps.size(); ++i) {
            const auto& step = verified.state.previous_steps[i];
            report.steps.push_back(RemoteRetentionStepInfo{
                .sequence = i,
                .retention_id = i < verified.retention_ids.size()
                                    ? verified.retention_ids[i]
                                    : std::string{},
                .min_history_depth = step.policy.min_history_depth,
                .min_history_age_hours = step.policy.min_history_age_hours,
                .anchor_commitment = bytes32_hex(step.anchor_commitment),
            });
        }
        report.steps.push_back(RemoteRetentionStepInfo{
            .sequence = ref.sequence,
            .retention_id = ref.retention_id,
            .min_history_depth = verified.state.policy.min_history_depth,
            .min_history_age_hours =
                verified.state.policy.min_history_age_hours,
            .anchor_commitment =
                bytes32_hex(verified.current_anchor_commitment),
        });
    }
    return make_response(operation, std::move(report));
}

std::expected<RemoteContentsReport, InspectionError> inspect_contents(
    const observation::history::StorageView& observed,
    InspectionContext& context,
    InspectionOperation operation,
    bool audit,
    const std::optional<std::string>& requested_id = std::nullopt) {
    begin_progress_phase(*context.progress, Activity::Listing);
    std::map<std::string, RemoteContentInfo> inventory;
    std::map<std::string, std::set<std::string, std::less<>>> paths;
    std::unordered_map<std::string, history_storage::ContentObjectKind> kinds;
    std::unordered_map<Hash, bool, decltype(&hash_key)> blob_matches{0,
                                                                     hash_key};
    std::unordered_map<Hash, bool, decltype(&hash_key)> anchor_matches{0,
                                                                       hash_key};
    std::unordered_map<Hash, bool, decltype(&hash_key)> pack_matches{0,
                                                                     hash_key};
    const auto add_rows = [&](const Snapshot& tree,
                              const history::StorageManifest& manifest,
                              bool current) {
        const auto record_entry = [&](const Hash& hash,
                                      std::uint64_t size,
                                      std::string_view logical_path,
                                      history_storage::ContentObjectKind kind) {
            const auto derive_id = [&] {
                switch (kind) {
                    case history_storage::ContentObjectKind::Pack:
                        return history_storage::content_object(
                            context.layout,
                            crypto::pack_identifier(context.key, hash));
                    case history_storage::ContentObjectKind::Anchor:
                        return history_storage::content_object(
                            context.layout,
                            crypto::anchor_identifier(context.key, hash));
                    default:
                        return history_storage::content_object(
                            context.layout,
                            crypto::content_identifier(context.key, hash));
                }
            };
            std::string physical_id;
            if (requested_id) {
                auto& matches =
                    kind == history_storage::ContentObjectKind::Pack
                        ? pack_matches
                    : kind == history_storage::ContentObjectKind::Anchor
                        ? anchor_matches
                        : blob_matches;
                auto [entry, inserted] = matches.try_emplace(hash, false);
                if (inserted) {
                    entry->second = derive_id() == *requested_id;
                }
                if (!entry->second) {
                    return true;
                }
            } else {
                physical_id = derive_id();
            }
            const auto& content_id = requested_id ? *requested_id : physical_id;
            const bool is_pack =
                kind == history_storage::ContentObjectKind::Pack;
            auto logical_hash = hash_hex(hash);
            auto& content = inventory[content_id];
            if (content.content_id.empty()) {
                content.content_id = content_id;
                content.logical_hash = std::move(logical_hash);
                content.size = size;
                content.referenced = true;
                content.micro_pack = is_pack;
                kinds.emplace(content_id, kind);
            } else if (content.logical_hash != logical_hash ||
                       content.micro_pack != is_pack ||
                       (!is_pack && content.size != size) ||
                       kinds[content_id] != kind) {
                return false;
            }
            content.current_tree = content.current_tree || current;
            auto& unique_paths = paths[content_id];
            const auto path = logical_path.empty() ? "/" : logical_path;
            const auto position = unique_paths.lower_bound(path);
            if (position == unique_paths.end() || *position != path) {
                unique_paths.emplace_hint(position, path);
            }
            return true;
        };

        for (const auto& row : tree.rows) {
            if (row.is_directory) {
                continue;
            }
            if (const auto* packed =
                    history::find_packed_blob(manifest, row.hash)) {
                if (!record_entry(packed->pack_hash,
                                  0,
                                  row.path,
                                  history_storage::ContentObjectKind::Pack)) {
                    return false;
                }
            } else if (const auto* chunked =
                           history::find_chunked_file(manifest, row.hash)) {
                std::vector<crypto::pack::AnchorChunkDescriptor> descriptors;
                descriptors.reserve(chunked->chunks.size());
                for (const auto& chunk : chunked->chunks) {
                    descriptors.push_back(
                        {.hash = chunk.hash, .size = chunk.size});
                }
                const auto anchor_idx =
                    crypto::pack::select_anchor_chunk_index(descriptors);
                if (!anchor_idx || *anchor_idx >= chunked->chunks.size()) {
                    return false;
                }
                if (!record_entry(row.hash,
                                  row.size,
                                  row.path,
                                  history_storage::ContentObjectKind::Anchor)) {
                    return false;
                }
                for (std::size_t ci = 0; ci < chunked->chunks.size(); ++ci) {
                    if (ci == *anchor_idx) {
                        continue;
                    }
                    const auto& chunk = chunked->chunks[ci];
                    if (!record_entry(
                            chunk.hash,
                            chunk.size,
                            row.path,
                            history_storage::ContentObjectKind::Chunk)) {
                        return false;
                    }
                }
            } else {
                if (!record_entry(
                        row.hash,
                        row.size,
                        row.path,
                        history_storage::ContentObjectKind::LooseFile)) {
                    return false;
                }
            }
        }
        return true;
    };
    if (!add_rows(observed.effective_tree, observed.storage_manifest, true)) {
        return obs_fail(operation, "logical content inventory is inconsistent");
    }
    for (const auto& commit : observed.reachable_commits) {
        if (!add_rows(commit.commit.tree, commit.commit.storage, false)) {
            return obs_fail(operation,
                            "history has inconsistent content metadata");
        }
    }
    const auto mark_present = [&](const std::string& content_id) {
        auto& content = inventory[content_id];
        content.content_id = content_id;
        content.physically_present = true;
    };
    if (requested_id) {
        if (std::ranges::find(observed.physical_identifiers, *requested_id) !=
            observed.physical_identifiers.end()) {
            mark_present(*requested_id);
        }
    } else {
        for (const auto& content_id : observed.content_object_identifiers) {
            mark_present(content_id);
        }
    }

    if (audit) {
        begin_progress_phase(*context.progress,
                             Activity::Auditing,
                             observed.content_object_identifiers.size());
    }
    std::size_t audit_index = 0;
    for (auto& [unused, content] : inventory) {
        if (const auto found = paths.find(content.content_id);
            found != paths.end()) {
            content.paths.assign(found->second.begin(), found->second.end());
            paths.erase(found);
        }
        content.state = !content.physically_present
                            ? RemoteContentState::Missing
                        : content.referenced ? RemoteContentState::Present
                                             : RemoteContentState::Orphan;
        if (!audit || !content.physically_present) {
            continue;
        }

        const auto kind_it = kinds.find(content.content_id);
        const auto expected_kind = kind_it != kinds.end()
                                       ? kind_it->second
                                       : history_storage::ContentObjectKind::Any;
        auto audited = history_storage::audit_content_object(
            context.storage,
            context.key,
            content.content_id,
            content.referenced
                ? std::optional<std::string_view>{content.logical_hash}
                : std::nullopt,
            content.referenced &&
                    expected_kind != history_storage::ContentObjectKind::Pack
                ? std::optional<std::uint64_t>{content.size}
                : std::nullopt,
            context.workspace->root,
            audit_index++,
            expected_kind);
        if (!audited) {
            return obs_fail(operation,
                            "failed to download object during audit");
        }
        progress_add(context.progress->work);
        if (audited->state == history_storage::ContentObjectState::Missing) {
            content.physically_present = false;
            content.state = RemoteContentState::Missing;
            continue;
        }
        if (audited->state == history_storage::ContentObjectState::Corrupt) {
            content.state = RemoteContentState::Invalid;
            continue;
        }
        if (!content.referenced) {
            content.logical_hash = std::move(audited->plaintext_hash);
            content.size = audited->size;
        }
        content.state = RemoteContentState::Valid;
    }

    RemoteContentsReport report{.audited = audit};
    report.contents.reserve(inventory.size());
    for (auto& [unused, content] : inventory) {
        report.referenced_count += content.referenced ? 1U : 0U;
        report.physical_count += content.physically_present ? 1U : 0U;
        report.missing_count +=
            content.referenced && !content.physically_present ? 1U : 0U;
        report.orphan_count +=
            !content.referenced && content.physically_present ? 1U : 0U;
        report.valid_count +=
            content.state == RemoteContentState::Valid ? 1U : 0U;
        report.invalid_count +=
            content.state == RemoteContentState::Invalid ? 1U : 0U;
        report.contents.push_back(std::move(content));
    }
    return report;
}

std::expected<std::vector<std::string>, InspectionError>
physical_objects(InspectionContext& context, InspectionOperation operation) {
    begin_progress_phase(*context.progress, Activity::Listing);
    auto listed =
        remote_access::list_identifiers(context.storage, true, "objects");
    if (!listed) {
        return obs_fail(operation, listed.error());
    }
    return std::move(*listed);
}

template <typename ExpectedT>
auto unwrap_inventory(ExpectedT inventory,
                      InspectionOperation operation,
                      std::string_view message)
    -> std::expected<typename ExpectedT::value_type, InspectionError> {
    if (!inventory) {
        return obs_fail(operation, std::string{message});
    }
    return std::move(*inventory);
}

struct PhysicalInventories {
    history_storage::ReachabilityInventory history;
    history_storage::ContentReachabilityInventory content;
};

std::expected<PhysicalInventories, std::string>
load_physical_inventories(transport::Transport& storage,
                          std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                          const std::vector<std::string>& identifiers,
                          const std::filesystem::path& workspace_root,
                          bool require_consistent_history,
                          const char* history_error,
                          const char* content_error) {
    auto history_inventory = history_storage::inventory_reachability(
        storage, key, identifiers, workspace_root);
    if (!history_inventory) {
        return std::unexpected(history_error);
    }
    if (require_consistent_history &&
        (history_inventory->logical_heads.empty() ||
         !history_inventory->missing_parent_ids.empty() ||
         !history_inventory->invalid_parent_ids.empty())) {
        return std::unexpected(
            "remote history is incomplete; inventory is inconclusive");
    }
    auto content_inventory = history_storage::inventory_content_reachability(
        storage,
        key,
        identifiers,
        *history_inventory,
        workspace_root,
        /*audit_payloads=*/false,
        /*include_references=*/false);
    if (!content_inventory) {
        return std::unexpected(content_error);
    }
    return PhysicalInventories{
        .history = std::move(*history_inventory),
        .content = std::move(*content_inventory),
    };
}

std::expected<RemoteHealthReport, InspectionError>
make_health_report(InspectionContext& context,
                   InspectionOperation operation,
                   const std::vector<std::string>& identifiers) {
    begin_progress_phase(*context.progress, Activity::Authenticating);
    auto inventories = load_physical_inventories(
        context.storage,
        context.key,
        identifiers,
        context.workspace->root,
        false,
        "failed to authenticate physical history inventory",
        "failed to audit remote content reachability");
    if (!inventories) {
        return obs_fail(operation, inventories.error());
    }
    const auto markers = inspection::make_markers_report(inventories->history);
    const auto objects =
        inspection::make_objects_report(context.layout, identifiers);
    const auto writers =
        inspection::make_writers_report(context.layout, identifiers);
    const auto orphans = inspection::make_orphans_report(
        context.layout, inventories->history, inventories->content);

    RemoteHealthReport report{
        .marker_count = markers.markers.size(),
        .reachable_commit_count = inventories->history.reachable_commits.size(),
        .orphan_count = static_cast<std::size_t>(
            std::ranges::count_if(orphans.objects,
                                  [](const auto& item) {
                                      return item.removal_candidate;
                                  })),
        .missing_content_count =
            inventories->content.missing_content_ids.size(),
        .writer_count = writers.writers.size(),
        .unknown_object_count = objects.unknown_count,
        .gc_default_grace_hours = context.runtime.min_history_age_hours,
    };
    report.invalid_content_count =
        static_cast<std::size_t>(std::ranges::count_if(
            inventories->content.contents, [](const auto& content) {
                return content.reachable &&
                       content.state ==
                           history_storage::ContentObjectState::Corrupt;
            }));
    report.invalid_marker_count = markers.invalid_count;
    report.missing_parent_count =
        inventories->history.missing_parent_ids.size();
    report.invalid_parent_count =
        inventories->history.invalid_parent_ids.size();
    report.barrier_present = writers.barrier_present;
    report.maintenance_blocked = writers.maintenance_blocked;

    const auto add_reason = [&](std::string_view code,
                                std::string_view severity,
                                std::size_t count,
                                std::string prose) {
        report.reasons.push_back(std::move(prose));
        report.structured_reasons.push_back(RemoteHealthReason{
            .code = std::string(code),
            .severity = std::string(severity),
            .count = count,
            .grace_hours = report.gc_default_grace_hours,
        });
    };
    const auto add_count_reason = [&](std::size_t count,
                                      std::string_view code,
                                      std::string_view severity,
                                      std::string_view label) {
        if (count != 0) {
            add_reason(code,
                       severity,
                       count,
                       std::string(label) + ": " + std::to_string(count));
        }
    };
    add_count_reason(report.invalid_marker_count,
                     "invalid_markers",
                     "critical",
                     "invalid physical markers");
    add_count_reason(report.missing_parent_count,
                     "missing_commit_parents",
                     "critical",
                     "missing commit parents");
    add_count_reason(report.invalid_parent_count,
                     "invalid_commit_parents",
                     "critical",
                     "invalid commit parents");
    add_count_reason(report.missing_content_count,
                     "missing_contents",
                     "critical",
                     "missing required contents");
    add_count_reason(report.invalid_content_count,
                     "invalid_contents",
                     "critical",
                     "invalid required contents");
    if (!writers.protocol_consistent) {
        add_reason("inconsistent_protocol",
                   "critical",
                   1,
                   "inconsistent maintenance protocol");
    }
    const auto critical_reason_count = report.reasons.size();
    if (report.orphan_count != 0) {
        add_reason(
            "unreachable_objects",
            "degraded",
            report.orphan_count,
            std::format(
                "unreachable objects: {}. The default GC grace period is {} h; "
                "objects can still be retained by age or other GC safety "
                "checks. "
                "Use gc --dry-run to see which objects are eligible.",
                report.orphan_count,
                report.gc_default_grace_hours));
    }
    add_count_reason(report.unknown_object_count,
                     "unknown_objects",
                     "degraded",
                     "unknown objects");
    if (report.writer_count != 0 && report.maintenance_blocked) {
        add_reason("active_writers",
                   "degraded",
                   report.writer_count,
                   "maintenance currently blocked");
    } else if (report.maintenance_blocked) {
        add_reason("maintenance_blocked",
                   "degraded",
                   1,
                   "maintenance currently blocked");
    }
    report.state = critical_reason_count != 0 ? RemoteHealthState::Critical
                   : report.reasons.empty()   ? RemoteHealthState::Healthy
                                              : RemoteHealthState::Degraded;
    return report;
}

std::expected<InspectionResponse, InspectionError>
inspect_physical(InspectionContext& context, const InspectionRequest& request) {
    const auto operation = request.operation;
    if (operation == InspectionOperation::RemoteMarkers) {
        auto inventory = unwrap_inventory(
            history_storage::inventory_reachability(
                context.storage, context.key, context.workspace->root),
            operation,
            "failed to authenticate physical history inventory");
        if (!inventory) {
            return std::unexpected(inventory.error());
        }
        return make_response(operation,
                             inspection::make_markers_report(*inventory));
    }
    auto identifiers = physical_objects(context, operation);
    if (!identifiers) {
        return std::unexpected(identifiers.error());
    }
    if (operation == InspectionOperation::RemoteUnknownObjects ||
        operation == InspectionOperation::RemoteUnknownObjectGet) {
        std::erase_if(*identifiers, [&](const auto& id) {
            return !history_storage::is_unknown_physical_object(context.layout,
                                                                id);
        });
        if (operation == InspectionOperation::RemoteUnknownObjectGet) {
            const auto& id = *request.object_identifier;
            if (!std::ranges::contains(*identifiers, id)) {
                return fail(operation,
                            InspectionErrorCode::RemotePathNotFound,
                            "object is not in the unknown remote inventory");
            }
            const auto destination = inspection::resolve_download_destination(
                request, context.runtime.local_dir, operation);
            if (!destination) {
                return std::unexpected(destination.error());
            }
            const auto staged = context.workspace->root / "unknown-object";
            const auto downloaded = transport::get(context.storage, id, staged);
            if (!downloaded) {
                if (downloaded.error().code ==
                    transport::ErrorCode::ObjectNotFound) {
                    return fail(operation,
                                InspectionErrorCode::RemotePathNotFound,
                                "unknown remote object is no longer present");
                }
                return obs_fail(operation,
                                transport::describe(downloaded.error()));
            }
            if (auto installed =
                    install_remote_file(staged, *destination, operation);
                !installed) {
                return std::unexpected(installed.error());
            }
            return make_response(
                operation,
                inspection::make_objects_report(context.layout, {id}));
        }
        return make_response(operation,
                             inspection::make_objects_report(
                                 context.layout, std::move(*identifiers)));
    }
    if (operation == InspectionOperation::RemoteOrphans) {
        auto inventories = load_physical_inventories(
            context.storage,
            context.key,
            *identifiers,
            context.workspace->root,
            false,
            "failed to authenticate physical history inventory",
            "failed to audit remote content reachability");
        if (!inventories) {
            return obs_fail(operation, inventories.error());
        }
        return make_response(
            operation,
            inspection::make_orphans_report(
                context.layout, inventories->history, inventories->content));
    }
    if (operation == InspectionOperation::RemoteObjects) {
        return make_response(operation,
                             inspection::make_objects_report(
                                 context.layout, std::move(*identifiers)));
    }
    if (operation == InspectionOperation::RemoteWriters) {
        auto report =
            inspection::make_writers_report(context.layout, *identifiers);
        for (auto& barrier : report.barriers) {
            if (!barrier.structurally_valid) {
                continue;
            }
            std::optional<std::string_view> expected_token;
            if (barrier.identifier.starts_with(
                    context.layout.barriers_prefix)) {
                expected_token = std::string_view{barrier.identifier}.substr(
                    context.layout.barriers_prefix.size());
            }
            if (auto meta =
                    history_storage::maintenance_protocol::read_marker_metadata(
                        context.storage,
                        barrier.identifier,
                        "barrier",
                        expected_token,
                        context.workspace->root)) {
                barrier.machine_name = std::move(meta->machine_name);
                barrier.pid = meta->pid;
                barrier.started_at_unix = meta->started_at_unix;
            }
        }
        for (auto& writer : report.writers) {
            if (writer.state != RemoteWriterState::Indeterminate) {
                continue;
            }
            const auto expected_token =
                std::string_view{writer.identifier}.substr(
                    context.layout.writers_prefix.size());
            if (auto meta =
                    history_storage::maintenance_protocol::read_marker_metadata(
                        context.storage,
                        writer.identifier,
                        "writer",
                        expected_token,
                        context.workspace->root)) {
                writer.machine_name = std::move(meta->machine_name);
                writer.pid = meta->pid;
                writer.started_at_unix = meta->started_at_unix;
            }
        }
        return make_response(operation, std::move(report));
    }
    return make_response(operation,
                         make_health_report(context, operation, *identifiers));
}

RemoteCommitInfo
commit_info(const kasumi::history::LoadedCommit& loaded,
            const observation::history::StorageView& observed) {
    const auto contains = [&](const auto& ids) {
        return std::ranges::find(ids, loaded.id) != ids.end();
    };
    return make_commit_info(loaded,
                            contains(observed.logical_heads),
                            contains(observed.marked_heads),
                            contains(observed.ancestral_marked_heads));
}

std::expected<RemoteCommitReport, InspectionError>
make_commit_report(const InspectionRequest& request,
                   const observation::history::StorageView& observed,
                   InspectionContext& context,
                   InspectionOperation operation) {
    const auto selected_id = request.commit_id.value_or("");
    const auto selected = std::ranges::find(observed.reachable_commits,
                                            selected_id,
                                            &kasumi::history::LoadedCommit::id);
    if (selected == observed.reachable_commits.end()) {
        return fail(operation,
                    InspectionErrorCode::RemoteCommitNotFound,
                    "commit is not reachable in current remote history");
    }
    if (!valid_commit_snapshot(*selected)) {
        return obs_fail(operation, "remote commit does not have a valid tree");
    }

    const auto authenticated =
        std::ranges::find(observed.authenticated_commit_variants,
                          selected_id,
                          &history_storage::HeadReference::commit_id);
    auto inspected = history_storage::inspect_commit_variants(
        context.storage,
        context.key,
        selected_id,
        context.workspace->root,
        authenticated == observed.authenticated_commit_variants.end()
            ? std::nullopt
            : std::optional{*authenticated});
    if (!inspected) {
        return obs_fail(operation,
                        "failed to authenticate physical commit variants");
    }

    RemoteCommitReport report{.commit = commit_info(*selected, observed)};
    report.variants.reserve(inspected->size());
    using S = history_storage::PhysicalCommitVariantState;
    for (const auto& variant : *inspected) {
        report.variants.push_back(RemoteCommitVariantInfo{
            .ciphertext_id = variant.reference.ciphertext_id,
            .object_identifier = variant.identifier,
            .state = variant.state == S::Valid ? RemoteCommitVariantState::Valid
                     : variant.state == S::InvalidCommit
                         ? RemoteCommitVariantState::InvalidCommit
                         : RemoteCommitVariantState::InvalidCiphertext,
        });
    }
    return report;
}

std::expected<InspectionResponse, InspectionError>
run_inspection(InspectionInput& input, InspectionContext& context) {
    const auto operation = input.request.operation;
    const auto& req = input.request;
    const auto invalid = [&](std::string msg) {
        return fail(
            operation, InspectionErrorCode::InvalidRequest, std::move(msg));
    };
    if (static_cast<std::size_t>(operation) >
        static_cast<std::size_t>(InspectionOperation::RemoteUnknownObjectGet)) {
        return fail(operation,
                    InspectionErrorCode::RuntimeFailure,
                    "unknown inspection operation");
    }
    using Op = InspectionOperation;
    const bool allowed_selectors =
        (!req.head_commit_id || operation == Op::RemoteTree) &&
        (!req.logical_path || operation == Op::RemoteStat ||
         operation == Op::RemoteGet || operation == Op::RemoteLog ||
         operation == Op::RemoteRestore) &&
        (!req.download_slice || operation == Op::RemoteGet) &&
        !(req.head_commit_id && req.commit_id) &&
        (!req.commit_id || operation == Op::RemoteTree ||
         operation == Op::RemoteCommit || operation == Op::RemoteStat ||
         operation == Op::RemoteGet || operation == Op::RemoteRestore) &&
        (!req.destination_path || operation == Op::RemoteGet ||
         operation == Op::RemoteRestore ||
         operation == Op::RemoteUnknownObjectGet) &&
        (!req.object_identifier || operation == Op::RemoteUnknownObjectGet) &&
        (!req.content_id || operation == Op::RemoteContent) &&
        (!req.dry_run || operation == Op::RemoteRestore);
    if (!allowed_selectors) {
        return invalid(
            "selector does not belong to requested inspection operation");
    }
    if (operation == Op::RemoteStat &&
        (!req.logical_path || !valid_logical_path(*req.logical_path))) {
        return invalid("requested logical path is invalid");
    }
    if (operation == Op::RemoteLog &&
        (!req.logical_path || !valid_logical_path(*req.logical_path))) {
        return invalid("requested logical path is invalid");
    }
    if (operation == Op::RemoteGet &&
        (!req.logical_path || !kasumi::valid_logical_path(*req.logical_path) ||
         !req.destination_path || req.destination_path->empty())) {
        return invalid("remote path or destination is invalid");
    }
    if (operation == Op::RemoteUnknownObjectGet &&
        (!req.object_identifier || req.object_identifier->empty() ||
         !req.destination_path || req.destination_path->empty())) {
        return invalid("remote object identifier or destination is missing");
    }
    if (operation == Op::RemoteRestore &&
        (!req.destination_path || req.destination_path->empty() ||
         (req.logical_path && !valid_logical_path(*req.logical_path)))) {
        return invalid("remote prefix or destination is invalid");
    }
    if (operation == Op::RemoteCommit &&
        (!req.commit_id || !history::valid_commit_id(*req.commit_id))) {
        return invalid("requested commit ID is invalid");
    }
    if (operation == Op::RemoteContent &&
        (!req.content_id ||
         (!history::valid_commit_id(*req.content_id) &&
          !req.content_id->starts_with("k2/")))) {
        return invalid("requested content ID is invalid");
    }
    if ((operation == Op::RemoteTree || operation == Op::RemoteStat ||
         operation == Op::RemoteGet || operation == Op::RemoteRestore) &&
        req.commit_id && !history::valid_commit_id(*req.commit_id)) {
        return invalid("requested commit ID is invalid");
    }
    if (req.transfer_concurrency &&
        (*req.transfer_concurrency < 1U ||
         *req.transfer_concurrency >
             maximum_experimental_content_concurrency)) {
        return invalid("--concurrency must be between 1 and 16");
    }
    if (req.bandwidth_limit) {
        if (const auto valid_bw =
                transport::validate_bandwidth_limit(*req.bandwidth_limit);
            !valid_bw) {
            return invalid(valid_bw.error().message);
        }
    }

    auto runtime_data = remote_access::resolve_runtime(
        input.environment, input.request.profile_name);
    if (!runtime_data) {
        return std::unexpected(inspection_access_error(
            operation, std::move(runtime_data.error())));
    }
    context.runtime = *runtime_data;

    if (operation == Op::RemoteRestore) {
        if (auto valid_dst = inspection::resolve_restore_destination(
                req, context.runtime.local_dir, operation);
            !valid_dst) {
            return std::unexpected(valid_dst.error());
        }
    }

    const ScopedContentConcurrency concurrency_scope{
        resolve_content_concurrency(req.transfer_concurrency,
                                    context.runtime.transfer_concurrency)};

    auto layout = remote_access::resolve_layout(
        input.credentials, context.runtime, context.key);
    if (!layout) {
        return std::unexpected(
            inspection_access_error(operation, std::move(layout.error())));
    }
    context.layout = std::move(*layout);

    std::optional<std::string> requested_content_id = req.content_id;
    if (operation == Op::RemoteContent) {
        if (!req.content_id) {
            return invalid("requested content ID is invalid");
        }
        if (history::valid_commit_id(*req.content_id)) {
            requested_content_id =
                history_storage::content_object(context.layout, *req.content_id);
        } else if (!history_storage::is_content_object(context.layout,
                                                       *req.content_id)) {
            return invalid("requested content ID is invalid");
        }
    }

    if (operation == Op::RemoteTree && input.allow_cached_commit &&
        !req.bypass_commit_cache && req.commit_id && !req.head_commit_id &&
        history::valid_commit_id(*req.commit_id) &&
        input.commit_cache != nullptr) {
        if (auto cached = history_storage::lookup_cached_commit_by_id(
                *input.commit_cache,
                context.layout.commits_prefix,
                *req.commit_id)) {
            return make_response(
                operation, make_tree_report_from_commit(*cached, operation));
        }
    }

    if (auto prepared = prepare_inspection_storage(
            context, input.transport_cache, req.bandwidth_limit, operation);
        !prepared) {
        return std::unexpected(std::move(prepared.error()));
    }

    ProgressMeter meter(input.on_progress,
                        context.storage,
                        static_cast<bool>(input.on_progress));
    context.progress = &meter;
    begin_progress_phase(meter, Activity::Listing);

    auto workspace = platform::create_workspace("remote-inspection");
    if (!workspace) {
        return obs_fail(operation, "failed to prepare remote observation");
    }
    context.workspace = std::move(*workspace);

    if (operation == Op::RemoteRetention) {
        return inspect_retention(context, operation);
    }
    if (operation == Op::RemoteMarkers || operation == Op::RemoteObjects ||
        operation == Op::RemoteOrphans || operation == Op::RemoteWriters ||
        operation == Op::RemoteHealth ||
        operation == Op::RemoteUnknownObjects ||
        operation == Op::RemoteUnknownObjectGet) {
        return inspect_physical(context, input.request);
    }

    const bool audit_content_objects = operation == Op::RemoteSummary ||
                                       operation == Op::RemoteContents ||
                                       operation == Op::RemoteContentsAudit;
    const bool full_physical_inventory =
        audit_content_objects || operation == Op::RemoteContent;
    const bool need_complete_history =
        requires_complete_history(operation) ||
        ((operation == Op::RemoteTree || operation == Op::RemoteStat ||
          operation == Op::RemoteGet || operation == Op::RemoteRestore) &&
         input.request.commit_id.has_value());
    const auto active_commit_cache = resolve_active_commit_cache(
        input.commit_cache, input.environment.app_data_dir);
    begin_progress_phase(meter, Activity::Authenticating);
    auto observed = observation::history::observe(
        context.storage,
        context.key,
        context.workspace->root,
        audit_content_objects,
        need_complete_history
            ? nullptr
            : (context.hints.frontier ? &*context.hints.frontier : nullptr),
        context.hints.trusted_head_identifiers,
        need_complete_history,
        full_physical_inventory,
        active_commit_cache.ptr);
    if (!observed) {
        return obs_fail(operation, "failed to observe remote history");
    }

    meter.work.store(observed->reachable_commits.size(),
                     std::memory_order_relaxed);
    if (operation == Op::RemoteContents ||
        operation == Op::RemoteContentsAudit ||
        operation == Op::RemoteContent) {
        auto contents = inspect_contents(*observed,
                                         context,
                                         operation,
                                         operation == Op::RemoteContentsAudit,
                                         requested_content_id);
        if (!contents || operation != Op::RemoteContent) {
            return make_response(operation, std::move(contents));
        }
        if (contents->contents.empty()) {
            return fail(
                operation,
                InspectionErrorCode::RemoteContentNotFound,
                "requested content ID does not exist in remote inventory");
        }
        return make_response(
            operation,
            RemoteContentReport{.content =
                                    std::move(contents->contents.front())});
    }

    if (operation == Op::RemoteSummary) {
        auto writers = history_storage::maintenance_protocol::active_writers(
            context.storage, context.layout);
        if (!writers) {
            return obs_fail(operation, "failed to observe remote writers");
        }
        auto activities =
            history_storage::activity::load_all(context.storage,
                                                context.layout,
                                                context.key,
                                                context.workspace->root);
        if (!activities) {
            return obs_fail(operation,
                            "failed to observe remote operational activity");
        }
        std::vector<RemoteActivityInfo> recent;
        recent.reserve(activities->valid.size());
        for (const auto& entry : activities->valid) {
            const auto& rec = entry.record;
            recent.push_back(RemoteActivityInfo{
                .event_id = rec.event_id,
                .operation =
                    static_cast<RemoteActivityOperation>(rec.operation),
                .outcome = static_cast<RemoteActivityOutcome>(rec.outcome),
                .machine_id_hex = encode_machine_id_hex(rec.machine_id),
                .machine_name = rec.machine_name,
                .started_at = rec.started_at,
                .finished_at = rec.finished_at,
                .duration_ms = rec.duration_ms,
                .metric_primary = rec.metric_primary,
                .metric_secondary = rec.metric_secondary,
                .metric_bytes = rec.metric_bytes,
                .flags = rec.flags,
                .stage = rec.stage,
                .detail = rec.detail,
            });
        }
        std::ranges::sort(recent, [](const auto& left, const auto& right) {
            if (left.finished_at != right.finished_at) {
                return left.finished_at > right.finished_at;
            }
            return left.event_id < right.event_id;
        });
        std::optional<RemoteSpaceUsage> usage;
        if (req.include_space_usage) {
            auto inventory =
                inspect_contents(*observed, context, operation, false);
            if (!inventory)
                return std::unexpected(inventory.error());
            auto listing = transport::list_metadata(context.storage);
            if (!listing)
                return obs_fail(operation,
                                "failed to list physical content sizes");
            std::unordered_map<std::string_view, std::uint64_t> sizes;
            for (const auto& obj : *listing)
                if (obj.size)
                    sizes.emplace(obj.identifier, *obj.size);
            usage.emplace();
            for (const auto& obj : inventory->contents) {
                if (!obj.physically_present)
                    continue;
                auto it = sizes.find(obj.content_id);
                if (it == sizes.end())
                    ++usage->unknown_sizes;
                else if (obj.current_tree)
                    usage->current_content_bytes += it->second;
                else if (obj.referenced)
                    usage->retained_content_bytes += it->second;
                else
                    usage->orphan_content_bytes += it->second;
            }
        }
        return make_response(
            operation,
            RemoteSummaryReport{
                .history_present = observed->history_present,
                .observed_height = observed->observed_height,
                .reachable_commit_count = observed->reachable_commit_ids.size(),
                .logical_head_count = observed->logical_heads.size(),
                .has_conflicts = observed->has_conflicts,
                .missing_content_count = observed->missing_content_count,
                .orphan_content_count = observed->orphan_content_count,
                .active_writer_count = writers->size(),
                .recent_activities = std::move(recent),
                .invalid_activity_count = activities->invalid_objects.size(),
                .space_usage = usage,
            });
    }

    if (operation == Op::RemoteHeads || operation == Op::RemoteTree) {
        auto heads = make_head_infos(*observed, operation);
        if (!heads) {
            return std::unexpected(heads.error());
        }
        if (operation == Op::RemoteTree) {
            auto tree_report =
                make_tree_report(input.request, *observed, *heads, operation);
            if (!tree_report) {
                return std::unexpected(tree_report.error());
            }
            if (tree_report->created_at == 0 &&
                !tree_report->commit_id.empty() &&
                active_commit_cache.ptr != nullptr) {
                if (auto cached = history_storage::lookup_cached_commit_by_id(
                        *active_commit_cache.ptr,
                        context.layout.commits_prefix,
                        tree_report->commit_id)) {
                    tree_report->created_at = cached->commit.created_at;
                }
            }
            return make_response(operation, std::move(*tree_report));
        }
        return make_response(operation,
                             RemoteHeadsReport{
                                 .history_present = observed->history_present,
                                 .observed_height = observed->observed_height,
                                 .physical_marker_count =
                                     observed->marked_head_identifiers.size(),
                                 .ancestral_marker_count =
                                     observed->ancestral_marked_heads.size(),
                                 .heads = std::move(*heads),
                             });
    }

    if (operation == Op::RemoteStat) {
        return make_response(
            operation, make_stat_report(input.request, *observed, operation));
    }
    if (operation == Op::RemoteLog) {
        return make_response(
            operation, make_log_report(input.request, *observed, operation));
    }
    if (operation == Op::RemoteCommit) {
        return make_response(
            operation,
            make_commit_report(input.request, *observed, context, operation));
    }
    if (operation == Op::RemoteGet) {
        return make_response(operation,
                             inspection::download_remote_file(
                                 input.request, *observed, context, operation));
    }
    if (operation == Op::RemoteRestore) {
        return make_response(operation,
                             inspection::restore_remote_tree(
                                 input.request, *observed, context, operation));
    }
    return make_response(operation, make_commits_report(*observed, operation));
}

std::expected<RemoteTreePair, InspectionError>
run_commit_pair_inspection(InspectionInput& input,
                           InspectionContext& context,
                           std::string_view from_commit_id,
                           std::string_view to_commit_id) {
    const auto operation = InspectionOperation::RemoteTree;
    const auto& req = input.request;
    const auto invalid = [&](std::string msg) {
        return fail(
            operation, InspectionErrorCode::InvalidRequest, std::move(msg));
    };
    if (!history::valid_commit_id(from_commit_id) ||
        !history::valid_commit_id(to_commit_id)) {
        return invalid("requested commit ID is invalid");
    }
    if (req.transfer_concurrency &&
        (*req.transfer_concurrency < 1U ||
         *req.transfer_concurrency >
             maximum_experimental_content_concurrency)) {
        return invalid("--concurrency must be between 1 and 16");
    }
    if (req.bandwidth_limit) {
        if (const auto valid_bw =
                transport::validate_bandwidth_limit(*req.bandwidth_limit);
            !valid_bw) {
            return invalid(valid_bw.error().message);
        }
    }

    auto runtime_data =
        remote_access::resolve_runtime(input.environment, req.profile_name);
    if (!runtime_data) {
        return std::unexpected(inspection_access_error(
            operation, std::move(runtime_data.error())));
    }
    context.runtime = *runtime_data;

    const ScopedContentConcurrency concurrency_scope{
        resolve_content_concurrency(req.transfer_concurrency,
                                    context.runtime.transfer_concurrency)};

    auto layout = remote_access::resolve_layout(
        input.credentials, context.runtime, context.key);
    if (!layout) {
        return std::unexpected(
            inspection_access_error(operation, std::move(layout.error())));
    }
    context.layout = std::move(*layout);

    if (input.allow_cached_commit && !req.bypass_commit_cache &&
        input.commit_cache != nullptr) {
        auto from_cached = history_storage::lookup_cached_commit_by_id(
            *input.commit_cache, context.layout.commits_prefix, from_commit_id);
        auto to_cached = from_cached
                             ? history_storage::lookup_cached_commit_by_id(
                                   *input.commit_cache,
                                   context.layout.commits_prefix,
                                   to_commit_id)
                             : std::nullopt;
        if (from_cached && to_cached) {
            auto from_report =
                make_tree_report_from_commit(*from_cached, operation);
            if (!from_report) {
                return std::unexpected(from_report.error());
            }
            auto to_report =
                make_tree_report_from_commit(*to_cached, operation);
            if (!to_report) {
                return std::unexpected(to_report.error());
            }
            return RemoteTreePair{
                .from = std::move(*from_report),
                .to = std::move(*to_report),
            };
        }
    }
    if (auto prepared = prepare_inspection_storage(
            context, input.transport_cache, req.bandwidth_limit, operation);
        !prepared) {
        return std::unexpected(std::move(prepared.error()));
    }

    ProgressMeter meter(input.on_progress,
                        context.storage,
                        static_cast<bool>(input.on_progress));
    context.progress = &meter;
    begin_progress_phase(meter, Activity::Listing);

    auto workspace = platform::create_workspace("remote-inspection");
    if (!workspace) {
        return obs_fail(operation, "failed to prepare remote observation");
    }
    context.workspace = std::move(*workspace);

    const auto active_commit_cache = resolve_active_commit_cache(
        input.commit_cache, input.environment.app_data_dir);
    begin_progress_phase(meter, Activity::Authenticating);
    auto observed =
        observation::history::observe(context.storage,
                                      context.key,
                                      context.workspace->root,
                                      false,
                                      nullptr,
                                      context.hints.trusted_head_identifiers,
                                      true,
                                      false,
                                      active_commit_cache.ptr);
    if (!observed) {
        return obs_fail(operation, "failed to observe remote history");
    }

    meter.work.store(observed->reachable_commits.size(),
                     std::memory_order_relaxed);
    auto heads = make_head_infos(*observed, operation);
    if (!heads) {
        return std::unexpected(heads.error());
    }

    InspectionRequest from_req{.operation = operation,
                               .profile_name = req.profile_name,
                               .commit_id = std::string{from_commit_id}};
    InspectionRequest to_req{.operation = operation,
                             .profile_name = req.profile_name,
                             .commit_id = std::string{to_commit_id}};
    auto from_report = make_tree_report(from_req, *observed, *heads, operation);
    if (!from_report) {
        return std::unexpected(from_report.error());
    }
    auto to_report = make_tree_report(to_req, *observed, *heads, operation);
    if (!to_report) {
        return std::unexpected(to_report.error());
    }
    return RemoteTreePair{
        .from = std::move(*from_report),
        .to = std::move(*to_report),
    };
}

} // namespace

std::expected<InventoryAuditReport, std::string>
audit_remote_inventory(transport::Transport& storage,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    auto workspace = platform::create_workspace("sync-inventory-audit");
    if (!workspace) {
        return std::unexpected("failed to prepare remote inventory audit");
    }
    struct Guard {
        platform::Workspace& workspace;
        ~Guard() {
            platform::cleanup_workspace(workspace);
        }
    } guard{*workspace};

    try {
        const auto identifiers =
            remote_access::list_identifiers(storage, false, "inventory");
        if (!identifiers) {
            return std::unexpected(identifiers.error());
        }
        const auto layout = history_storage::derive_remote_layout(key);
        const auto writers =
            inspection::make_writers_report(layout, *identifiers);
        if (writers.maintenance_blocked || !writers.protocol_consistent) {
            return std::unexpected("remote inventory is inconclusive while "
                                   "maintenance or a writer is active");
        }
        auto inventories = load_physical_inventories(
            storage,
            key,
            *identifiers,
            workspace->root,
            true,
            "failed to authenticate remote history inventory",
            "failed to classify remote content reachability");
        if (!inventories) {
            return std::unexpected(inventories.error());
        }
        const auto objects =
            inspection::make_objects_report(layout, *identifiers);
        const auto unchanged =
            remote_access::list_identifiers(storage, false, "inventory");
        if (!unchanged) {
            return std::unexpected(unchanged.error());
        }
        if (*identifiers != *unchanged) {
            return std::unexpected("remote inventory changed during audit; "
                                   "results are inconclusive");
        }
        const auto& content = inventories->content;
        if (content.missing_content_ids.size() >
            content.reachable_content_ids.size()) {
            return std::unexpected(
                "remote content inventory is internally inconsistent");
        }
        return InventoryAuditReport{
            .referenced_content = content.reachable_content_ids.size(),
            .present_content = content.reachable_content_ids.size() -
                               content.missing_content_ids.size(),
            .missing_content = content.missing_content_ids.size(),
            .orphan_content = content.orphan_content_ids.size(),
            .unknown_objects = objects.unknown_count,
        };
    } catch (...) {
        return std::unexpected("exception during remote inventory audit");
    }
}

std::expected<InspectionResponse, InspectionError>
inspect(InspectionInput input) {
    const platform::cancellation::ScopedStopToken stop_scope{input.stop_token};
    platform::perf_trace::reset();
    const auto total_trace = platform::perf_trace::begin();
    InspectionContext context;
    std::expected<InspectionResponse, InspectionError> result =
        std::unexpected(error(input.request.operation,
                              InspectionErrorCode::RuntimeFailure,
                              "remote inspection failure"));
    try {
        result = run_inspection(input, context);
    } catch (...) {
        result = std::unexpected(error(input.request.operation,
                                       InspectionErrorCode::RuntimeFailure,
                                       "exception during remote inspection"));
    }
    finish_inspection(input, context);
    platform::perf_trace::finish("total inspection", total_trace);
    platform::perf_trace::report(result ? "inspection-success"
                                        : "inspection-error");
    return result;
}

std::expected<RemoteTreePair, InspectionError>
inspect_commit_pair(InspectionInput input,
                    std::string from_commit_id,
                    std::string to_commit_id) {
    const platform::cancellation::ScopedStopToken stop_scope{input.stop_token};
    platform::perf_trace::reset();
    const auto total_trace = platform::perf_trace::begin();
    InspectionContext context;
    std::expected<RemoteTreePair, InspectionError> result =
        std::unexpected(error(InspectionOperation::RemoteTree,
                              InspectionErrorCode::RuntimeFailure,
                              "remote inspection failure"));
    try {
        result = run_commit_pair_inspection(
            input, context, from_commit_id, to_commit_id);
    } catch (...) {
        result = std::unexpected(error(InspectionOperation::RemoteTree,
                                       InspectionErrorCode::RuntimeFailure,
                                       "exception during remote inspection"));
    }
    finish_inspection(input, context);
    platform::perf_trace::finish("total inspection", total_trace);
    platform::perf_trace::report(result ? "inspection-success"
                                        : "inspection-error");
    return result;
}

} // namespace kasumi::application
