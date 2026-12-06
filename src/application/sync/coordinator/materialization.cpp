#include "materialization.hpp"

#include "application/observation/scanner.hpp"
#include "application/sync/metadata.hpp"
#include "core/reconciliation/plan.hpp"
#include "detail.hpp"
#include "platform/metadata.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {
namespace {

using RoundedTimestamps = std::unordered_map<std::string, std::int64_t>;

bool same_materialized_head_rows(const std::vector<NodeRow>& expected_rows,
                                 const std::vector<NodeRow>& actual_rows,
                                 const Snapshot& observed_local_tree,
                                 const RoundedTimestamps& rounded) noexcept {
    if (expected_rows.size() != actual_rows.size()) {
        return false;
    }
    for (std::size_t i = 0; i < expected_rows.size(); ++i) {
        const auto& exp = expected_rows[i];
        const auto& act = actual_rows[i];
        if (exp.path != act.path || exp.is_directory != act.is_directory) {
            return false;
        }
        if (!exp.is_directory) {
            if (exp.size != act.size || exp.hash != act.hash) {
                return false;
            }
        }
        if (const auto written = rounded.find(exp.path);
            written != rounded.end()) {
            if (!platform::metadata::filesystem_equivalent(written->second,
                                                           act.mtime)) {
                return false;
            }
            continue;
        }
        if (exp.mtime == 0 ||
            platform::metadata::filesystem_equivalent(exp.mtime, act.mtime)) {
            continue;
        }
        if (exp.mtime != act.mtime) {
            const auto* obs = find_row(observed_local_tree, act.path);
            const bool pre_existing_equivalent =
                obs != nullptr && !obs->is_directory && !exp.is_directory &&
                obs->hash == exp.hash && obs->size == exp.size &&
                act.hash == exp.hash && act.size == exp.size &&
                obs->mtime != exp.mtime;
            if (!pre_existing_equivalent) {
                return false;
            }
        }
    }
    return true;
}

bool same_materialized_row(const NodeRow& expected,
                           const NodeRow& actual,
                           const RoundedTimestamps& rounded) noexcept {
    const auto written = rounded.find(expected.path);
    const auto mtime =
        written == rounded.end() ? expected.mtime : written->second;
    return expected.path == actual.path && expected.hash == actual.hash &&
           expected.size == actual.size &&
           (expected.mtime == 0 ||
            platform::metadata::filesystem_equivalent(mtime, actual.mtime)) &&
           expected.is_directory == actual.is_directory;
}

bool same_materialized_rows(std::span<const NodeRow> expected,
                            std::span<const NodeRow> actual,
                            const RoundedTimestamps& rounded) noexcept {
    return expected.size() == actual.size() &&
           std::ranges::equal(
               expected, actual, [&](const auto& exp, const auto& act) {
                   return same_materialized_row(exp, act, rounded);
               });
}

std::expected<RoundedTimestamps, Error>
restore_transaction_metadata(const Snapshot& expected_tree,
                             const Snapshot& observed_tree,
                             const transaction::Record& record,
                             const LocalRoots& local_roots) {
    auto operation_paths = ::kasumi::application::sync::metadata_restore_paths(
        record, expected_tree);
    if (!operation_paths) {
        return std::unexpected(
            make_error(ErrorCode::MutationFailure, operation_paths.error()));
    }
    const std::unordered_set<std::string> paths_changed_by_operations(
        operation_paths->begin(), operation_paths->end());
    auto paths = ::kasumi::application::sync::metadata_restore_paths(
        record, expected_tree, &observed_tree);
    if (!paths) {
        return std::unexpected(
            make_error(ErrorCode::MutationFailure, paths.error()));
    }
    RoundedTimestamps rounded;
    for (const auto& path_name : *paths) {
        const auto* row = find_row(expected_tree, path_name);
        if (row == nullptr) {
            continue;
        }
        std::error_code error;
        auto path = local_roots.resolve(std::string_view{row->path});
        const auto status = std::filesystem::symlink_status(path, error);
        if (error) {
            return std::unexpected(
                make_error(ErrorCode::MutationFailure,
                           "failed to restore materialized timestamp for " +
                               path_name + ": " + error.message()));
        }
        if (std::filesystem::is_symlink(status) ||
            (row->is_directory ? !std::filesystem::is_directory(status)
                               : !std::filesystem::is_regular_file(status))) {
            return std::unexpected(
                make_error(ErrorCode::MutationFailure,
                           "failed to restore materialized timestamp for " +
                               path_name + ": unexpected file system type"));
        }
        const auto observed_only =
            !paths_changed_by_operations.contains(path_name);
        if (observed_only) {
            const auto* observed = find_row(observed_tree, path_name);
            const auto current = platform::metadata::last_write_time(path);
            if (!current) {
                return std::unexpected(
                    make_error(ErrorCode::MutationFailure,
                               "failed to confirm observed timestamp for " +
                                   path_name + ": " + current.error()));
            }
            const auto current_ns =
                ::kasumi::platform::metadata::unix_nanoseconds(*current);
            if (observed == nullptr || !current_ns ||
                !platform::metadata::filesystem_equivalent(*current_ns,
                                                           observed->mtime)) {
                return std::unexpected(make_error(
                    ErrorCode::ConcurrentModification,
                    "entry modified after observation: " + path_name));
            }
        }
        if (row->mtime == 0) {
            // Canonical history uses default mtime as an unspecified sentinel.
            continue;
        }
        const auto native_mtime =
            ::kasumi::platform::metadata::file_time_from_unix_nanoseconds(
                row->mtime);
        if (!native_mtime) {
            return std::unexpected(
                make_error(ErrorCode::MutationFailure,
                           "failed to restore materialized timestamp for " +
                               path_name + ": timestamp is out of range"));
        }
        auto written = ::kasumi::platform::metadata::set_last_write_time(
            path, *native_mtime);
        if (!written) {
            return std::unexpected(
                make_error(ErrorCode::MutationFailure,
                           "failed to restore materialized timestamp for " +
                               path_name + ": " + written.error()));
        }
        const auto materialized =
            platform::metadata::unix_nanoseconds(*written);
        if (!materialized) {
            return std::unexpected(make_error(
                ErrorCode::MutationFailure,
                "materialized timestamp is out of range for " + path_name));
        }
        if (!platform::metadata::filesystem_equivalent(row->mtime,
                                                       *materialized)) {
            rounded.emplace(path_name, *materialized);
        }
    }
    return rounded;
}

} // namespace

std::expected<const history::LoadedCommit*, Error> verify_local_materialization(
    const transaction::Record& record,
    const reconciliation::Input& observed_input,
    const reconciliation::Result& reconciliation_result,
    const LocalRoots& local_roots,
    observation::LocalObservationSession* session) {
    const auto& expected_tree =
        record.publication_required
            ? reconciliation_result.candidate_shared_tree
            : observed_input.storage.tree;
    auto timestamps = restore_transaction_metadata(
        expected_tree, observed_input.local_tree, record, local_roots);
    if (!timestamps) {
        return std::unexpected(timestamps.error());
    }

    auto scanned = observation::collect_local_observation(
        local_roots.local_dir, session, observed_input.ignore_list);
    if (!scanned) {
        return std::unexpected(
            make_error(ErrorCode::MutationFailure, "local scan failed"));
    }
    // Identifies new files or directories created locally and concurrently
    // during sync.
    std::unordered_set<std::string> concurrent_new_paths;
    std::unordered_set<std::string> affected_ancestor_dirs;
    const auto& observed_rows = observed_input.local_tree.rows;
    const auto& candidate_rows =
        reconciliation_result.candidate_shared_tree.rows;
    auto observed = observed_rows.begin();
    auto candidate = candidate_rows.begin();
    // All three snapshots are in canonical order. Once a path has been
    // passed, it cannot match any later row in the materialized snapshot.
    const auto contains_path =
        [](auto& cursor, auto end, std::string_view path) {
            while (cursor != end && path_less(cursor->path, path)) {
                ++cursor;
            }
            return cursor != end && cursor->path == path;
        };
    for (const auto& row : scanned->snapshot.rows) {
        if (!row.path.empty() &&
            !contains_path(observed, observed_rows.end(), row.path) &&
            !contains_path(candidate, candidate_rows.end(), row.path)) {
            concurrent_new_paths.insert(row.path);
            for (auto parent = row_parent(row.path); !parent.empty();
                 parent = row_parent(parent)) {
                affected_ancestor_dirs.emplace(parent);
            }
            affected_ancestor_dirs.insert("");
        }
    }

    Snapshot validation_local_tree;
    if (concurrent_new_paths.empty()) {
        validation_local_tree = std::move(scanned->snapshot);
    } else {
        validation_local_tree.rows.reserve(scanned->snapshot.rows.size());
        for (auto& row : scanned->snapshot.rows) {
            if (concurrent_new_paths.contains(row.path)) {
                continue;
            }
            if (row.is_directory && affected_ancestor_dirs.contains(row.path)) {
                const auto* expected_dir = find_row(
                    reconciliation_result.candidate_shared_tree, row.path);
                if (expected_dir != nullptr) {
                    const auto written = timestamps->find(row.path);
                    row.mtime = written == timestamps->end()
                                    ? expected_dir->mtime
                                    : written->second;
                }
            }
            validation_local_tree.rows.push_back(std::move(row));
        }
        finalize_snapshot(validation_local_tree);
    }

    auto publication_tree = reconciliation::build_publication_tree(
        std::move(validation_local_tree),
        reconciliation_result.pending_storage_rows,
        reconciliation_result.candidate_shared_tree,
        scanned->physical_evidence);
    if (!publication_tree) {
        return std::unexpected(make_error(ErrorCode::PublicationFailure,
                                          publication_tree.error().detail));
    }

    if (record.publication_required &&
        !same_materialized_rows(
            reconciliation_result.candidate_shared_tree.rows,
            publication_tree->rows,
            *timestamps)) {
        return std::unexpected(make_error(
            ErrorCode::CompositionMismatch,
            "materialized tree does not match reconciled candidate tree"));
    }

    if (!record.publication_required) {
        const auto found =
            std::ranges::find(observed_input.storage.reachable_commits,
                              record.observed_head_id,
                              &history::LoadedCommit::id);
        if (found == observed_input.storage.reachable_commits.end() ||
            found->commit.height != observed_input.storage.generation ||
            found->commit.tree != observed_input.storage.tree ||
            !same_materialized_head_rows(found->commit.tree.rows,
                                         publication_tree->rows,
                                         observed_input.local_tree,
                                         *timestamps)) {
            return std::unexpected(make_error(
                ErrorCode::CompositionMismatch,
                "local materialization diverges from observed head"));
        }
        return &*found;
    }
    return nullptr;
}

} // namespace kasumi::application::sync::coordinator::detail
