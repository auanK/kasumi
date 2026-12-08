#include "retention.hpp"

#include "history_storage/history_storage.hpp"
#include "detail.hpp"

#include <algorithm>
#include <limits>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {
namespace {

Error retention_error(const history_storage::retention::Error& err,
                      ErrorCode code = ErrorCode::PublicationFailure) {
    return make_error(code, err.detail);
}

Error storage_error(const history_storage::Error& err) {
    const auto code =
        err.code == history_storage::ErrorCode::TransportFailure ||
                err.code == history_storage::ErrorCode::WorkspaceFailure
            ? ErrorCode::PublicationFailure
            : ErrorCode::ObservationFailure;
    return make_error(code, err.detail);
}

bool valid_policy_bounds(
    const reconciliation::RetentionPolicy& policy) noexcept {
    return policy.min_history_depth != 0 &&
           policy.min_history_depth <= history::maximum_graph_depth &&
           policy.min_history_age_hours != 0;
}

bool valid_policy_bounds(
    const history_storage::retention::RetentionPolicy& policy) noexcept {
    return policy.min_history_depth != 0 &&
           policy.min_history_depth <= history::maximum_graph_depth &&
           policy.min_history_age_hours != 0;
}

} // namespace

std::expected<void, Error> validate_retention_policy_presence(
    const reconciliation::StorageState& observed) {
    if (observed.retention_id.empty()) {
        if (observed.history_present || !observed.history_root.empty() ||
            observed.retention_sequence != 0 || observed.retention_policy ||
            !observed.retention_anchors.empty()) {
            return std::unexpected(
                make_error(ErrorCode::InvalidInput,
                           "inconsistent remote history retention metadata"));
        }
        return {};
    }
    if (!observed.history_present ||
        !history::valid_commit_id(observed.history_root) ||
        !history::valid_commit_id(observed.retention_id) ||
        !observed.retention_policy ||
        !valid_policy_bounds(*observed.retention_policy) ||
        observed.retention_anchors.empty() ||
        observed.retention_anchors.size() >
            history_storage::retention::maximum_anchor_count) {
        return std::unexpected(make_error(
            ErrorCode::InvalidInput,
            "authenticated K2 HEAD retention state is structurally invalid"));
    }
    return {};
}

std::expected<history_storage::retention::VerifiedRetention, Error>
prepare_commit_retention(
    const reconciliation::StorageState& observed,
    const std::optional<history_storage::retention::VerifiedRetention>&
        observed_retention,
    const publication::PreparedCommit& prepared_commit,
    history_storage::retention::RetentionPolicy genesis_policy,
    bool allow_pruning,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root) {
    namespace ret = history_storage::retention;
    if (prepared_commit.commit.parents.empty()) {
        if (observed.history_present) {
            return std::unexpected(make_error(
                ErrorCode::InvalidInput,
                "genesis commit prepared for non-empty history"));
        }
        if (!valid_policy_bounds(genesis_policy)) {
            return std::unexpected(
                make_error(ErrorCode::InvalidInput,
                           "genesis retention policy is invalid"));
        }
        auto genesis = ret::make_genesis_retention(
            prepared_commit.commit.history_root,
            genesis_policy,
            prepared_commit.commit_id,
            prepared_commit.commit.height,
            key);
        if (!genesis) {
            return std::unexpected(retention_error(genesis.error()));
        }
        return std::move(*genesis);
    }

    if (!observed.history_present || observed.retention_id.empty() ||
        !history::valid_commit_id(observed.history_root)) {
        return std::unexpected(make_error(
            ErrorCode::InvalidInput,
            "non-genesis publication requires authenticated K2 retention"));
    }
    if (prepared_commit.commit.history_root != observed.history_root) {
        return std::unexpected(make_error(
            ErrorCode::InvalidInput,
            "prepared commit history_root does not match observed history"));
    }

    ret::VerifiedRetention current;
    if (observed_retention.has_value() &&
        observed_retention->state.history_root == observed.history_root &&
        observed_retention->reference().retention_id == observed.retention_id) {
        current = *observed_retention;
    } else {
        auto loaded =
            history_storage::load_history_scoped(storage, key, workspace_root);
        if (!loaded) {
            return std::unexpected(storage_error(loaded.error()));
        }
        if (!loaded->retention ||
            loaded->history_root != observed.history_root) {
            return std::unexpected(make_error(
                ErrorCode::ObservationFailure,
                "remote K2 retention state could not be verified"));
        }
        current = std::move(*loaded->retention);
    }

    if (!allow_pruning) {
        return current;
    }

    std::vector<history::LoadedCommit> current_dag = observed.reachable_commits;
    current_dag.push_back(history::LoadedCommit{
        .id = prepared_commit.commit_id,
        .commit = prepared_commit.commit,
    });
    auto plan = ret::plan_pruning(
        current_dag,
        current.state.policy,
        ret::PruneOptions{.current_anchors = current.state.current_frontier});
    if (!plan || plan->anchors == current.state.current_frontier) {
        return current;
    }
    auto advanced =
        ret::advance_retention(current, std::move(plan->anchors), key);
    if (!advanced) {
        return std::unexpected(retention_error(advanced.error()));
    }
    return std::move(*advanced);
}

} // namespace kasumi::application::sync::coordinator::detail
