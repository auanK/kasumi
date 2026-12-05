#include "epochs.hpp"

#include "detail.hpp"
#include "platform/clock.hpp"
#include "platform/random.hpp"

#include <algorithm>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {
namespace epoch = history_storage::epoch;
namespace {

epoch::Epoch genesis_epoch(const transaction::Record& record) {
    return {
        .vault_id = record.epoch_vault_id,
        .sequence = 0,
        .issued_at = record.epoch_issued_at,
        .policy = {.min_history_depth = record.epoch_min_history_depth,
                   .min_history_age_hours = record.epoch_min_history_age_hours},
        .anchors = {{.commit_id = record.commit_id, .height = 0}},
        .previous_epoch_id = {}};
}

std::expected<epoch::SealedEpoch, Error>
seal_transaction_epoch(transaction::Record& record,
                       const epoch::Epoch& epoch,
                       std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                       std::string_view mismatch_message) {
    auto sealed = epoch::seal(epoch, key);
    if (!sealed) {
        return std::unexpected(
            make_error(ErrorCode::PublicationFailure, sealed.error().detail));
    }
    if (!record.epoch_id.empty() &&
        record.epoch_id != sealed->reference.epoch_id) {
        return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                          std::string(mismatch_message)));
    }
    record.epoch_id = sealed->reference.epoch_id;
    return *sealed;
}

std::expected<epoch::SealedEpoch, Error>
prepare_genesis_epoch(transaction::Record& record,
                      epoch::RetentionPolicy policy,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    if (record.plan.target_generation != 0 || !record.parent_ids.empty()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput, "commit is not genesis"));
    }
    if (record.epoch_vault_id.empty()) {
        auto vault_id = platform::random::hex_id(HASH_SIZE);
        auto issued_at = platform::clock::unix_seconds();
        if (!vault_id || !issued_at) {
            return std::unexpected(
                make_error(ErrorCode::WorkspaceFailure,
                           vault_id ? issued_at.error() : vault_id.error()));
        }
        record.epoch_vault_id = std::move(*vault_id);
        record.epoch_issued_at = *issued_at;
        record.epoch_min_history_depth = policy.min_history_depth;
        record.epoch_min_history_age_hours = policy.min_history_age_hours;
    }
    return seal_transaction_epoch(
        record, genesis_epoch(record), key, "journal genesis Epoch mismatch");
}

std::expected<void, Error>
publish_and_verify_epoch(transport::Transport& storage,
                         std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                         const std::filesystem::path& workspace_dir,
                         const journal::Paths& paths,
                         transaction::Record& record,
                         const epoch::Epoch& expected_epoch,
                         const epoch::SealedEpoch& sealed_epoch,
                         std::string_view epoch_kind,
                         ErrorCode publish_error_code,
                         ErrorCode verify_error_code,
                         journal::Session* session) {
    auto verify_epoch = [&]() {
        return epoch::verify(storage,
                             expected_epoch,
                             sealed_epoch.reference,
                             key,
                             workspace_dir);
    };
    const auto save_phase =
        [&](transaction::Phase phase) -> std::expected<void, Error> {
        record.phase = phase;
        return save_record(
            paths, record, key, journal::SaveMode::Advance, session);
    };
    if (record.phase < transaction::Phase::EpochUploaded) {
        if (auto published =
                epoch::publish(storage, key, sealed_epoch, workspace_dir);
            !published && !verify_epoch()) {
            return std::unexpected(
                make_error(publish_error_code,
                           "failed to publish " + std::string(epoch_kind) +
                               " Epoch: " + published.error().detail));
        }
        if (auto saved = save_phase(transaction::Phase::EpochUploaded);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    if (auto verified = verify_epoch(); !verified) {
        return std::unexpected(
            make_error(verify_error_code,
                       "failed to verify " + std::string(epoch_kind) +
                           " Epoch: " + verified.error().detail));
    }
    return save_phase(transaction::Phase::EpochVerified);
}

std::expected<epoch::RetentionPolicy, Error>
authenticated_epoch_policy(const reconciliation::StorageState& observed) {
    if (observed.epoch_id.empty() || observed.epoch_vault_id.empty() ||
        !observed.epoch_policy) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput,
                       "authenticated remote Epoch policy is missing"));
    }
    if (observed.epoch_policy->min_history_depth == 0 ||
        observed.epoch_policy->min_history_depth >
            history::maximum_graph_depth ||
        observed.epoch_policy->min_history_age_hours == 0) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput,
                       "authenticated remote Epoch policy is invalid"));
    }
    return epoch::RetentionPolicy{
        .min_history_depth = observed.epoch_policy->min_history_depth,
        .min_history_age_hours = observed.epoch_policy->min_history_age_hours};
}

bool same_epoch_frontier(std::span<const reconciliation::EpochAnchor> accepted,
                         std::span<const epoch::Anchor> planned) noexcept {
    return std::ranges::equal(
        accepted, planned, [](const auto& left, const auto& right) {
            return left.commit_id == right.commit_id &&
                   left.height == right.height;
        });
}

} // namespace

std::expected<void, Error>
validate_epoch_policy_presence(const reconciliation::StorageState& observed) {
    if (observed.epoch_id.empty()) {
        if (!observed.epoch_vault_id.empty() || observed.epoch_sequence != 0 ||
            observed.epoch_policy) {
            return std::unexpected(make_error(
                ErrorCode::InvalidInput,
                "partial Epoch state without authenticated identity"));
        }
        return {};
    }
    if (!history::valid_commit_id(observed.epoch_id) ||
        !history::valid_commit_id(observed.epoch_vault_id) ||
        !observed.epoch_policy ||
        observed.epoch_policy->min_history_depth == 0 ||
        observed.epoch_policy->min_history_depth >
            history::maximum_graph_depth ||
        observed.epoch_policy->min_history_age_hours == 0) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput,
                       "authenticated Epoch state is structurally invalid"));
    }
    return {};
}

std::expected<epoch::SealedEpoch, Error>
prepare_pruning_epoch(transaction::Record& record,
                      epoch::RetentionPolicy policy,
                      const epoch::EpochPlan& plan,
                      const std::string& previous_vault_id,
                      std::uint64_t previous_sequence,
                      const std::string& previous_epoch_id,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    if (previous_sequence == std::numeric_limits<std::uint64_t>::max()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidInput,
                       "Epoch sequence cannot advance beyond uint64 maximum"));
    }
    if (record.epoch_vault_id.empty()) {
        record.epoch_vault_id = previous_vault_id;
        auto issued_at = platform::clock::unix_seconds();
        if (!issued_at) {
            return std::unexpected(
                make_error(ErrorCode::WorkspaceFailure, issued_at.error()));
        }
        record.epoch_issued_at = *issued_at;
        record.epoch_min_history_depth = policy.min_history_depth;
        record.epoch_min_history_age_hours = policy.min_history_age_hours;
    }
    epoch::Epoch epoch = {.vault_id = previous_vault_id,
                          .sequence = previous_sequence + 1,
                          .issued_at = record.epoch_issued_at,
                          .policy = policy,
                          .anchors = plan.anchors,
                          .previous_epoch_id = previous_epoch_id};
    return seal_transaction_epoch(record, epoch, key, "journal Epoch mismatch");
}

std::expected<std::optional<epoch::Reference>, Error>
publish_transaction_epoch(const journal::Paths& paths,
                          transaction::Record& record,
                          journal::Session& journal_session,
                          transport::Transport& storage,
                          std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                          const std::filesystem::path& workspace_root,
                          const reconciliation::StorageState& observed,
                          const publication::PreparedCommit& prepared_commit,
                          epoch::RetentionPolicy genesis_policy,
                          bool allow_pruning) {
    const auto publish_epoch = [&](const epoch::Epoch& expected_epoch,
                                   const epoch::SealedEpoch& sealed_epoch,
                                   std::string_view epoch_kind)
        -> std::expected<std::optional<epoch::Reference>, Error> {
        if (auto ok = publish_and_verify_epoch(storage,
                                               key,
                                               workspace_root,
                                               paths,
                                               record,
                                               expected_epoch,
                                               sealed_epoch,
                                               epoch_kind,
                                               ErrorCode::PublicationFailure,
                                               ErrorCode::PublicationFailure,
                                               &journal_session);
            !ok) {
            return std::unexpected(ok.error());
        }
        return sealed_epoch.reference;
    };

    if (prepared_commit.commit.parents.empty()) {
        auto sealed = prepare_genesis_epoch(record, genesis_policy, key);
        if (!sealed) {
            return std::unexpected(sealed.error());
        }
        record.phase = transaction::Phase::EpochPrepared;
        if (auto saved = save_record(paths,
                                     record,
                                     key,
                                     journal::SaveMode::Advance,
                                     &journal_session);
            !saved) {
            return std::unexpected(saved.error());
        }
        return publish_epoch(genesis_epoch(record), *sealed, "genesis");
    }
    if (!observed.epoch_id.empty()) {
        auto policy = authenticated_epoch_policy(observed);
        if (!policy) {
            return std::unexpected(policy.error());
        }

        if (allow_pruning) {
            std::vector<history::LoadedCommit> current_dag =
                observed.reachable_commits;
            current_dag.push_back(
                history::LoadedCommit{.id = prepared_commit.commit_id,
                                      .commit = prepared_commit.commit});

            auto plan = epoch::plan_pruning(current_dag, *policy);
            if (plan &&
                !same_epoch_frontier(observed.epoch_anchors, plan->anchors)) {
                auto sealed = prepare_pruning_epoch(record,
                                                    *policy,
                                                    *plan,
                                                    observed.epoch_vault_id,
                                                    observed.epoch_sequence,
                                                    observed.epoch_id,
                                                    key);
                if (!sealed) {
                    return std::unexpected(sealed.error());
                }

                const epoch::Epoch expected_epoch{
                    .vault_id = observed.epoch_vault_id,
                    .sequence = sealed->reference.sequence,
                    .issued_at = record.epoch_issued_at,
                    .policy = *policy,
                    .anchors = plan->anchors,
                    .previous_epoch_id = observed.epoch_id};

                return publish_epoch(expected_epoch, *sealed, "pruning");
            }
        }
    }

    // Keep the last authenticated reference when no new Epoch was published.
    if (observed.epoch_id.empty()) {
        return std::nullopt;
    }
    return epoch::Reference{.sequence = observed.epoch_sequence,
                            .epoch_id = observed.epoch_id};
}

std::expected<std::optional<epoch::Reference>, Error>
authenticate_uploaded_pruning_epoch(
    const transaction::Record& record,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const std::filesystem::path& workspace_root) {
    if (record.parent_ids.empty() || record.epoch_id.empty() ||
        record.phase < transaction::Phase::EpochUploaded ||
        record.phase >= transaction::Phase::DatabaseCommitted) {
        return std::nullopt;
    }

    auto recovered =
        epoch::load_by_id(storage, key, workspace_root, record.epoch_id);
    if (!recovered) {
        const auto code =
            recovered.error().code == epoch::ErrorCode::TransportFailure
                ? ErrorCode::RecoveryIndeterminate
                : ErrorCode::RecoveryConflict;
        return std::unexpected(make_error(
            code, "failed to load pruning Epoch: " + recovered.error().detail));
    }
    if (!*recovered) {
        return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                          "uploaded pruning Epoch is missing"));
    }
    if ((**recovered).value.vault_id != record.epoch_vault_id ||
        (**recovered).reference.sequence == 0) {
        return std::unexpected(
            make_error(ErrorCode::RecoveryConflict,
                       "pruning Epoch diverges from journal"));
    }
    auto latest_epoch = epoch::load_latest(
        storage,
        key,
        workspace_root,
        std::optional<epoch::Reference>{(**recovered).reference});
    if (!latest_epoch) {
        const auto code =
            latest_epoch.error().code == epoch::ErrorCode::TransportFailure
                ? ErrorCode::RecoveryIndeterminate
                : ErrorCode::RecoveryConflict;
        return std::unexpected(
            make_error(code,
                       "failed to validate pruning Epoch chain: " +
                           latest_epoch.error().detail));
    }
    if (!*latest_epoch) {
        return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                          "remote Epoch chain is empty"));
    }
    return std::move((**recovered).reference);
}

std::expected<std::optional<epoch::Reference>, Error>
resume_transaction_epoch(const journal::Paths& paths,
                         transaction::Record& record,
                         transport::Transport& storage,
                         std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                         const std::filesystem::path& workspace_root,
                         epoch::RetentionPolicy genesis_policy,
                         std::optional<epoch::Reference> pruning_epoch) {
    if (record.phase >= transaction::Phase::DatabaseCommitted) {
        return std::nullopt;
    }
    if (record.parent_ids.empty() &&
        record.phase < transaction::Phase::EpochVerified) {
        auto sealed = prepare_genesis_epoch(record, genesis_policy, key);
        if (!sealed) {
            return std::unexpected(sealed.error());
        }
        if (record.phase < transaction::Phase::EpochPrepared) {
            if (auto saved = save_recovery_phase(
                    paths, record, transaction::Phase::EpochPrepared, key);
                !saved) {
                return std::unexpected(saved.error());
            }
        }
        if (auto ok = publish_and_verify_epoch(storage,
                                               key,
                                               workspace_root,
                                               paths,
                                               record,
                                               genesis_epoch(record),
                                               *sealed,
                                               "genesis",
                                               ErrorCode::RecoveryIndeterminate,
                                               ErrorCode::RecoveryConflict,
                                               nullptr);
            !ok) {
            return std::unexpected(ok.error());
        }
        return epoch::Reference{.sequence = 0, .epoch_id = record.epoch_id};
    }
    if (!record.parent_ids.empty() && !record.epoch_id.empty() &&
        record.phase >= transaction::Phase::EpochPrepared &&
        record.phase < transaction::Phase::EpochUploaded) {
        return std::unexpected(
            make_error(ErrorCode::RecoveryConflict,
                       "pruning Epoch is missing a durable upload "
                       "checkpoint"));
    }
    if (pruning_epoch) {
        if (record.phase < transaction::Phase::EpochVerified) {
            if (auto saved = save_recovery_phase(
                    paths, record, transaction::Phase::EpochVerified, key);
                !saved) {
                return std::unexpected(saved.error());
            }
        }
        return pruning_epoch;
    }
    if (record.epoch_id.empty()) {
        auto latest_epoch = epoch::load_latest(storage, key, workspace_root);
        if (!latest_epoch) {
            return std::unexpected(make_error(ErrorCode::RecoveryIndeterminate,
                                              "failed to load latest Epoch: " +
                                                  latest_epoch.error().detail));
        }
        if (*latest_epoch) {
            return (**latest_epoch).reference;
        }
        return std::nullopt;
    }
    if (record.parent_ids.empty() &&
        record.phase >= transaction::Phase::EpochVerified) {
        return epoch::Reference{.sequence = 0, .epoch_id = record.epoch_id};
    }
    return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                      "pruning Epoch was not authenticated"));
}

} // namespace kasumi::application::sync::coordinator::detail
