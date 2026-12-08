#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"
#include "application/sync/publication.hpp"
#include "core/history.hpp"
#include "content_recovery.hpp"
#include "detail.hpp"
#include "publication_recovery.hpp"
#include "retention.hpp"
#include "state.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <filesystem>
#include <optional>
#include <ranges>
#include <system_error>
#include <utility>

namespace kasumi::application::sync::coordinator {
namespace {

std::expected<RecoveryResult, Error>
cleanup_completed(const journal::Paths& paths,
                  const std::optional<platform::Workspace>& workspace,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  journal::Session* session = nullptr) {
    auto cleaned =
        detail::finish_transaction_cleanup(paths, workspace, key, session);
    if (!cleaned)
        return std::unexpected(cleaned.error());
    return RecoveryResult::RolledForward;
}

std::expected<RecoveryResult, Error> rollback_before_publication(
    const journal::Paths& paths,
    transaction::Record& record,
    const std::optional<platform::Workspace>& workspace,
    const runtime::RuntimeData& runtime_data,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    auto rolled = detail::rollback_transaction(
        paths, record, workspace, LocalRoots::from_runtime(runtime_data), key);
    if (!rolled)
        return std::unexpected(rolled.error());
    return RecoveryResult::RolledBack;
}

std::expected<RecoveryResult, Error>
roll_forward_local_only(const journal::Paths& paths,
                        transaction::Record& record,
                        const std::optional<platform::Workspace>& workspace,
                        const runtime::RuntimeData& runtime_data,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    if (record.phase < transaction::Phase::DatabaseCommitted) {
        auto state = detail::inspect_local_recovery_state(
            runtime_data.database_path, record);
        if (!state) {
            return std::unexpected(state.error());
        }
        if (*state == detail::LocalRecoveryState::ObservedBase) {
            return rollback_before_publication(
                paths, record, workspace, runtime_data, key);
        }
        if (auto saved = detail::save_recovery_phase(
                paths, record, transaction::Phase::DatabaseCommitted, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    if (auto checked = detail::verify_local_recovery_state(
            runtime_data.database_path, record);
        !checked) {
        return std::unexpected(checked.error());
    }
    if (record.phase < transaction::Phase::CleanupCompleted) {
        if (auto saved = detail::save_recovery_phase(
                paths, record, transaction::Phase::CleanupCompleted, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    return cleanup_completed(paths, workspace, key);
}

bool is_publication_transaction_resumable(
    const journal::Paths& paths,
    const transaction::Record& record,
    const std::optional<platform::Workspace>& workspace,
    const runtime::RuntimeData& runtime_data,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    if (!record.publication_required || !workspace) {
        return false;
    }
    if (record.phase >= transaction::Phase::CommitPrepared) {
        return false;
    }
    if (detail::has_local_rollback_work(record)) {
        return false;
    }
    bool has_applied_uploads = false;
    for (std::size_t index = 0; index < record.plan.operations.size();
         ++index) {
        if (record.plan.operations[index].action == Action::Upload &&
            record.progress[index].state ==
                transaction::OperationState::Applied) {
            has_applied_uploads = true;
            break;
        }
    }
    if (!has_applied_uploads) {
        return false;
    }

    // 1. Check TTL (24 hours) via last_write_time of the transaction record
    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(
        paths.final_path.parent_path() / "confirmed.enc", ec);
    if (ec)
        return false;
    const auto age = std::chrono::file_clock::now() - mtime;
    if (age > detail::transaction_resumption_ttl) {
        return false;
    }

    // 2. Check that all planned upload files exist locally with unchanged size
    const auto local_roots = LocalRoots::from_runtime(runtime_data);
    for (const auto& op : record.plan.operations) {
        if (op.action != Action::Upload) {
            continue;
        }
        auto local_path = local_roots.resolve(op.path);
        auto status = std::filesystem::symlink_status(local_path, ec);
        if (ec || std::filesystem::is_symlink(status) ||
            !std::filesystem::is_regular_file(status)) {
            return false;
        }
        const auto current_size = std::filesystem::file_size(local_path, ec);
        if (ec || current_size != op.size) {
            return false;
        }
    }

    // 3. Check that remote heads have not advanced concurrently
    const auto layout = history_storage::derive_remote_layout(key);
    if (!record.observed_head_id.empty()) {
        auto loaded = history_storage::load_history_scoped(
            storage, key, runtime_data.database_path.parent_path());
        if (!loaded) {
            return false;
        }
        auto resolved = history::resolve_authenticated(loaded->commits,
                                                       loaded->marked_heads);
        if (!resolved || resolved->heads.size() != 1 ||
            resolved->heads.front() != record.observed_head_id) {
            return false;
        }
    } else {
        auto remote_heads =
            publication::list_remote_head_identifiers(storage, layout);
        if (!remote_heads) {
            return false;
        }
        if (record.storage_generation > 0) {
            if (remote_heads->empty()) {
                return false;
            }
        } else if (!remote_heads->empty()) {
            return false;
        }
    }

    return true;
}

std::expected<RecoveryResult, Error>
roll_forward(const journal::Paths& paths,
             transaction::Record& record,
             const std::optional<platform::Workspace>& workspace,
             const runtime::RuntimeData& runtime_data,
             transport::Transport& storage,
             std::span<const std::uint8_t, crypto::KEY_SIZE> key,
             const history_storage::RemoteLayout& layout,
             detail::RecoveryPublication publication_evidence) {
    const auto workspace_root = runtime_data.database_path.parent_path();
    auto recovered = detail::authenticate_recovered_publication(
        paths,
        record,
        storage,
        layout,
        key,
        workspace_root,
        publication_evidence);
    if (!recovered) {
        return std::unexpected(recovered.error());
    }

    const auto accepted_retention =
        recovered->retention
            ? std::optional{recovered->retention->reference()}
            : std::nullopt;
    if (record.phase < transaction::Phase::DatabaseCommitted) {
        if (auto state = detail::persist_recovered_publication(
                runtime_data.database_path,
                record,
                recovered->commit,
                accepted_retention,
                recovered->head_object_id);
            !state) {
            return std::unexpected(state.error());
        }
        if (auto saved = detail::save_recovery_phase(
                paths, record, transaction::Phase::DatabaseCommitted, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    if (auto checked = detail::verify_recovered_publication(
            runtime_data.database_path, record, recovered->commit);
        !checked) {
        return std::unexpected(checked.error());
    }
    if (record.phase < transaction::Phase::CleanupCompleted) {
        auto loaded =
            history_storage::load_history_scoped(storage, key, workspace_root);
        if (!loaded) {
            return std::unexpected(detail::indeterminate_publication(
                loaded.error(), "HEAD cleanup"));
        }
        if (loaded->retention) {
            auto resolved =
                loaded->trusted_anchor_ids.empty()
                    ? history::resolve_authenticated(loaded->commits,
                                                     loaded->marked_heads)
                    : history::resolve_from_frontier_authenticated(
                          loaded->commits,
                          loaded->marked_heads,
                          loaded->trusted_anchor_ids);
            if (!resolved) {
                return std::unexpected(detail::make_error(
                    ErrorCode::RecoveryConflict, resolved.error().detail));
            }
            auto pruned = publication::prune_obsolete_heads(
                storage,
                layout,
                loaded->verified_heads,
                *loaded->retention,
                resolved->heads,
                loaded->commits);
            if (!pruned) {
                return std::unexpected(detail::indeterminate_publication(
                    pruned.error(), "HEAD cleanup"));
            }
        }
        if (auto saved = detail::save_recovery_phase(
                paths, record, transaction::Phase::CleanupCompleted, key);
            !saved) {
            return std::unexpected(saved.error());
        }
    }
    return cleanup_completed(paths, workspace, key);
}

Error protocol_error(
    const history_storage::maintenance_protocol::Error& error) {
    return detail::make_error(
        error.code == history_storage::maintenance_protocol::ErrorCode::Blocked
            ? ErrorCode::ConcurrentModification
            : ErrorCode::ObservationFailure,
        error.detail);
}

} // namespace

std::expected<RecoveryResult, Error>
recover_if_needed(const runtime::RuntimeData& runtime_data,
                  transport::Transport& storage,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    const auto layout = history_storage::derive_remote_layout(key);
    const auto workspace_root = runtime_data.database_path.parent_path();
    if (transport::valid(storage) && !workspace_root.empty()) {
        if (auto reconciled = history_storage::maintenance_protocol::
                reconcile_pending_registrations(
                    storage,
                    layout,
                    workspace_root,
                    history_storage::maintenance_protocol::
                        PendingRegistrationKind::All);
            !reconciled) {
            return std::unexpected(protocol_error(reconciled.error()));
        }
    }

    auto paths = detail::make_journal_paths(runtime_data);
    if (!paths)
        return std::unexpected(paths.error());
    journal::Session session;
    auto record = journal::load(*paths, key, &session);
    if (!record)
        return std::unexpected(detail::journal_error(record.error()));
    if (!*record) {
        auto profile = detail::profile_directory(runtime_data);
        if (!profile)
            return std::unexpected(profile.error());
        auto cleaned = detail::cleanup_orphan_workspaces(*profile, key);
        if (!cleaned)
            return std::unexpected(cleaned.error());
        return RecoveryResult::NoJournal;
    }

    auto profile = detail::profile_directory(runtime_data);
    if (!profile)
        return std::unexpected(profile.error());
    auto workspace = detail::open_transaction_workspace(
        *profile, (*record)->operation_id, key);
    if (!workspace)
        return std::unexpected(workspace.error());
    if ((*record)->phase == transaction::Phase::CleanupCompleted) {
        return cleanup_completed(*paths, *workspace, key, &session);
    }

    history_storage::maintenance_protocol::RegistrationState writer;
    const bool has_repairs =
        !(*record)->publication_required &&
        (*record)->phase < transaction::Phase::DatabaseCommitted &&
        std::ranges::any_of((*record)->plan.operations,
                            [](const auto& operation) {
                                return operation.action == Action::Upload;
                            });
    const bool remote_write_required =
        has_repairs || ((*record)->publication_required &&
                        (*record)->phase > transaction::Phase::CommitPrepared);
    if (remote_write_required) {
        auto registered =
            history_storage::maintenance_protocol::register_writer(
                storage, layout, runtime_data.database_path.parent_path());
        if (!registered) {
            return std::unexpected(protocol_error(registered.error()));
        }
        writer = std::move(*registered);
    }

    auto outcome = [&]() -> std::expected<RecoveryResult, Error> {
        try {
            if (remote_write_required) {
                auto admission = history_storage::maintenance_protocol::
                    verify_writer_admission(writer, layout);
                if (!admission) {
                    return std::unexpected(protocol_error(admission.error()));
                }
            }
            if (!(*record)->publication_required) {
                if (has_repairs) {
                    const auto local_roots =
                        LocalRoots::from_runtime(runtime_data);
                    auto resumed = detail::resume_pending_storage_repairs(
                        *paths,
                        **record,
                        *workspace,
                        runtime_data.database_path,
                        local_roots,
                        storage,
                        key);
                    if (!resumed) {
                        if (detail::has_local_rollback_work(**record)) {
                            auto rolled = detail::rollback_local_mutations(
                                **record, *workspace, local_roots);
                            if (!rolled) {
                                return std::unexpected(detail::make_error(
                                    ErrorCode::RecoveryConflict,
                                    resumed.error().detail +
                                        "; rollback failed: " +
                                        rolled.error().detail));
                            }
                            if (auto saved = detail::save_record(
                                    *paths,
                                    **record,
                                    key,
                                    journal::SaveMode::Rollback);
                                !saved) {
                                return std::unexpected(saved.error());
                            }
                        }
                        return std::unexpected(resumed.error());
                    }
                    auto local = detail::resume_pending_local_mutations(
                        *paths,
                        **record,
                        *workspace,
                        *resumed,
                        local_roots,
                        storage,
                        key);
                    if (!local) {
                        return std::unexpected(local.error());
                    }
                }
                return roll_forward_local_only(
                    *paths, **record, *workspace, runtime_data, key);
            }

            if ((*record)->phase <= transaction::Phase::CommitPrepared) {
                if (is_publication_transaction_resumable(*paths,
                                                         **record,
                                                         *workspace,
                                                         runtime_data,
                                                         storage,
                                                         key)) {
                    std::error_code ec;
                    std::filesystem::remove_all(
                        (*workspace)->root / "upload-batches", ec);
                    return RecoveryResult::ResumableTransaction;
                }
                return rollback_before_publication(
                    *paths, **record, *workspace, runtime_data, key);
            }

            auto publication_evidence = detail::inspect_interrupted_publication(
                **record, storage, layout, key, workspace_root);
            if (!publication_evidence) {
                return std::unexpected(publication_evidence.error());
            }
            if (!*publication_evidence) {
                return rollback_before_publication(
                    *paths, **record, *workspace, runtime_data, key);
            }
            if (**publication_evidence ==
                    detail::RecoveryPublication::VisibleHead &&
                (*record)->parent_ids.empty() &&
                (*record)->phase < transaction::Phase::HeadVerified) {
                auto admission = history_storage::maintenance_protocol::
                    verify_writer_admission(
                        writer,
                        layout,
                        history_storage::maintenance_protocol::GenesisAdmission{
                            .expected_head = (*record)->head_object_id});
                if (!admission)
                    return std::unexpected(protocol_error(admission.error()));
            }
            return roll_forward(*paths,
                                **record,
                                *workspace,
                                runtime_data,
                                storage,
                                key,
                                layout,
                                **publication_evidence);
        } catch (const std::exception& exception) {
            return std::unexpected(detail::make_error(
                ErrorCode::ObservationFailure, exception.what()));
        }
    }();
    auto released =
        history_storage::maintenance_protocol::release_registration(writer);
    if (!outcome) {
        return outcome;
    }
    if (!released) {
        return std::unexpected(detail::make_error(ErrorCode::ObservationFailure,
                                                  released.error().detail));
    }
    return outcome;
}

} // namespace kasumi::application::sync::coordinator
