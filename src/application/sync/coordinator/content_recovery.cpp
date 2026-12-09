#include "content_recovery.hpp"

#include "application/concurrency.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "application/sync/mutation/batch.hpp"
#include "application/sync/mutation/detail.hpp"
#include "application/sync/publication.hpp"
#include "detail.hpp"
#include "core/hasher.hpp"
#include "core/operation.hpp"
#include "core/transaction/types.hpp"
#include "platform/path.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <cstddef>
#include <system_error>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {
namespace {

std::expected<history::StorageManifest, Error>
load_repair_manifest(const transaction::Record& record,
                     const std::filesystem::path& database_path,
                     transport::Transport& storage,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    auto accepted = state_storage::load_state(database_path);
    if (!accepted) {
        return std::unexpected(
            make_error(ErrorCode::DatabaseFailure, accepted.error()));
    }
    if (*accepted && (*accepted)->commit_id == record.observed_head_id &&
        (*accepted)->height == record.storage_generation) {
        return std::move((*accepted)->storage_manifest);
    }
    auto pinned = publication::find_reachable_commit(
        storage, key, database_path.parent_path(), record.observed_head_id);
    if (!pinned) {
        return std::unexpected(
            indeterminate_publication(pinned.error(), "pinned repair commit"));
    }
    if (!*pinned || (*pinned)->commit.height != record.storage_generation) {
        return std::unexpected(
            make_error(ErrorCode::RecoveryConflict,
                       "pinned repair commit is unavailable"));
    }
    return std::move((*pinned)->commit.storage);
}

} // namespace

std::expected<history::StorageManifest, Error> resume_pending_storage_repairs(
    const journal::Paths& paths,
    transaction::Record& record,
    const std::optional<platform::Workspace>& workspace,
    const std::filesystem::path& database_path,
    const LocalRoots& local_roots,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    if (!workspace) {
        return std::unexpected(
            make_error(ErrorCode::RecoveryConflict,
                       "pending repair is missing recovery workspace"));
    }
    auto manifest = load_repair_manifest(record, database_path, storage, key);
    if (!manifest) {
        return std::unexpected(manifest.error());
    }
    if (auto repaired = resume_manifest_repairs(
            paths, record, *manifest, local_roots, storage, key, *workspace);
        !repaired) {
        return std::unexpected(repaired.error());
    }

    std::vector<std::size_t> pending_uploads;

    for (std::size_t index = 0; index < record.plan.operations.size();
         ++index) {
        if (record.plan.operations[index].action == Action::Upload &&
            record.progress[index].state !=
                transaction::OperationState::Applied) {
            pending_uploads.push_back(index);
        }
    }

    if (pending_uploads.empty()) {
        return std::move(*manifest);
    }

    const auto parallelism = application::content_concurrency();

    for (std::size_t chunk_start = 0; chunk_start < pending_uploads.size();) {
        const auto chunk = next_upload_batch_chunk(
            pending_uploads, chunk_start, record.plan.operations);

        auto staged_batch = mutation::stage_upload_batch(
            chunk, record, local_roots, key, *workspace);

        if (!staged_batch) {
            return std::unexpected(
                make_error(ErrorCode::MutationFailure,
                           "failed to prepare pending repairs batch",
                           staged_batch.error().operation_index));
        }

        ScopedUploadBatchCleanup batch_cleanup{*staged_batch};

        mutation::StagedUploadBatch missing_batch{.root = staged_batch->root};
        auto listing = transport::list(storage);
        if (!listing) {
            return std::unexpected(make_error(
                ErrorCode::ObservationFailure,
                "failed to list remote objects before pending repair: " +
                    transport::describe(listing.error())));
        }

        for (const auto& object : staged_batch->objects) {
            const bool listed =
                std::ranges::find(*listing, object.identifier) !=
                listing->end();
            auto presence = transport::presence(storage, object.identifier);
            if (!presence) {
                return std::unexpected(make_error(
                    ErrorCode::ObservationFailure,
                    "failed to verify pending repair availability: " +
                        transport::describe(presence.error())));
            }
            if (listed != (*presence == transport::Presence::Present)) {
                return std::unexpected(make_error(
                    ErrorCode::ConcurrentModification,
                    "remote LIST and PRESENCE disagree for pending repair"));
            }
            if (*presence == transport::Presence::Absent) {
                missing_batch.objects.push_back(object);
                continue;
            }

            const auto index = object.operation_indices.front();
            const auto verified = verify_existing_content(storage,
                                                          key,
                                                          object.identifier,
                                                          object.plaintext_hash,
                                                          object.plaintext_size,
                                                          *workspace,
                                                          index);
            if (!verified) {
                return std::unexpected(verified.error());
            }
            if (!*verified) {
                missing_batch.objects.push_back(object);
                continue;
            }
            std::error_code ec;
            std::filesystem::remove(
                staged_batch->root /
                    platform::path::from_utf8(object.identifier),
                ec);
            if (ec) {
                return std::unexpected(
                    make_error(ErrorCode::MutationFailure,
                               "failed to clear staging for verified repair: " +
                                   ec.message(),
                               index));
            }
        }

        if (!missing_batch.objects.empty()) {
            if (auto batch_ok = transfer_and_verify_upload_batch(
                    missing_batch, storage, key, *workspace, parallelism);
                !batch_ok) {
                return std::unexpected(
                    make_error(ErrorCode::MutationFailure,
                               "failed to repair pending repairs batch",
                               batch_ok.error().mutation.operation_index));
            }
        }

        auto checkpointed =
            checkpoint_upload_batch(paths, record, *staged_batch, key);

        if (!checkpointed) {
            return std::unexpected(checkpointed.error());
        }
        batch_cleanup.dismissed = true;

        auto cleaned = mutation::cleanup_upload_batch(*staged_batch);

        if (!cleaned) {
            /*
             * Checkpoint is already durable.
             * DO NOT revert Applied.
             */
            return std::unexpected(
                make_error(ErrorCode::MutationFailure,
                           "failed to clean repairs batch staging",
                           cleaned.error().operation_index));
        }
    }
    return std::move(*manifest);
}

std::expected<void, Error> resume_pending_local_mutations(
    const journal::Paths& paths,
    transaction::Record& record,
    const std::optional<platform::Workspace>& workspace,
    const history::StorageManifest& manifest,
    const LocalRoots& local_roots,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key) {
    const auto dependencies =
        mutation::detail::destination_dependencies(record.plan.operations);
    const auto type_changes = local_type_changes(record.plan.operations);
    std::vector<std::size_t> replay_order;
    replay_order.reserve(record.plan.operations.size());
    for (std::size_t index = 0; index < record.plan.operations.size();
         ++index) {
        const auto& operation = record.plan.operations[index];
        if (!is_local_mutation(operation.action) ||
            record.progress[index].state ==
                transaction::OperationState::Applied) {
            continue;
        }
        if (!workspace) {
            return std::unexpected(make_error(
                ErrorCode::RecoveryConflict,
                "pending local mutation is missing recovery workspace",
                index));
        }
        if (record.progress[index].state ==
                transaction::OperationState::Pending &&
            type_changes[index] != TypeChangeStep::Install) {
            if (operation.action == Action::Download ||
                operation.action == Action::DeleteLocal ||
                operation.action == Action::MoveLocal ||
                operation.action == Action::CopyLocal) {
                return std::unexpected(make_error(
                    ErrorCode::RecoveryConflict,
                    "unprepared destination cannot be authorized during replay",
                    index));
            }
            auto prepared = mutation::prepare_operation(operation,
                                                        index,
                                                        local_roots,
                                                        *workspace,
                                                        record.progress[index],
                                                        record.plan.operations);
            if (!prepared) {
                return std::unexpected(
                    make_error(ErrorCode::MutationFailure,
                               "failed to prepare pending local mutation: " +
                                   prepared.error().detail,
                               index));
            }
            record.progress[index] = *prepared;
            if (auto saved = save_record(paths, record, key); !saved) {
                return std::unexpected(saved.error());
            }
        }
        replay_order.push_back(index);
    }
    order_local_copies(record.plan.operations, replay_order);
    order_local_type_changes(type_changes, replay_order);
    ChunkDownloadSession chunk_session;
    const auto parallelism = application::content_concurrency();
    std::vector<std::optional<mutation::DestinationPrecondition>> destinations(
        record.plan.operations.size());
    const auto replay_failure = [](std::size_t op_index,
                                   const mutation::MutationError& err) {
        return make_error(
            err.code == mutation::MutationErrorCode::DestinationConflict
                ? ErrorCode::RecoveryConflict
                : ErrorCode::MutationFailure,
            "failed to replay local mutation: " + err.detail,
            op_index);
    };
    const auto prepare_replay_op =
        [&](std::size_t index) -> std::expected<void, Error> {
        const auto& operation = record.plan.operations[index];
        if (type_changes[index] == TypeChangeStep::Install &&
            record.progress[index].state ==
                transaction::OperationState::Pending) {
            auto prepared = prepare_type_change_install(
                record, index, local_roots, *workspace);
            if (!prepared) {
                return prepared;
            }
            if (auto checkpoint = save_record(paths, record, key);
                !checkpoint) {
                return checkpoint;
            }
        }
        auto condition = mutation::detail::effective_destination(
            record, index, dependencies);
        if (!condition) {
            return std::unexpected(
                make_error(ErrorCode::RecoveryConflict,
                           mutation::describe(condition.error()),
                           index));
        }
        destinations[index] = std::move(*condition);
        if (operation.action == Action::Download) {
            auto destination = mutation::detail::resolve_local_path(
                local_roots, operation.path, index);
            if (!destination) {
                return std::unexpected(make_error(ErrorCode::RecoveryConflict,
                                                  destination.error().detail,
                                                  index));
            }
            if (auto cleaned =
                    mutation::detail::remove_download_candidate_if_present(
                        *destination, *workspace, index);
                !cleaned) {
                return std::unexpected(make_error(
                    cleaned.error().code ==
                            mutation::MutationErrorCode::DestinationConflict
                        ? ErrorCode::RecoveryConflict
                        : ErrorCode::MutationFailure,
                    cleaned.error().detail,
                    index));
            }
        }
        return {};
    };
    const auto mark_replayed =
        [&](std::size_t index) -> std::expected<void, Error> {
        record.progress[index].state = transaction::OperationState::Applied;
        return save_record(paths, record, key);
    };

    for (std::size_t position = 0; position < replay_order.size();) {
        const auto index = replay_order[position];
        const auto& operation = record.plan.operations[index];
        if (operation.action == Action::Download) {
            std::size_t end = position + 1;
            while (end < replay_order.size() &&
                   record.plan.operations[replay_order[end]].action ==
                       Action::Download) {
                ++end;
            }
            for (std::size_t i = position; i < end; ++i) {
                if (auto prepared = prepare_replay_op(replay_order[i]);
                    !prepared) {
                    return prepared;
                }
            }
            std::vector<std::size_t> packed_indices;
            std::vector<std::size_t> chunked_indices;
            std::vector<std::size_t> loose_indices;
            for (std::size_t i = position; i < end; ++i) {
                const auto op_idx = replay_order[i];
                if (history::is_storage_manifest_empty(manifest)) {
                    loose_indices.push_back(op_idx);
                    continue;
                }
                const auto h =
                    hash_from_hex(record.plan.operations[op_idx].hash);
                if (h && history::find_packed_blob(manifest, *h) != nullptr) {
                    packed_indices.push_back(op_idx);
                } else if (h && history::find_chunked_file(manifest, *h) !=
                                    nullptr) {
                    chunked_indices.push_back(op_idx);
                } else {
                    loose_indices.push_back(op_idx);
                }
            }
            if (!packed_indices.empty()) {
                auto packed_result = apply_packed_downloads(
                    manifest,
                    packed_indices,
                    record,
                    local_roots,
                    storage,
                    key,
                    *workspace,
                    destinations,
                    parallelism,
                    [&]() -> std::expected<void, Error> {
                        return save_record(paths, record, key);
                    });
                if (!packed_result) {
                    return std::unexpected(packed_result.error());
                }
                if (*packed_result) {
                    return std::unexpected(replay_failure(
                        (*packed_result)->operation_index, **packed_result));
                }
            }
            for (const auto op_idx : chunked_indices) {
                const auto& op = record.plan.operations[op_idx];
                const auto h = hash_from_hex(op.hash);
                const auto* chunked =
                    h ? history::find_chunked_file(manifest, *h) : nullptr;
                if (!chunked) {
                    continue;
                }
                auto applied = apply_chunked_download(
                    *chunked,
                    op,
                    op_idx,
                    local_roots,
                    storage,
                    key,
                    *workspace,
                    parallelism,
                    record.progress[op_idx],
                    destinations[op_idx] ? &*destinations[op_idx] : nullptr,
                    chunk_session);
                if (!applied) {
                    return std::unexpected(
                        replay_failure(op_idx, applied.error()));
                }
                if (auto saved = mark_replayed(op_idx); !saved) {
                    return std::unexpected(saved.error());
                }
            }
            for (const auto op_idx : loose_indices) {
                auto applied = mutation::apply_operation(
                    record.plan.operations[op_idx],
                    op_idx,
                    local_roots,
                    storage,
                    key,
                    *workspace,
                    record.progress[op_idx],
                    mutation::DownloadCacheMode::None,
                    destinations[op_idx] ? &*destinations[op_idx] : nullptr);
                if (!applied) {
                    return std::unexpected(
                        replay_failure(op_idx, applied.error()));
                }
                if (auto saved = mark_replayed(op_idx); !saved) {
                    return std::unexpected(saved.error());
                }
            }
            position = end;
            continue;
        }
        if (auto prepared = prepare_replay_op(index); !prepared) {
            return prepared;
        }
        auto applied = mutation::apply_operation(
            operation,
            index,
            local_roots,
            storage,
            key,
            *workspace,
            record.progress[index],
            mutation::DownloadCacheMode::None,
            destinations[index] ? &*destinations[index] : nullptr);
        if (!applied) {
            return std::unexpected(replay_failure(index, applied.error()));
        }
        if (auto saved = mark_replayed(index); !saved) {
            return std::unexpected(saved.error());
        }
        ++position;
    }
    if (record.phase < transaction::Phase::LocalChangesApplied) {
        return save_recovery_phase(
            paths, record, transaction::Phase::LocalChangesApplied, key);
    }
    return {};
}

} // namespace kasumi::application::sync::coordinator::detail
