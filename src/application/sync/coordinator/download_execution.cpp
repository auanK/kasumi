#include "download_execution.hpp"

#include "application/concurrency.hpp"
#include "application/progress.hpp"
#include "application/sync/mutation/mutation.hpp"
#include "core/hasher.hpp"
#include "platform/cancellation.hpp"

#include <algorithm>
#include <condition_variable>
#include <exception>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {
namespace {

struct ContentWorkResult {
    std::size_t index = 0;
    std::optional<mutation::MutationError> error;
};

struct ContentWorkItem {
    std::size_t index = 0;
    transaction::OperationProgress progress;
    std::optional<mutation::DestinationPrecondition> destination;
    mutation::DownloadCacheMode cache_mode = mutation::DownloadCacheMode::None;
};

struct ContentWindowState {
    std::mutex mutex;
    std::condition_variable_any changed;
    std::vector<std::optional<ContentWorkItem>> tasks;
    std::vector<std::optional<ContentWorkResult>> completions;
};

void run_content_worker(std::stop_token stop,
                        std::stop_token op_stop,
                        std::optional<std::size_t> concurrency_override,
                        std::size_t slot,
                        ContentWindowState& state,
                        const transaction::Record& record,
                        const LocalRoots& local_root,
                        transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const platform::Workspace& workspace) {
    const platform::cancellation::ScopedStopToken stop_scope{op_stop};
    const application::ScopedContentConcurrency concurrency_scope{
        concurrency_override};
    while (!stop.stop_requested()) {
        ContentWorkItem task;
        {
            std::unique_lock lock(state.mutex);
            if (!state.changed.wait(lock, stop, [&] {
                    return state.tasks[slot].has_value();
                })) {
                return;
            }
            task = std::move(*state.tasks[slot]);
            state.tasks[slot].reset();
        }

        const auto index = task.index;
        ContentWorkResult result{.index = index, .error = std::nullopt};
        try {
            auto applied = mutation::apply_operation(
                record.plan.operations[index],
                index,
                local_root,
                storage,
                key,
                workspace,
                task.progress,
                task.cache_mode,
                task.destination ? &*task.destination : nullptr);
            if (!applied) {
                result.error = applied.error();
            }
        } catch (const std::exception& exception) {
            result.error = mutation::MutationError{
                .code = mutation::MutationErrorCode::LocalIo,
                .detail =
                    std::string{"content worker failed: "} + exception.what(),
                .path = record.plan.operations[index].path,
                .operation_index = index};
        } catch (...) {
            result.error = mutation::MutationError{
                .code = mutation::MutationErrorCode::LocalIo,
                .detail = "content worker failed",
                .path = record.plan.operations[index].path,
                .operation_index = index};
        }

        {
            std::lock_guard lock(state.mutex);
            state.completions[slot] = std::move(result);
        }
        state.changed.notify_all();
    }
}

DownloadRunResult run_content_window(
    std::span<const std::size_t> indices,
    std::size_t parallelism,
    transaction::Record& record,
    const LocalRoots& local_root,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const platform::Workspace& workspace,
    std::span<const std::optional<mutation::DestinationPrecondition>>
        destinations,
    std::span<const mutation::DownloadCacheMode> cache_modes,
    const CheckpointCallback& checkpoint,
    ProgressMeter* meter) {
    const auto worker_count = std::min(parallelism, indices.size());
    ContentWindowState state;
    state.tasks.resize(worker_count);
    state.completions.resize(worker_count);
    const auto op_stop = platform::cancellation::current_stop_token();
    const auto concurrency_override =
        application::current_content_concurrency_override();
    std::vector<std::jthread> workers;
    try {
        workers.reserve(worker_count);
        for (std::size_t slot = 0; slot < worker_count; ++slot) {
            workers.emplace_back(run_content_worker,
                                 op_stop,
                                 concurrency_override,
                                 slot,
                                 std::ref(state),
                                 std::cref(record),
                                 std::cref(local_root),
                                 std::ref(storage),
                                 key,
                                 std::cref(workspace));
        }
    } catch (const std::exception& exception) {
        return std::unexpected(make_error(
            ErrorCode::MutationFailure,
            std::string{"failed to start content worker: "} + exception.what(),
            indices.front()));
    }

    std::size_t next = 0;
    std::size_t outstanding = 0;
    const auto admit = [&](std::size_t slot) {
        {
            std::lock_guard lock(state.mutex);
            const auto pos = next++;
            const auto index = indices[pos];
            const auto mode = pos < cache_modes.size()
                                  ? cache_modes[pos]
                                  : mutation::DownloadCacheMode::None;
            state.tasks[slot] = ContentWorkItem{
                index, record.progress[index], destinations[index], mode};
            ++outstanding;
        }
        state.changed.notify_all();
    };
    for (std::size_t slot = 0; slot < worker_count; ++slot) {
        admit(slot);
    }

    std::optional<DownloadOperationFailure> failure;
    std::optional<Error> checkpoint_failure;
    std::vector<std::pair<std::size_t, ContentWorkResult>> batch;
    batch.reserve(worker_count);
    while (outstanding != 0) {
        batch.clear();
        {
            std::unique_lock lock(state.mutex);
            state.changed.wait(lock, [&] {
                return std::ranges::any_of(state.completions,
                                           [](const auto& item) {
                                               return item.has_value();
                                           });
            });
            for (std::size_t slot = 0; slot < worker_count; ++slot) {
                if (state.completions[slot].has_value()) {
                    batch.emplace_back(slot,
                                       std::move(*state.completions[slot]));
                    state.completions[slot].reset();
                }
            }
        }
        outstanding -= batch.size();

        std::size_t applied = 0;
        for (auto& [slot, result] : batch) {
            static_cast<void>(slot);
            if (result.error) {
                if (!failure || result.index < failure->index) {
                    failure = DownloadOperationFailure{
                        result.index, std::move(*result.error)};
                }
            } else {
                record.progress[result.index].state =
                    transaction::OperationState::Applied;
                ++applied;
            }
        }
        if (applied != 0) {
            auto saved = checkpoint();
            if (!saved && !checkpoint_failure) {
                checkpoint_failure = saved.error();
            } else if (saved && !checkpoint_failure && meter) {
                record_progress_applied(*meter, applied);
            }
        }

        if (!failure && !checkpoint_failure) {
            for (const auto& [slot, result] : batch) {
                static_cast<void>(result);
                if (next < indices.size()) {
                    admit(slot);
                }
            }
        }
    }

    if (checkpoint_failure) {
        return std::unexpected(std::move(*checkpoint_failure));
    }
    return failure;
}

} // namespace

DownloadExecutionState::DownloadExecutionState(
    std::span<const transaction::Operation> operations,
    std::span<const std::size_t> apply_order) {
    for (const auto index : apply_order) {
        const auto& operation = operations[index];
        if (operation.action == Action::Download) {
            ++download_counts[operation.hash + ':' +
                              std::to_string(operation.size)];
        }
    }
}

DownloadRunResult apply_download_run(
    std::span<const std::size_t> indices,
    const history::StorageManifest& manifest,
    transaction::Record& record,
    const LocalRoots& local_roots,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const platform::Workspace& workspace,
    std::span<const std::optional<mutation::DestinationPrecondition>>
        destinations,
    std::size_t parallelism,
    DownloadExecutionState& state,
    const CheckpointCallback& checkpoint,
    const AppliedOpsCallback& report_applied,
    ProgressMeter* meter) {
    const auto mark_applied = [&](std::size_t index) {
        record.progress[index].state = transaction::OperationState::Applied;
        return checkpoint();
    };

    std::vector<std::size_t> packed_indices;
    std::vector<std::size_t> chunked_indices;
    std::vector<std::size_t> loose_indices;
    for (const auto op_idx : indices) {
        if (history::is_storage_manifest_empty(manifest)) {
            loose_indices.push_back(op_idx);
            continue;
        }
        const auto h = hash_from_hex(record.plan.operations[op_idx].hash);
        if (h && history::find_packed_blob(manifest, *h) != nullptr) {
            packed_indices.push_back(op_idx);
        } else if (h && history::find_chunked_file(manifest, *h) != nullptr) {
            chunked_indices.push_back(op_idx);
        } else {
            loose_indices.push_back(op_idx);
        }
    }

    if (!packed_indices.empty()) {
        auto packed_result = apply_packed_downloads(manifest,
                                                    packed_indices,
                                                    record,
                                                    local_roots,
                                                    storage,
                                                    key,
                                                    workspace,
                                                    destinations,
                                                    parallelism,
                                                    checkpoint,
                                                    report_applied,
                                                    meter);
        if (!packed_result) {
            return std::unexpected(packed_result.error());
        }
        if (*packed_result) {
            return DownloadOperationFailure{(*packed_result)->operation_index,
                                            std::move(**packed_result)};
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
            workspace,
            parallelism,
            record.progress[op_idx],
            destinations[op_idx] ? &*destinations[op_idx] : nullptr,
            state.chunk_session,
            meter);
        if (!applied) {
            return DownloadOperationFailure{op_idx, std::move(applied.error())};
        }
        auto marked = mark_applied(op_idx);
        if (!marked) {
            return std::unexpected(marked.error());
        }
        report_applied({&op_idx, 1});
    }

    for (std::size_t loose_pos = 0; loose_pos < loose_indices.size();) {
        std::unordered_set<std::string> window_keys;
        std::vector<mutation::DownloadCacheMode> window_modes;
        std::vector<std::string> populated_in_window;
        std::size_t batch_end = loose_pos;
        while (batch_end < loose_indices.size()) {
            const auto& operation =
                record.plan.operations[loose_indices[batch_end]];
            auto content_key =
                operation.hash + ':' + std::to_string(operation.size);
            if (state.populated_downloads.contains(content_key) ||
                window_keys.contains(content_key)) {
                break;
            }
            const bool multi = state.download_counts[content_key] > 1;
            window_modes.push_back(multi ? mutation::DownloadCacheMode::Populate
                                         : mutation::DownloadCacheMode::None);
            window_keys.insert(content_key);
            if (multi) {
                populated_in_window.push_back(std::move(content_key));
            }
            ++batch_end;
        }
        if (batch_end > loose_pos + 1) {
            const auto window_span =
                std::span<const std::size_t>{loose_indices}.subspan(
                    loose_pos, batch_end - loose_pos);
            if (meter)
                begin_progress_phase(
                    *meter, Activity::Downloading, window_span.size());
            auto failure = run_content_window(window_span,
                                              parallelism,
                                              record,
                                              local_roots,
                                              storage,
                                              key,
                                              workspace,
                                              destinations,
                                              window_modes,
                                              checkpoint,
                                              meter);
            if (!failure) {
                return std::unexpected(failure.error());
            }
            if (*failure) {
                return failure;
            }
            for (auto& content_key : populated_in_window) {
                state.populated_downloads.insert(std::move(content_key));
            }
            if (meter)
                progress_add(meter->work, window_span.size());
            loose_pos = batch_end;
            continue;
        }
        const auto op_idx = loose_indices[loose_pos];
        const auto& operation = record.plan.operations[op_idx];
        const auto content_key =
            operation.hash + ':' + std::to_string(operation.size);
        auto download_cache = mutation::DownloadCacheMode::None;
        if (state.download_counts[content_key] > 1) {
            download_cache =
                state.populated_downloads.insert(content_key).second
                    ? mutation::DownloadCacheMode::Populate
                    : mutation::DownloadCacheMode::Reuse;
        }
        if (meter) {
            const bool needs_download =
                download_cache != mutation::DownloadCacheMode::Reuse;
            begin_progress_phase(*meter,
                                 needs_download ? Activity::Downloading
                                                : Activity::Installing,
                                 1,
                                 0,
                                 &operation.path);
        }
        auto applied = mutation::apply_operation(
            operation,
            op_idx,
            local_roots,
            storage,
            key,
            workspace,
            record.progress[op_idx],
            download_cache,
            destinations[op_idx] ? &*destinations[op_idx] : nullptr);
        if (!applied) {
            return DownloadOperationFailure{op_idx, std::move(applied.error())};
        }
        auto marked = mark_applied(op_idx);
        if (!marked) {
            return std::unexpected(marked.error());
        }
        if (meter)
            progress_add(meter->work);
        report_applied({&op_idx, 1});
        ++loose_pos;
    }
    return std::nullopt;
}

} // namespace kasumi::application::sync::coordinator::detail
