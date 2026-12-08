#include "application/execute.hpp"

#include "application/concurrency.hpp"
#include "application/profile.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/execution_result.hpp"
#include "application/use_cases/maintenance.hpp"
#include "application/use_cases/sync.hpp"
#include "platform/cancellation.hpp"
#include "platform/clock.hpp"
#include "platform/perf_trace.hpp"
#include "platform/random.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace kasumi::application {
namespace detail {

std::expected<Response, Error> run_plan(OperationContext& context);

ExecutionResult
dispatch(OperationContext& context,
         const Request& request,
         const std::function<void()>& on_sync_mutation_start = {}) {
    switch (request.operation) {
        case Operation::Sync:
            return run_sync(context,
                            {.initial = request.initial,
                             .audit_inventory = request.audit_inventory,
                             .repair = request.repair,
                             .allow_empty_local = request.allow_empty_local},
                            on_sync_mutation_start);
        case Operation::Preview:
        case Operation::Status:
            return track_execution(run_plan(context));
        case Operation::Fsck:
            return track_maintenance(run_fsck(context));
        case Operation::GarbageCollect:
            return track_maintenance(run_garbage_collect(
                context,
                {.dry_run = request.dry_run,
                 .min_age_hours = request.gc_min_age_hours}));
        case Operation::ResolveMissing:
            return run_resolve_missing(context, request.dry_run);
        case Operation::RemoveWriter:
            return track_maintenance(run_remove_writer(
                context, request.writer_identifier, request.writer_identifiers));
        case Operation::RemoveBarrier:
            return track_maintenance(
                run_remove_barrier(context, request.barrier_identifier));
        case Operation::Repack:
            return run_repack(context,
                              {.dry_run = request.dry_run,
                               .reclaim_dirty = request.reclaim_dirty});
    }
    std::unreachable();
}

} // namespace detail

namespace {

constexpr std::size_t maximum_local_stage_bytes = 64U;
constexpr std::size_t maximum_local_detail_bytes = 256U;

std::string sanitize_local_text(std::string_view input,
                                std::size_t max_bytes) {
    std::string out;
    out.reserve(std::min(input.size(), max_bytes));
    std::size_t i = 0;
    while (i < input.size()) {
        const auto lead = static_cast<unsigned char>(input[i]);
        std::size_t seq_len = 1;
        if (lead < 0x80U) {
            if (lead < 0x20U || lead == 0x7FU) {
                ++i;
                continue;
            }
        } else if ((lead & 0xE0U) == 0xC0U && i + 1 < input.size() &&
                   (static_cast<unsigned char>(input[i + 1]) & 0xC0U) ==
                       0x80U) {
            seq_len = 2;
        } else if ((lead & 0xF0U) == 0xE0U && i + 2 < input.size() &&
                   (static_cast<unsigned char>(input[i + 1]) & 0xC0U) ==
                       0x80U &&
                   (static_cast<unsigned char>(input[i + 2]) & 0xC0U) ==
                       0x80U) {
            seq_len = 3;
        } else if ((lead & 0xF8U) == 0xF0U && i + 3 < input.size() &&
                   (static_cast<unsigned char>(input[i + 1]) & 0xC0U) ==
                       0x80U &&
                   (static_cast<unsigned char>(input[i + 2]) & 0xC0U) ==
                       0x80U &&
                   (static_cast<unsigned char>(input[i + 3]) & 0xC0U) ==
                       0x80U) {
            seq_len = 4;
        } else {
            ++i;
            continue;
        }
        if (out.size() + seq_len > max_bytes) {
            break;
        }
        out.append(input.substr(i, seq_len));
        i += seq_len;
    }
    return out;
}

state_storage::LocalOperationKind to_local_op(Operation operation) noexcept {
    using K = state_storage::LocalOperationKind;
    switch (operation) {
        case Operation::Sync:
        case Operation::Preview:
        case Operation::Status:
            return K::Sync;
        case Operation::Fsck:
            return K::Fsck;
        case Operation::GarbageCollect:
            return K::GarbageCollect;
        case Operation::Repack:
            return K::Repack;
        case Operation::ResolveMissing:
            return K::ResolveMissing;
        case Operation::RemoveWriter:
            return K::RemoveWriter;
        case Operation::RemoveBarrier:
            return K::RemoveBarrier;
    }
    return K::Sync;
}

bool db_ready_for_tracking(
    const std::filesystem::path& database_path) noexcept {
    if (database_path.empty()) {
        return false;
    }
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(database_path, ec);
    return !ec && std::filesystem::is_regular_file(status) &&
           state_storage::validate(database_path);
}

} // namespace

namespace detail {

std::expected<Response, Error> execute_warm(ExecutionInput input,
                                            WarmExecutionContext& warm) {
    const platform::cancellation::ScopedStopToken stop_scope{input.stop_token};
    if (!warm.origin_daemon) {
        platform::perf_trace::reset();
    }
    const auto total_trace = !warm.origin_daemon
                                 ? platform::perf_trace::begin()
                                 : platform::perf_trace::Token{};
    OperationContext context{};
    const bool track_operation =
        input.request.operation != Operation::Status &&
        input.request.operation != Operation::Preview &&
        !((input.request.operation == Operation::Repack ||
           input.request.operation == Operation::GarbageCollect ||
           input.request.operation == Operation::ResolveMissing) &&
          input.request.dry_run);
    std::expected<Response, Error> result =
        std::unexpected(Error{.operation = input.request.operation,
                              .code = ErrorCode::RuntimeFailure,
                              .detail = "uninitialized execution"});
    std::filesystem::path warm_db_path;
    try {
        std::optional<ScopedContentConcurrency> concurrency_scope;
        auto prepared = prepare_operation(input, context, &warm);
        if (!prepared) {
            result = std::unexpected(prepared.error());
        } else {
            warm_db_path = context.runtime.database_path;
            if (!track_operation) {
                concurrency_scope.emplace(
                    context.transfer_concurrency > 0
                        ? std::optional<std::size_t>{context
                                                         .transfer_concurrency}
                        : std::nullopt);
                result = dispatch(context, input.request).response;
            } else {
                concurrency_scope.emplace(
                    context.transfer_concurrency > 0
                        ? std::optional<std::size_t>{context
                                                         .transfer_concurrency}
                        : std::nullopt);
                const auto steady_started = std::chrono::steady_clock::now();
                const auto started_at =
                    platform::clock::unix_seconds().value_or(0);
                auto eid = platform::random::hex_id(16);
                const std::string execution_id =
                    (eid && !eid->empty())
                        ? std::move(*eid)
                        : ("exec-" + std::to_string(started_at));
                const std::uint32_t origin_flags =
                    warm.origin_daemon ? profile_execution_flag_origin_daemon
                                       : 0U;
                state_storage::LocalExecutionRecord record{
                    .execution_id = execution_id,
                    .operation = to_local_op(context.operation),
                    .machine_id_hex = context.machine_identity
                                          ? context.machine_identity->id_hex
                                          : std::string{},
                    .machine_name = context.machine_identity
                                        ? context.machine_identity->name
                                        : std::string{},
                    .started_at = started_at,
                    .status = state_storage::LocalExecutionStatus::InProgress,
                    .flags = origin_flags,
                };

                bool start_recorded = false;
                std::function<void()> on_sync_mutation_start;
                if (context.operation == Operation::Sync) {
                    on_sync_mutation_start = [&]() {
                        if (db_ready_for_tracking(
                                context.runtime.database_path)) {
                            start_recorded =
                                state_storage::record_execution_start(
                                    context.runtime.database_path, record);
                        }
                    };
                } else if (db_ready_for_tracking(
                               context.runtime.database_path)) {
                    start_recorded = state_storage::record_execution_start(
                        context.runtime.database_path, record);
                }

                auto execution =
                    dispatch(context, input.request, on_sync_mutation_start);
                result = std::move(execution.response);

                const auto finished_at =
                    platform::clock::unix_seconds().value_or(started_at);
                const auto elapsed_ms =
                    static_cast<std::uint64_t>(std::max<std::int64_t>(
                        0,
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - steady_started)
                            .count()));
                record.finished_at = finished_at;
                record.duration_ms = elapsed_ms;
                const auto& tracking = execution.tracking;
                record.recovered = tracking.recovered;
                record.status = tracking.status;
                record.stage = sanitize_local_text(tracking.stage,
                                                   maximum_local_stage_bytes);
                record.detail = sanitize_local_text(tracking.detail,
                                                    maximum_local_detail_bytes);
                record.commit_id = tracking.commit_id;
                record.summary_a = tracking.summary_a;
                record.summary_b = tracking.summary_b;
                record.summary_c = tracking.summary_c;
                record.summary_bytes = tracking.summary_bytes;
                record.flags |= tracking.flags;

                if (db_ready_for_tracking(context.runtime.database_path)) {
                    if (start_recorded) {
                        static_cast<void>(
                            state_storage::record_execution_finish(
                                context.runtime.database_path, record));
                    } else {
                        static_cast<void>(
                            state_storage::record_execution_complete(
                                context.runtime.database_path, record));
                    }
                }
            }
        }
    } catch (...) {
        result = std::unexpected(Error{
            .operation = context.operation,
            .code = ErrorCode::RuntimeFailure,
            .detail = "application orchestration exception",
            .runtime = context.summary.local_dir.empty() &&
                               context.summary.remote_dir.empty()
                           ? std::nullopt
                           : std::optional<RuntimeSummary>{context.summary},
        });
    }

    if (warm.warm_observation != nullptr && !warm_db_path.empty() &&
        context.operation == Operation::Sync) {
        if (result) {
            observation::refresh_warm_session_db_stamp(*warm.warm_observation,
                                                       warm_db_path);
        } else {
            // Invalidate warm history frontier after any failed/partial sync so
            // the next cycle re-reads truth from storage cleanly.
            warm.warm_observation->has_db_stamp = false;
            warm.warm_observation->history_reads = {};
        }
    }
    context.storage = {};
    wipe_operation(context);
    wipe_credentials(input.credentials);
    if (!warm.origin_daemon) {
        platform::perf_trace::finish("total sync", total_trace);
        platform::perf_trace::report(result ? "success" : "error");
    }
    return result;
}

} // namespace detail

std::expected<Response, Error> execute(ExecutionInput input) {
    detail::WarmExecutionContext warm{};
    return detail::execute_warm(std::move(input), warm);
}

} // namespace kasumi::application
