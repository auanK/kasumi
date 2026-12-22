#include "daemon/web/jobs/jobs.hpp"

#include "daemon/error_classification.hpp"
#include "daemon/web/http.hpp"
#include "daemon/web/jobs/json.hpp"
#include "daemon/web/remote/json.hpp"
#include "application/use_cases/context.hpp"
#include "history_storage/commit_cache.hpp"
#include "history_storage/remote_layout.hpp"
#include "platform/clock.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <memory>
#include <stop_token>

namespace kasumi::application::daemon_detail {
namespace {
std::int64_t now_unix_seconds() noexcept {
    return platform::clock::unix_seconds().value_or(0);
}

Json compact_job_summary(const WebJob& job) {
    if (!job.result.is_object())
        return Json(nullptr);
    static constexpr auto kSummaryKeys =
        std::to_array<const char*>({"code",
                                    "cancelled",
                                    "error",
                                    "warning",
                                    "dry_run",
                                    "actionable",
                                    "published",
                                    "identifier",
                                    "removed_identifiers",
                                    "already_absent_identifiers",
                                    "checked_objects",
                                    "checked_plaintext_bytes",
                                    "wire_download_bytes",
                                    "files_reassembled",
                                    "candidate_objects",
                                    "candidate_bytes",
                                    "candidate_content_objects",
                                    "candidate_expired_commits",
                                    "deferred_recent_objects",
                                    "removed_objects",
                                    "removed_bytes",
                                    "retention_advanced",
                                    "retention_advancement_planned",
                                    "target_retention_sequence",
                                    "target_retention_id",
                                    "planned_pruned_commits",
                                    "live_small_blobs",
                                    "dirty_packs_detected",
                                    "loose_small_blobs_detected",
                                    "new_packs",
                                    "repacked_blobs",
                                    "repacked_plaintext_bytes",
                                    "resolved_count",
                                    "total",
                                    "uploaded",
                                    "downloaded",
                                    "removed",
                                    "upload_bytes",
                                    "download_bytes",
                                    "skipped_local_paths",
                                    "lock_busy",
                                    "file_count",
                                    "directory_count",
                                    "total_bytes",
                                    "objects_scanned",
                                    "loose_files_recovered",
                                    "pack_members_recovered",
                                    "chunked_files_recovered",
                                    "duplicate_contents_deduplicated",
                                    "total_recovered_bytes",
                                    "issues_count"});
    Json summary = Json::object();
    for (const char* key : kSummaryKeys) {
        if (const auto it = job.result.find(key); it != job.result.end())
            summary[key] = *it;
    }
    return summary;
}

Json describe(std::uint64_t id, const WebJob& job, bool full) {
    Json item{{"id", id},
              {"profile", job.profile},
              {"operation", job.operation},
              {"state", job.state},
              {"dry_run", job.dry_run},
              {"started_at", job.started_at},
              {"finished_at", job.finished_at},
              {"duration_ms",
               job.duration_ms >= 0 ? Json(job.duration_ms) : Json(nullptr)},
              {"progress", job.progress}};
    if (full)
        item["result"] = job.result;
    else if (job.state != "running")
        item["summary"] = compact_job_summary(job);
    return item;
}

Json sync_result(const SyncCompleted& sync) {
    Json data = sync;
    data["duration_ms"] =
        sync.duration
            ? Json(std::chrono::duration<double, std::milli>(*sync.duration)
                       .count())
            : Json(nullptr);
    return data;
}

std::uint32_t unsigned_job_field(const Json& body, const char* field) {
    const auto& value = body.at(field);
    if (!value.is_number_unsigned() || value.get<std::uint64_t>() > UINT32_MAX)
        throw HttpError{400, std::string("invalid field: ") + field};
    return value.get<std::uint32_t>();
}

Request
job_request(Operation operation, const std::string& name, const Json& body) {
    Request request{.operation = operation, .profile_name = name};
    switch (operation) {
        case Operation::Sync:
            request.initial = body.value("initial", false);
            request.repair = body.value("repair", false);
            request.audit_inventory = body.value("audit_inventory", false);
            request.allow_empty_local = body.value("allow_empty_local", false);
            if (body.contains("bandwidth_limit"))
                request.bandwidth_limit =
                    body.at("bandwidth_limit").get<std::string>();
            if (body.contains("transfer_concurrency"))
                request.transfer_concurrency =
                    unsigned_job_field(body, "transfer_concurrency");
            break;
        case Operation::RemoveWriter:
            if (body.contains("writer_ids")) {
                const auto& ids = body.at("writer_ids");
                if (!ids.is_array() || ids.empty() || ids.size() > 256U)
                    throw HttpError{400, "invalid writer identifiers"};
                request.writer_identifiers.reserve(ids.size());
                for (const auto& entry : ids) {
                    if (!entry.is_string())
                        throw HttpError{400, "invalid writer identifier"};
                    auto id = entry.get<std::string>();
                    if (!history_storage::valid_writer_identifier(id))
                        throw HttpError{400, "invalid writer identifier"};
                    request.writer_identifiers.push_back(std::move(id));
                }
            } else {
                request.writer_identifier =
                    body.at("writer_id").get<std::string>();
                if (!history_storage::valid_writer_identifier(
                        request.writer_identifier))
                    throw HttpError{400, "invalid writer identifier"};
            }
            break;
        case Operation::RemoveBarrier:
            request.confirm_abandoned = body.value("confirm_abandoned", false);
            if (!request.confirm_abandoned)
                throw HttpError{400, "confirm_abandoned must be true"};
            if (body.contains("barrier_id")) {
                request.barrier_identifier =
                    body.at("barrier_id").get<std::string>();
                if (request.barrier_identifier->empty())
                    throw HttpError{400, "invalid barrier identifier"};
            }
            break;
        case Operation::GarbageCollect:
        case Operation::Repack:
        case Operation::ResolveMissing:
            request.dry_run = body.value("dry_run", true);
            if (!request.dry_run && !body.value("confirm", false))
                throw HttpError{400, "explicit confirmation required"};
            request.confirm =
                operation == Operation::ResolveMissing && !request.dry_run;
            request.reclaim_dirty = body.value("reclaim_dirty", false);
            if (body.contains("min_age_hours"))
                request.gc_min_age_hours =
                    unsigned_job_field(body, "min_age_hours");
            break;
        default:
            break;
    }
    return request;
}

std::string classify_job_error_code(const Error& error) {
    if (error.lock_busy) {
        return "lock_busy";
    }
    if (error.remote_busy) {
        return "remote_busy";
    }
    if (error.insufficient_disk_space) {
        return "insufficient_disk_space";
    }
    if (error.empty_local_blocked) {
        return "empty_local_blocked";
    }
    const std::string_view detail(error.detail);
    if (detail.find("cancelled") != std::string_view::npos) {
        return "cancelled";
    }
    if (detail.find("backend_unavailable") != std::string_view::npos) {
        return "backend_unavailable";
    }
    if (error.code == ErrorCode::CredentialsRequired ||
        error.code == ErrorCode::CredentialFailure) {
        return "invalid_credentials";
    }
    if (detail.find("mutation_failure") != std::string_view::npos ||
        error.code == ErrorCode::SynchronizationFailure) {
        return "mutation_failure";
    }
    return "job_failed";
}

std::string classify_inspection_job_error_code(const InspectionError& err) {
    const std::string_view detail(err.detail);
    if (detail.find("cancelled") != std::string_view::npos) {
        return "cancelled";
    }
    if (err.code == InspectionErrorCode::DestinationFailure) {
        if (detail.find("overlap") != std::string_view::npos)
            return "destination_overlap";
        if (detail.find("empty") != std::string_view::npos)
            return "destination_not_empty";
        if (detail.find("parent") != std::string_view::npos)
            return "destination_parent_missing";
        if (detail.find("root") != std::string_view::npos)
            return "destination_root";
        return "destination_invalid";
    }
    if (err.code == InspectionErrorCode::CredentialsRequired ||
        err.code == InspectionErrorCode::CredentialFailure) {
        return "invalid_credentials";
    }
    if (detail.find("backend_unavailable") != std::string_view::npos ||
        detail.find("open remote storage") != std::string_view::npos) {
        return "backend_unavailable";
    }
    return "restore_failed";
}

void update_job_progress(WebJobs& jobs,
                         std::uint64_t id,
                         const ExecutionProgress& p,
                         const std::function<void()>& on_change) {
    auto update = std::visit(
        [](const auto& progress) -> Json {
            using T = std::decay_t<decltype(progress)>;
            if constexpr (std::is_same_v<T, SyncProgress>)
                return {{"stage", progress.stage},
                        {"total_items", progress.total_items},
                        {"applied_items", progress.applied_items}};
            else if constexpr (std::is_same_v<T, GarbageCollectProgress>)
                return {{"stage", progress.stage},
                        {"sub_stage", progress.sub_stage},
                        {"removed_objects", progress.removed_objects},
                        {"candidate_objects", progress.candidate_count},
                        {"listed_objects", progress.listed_objects},
                        {"commits_processed", progress.commits_processed},
                        {"commits_total", progress.commits_total}};
            else
                return Json(progress);
        },
        p);
    {
        std::lock_guard lock(jobs.mutex);
        auto& existing = jobs.rows.at(id).progress;
        if (update.is_object() && existing.is_object()) {
            for (const auto* field : {"stage", "sub_stage", "total_items",
                                      "applied_items"}) {
                if (!update.contains(field) && existing.contains(field)) {
                    update[field] = existing.at(field);
                }
            }
        }
        existing = std::move(update);
    }
    if (on_change)
        on_change();
}

void run_job(const WebContext& ctx,
             WebJobs& jobs,
             std::uint64_t id,
             Request request,
             std::shared_ptr<std::stop_source> job_stop,
             const std::function<void()>& on_change) {
    Json result;
    std::string state = "failed";
    std::stop_callback master_forward{ctx.stop, [&] {
                                          if (job_stop)
                                              job_stop->request_stop();
                                      }};
    const std::stop_token effective_stop =
        job_stop ? job_stop->get_token() : ctx.stop;
    try {
        auto commit_cache =
            ctx.commit_cache ? ctx.commit_cache(request.profile_name) : nullptr;
        detail::WarmExecutionContext warm{
            .shared_rclone_pool = ctx.shared_rclone_pool,
            .commit_cache = commit_cache.get(),
            .origin_daemon = false,
        };
        auto report = detail::execute_warm(
            {.request = request,
             .credentials = ctx.credentials(request.profile_name),
             .environment = ctx.environment,
             .on_progress =
                 [&](const ExecutionProgress& p) {
                     update_job_progress(jobs, id, p, on_change);
                 },
             .stop_token = effective_stop},
            warm);
        if (report) {
            result = std::visit(
                [](const auto& data) -> Json {
                    if constexpr (std::is_same_v<std::decay_t<decltype(data)>,
                                                 SyncCompleted>)
                        return sync_result(data);
                    else if constexpr (std::is_constructible_v<Json,
                                                               decltype(data)>)
                        return Json(data);
                    else
                        throw HttpError{500, "unsupported job result"};
                },
                report->data);
            if (report->inventory_audit)
                result["inventory_audit"] = *report->inventory_audit;
            state = "completed";
        } else {
            auto& error = report.error();
            enrich_profile_lock_error(ctx.environment, request, error);
            const std::string code = classify_job_error_code(error);
            if (effective_stop.stop_requested() || code == "cancelled") {
                state = "cancelled";
                result = {{"cancelled", true},
                          {"code", "cancelled"},
                          {"error", error.detail}};
            } else {
                result = {
                    {"code", code},
                    {"error", error.detail},
                    {"lock_busy", error.lock_busy},
                    {"remote_busy", error.remote_busy},
                    {"insufficient_disk_space", error.insufficient_disk_space},
                    {"empty_local_blocked", error.empty_local_blocked}};
            }
            if (error.sync_completed)
                result["sync"] = sync_result(*error.sync_completed);
            if (error.barrier_removal) {
                const auto& barrier = *error.barrier_removal;
                result["barrier_removal"] = {
                    {"barrier_identifier", barrier.barrier_identifier},
                    {"stage", barrier.stage},
                    {"mutation_state", barrier.mutation_state}};
            }
        }
    } catch (...) {
        result = {{"code", "job_failed"}, {"error", "job failed"}};
    }
    {
        std::lock_guard lock(jobs.mutex);
        auto& row = jobs.rows.at(id);
        row.state = std::move(state);
        row.finished_at = now_unix_seconds();
        row.finished_steady = std::chrono::steady_clock::now();
        row.duration_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                row.finished_steady - row.started_steady)
                .count();
        row.result = std::move(result);
    }
    if (on_change)
        on_change();
}

void run_restore_job(const WebContext& ctx,
                     WebJobs& jobs,
                     std::uint64_t id,
                     InspectionRequest request,
                     std::shared_ptr<std::stop_source> job_stop,
                     const std::function<void()>& on_change) {
    Json result;
    std::string state = "failed";
    std::stop_callback master_forward{ctx.stop, [&] {
                                          if (job_stop)
                                              job_stop->request_stop();
                                      }};
    const std::stop_token effective_stop =
        job_stop ? job_stop->get_token() : ctx.stop;
    try {
        auto response =
            ctx.inspect_with_progress
                ? ctx.inspect_with_progress(
                      std::move(request),
                      [&](const ExecutionProgress& p) {
                          update_job_progress(jobs, id, p, on_change);
                      },
                      effective_stop)
                : ctx.inspect(std::move(request));
        if (response) {
            result = std::get<RemoteRestoreReport>(response->payload);
            state = "completed";
        } else {
            const auto& err = response.error();
            const auto code = classify_inspection_job_error_code(err);
            if (effective_stop.stop_requested() || code == "cancelled") {
                state = "cancelled";
                result = {{"cancelled", true},
                          {"code", "cancelled"},
                          {"error", err.detail}};
            } else {
                result = {{"code", code}, {"error", err.detail}};
            }
        }
    } catch (const HttpError& err) {
        result = {{"code", err.code.empty() ? "restore_failed" : err.code},
                  {"error", err.message}};
    } catch (...) {
        result = {{"code", "restore_failed"}, {"error", "restore job failed"}};
    }
    {
        std::lock_guard lock(jobs.mutex);
        auto& row = jobs.rows.at(id);
        row.state = std::move(state);
        row.finished_at = now_unix_seconds();
        row.finished_steady = std::chrono::steady_clock::now();
        row.duration_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                row.finished_steady - row.started_steady)
                .count();
        row.result = std::move(result);
    }
    if (on_change)
        on_change();
}

template <typename JobRequest, typename Run>
std::pair<std::uint64_t, Json>
enqueue_job(const WebContext& ctx,
            WebJobs& jobs,
            const std::string& name,
            std::string_view operation,
            bool dry_run,
            JobRequest request,
            Run run,
            const std::function<void()>& on_change) {
    Json created_payload;
    std::uint64_t created_id = 0;
    std::future<void> evicted_worker;
    {
        std::lock_guard lock(jobs.mutex);
        unsigned active = 0;
        for (const auto& [id, row] : jobs.rows) {
            if (row.state == "running") {
                if (row.profile == name)
                    throw HttpError{409,
                                    name.empty()
                                        ? "another recovery job is already "
                                          "running"
                                        : "another job is running for this "
                                          "profile",
                                    "lock_busy",
                                    row.operation};
                ++active;
            }
        }
        if (active >= 4)
            throw HttpError{429, "job queue is busy", "job_queue_busy"};
        if (jobs.rows.size() >= 64) {
            auto oldest =
                std::ranges::find_if(jobs.rows, [](const auto& entry) {
                    return entry.second.state != "running";
                });
            if (oldest != jobs.rows.end()) {
                evicted_worker = std::move(oldest->second.worker);
                jobs.rows.erase(oldest);
            }
        }
        created_id = jobs.next_id++;
        auto& job = jobs.rows[created_id];
        job.profile = name;
        job.operation = operation;
        job.state = "running";
        job.dry_run = dry_run;
        job.started_at = now_unix_seconds();
        job.started_steady = std::chrono::steady_clock::now();
        job.duration_ms = -1;
        job.stop_source = std::make_shared<std::stop_source>();
        try {
            job.worker = std::async(std::launch::async,
                                    run,
                                    ctx,
                                    std::ref(jobs),
                                    created_id,
                                    std::move(request),
                                    job.stop_source,
                                    on_change);
        } catch (...) {
            jobs.rows.erase(created_id);
            throw;
        }
        created_payload = describe(created_id, job, false);
    }
    if (on_change)
        on_change();
    return {created_id, std::move(created_payload)};
}

void run_recovery_job(const WebContext& ctx,
                      WebJobs& jobs,
                      std::uint64_t id,
                      OfflineRecoveryInput input,
                      std::shared_ptr<std::stop_source> job_stop,
                      const std::function<void()>& on_change) {
    Json result;
    std::string state = "failed";
    std::stop_callback master_forward{ctx.stop, [&] {
                                          if (job_stop)
                                              job_stop->request_stop();
                                      }};
    const std::stop_token effective_stop =
        job_stop ? job_stop->get_token() : ctx.stop;
    struct CredsGuard {
        Credentials& creds;
        ~CredsGuard() noexcept {
            wipe_credentials(creds);
        }
    } creds_guard{input.credentials};
    try {
        input.on_progress = [&](const ExecutionProgress& p) {
            update_job_progress(jobs, id, p, on_change);
        };
        input.stop_token = effective_stop;
        auto response = recover_offline_vault(std::move(input));
        if (response) {
            result = *response;
            result["issues_count"] = response->issues.size();
            state = "completed";
        } else {
            const auto& err = response.error();
            const auto code = classify_inspection_job_error_code(err);
            if (effective_stop.stop_requested() || code == "cancelled") {
                state = "cancelled";
                result = {{"cancelled", true},
                          {"code", "cancelled"},
                          {"error", err.detail}};
            } else {
                result = {{"code", code == "restore_failed"
                                       ? "recovery_failed"
                                       : code},
                          {"error", err.detail}};
            }
        }
    } catch (const HttpError& err) {
        result = {{"code", err.code.empty() ? "recovery_failed" : err.code},
                  {"error", err.message}};
    } catch (...) {
        result = {{"code", "recovery_failed"},
                  {"error", "offline recovery job failed"}};
    }
    {
        std::lock_guard lock(jobs.mutex);
        auto& row = jobs.rows.at(id);
        row.state = std::move(state);
        row.finished_at = now_unix_seconds();
        row.finished_steady = std::chrono::steady_clock::now();
        row.duration_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                row.finished_steady - row.started_steady)
                .count();
        row.result = std::move(result);
    }
    if (on_change)
        on_change();
}

} // namespace

void register_job_routes(httplib::Server& server,
                         const WebContext& ctx,
                         WebJobs& jobs,
                         std::function<void()> on_change) {
    auto start = [ctx, &jobs, on_change](const httplib::Request& req,
                                         httplib::Response& res) {
        const bool preview = req.path.starts_with("/v1/profiles/");
        auto name = req.matches[1].str();
        auto operation =
            preview ? std::string("preview") : req.matches[2].str();
        static const std::map<std::string, Operation> ops{
            {"preview", Operation::Status},
            {"fsck", Operation::Fsck},
            {"gc", Operation::GarbageCollect},
            {"repack", Operation::Repack},
            {"resolve-missing", Operation::ResolveMissing},
            {"sync", Operation::Sync},
            {"remove-writer", Operation::RemoveWriter},
            {"remove-barrier", Operation::RemoveBarrier}};
        auto request = job_request(ops.at(operation), name, *parse_body(req));
        auto profiles = require(list_profiles(ctx.environment));
        if (std::ranges::find(profiles, name, &Profile::name) == profiles.end())
            throw HttpError{404, "profile not found"};
        const bool dry_run = request.dry_run;
        auto [created_id, created_payload] = enqueue_job(
            ctx, jobs, name, operation, dry_run, std::move(request), run_job,
            on_change);
        res.status = 202;
        res.set_header("Location", "/v1/jobs/" + std::to_string(created_id));
        res.set_content(created_payload.dump(), "application/json");
    };
    server.Post("/v1/profiles/([^/]+)/preview", start);
    server.Post(
        "/v1/maintenance/([^/]+)/"
        "(fsck|gc|repack|resolve-missing|sync|remove-writer|remove-barrier)",
        start);
    server.Get("/v1/jobs", json_route([&jobs](const auto& req) {
                   const auto profile = req.has_param("profile")
                                            ? req.get_param_value("profile")
                                            : std::string{};
                   std::lock_guard lock(jobs.mutex);
                   Json rows = Json::array();
                   for (const auto& [id, job] : jobs.rows) {
                       if (!profile.empty() && job.profile != profile) {
                           continue;
                       }
                       rows.push_back(describe(id, job, false));
                   }
                   return Json{{"jobs", std::move(rows)}};
               }));
    server.Get(
        "/v1/jobs/([0-9]+)", json_route([&jobs](const auto& req) {
            std::uint64_t id{};
            const auto text = req.matches[1].str();
            if (std::from_chars(text.data(), text.data() + text.size(), id)
                    .ec != std::errc{})
                throw HttpError{400, "invalid job id", "invalid_request"};
            std::lock_guard lock(jobs.mutex);
            const auto it = jobs.rows.find(id);
            if (it == jobs.rows.end())
                throw HttpError{404, "job not found", "job_not_found"};
            return describe(id, it->second, true);
        }));
    server.Post(
        "/v1/jobs/([0-9]+)/cancel",
        json_route([&jobs, on_change = std::move(on_change)](const auto& req) {
            std::uint64_t id{};
            const auto text = req.matches[1].str();
            if (std::from_chars(text.data(), text.data() + text.size(), id)
                    .ec != std::errc{})
                throw HttpError{400, "invalid job id", "invalid_request"};
            std::shared_ptr<std::stop_source> stop_src;
            {
                std::lock_guard lock(jobs.mutex);
                const auto it = jobs.rows.find(id);
                if (it == jobs.rows.end())
                    throw HttpError{404, "job not found", "job_not_found"};
                stop_src = it->second.stop_source;
            }
            if (stop_src) {
                stop_src->request_stop();
            }
            if (on_change)
                on_change();
            return Json{{"id", id}, {"cancelling", true}};
        }));
}

Json start_restore_job(const WebContext& ctx,
                       WebJobs& jobs,
                       InspectionRequest request,
                       const std::function<void()>& on_change) {
    const auto name = request.profile_name;
    auto profiles = require(list_profiles(ctx.environment));
    if (std::ranges::find(profiles, name, &Profile::name) == profiles.end())
        throw HttpError{404, "profile not found", "profile_not_found"};
    const bool dry_run = request.dry_run;
    return enqueue_job(ctx,
                       jobs,
                       name,
                       "restore",
                       dry_run,
                       std::move(request),
                       run_restore_job,
                       on_change)
        .second;
}

Json start_recovery_job(const WebContext& ctx,
                        WebJobs& jobs,
                        OfflineRecoveryInput input,
                        const std::function<void()>& on_change) {
    const bool dry_run = input.request.dry_run;
    return enqueue_job(ctx,
                       jobs,
                       std::string{},
                       "recovery",
                       dry_run,
                       std::move(input),
                       run_recovery_job,
                       on_change)
        .second;
}

Json job_snapshot(WebJobs& jobs) {
    std::lock_guard lock(jobs.mutex);
    Json rows = Json::array();
    for (const auto& [id, job] : jobs.rows)
        rows.push_back(describe(id, job, false));
    return rows;
}

std::vector<std::pair<std::string, std::string>>
active_job_operations(WebJobs& jobs) {
    std::lock_guard lock(jobs.mutex);
    std::vector<std::pair<std::string, std::string>> active;
    for (const auto& [id, job] : jobs.rows) {
        if (job.state == "running") {
            active.emplace_back(job.profile, job.operation);
        }
    }
    return active;
}

void join_web_jobs(WebJobs& jobs) {
    // Both listeners have stopped accepting work before shutdown reaches this
    // point.
    std::vector<std::future<void>> workers;
    {
        std::lock_guard lock(jobs.mutex);
        for (auto& [id, job] : jobs.rows)
            workers.push_back(std::move(job.worker));
    }
    for (auto& worker : workers)
        if (worker.valid())
            worker.wait();
}

void compact_finished_web_jobs(WebJobs& jobs,
                               std::chrono::steady_clock::time_point now,
                               std::chrono::milliseconds retention) noexcept {
    constexpr std::size_t kKeepFullRecent = 8U;
    std::lock_guard lock(jobs.mutex);
    std::size_t finished_seen = 0;
    for (auto it = jobs.rows.rbegin(); it != jobs.rows.rend(); ++it) {
        auto& job = it->second;
        if (job.state == "running") {
            continue;
        }
        ++finished_seen;
        const bool expired =
            job.finished_steady != std::chrono::steady_clock::time_point{} &&
            now - job.finished_steady >= retention;
        if ((finished_seen > kKeepFullRecent || expired) &&
            job.result.is_object()) {
            job.result = compact_job_summary(job);
        }
    }
}
} // namespace kasumi::application::daemon_detail
