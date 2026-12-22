#include "application/concurrency.hpp"
#include "application/detail.hpp"
#include "history_storage/commit_cache.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/context/preparation.hpp"
#include "core/history.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "platform/profile_lock.hpp"
#include "runtime/machine.hpp"
#include "runtime/paths.hpp"
#include "runtime/resolver.hpp"
#include "state_storage/database.hpp"
#include "transport/transport.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace kasumi::application::detail {

std::expected<void, Error> prepare_operation(const ExecutionInput& input,
                                             OperationContext& output,
                                             WarmExecutionContext* warm) {
    wipe_operation(output);
    const auto operation = input.request.operation;
    output.operation = operation;
    output.app_data_dir = input.environment.app_data_dir;
    output.on_progress = input.on_progress;
    if (auto valid = validate_execution_request(input.request); !valid) {
        return valid;
    }
    const auto access_mode =
        (operation == Operation::Sync ||
         (operation == Operation::ResolveMissing && !input.request.dry_run))
            ? runtime::AccessMode::ReadWrite
            : runtime::AccessMode::ReadOnly;
    const auto fail = [&](std::string detail,
                          ErrorCode code = ErrorCode::RuntimeFailure,
                          bool with_summary =
                              true) -> std::expected<void, Error> {
        wipe_operation(output);
        return std::unexpected(Error{
            .operation = operation,
            .code = code,
            .detail = std::move(detail),
            .runtime =
                with_summary ? std::optional{output.summary} : std::nullopt,
        });
    };

    const bool guard_missing_local_root =
        operation == Operation::Sync && !input.request.initial &&
        !input.request.repair && !input.request.allow_empty_local;
    auto runtime_data = runtime::resolve(
        input.environment.app_data_dir,
        input.request.profile_name,
        guard_missing_local_root ? runtime::AccessMode::ReadOnly : access_mode);
    if (!runtime_data) {
        return fail(runtime_data.error().detail,
                    map_runtime_error_code(runtime_data.error().code,
                                           ErrorCode::InvalidProfile,
                                           ErrorCode::ProfileNotFound,
                                           ErrorCode::CredentialFailure,
                                           ErrorCode::RuntimeFailure,
                                           ErrorCode::RuntimeFailure),
                    false);
    }

    output.runtime = *runtime_data;
    output.summary =
        RuntimeSummary{.local_dir = runtime_data->local_dir,
                       .remote_dir = runtime_data->storage_location};
    output.transfer_concurrency = resolve_content_concurrency(
        input.request.transfer_concurrency, runtime_data->transfer_concurrency);
    if (runtime_data->min_history_depth == 0 ||
        runtime_data->min_history_depth > history::maximum_graph_depth ||
        runtime_data->min_history_age_hours == 0) {
        return fail("invalid retention policy");
    }
    const bool needs_machine_identity =
        !(operation == Operation::Status || operation == Operation::Preview ||
          ((operation == Operation::Repack ||
            operation == Operation::GarbageCollect ||
            operation == Operation::ResolveMissing) &&
           input.request.dry_run));
    if (needs_machine_identity) {
        auto identity = runtime::resolve_machine_identity(
            input.environment.app_data_dir, true);
        if (!identity) {
            return fail(identity.error().detail);
        }
        output.machine_identity = std::move(*identity);
    }
    if (auto locks_ready = runtime::ensure_private_subdir(
            input.environment.app_data_dir,
            runtime::locks_directory(input.environment.app_data_dir));
        !locks_ready) {
        return fail(locks_ready.error().detail);
    }
    const auto lock_path = runtime::profile_lock_path(
        input.environment.app_data_dir, input.request.profile_name);
    auto profile_lock = platform::acquire_profile_lock(lock_path);
    if (operation == Operation::RemoveWriter) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds{10};
        while (!profile_lock &&
               profile_lock.error() ==
                   "profile is already in use by another execution" &&
               !platform::cancellation::requested() &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
            profile_lock = platform::acquire_profile_lock(lock_path);
        }
    }
    if (!profile_lock) {
        auto lock_detail = std::move(profile_lock.error());
        const bool is_lock_busy =
            lock_detail == "profile is already in use by another execution";
        const auto summary = output.summary;
        wipe_operation(output);
        return std::unexpected(Error{
            .operation = operation,
            .code = ErrorCode::RuntimeFailure,
            .detail = std::move(lock_detail),
            .runtime = summary,
            .lock_busy = is_lock_busy,
        });
    }
    output.profile_lock = *profile_lock;
    if (operation == Operation::RemoveWriter &&
        platform::cancellation::requested()) {
        return fail(
            "writer removal cancelled while waiting for the profile lock");
    }
    if (warm != nullptr && warm->on_lock_acquired) {
        warm->on_lock_acquired();
    }

    // Always resolve profile configuration authoritatively under profile_lock
    // so concurrent edits cannot pair stale settings with this execution.
    if (guard_missing_local_root) {
        // Check the original paths before read-write resolution can create
        // the local directory.
        auto locked_ro = runtime::resolve(input.environment.app_data_dir,
                                          input.request.profile_name,
                                          runtime::AccessMode::ReadOnly);
        if (!locked_ro) {
            return fail(locked_ro.error().detail,
                        map_runtime_error_code(locked_ro.error().code,
                                               ErrorCode::InvalidProfile,
                                               ErrorCode::ProfileNotFound,
                                               ErrorCode::CredentialFailure,
                                               ErrorCode::RuntimeFailure,
                                               ErrorCode::RuntimeFailure));
        }
        if (auto valid = validate_sync_local_root(output, *locked_ro); !valid) {
            wipe_operation(output);
            return valid;
        }
    }
    {
        auto locked_runtime = runtime::resolve(input.environment.app_data_dir,
                                               input.request.profile_name,
                                               access_mode);
        if (!locked_runtime) {
            return fail(locked_runtime.error().detail,
                        map_runtime_error_code(locked_runtime.error().code,
                                               ErrorCode::InvalidProfile,
                                               ErrorCode::ProfileNotFound,
                                               ErrorCode::CredentialFailure,
                                               ErrorCode::RuntimeFailure,
                                               ErrorCode::RuntimeFailure));
        }
        output.runtime = *locked_runtime;
        output.summary =
            RuntimeSummary{.local_dir = locked_runtime->local_dir,
                           .remote_dir = locked_runtime->storage_location};
        output.transfer_concurrency =
            resolve_content_concurrency(input.request.transfer_concurrency,
                                        locked_runtime->transfer_concurrency);
        if (locked_runtime->min_history_depth == 0 ||
            locked_runtime->min_history_depth > history::maximum_graph_depth ||
            locked_runtime->min_history_age_hours == 0) {
            return fail("invalid retention policy");
        }
        runtime_data = *locked_runtime;
    }

    if (input.request.initial) {
        if (auto valid =
                validate_initial_sync_state(runtime_data->database_path);
            !valid) {
            return fail(std::move(valid.error()));
        }
    } else if (operation != Operation::RemoveBarrier &&
               !state_storage::validate(runtime_data->database_path)) {
        return fail("profile state database is missing, corrupt, or "
                    "uses an unsupported schema; existing data was "
                    "left untouched");
    }
    // Resolves and validates the key from the provided credentials.
    auto key = resolve_vault_key<Error>(
        input.credentials,
        *runtime_data,
        output.key,
        VaultKeyPolicy<Error>{
            .read_only = false,
            .missing_code = ErrorCode::CredentialFailure,
            .mismatch_code = ErrorCode::RuntimeFailure,
            .io_code = ErrorCode::CredentialFailure,
            .credential_code = ErrorCode::CredentialFailure,
            .missing_detail = "key not found and credentials not provided",
        },
        [&](ErrorCode code, std::string detail) {
            return make_error(output, code, std::move(detail));
        });
    if (!key) {
        wipe_operation(output);
        return std::unexpected(key.error());
    }

    const auto expected_binding =
        make_transport_binding(*runtime_data, input.request.bandwidth_limit);
    const bool can_reuse_borrowed =
        warm != nullptr && warm->borrowed_transport != nullptr &&
        !input.request.initial && transport::valid(*warm->borrowed_transport) &&
        warm->borrowed_transport_binding.has_value() &&
        *warm->borrowed_transport_binding == expected_binding;
    if (warm != nullptr && warm->borrowed_transport != nullptr &&
        !can_reuse_borrowed) {
        warm->borrowed_transport_rejected = true;
    }
    if (warm != nullptr && warm->warm_observation != nullptr &&
        ((warm->borrowed_transport != nullptr && !can_reuse_borrowed) ||
         warm->warm_observation->database_path !=
             runtime_data->database_path)) {
        *warm->warm_observation = {.database_path =
                                       runtime_data->database_path};
    }
    if (warm != nullptr && warm->commit_cache != nullptr &&
        warm->borrowed_transport != nullptr && !can_reuse_borrowed) {
        history_storage::clear_memory_cache(*warm->commit_cache);
    }

    std::expected<transport::Transport, transport::Error> opened_storage =
        can_reuse_borrowed
            ? std::expected<transport::Transport,
                            transport::Error>{transport::borrow_transport(
                  *warm->borrowed_transport)}
            : transport::open_transport(
                  runtime_data->storage_location,
                  transport::TransportOptions{
                      .forbidden_executable_root = runtime_data->local_dir,
                      .rclone_config = runtime_data->rclone_config,
                      .bandwidth_limit = expected_binding.bandwidth_limit,
                      .rclone_working_dir = expected_binding.rclone_working_dir,
                      .shared_rclone_pool =
                          warm != nullptr ? warm->shared_rclone_pool : nullptr,
                  });
    if (!opened_storage) {
        return fail(transport::describe(opened_storage.error()));
    }

    if (input.request.initial) {
        if (auto initialized = initialize_sync_storage(output, *opened_storage);
            !initialized) {
            return fail(std::move(initialized.error()));
        }
    }

    // Planning reports transport setup failures before missing local paths.
    if (operation == Operation::Status || operation == Operation::Preview) {
        if (auto valid =
                validate_plan_local_root(output, input.request.profile_name);
            !valid) {
            wipe_operation(output);
            return valid;
        }
    }

    output.storage = std::move(*opened_storage);
    if (warm != nullptr) {
        output.warm_observation = warm->warm_observation;
        output.commit_cache = warm->commit_cache;
    }
    if (output.commit_cache == nullptr && !output.app_data_dir.empty()) {
        auto cache = std::make_unique<history_storage::CommitCache>();
        cache->disk_cache_root = runtime::commit_cache_root(output.app_data_dir);
        cache->max_memory_bytes = 0;
        cache->max_memory_entries = 0;
        output.commit_cache = cache.get();
        output.owned_commit_cache = std::move(cache);
    }
    return {};
}

void wipe_operation(OperationContext& context) noexcept {
    crypto::secure_memory::wipe(context.key.data(), context.key.size());
    context.app_data_dir.clear();
    context.machine_identity.reset();
    context.has_remote_history_objects = false;
    context.warm_observation = nullptr;
    context.commit_cache = nullptr;
    context.owned_commit_cache.reset();
    platform::release_profile_lock(context.profile_lock);
}

} // namespace kasumi::application::detail
