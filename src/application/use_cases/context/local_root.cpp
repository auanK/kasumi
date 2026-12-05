#include "application/sync/journal.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/context/preparation.hpp"
#include "platform/path.hpp"
#include "state_storage/database.hpp"

#include <cstddef>
#include <filesystem>
#include <format>
#include <system_error>
#include <utility>

namespace kasumi::application::detail {
namespace {

bool local_root_missing(const std::filesystem::path& path) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    return error == std::errc::no_such_file_or_directory ||
           (!error && status.type() == std::filesystem::file_type::not_found);
}

std::unexpected<Error>
missing_tracked_local_root(const OperationContext& context,
                           ErrorCode code,
                           const std::filesystem::path& path,
                           std::size_t tracked_entries) {
    auto error = make_error(
        context,
        code,
        std::format("synchronized local directory '{}' is missing while "
                    "accepted state tracks {} synchronized entries; "
                    "restore the directory or pass --allow-empty-local to "
                    "propagate deletions",
                    platform::path::to_utf8(path),
                    tracked_entries),
        SyncStage::Observing);
    error.empty_local_blocked = true;
    return std::unexpected(std::move(error));
}

} // namespace

std::expected<void, Error>
validate_sync_local_root(const OperationContext& context,
                         const runtime::RuntimeData& runtime) {
    if (!local_root_missing(runtime.local_dir) ||
        !state_storage::validate(runtime.database_path)) {
        return {};
    }
    const auto persisted = state_storage::load_state(runtime.database_path);
    const auto journal_paths =
        sync::journal::make_paths(runtime.database_path.parent_path());
    bool journal_present = false;
    if (journal_paths) {
        std::error_code error;
        const auto status = std::filesystem::symlink_status(
            journal_paths->final_path.parent_path(), error);
        journal_present =
            error != std::errc::no_such_file_or_directory &&
            (error || status.type() != std::filesystem::file_type::not_found);
    }
    if (!journal_present && persisted && *persisted &&
        (*persisted)->tree.rows.size() > 1U) {
        return missing_tracked_local_root(context,
                                          ErrorCode::SynchronizationFailure,
                                          runtime.local_dir,
                                          (*persisted)->tree.rows.size() - 1U);
    }
    return {};
}

std::expected<void, Error>
validate_plan_local_root(const OperationContext& context,
                         const std::string& profile_name) {
    if (!local_root_missing(context.runtime.local_dir)) {
        return {};
    }
    const auto persisted =
        state_storage::load_state(context.runtime.database_path);
    if (persisted && *persisted && (*persisted)->tree.rows.size() > 1U) {
        return missing_tracked_local_root(context,
                                          ErrorCode::PlanFailure,
                                          context.runtime.local_dir,
                                          (*persisted)->tree.rows.size() - 1U);
    }
    return fail_app(
        context,
        ErrorCode::PlanFailure,
        std::format("local directory '{}' does not exist (create it or run "
                    "'kasumi sync {}' to initialize)",
                    platform::path::to_utf8(context.runtime.local_dir),
                    profile_name));
}

} // namespace kasumi::application::detail
