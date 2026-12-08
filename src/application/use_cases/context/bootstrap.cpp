#include "application/detail.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/history.hpp"
#include "application/sync/journal.hpp"
#include "application/use_cases/context.hpp"
#include "application/use_cases/context/preparation.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <filesystem>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

namespace kasumi::application::detail {

std::expected<void, std::string>
validate_initial_sync_state(const std::filesystem::path& database_path) {
    const auto fail = [](std::string detail) {
        return std::unexpected(std::move(detail));
    };
    const auto inspect_status = [](const std::filesystem::path& path,
                                   const char* context_label)
        -> std::expected<std::filesystem::file_status, std::string> {
        std::error_code error;
        const auto status = std::filesystem::symlink_status(path, error);
        if (error && error != std::errc::no_such_file_or_directory &&
            error != std::errc::not_a_directory) {
            return std::unexpected(std::string(context_label) + ": " +
                                   error.message());
        }
        return status;
    };
    const auto check_absent =
        [&](const std::filesystem::path& path) -> std::optional<std::string> {
        const auto status =
            inspect_status(path, "cannot inspect local initialization state");
        if (!status) {
            return status.error();
        }
        if (status->type() != std::filesystem::file_type::not_found) {
            return "initial sync requires absent local state; existing "
                   "database or transaction evidence was left untouched";
        }
        return std::nullopt;
    };
    const auto check_empty_directory =
        [&](const std::filesystem::path& path) -> std::optional<std::string> {
        const auto status =
            inspect_status(path, "cannot inspect local transaction workspaces");
        if (!status) {
            return status.error();
        }
        if (status->type() == std::filesystem::file_type::not_found) {
            return std::nullopt;
        }
        if (std::filesystem::is_symlink(*status) ||
            !std::filesystem::is_directory(*status)) {
            return "initial sync requires a physical transaction "
                   "workspace directory";
        }
        std::error_code error;
        std::filesystem::directory_iterator entry(path, error);
        if (error) {
            return "cannot list local transaction workspaces: " +
                   error.message();
        }
        if (entry != std::filesystem::directory_iterator{}) {
            return "initial sync found existing transaction workspace "
                   "evidence; local state was left untouched";
        }
        return std::nullopt;
    };

    const auto db_status = inspect_status(
        database_path, "cannot inspect local initialization state");
    if (!db_status) {
        return fail(db_status.error());
    }
    if (db_status->type() != std::filesystem::file_type::not_found) {
        if (std::filesystem::is_symlink(*db_status) ||
            !std::filesystem::is_regular_file(*db_status) ||
            !state_storage::validate(database_path)) {
            return fail("initial sync requires absent local state; existing "
                        "database or transaction evidence was left untouched");
        }
        const auto loaded = state_storage::load_state(database_path);
        if (!loaded || loaded->has_value()) {
            return fail("initial sync requires absent local state; existing "
                        "database or transaction evidence was left untouched");
        }
    }

    const auto profile_directory = database_path.parent_path();
    const auto journal_paths = sync::journal::make_paths(profile_directory);
    if (!journal_paths) {
        return fail("cannot inspect local transaction state: " +
                    journal_paths.error());
    }
    const auto sidecars = sqlite_sidecar_paths(database_path);
    for (const auto& path : {
             sidecars[0],
             sidecars[1],
             sidecars[2],
             journal_paths->final_path.parent_path(),
             profile_directory / "transaction.bin.enc.cleared",
         }) {
        if (auto error = check_absent(path)) {
            return fail(*error);
        }
    }
    if (auto error =
            check_empty_directory(profile_directory / ".transactions")) {
        return fail(*error);
    }
    return {};
}

std::expected<void, std::string>
initialize_sync_storage(OperationContext& context,
                        transport::Transport& storage) {
    const auto fail = [](std::string detail) {
        return std::unexpected(std::move(detail));
    };
    auto initialized = transport::initialize(storage);
    if (!initialized) {
        return fail("cannot initialize remote storage: " +
                    transport::describe(initialized.error()));
    }
    auto identifiers = transport::list(storage);
    if (!identifiers) {
        return fail("cannot verify remote protocol state: " +
                    transport::describe(identifiers.error()));
    }
    const auto layout = history_storage::derive_remote_layout(context.key);
    const bool has_remote_history =
        std::ranges::any_of(*identifiers, [&](const std::string& id) {
            return history_storage::is_history_object(layout, id);
        });
    if (has_remote_history) {
        const auto profile_dir = context.runtime.database_path.parent_path();
        auto observed = observation::history::observe(
            storage, context.key, profile_dir, false);
        if (!observed) {
            return fail("remote history is invalid, corrupt, or "
                        "unauthenticated: " +
                        observed.error().detail);
        }
        if (!observed->history_present) {
            return fail("remote history namespace contains partial or "
                        "unrecognized objects without valid head markers; "
                        "remote objects were left untouched");
        }
        context.has_remote_history_objects = true;
    }
    if (!state_storage::initialize(context.runtime.database_path) ||
        !state_storage::validate(context.runtime.database_path)) {
        return fail("failed to initialize the missing profile state "
                    "database; inspect local state before retrying");
    }
    return {};
}

} // namespace kasumi::application::detail
