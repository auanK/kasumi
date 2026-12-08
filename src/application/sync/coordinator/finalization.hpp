#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_FINALIZATION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_FINALIZATION_HPP

#include "application/sync/coordinator/coordinator.hpp"
#include "application/sync/journal.hpp"

#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace kasumi::application {
struct ProgressMeter;
}

namespace kasumi::application::sync::coordinator::detail {

struct PreparedExecution;

// Finalizes a verified existing head. A database write failure rolls back
// local effects; a later failure keeps its journal checkpoint for recovery.
std::expected<void, Error>
finalize_local_only(PreparedExecution& execution,
                    journal::Session& journal_session,
                    const std::filesystem::path& database_path,
                    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                    const reconciliation::Input& observed_input,
                    const observation::LocalObservationSession* session,
                    const history::LoadedCommit& head,
                    const std::vector<NodeRow>& pending_materializations,
                    std::string* accepted_commit_id,
                    ProgressMeter* meter);

} // namespace kasumi::application::sync::coordinator::detail

#endif
