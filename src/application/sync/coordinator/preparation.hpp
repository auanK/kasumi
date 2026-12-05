#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_PREPARATION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_PREPARATION_HPP

#include "detail.hpp"

#include <expected>
#include <optional>
#include <span>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {

struct PreparedExecution {
    journal::Paths paths;
    transaction::Record record;
    std::optional<platform::Workspace> workspace;
    LocalRoots local_roots;
    std::vector<bool> required_content_uploads;
    std::vector<TypeChangeStep> type_changes;
    bool resumed = false;
};

// Validates composition, opens or replaces the journal, and prepares local
// operations through FilesStaged using the caller's journal session.
std::expected<PreparedExecution, Error>
prepare_execution(const runtime::RuntimeData& runtime_data,
                  const transport::Transport& storage,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  const reconciliation::Input& observed_input,
                  const reconciliation::Result& reconciliation_result,
                  journal::Session& journal_session,
                  StagedExecutionHandoff* staged_handoff,
                  bool enforce_empty_local_guard,
                  ProgressMeter* meter);

} // namespace kasumi::application::sync::coordinator::detail

#endif
