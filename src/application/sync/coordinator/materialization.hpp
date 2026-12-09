#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_MATERIALIZATION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_MATERIALIZATION_HPP

#include "application/local_roots.hpp"
#include "application/sync/coordinator/coordinator.hpp"
#include "core/history.hpp"
#include "core/reconciliation/types.hpp"
#include "core/transaction/types.hpp"

#include <expected>

namespace kasumi::application::sync::coordinator::detail {

// Restores and verifies the local tree against the reconciled intent. On the
// local-only path it returns the verified head borrowed from observed_input.
// Returns nullptr when the caller must publish the candidate.
std::expected<const history::LoadedCommit*, Error> verify_local_materialization(
    const transaction::Record& record,
    const reconciliation::Input& observed_input,
    const reconciliation::Result& reconciliation_result,
    const LocalRoots& local_roots,
    observation::LocalObservationSession* session);

} // namespace kasumi::application::sync::coordinator::detail

#endif
