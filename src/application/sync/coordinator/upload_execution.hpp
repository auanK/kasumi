#ifndef KASUMI_APPLICATION_SYNC_COORDINATOR_UPLOAD_EXECUTION_HPP
#define KASUMI_APPLICATION_SYNC_COORDINATOR_UPLOAD_EXECUTION_HPP

#include "detail.hpp"

#include <cstddef>
#include <expected>
#include <functional>
#include <span>
#include <vector>

namespace kasumi::application::sync::coordinator::detail {

struct UploadRunInputs {
    const UploadLayoutPlan& layout;
    const history::StorageManifest& live_manifest;
    const HashSet& missing_objects;
    const HashSet& invalid_chunks;
    const std::vector<bool>& replay_uploads;
};

using UploadFailureCallback = std::function<std::expected<void, Error>(
    std::size_t, const mutation::MutationError&)>;

// The caller's failure policy runs before the staged batch is cleaned up.
// Checkpoint, cleanup, and indeterminate transfer errors preserve the journal.
std::expected<void, Error>
apply_upload_run(std::span<const std::size_t> indices,
                 const UploadRunInputs& inputs,
                 const journal::Paths& paths,
                 transaction::Record& record,
                 journal::Session& journal_session,
                 const LocalRoots& local_roots,
                 transport::Transport& storage,
                 std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                 const platform::Workspace& workspace,
                 std::size_t parallelism,
                 const UploadFailureCallback& fail_operation,
                 const AppliedOpsCallback& report_applied,
                 ProgressMeter* meter);

} // namespace kasumi::application::sync::coordinator::detail

#endif
