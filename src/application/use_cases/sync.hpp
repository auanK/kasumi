#pragma once

#include "application/use_cases/execution_result.hpp"

#include <functional>

namespace kasumi::application::detail {

struct OperationContext;

struct SyncOptions {
    bool initial = false;
    bool audit_inventory = false;
    bool repair = false;
    bool allow_empty_local = false;
};

ExecutionResult run_sync(OperationContext& context,
                         const SyncOptions& options,
                         const std::function<void()>& on_mutation_start = {});

ExecutionResult run_resolve_missing(OperationContext& context, bool dry_run);

} // namespace kasumi::application::detail
