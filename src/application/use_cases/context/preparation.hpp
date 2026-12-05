#pragma once

#include "application/result.hpp"

#include <expected>
#include <filesystem>
#include <string>

namespace kasumi::runtime {
struct RuntimeData;
}

namespace kasumi::transport {
struct Transport;
}

namespace kasumi::application {
struct Request;
}

namespace kasumi::application::detail {

struct OperationContext;

std::expected<void, Error> validate_execution_request(const Request& request);

std::expected<void, Error>
validate_sync_local_root(const OperationContext& context,
                         const runtime::RuntimeData& runtime);

std::expected<void, Error>
validate_plan_local_root(const OperationContext& context,
                         const std::string& profile_name);

std::expected<void, std::string>
validate_initial_sync_state(const std::filesystem::path& database_path);

std::expected<void, std::string>
initialize_sync_storage(OperationContext& context,
                        transport::Transport& storage);

} // namespace kasumi::application::detail
