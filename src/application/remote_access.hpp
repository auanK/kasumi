#pragma once

#include "application/credentials.hpp"
#include "application/environment.hpp"
#include "history_storage/remote_layout.hpp"
#include "runtime/resolver.hpp"
#include "runtime/vault.hpp"
#include "transport/transport.hpp"

#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kasumi::application::remote_access {

enum class ErrorCode {
    InvalidRequest,
    InvalidProfile,
    ProfileNotFound,
    CredentialsRequired,
    CredentialFailure,
    RuntimeFailure,
    ObservationFailure,
};

struct Error {
    ErrorCode code;
    std::string detail;
};

std::expected<runtime::RuntimeData, Error>
resolve_runtime(const ExecutionEnvironment& environment,
                std::string_view profile_name);

std::expected<history_storage::RemoteLayout, Error>
resolve_layout(const Credentials& credentials,
               const runtime::RuntimeData& runtime_data,
               runtime::vault::KeyBytes& output);

std::expected<transport::Transport, Error>
open_transport(const runtime::RuntimeData& runtime_data,
               const std::optional<std::string>& bandwidth_limit,
               transport::SharedRclonePool* shared_rclone_pool = nullptr);

std::expected<transport::Transport, Error>
borrow_or_open_transport(transport::Transport* cache,
                         const runtime::RuntimeData& runtime_data,
                         const std::optional<std::string>& bandwidth_limit,
                         transport::SharedRclonePool* shared_rclone_pool = nullptr);

std::expected<std::vector<std::string>, std::string>
list_identifiers(transport::Transport& storage,
                 bool allow_storage_not_found,
                 std::string_view context_label);

} // namespace kasumi::application::remote_access
