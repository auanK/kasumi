#pragma once

#include "application/profile.hpp"
#include "runtime/vault.hpp"

namespace kasumi::transport {
struct TransportOptions;
}

namespace kasumi::state_storage {
struct StoredState;
}

namespace kasumi::application::profile_detail {

std::expected<std::optional<std::filesystem::path>, ProfileError>
capture_rclone_working_dir(std::string_view destination);

std::expected<ProfileConnectionReport, ProfileError>
probe_connection(std::string_view profile_name,
                 const std::string& remote,
                 const transport::TransportOptions& options,
                 const runtime::vault::KeyBytes& key,
                 const state_storage::StoredState* accepted = nullptr);

} // namespace kasumi::application::profile_detail
