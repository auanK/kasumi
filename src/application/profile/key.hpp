#pragma once

#include "application/profile.hpp"

namespace kasumi::application::profile_detail {

std::expected<void, ProfileError>
store_profile_key(const ExecutionEnvironment& environment,
                  std::string_view profile_name,
                  ProfileCredentials credentials,
                  bool allow_replace);

} // namespace kasumi::application::profile_detail
