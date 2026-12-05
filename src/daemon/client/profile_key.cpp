#include "application/daemon.hpp"
#include "application/profile/key.hpp"

#include <utility>

namespace kasumi::application {

std::expected<void, ProfileError>
set_profile_key(const ExecutionEnvironment& environment,
                std::string_view profile_name,
                ProfileCredentials credentials,
                bool allow_replace) {
    auto result = profile_detail::store_profile_key(
        environment, profile_name, std::move(credentials), allow_replace);
    if (result && is_daemon_running(environment)) {
        static_cast<void>(reload_running_daemon(environment));
    }
    return result;
}

} // namespace kasumi::application
