#include "platform/system_tray.hpp"

#include <gtest/gtest.h>

namespace {

TEST(SystemTrayTest, SupportMetadataIsPopulatedAndHandleStartsInactive) {
    const auto support = kasumi::platform::query_system_tray_support();
    EXPECT_FALSE(support.method.empty());
#ifdef _WIN32
    EXPECT_TRUE(support.supported);
#endif

    kasumi::platform::SystemTrayHandle handle;
    EXPECT_FALSE(kasumi::platform::is_system_tray_active(handle));
    kasumi::platform::refresh_system_tray(handle);
    kasumi::platform::stop_system_tray(handle);
    EXPECT_FALSE(kasumi::platform::is_system_tray_active(handle));
}

TEST(SystemTrayTest, DesktopOpenersRejectEmptyInputs) {
    EXPECT_FALSE(kasumi::platform::open_desktop_url(""));
    EXPECT_FALSE(kasumi::platform::open_desktop_folder({}));
}

} // namespace
