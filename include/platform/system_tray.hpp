#ifndef KASUMI_PLATFORM_SYSTEM_TRAY_HPP
#define KASUMI_PLATFORM_SYSTEM_TRAY_HPP

#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace kasumi::platform {

struct SystemTraySupport {
    bool supported = false;
    std::string method;
    std::string detail;
};

struct SystemTrayState {
    bool daemon_running = true;
    bool autostart_supported = true;
    bool autostart_enabled = false;
    std::string tooltip = "Kasumi";
};

struct SystemTrayCallbacks {
    std::function<SystemTrayState()> query_state{};
    std::function<void()> on_toggle_autostart{};
    std::function<void()> on_start_daemon{};
    std::function<void()> on_stop_daemon{};
    std::function<void()> on_open_web_ui{};
    std::function<void()> on_open_config_folder{};
    std::function<void()> on_show_logs{};
    std::function<void()> on_exit{};
};

struct SystemTrayStateImpl;
void destroy_system_tray(SystemTrayStateImpl* impl) noexcept;

struct SystemTrayHandle {
    std::unique_ptr<SystemTrayStateImpl, void (*)(SystemTrayStateImpl*) noexcept>
        impl{nullptr, &destroy_system_tray};
};

SystemTraySupport query_system_tray_support() noexcept;

std::expected<SystemTrayHandle, std::string>
start_system_tray(SystemTrayCallbacks callbacks);

void refresh_system_tray(SystemTrayHandle& handle) noexcept;
void stop_system_tray(SystemTrayHandle& handle) noexcept;

[[nodiscard]] bool
is_system_tray_running(const SystemTrayHandle& handle) noexcept;
[[nodiscard]] bool is_system_tray_active(const SystemTrayHandle& handle) noexcept;

bool open_desktop_url(std::string_view url) noexcept;
bool open_desktop_folder(const std::filesystem::path& path) noexcept;
bool open_desktop_log_file(const std::filesystem::path& log_path,
                           const std::filesystem::path& fallback_dir) noexcept;

} // namespace kasumi::platform

#endif
