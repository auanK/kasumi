#include "platform/system_tray.hpp"

#include "platform/autostart.hpp"
#include "platform/private_storage.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <deque>
#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

namespace kasumi::platform {
namespace {

constexpr UINT kTrayCallbackMessage = WM_APP + 1;
constexpr UINT kTrayRefreshMessage = WM_APP + 2;
constexpr UINT kTrayIconId = 1;

enum MenuCommandId : UINT {
    kCmdAutostart = 1,
    kCmdStart = 2,
    kCmdStop = 3,
    kCmdOpenWeb = 4,
    kCmdOpenConfig = 5,
    kCmdShowLogs = 6,
    kCmdExit = 7,
};

struct UxThemeApi {
    using SetPreferredAppModeFn = int(WINAPI*)(int);
    using FlushMenuThemesFn = void(WINAPI*)();

    SetPreferredAppModeFn set_preferred_app_mode = nullptr;
    FlushMenuThemesFn flush_menu_themes = nullptr;
};

const UxThemeApi& uxtheme_api() noexcept {
    static UxThemeApi api = []() {
        UxThemeApi out;
        HMODULE mod = LoadLibraryW(L"uxtheme.dll");
        if (mod == nullptr) {
            return out;
        }
        auto p135 = GetProcAddress(mod, MAKEINTRESOURCEA(135));
        auto p136 = GetProcAddress(mod, MAKEINTRESOURCEA(136));
        if (p135 != nullptr) {
            std::memcpy(&out.set_preferred_app_mode,
                        &p135,
                        sizeof(out.set_preferred_app_mode));
        }
        if (p136 != nullptr) {
            std::memcpy(
                &out.flush_menu_themes, &p136, sizeof(out.flush_menu_themes));
        }
        return out;
    }();
    return api;
}

void enable_native_menu_theme() noexcept {
    const auto& api = uxtheme_api();
    if (api.set_preferred_app_mode != nullptr) {
        api.set_preferred_app_mode(1); // AllowDark
    }
    if (api.flush_menu_themes != nullptr) {
        api.flush_menu_themes();
    }
}

std::wstring utf8_to_wide(std::string_view text) {
    if (text.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    const int converted = MultiByteToWideChar(CP_UTF8,
                                              0,
                                              text.data(),
                                              static_cast<int>(text.size()),
                                              out.data(),
                                              needed);
    if (converted <= 0) {
        return {};
    }
    return out;
}

void copy_tooltip(wchar_t (&dest)[128], std::string_view tooltip) noexcept {
    std::wstring wide = utf8_to_wide(tooltip.empty() ? "Kasumi" : tooltip);
    if (wide.empty()) {
        wide = L"Kasumi";
    }
    const std::size_t max_chars = 127;
    const std::size_t count =
        wide.size() < max_chars ? wide.size() : max_chars;
    std::wmemcpy(dest, wide.data(), count);
    dest[count] = L'\0';
}

bool shell_open_wide(const wchar_t* target,
                     const wchar_t* parameters = nullptr) noexcept {
    if (target == nullptr || *target == L'\0') {
        return false;
    }
    const HINSTANCE res = ShellExecuteW(
        nullptr, L"open", target, parameters, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<std::intptr_t>(res) > 32;
}

} // namespace

struct SystemTrayStateImpl {
    SystemTrayCallbacks callbacks;
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<std::function<void()>> action_queue;
    bool worker_stop = false;
    std::thread action_thread;
    std::thread ui_thread;
    std::atomic<HWND> hwnd{nullptr};
    HICON icon = nullptr;
    bool owns_icon = false;
    UINT taskbar_created_msg = 0;
    bool menu_open = false;
    std::atomic<bool> active{false};
};

namespace {

void enqueue_action(SystemTrayStateImpl& impl,
                    std::function<void()> fn) noexcept {
    if (!fn) {
        return;
    }
    try {
        {
            std::lock_guard lock(impl.mutex);
            if (impl.worker_stop) {
                return;
            }
            impl.action_queue.push_back(std::move(fn));
        }
        impl.cv.notify_one();
    } catch (...) {
    }
}

void action_worker_loop(SystemTrayStateImpl& impl) noexcept {
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock lock(impl.mutex);
            impl.cv.wait(lock, [&] {
                return impl.worker_stop || !impl.action_queue.empty();
            });
            if (impl.worker_stop && impl.action_queue.empty()) {
                break;
            }
            task = std::move(impl.action_queue.front());
            impl.action_queue.pop_front();
        }
        if (task) {
            try {
                task();
            } catch (...) {
            }
        }
    }
}

NOTIFYICONDATAW make_notify_icon_data(const SystemTrayStateImpl& impl,
                                     std::string_view tooltip) noexcept {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = impl.hwnd.load(std::memory_order_acquire);
    nid.uID = kTrayIconId;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = kTrayCallbackMessage;
    nid.hIcon = impl.icon;
    copy_tooltip(nid.szTip, tooltip);
    return nid;
}

void show_context_menu(SystemTrayStateImpl& impl) noexcept {
    HWND hwnd = impl.hwnd.load(std::memory_order_acquire);
    if (impl.menu_open || hwnd == nullptr) {
        return;
    }
    impl.menu_open = true;

    SystemTrayState state;
    if (impl.callbacks.query_state) {
        try {
            state = impl.callbacks.query_state();
        } catch (...) {
        }
    }

    HMENU menu = CreatePopupMenu();
    if (menu == nullptr) {
        impl.menu_open = false;
        return;
    }

    const UINT autostart_flags =
        static_cast<UINT>(MF_STRING) |
        static_cast<UINT>(state.autostart_enabled ? MF_CHECKED : MF_UNCHECKED) |
        static_cast<UINT>(state.autostart_supported ? MF_ENABLED : MF_GRAYED);
    AppendMenuW(menu, autostart_flags, kCmdAutostart, L"Autostart");
    AppendMenuW(menu, static_cast<UINT>(MF_SEPARATOR), 0, nullptr);
    AppendMenuW(menu,
                static_cast<UINT>(MF_STRING) |
                    static_cast<UINT>(state.daemon_running ? MF_GRAYED : MF_ENABLED),
                kCmdStart,
                L"Start Kasumi");
    AppendMenuW(menu,
                static_cast<UINT>(MF_STRING) |
                    static_cast<UINT>(state.daemon_running ? MF_ENABLED : MF_GRAYED),
                kCmdStop,
                L"Stop Kasumi");
    AppendMenuW(menu, static_cast<UINT>(MF_SEPARATOR), 0, nullptr);
    AppendMenuW(menu, static_cast<UINT>(MF_STRING), kCmdOpenWeb, L"Open Kasumi");
    AppendMenuW(menu, static_cast<UINT>(MF_STRING), kCmdOpenConfig, L"Open Config Folder");
    AppendMenuW(menu, static_cast<UINT>(MF_STRING), kCmdShowLogs, L"Show Logs");
    AppendMenuW(menu, static_cast<UINT>(MF_SEPARATOR), 0, nullptr);
    AppendMenuW(menu, static_cast<UINT>(MF_STRING), kCmdExit, L"Exit");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    const BOOL raw_selected = TrackPopupMenuEx(
        menu,
        static_cast<UINT>(TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY),
        pt.x,
        pt.y,
        hwnd,
        nullptr);
    const UINT selected =
        raw_selected > 0 ? static_cast<UINT>(raw_selected) : 0U;
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
    impl.menu_open = false;

    switch (selected) {
        case kCmdAutostart:
            enqueue_action(impl, impl.callbacks.on_toggle_autostart);
            break;
        case kCmdStart:
            enqueue_action(impl, impl.callbacks.on_start_daemon);
            break;
        case kCmdStop:
            enqueue_action(impl, impl.callbacks.on_stop_daemon);
            break;
        case kCmdOpenWeb:
            enqueue_action(impl, impl.callbacks.on_open_web_ui);
            break;
        case kCmdOpenConfig:
            enqueue_action(impl, impl.callbacks.on_open_config_folder);
            break;
        case kCmdShowLogs:
            enqueue_action(impl, impl.callbacks.on_show_logs);
            break;
        case kCmdExit:
            enqueue_action(impl, impl.callbacks.on_exit);
            break;
        default:
            break;
    }
}

LRESULT CALLBACK tray_wnd_proc(HWND hwnd,
                               UINT msg,
                               WPARAM wparam,
                               LPARAM lparam) noexcept {
    auto* impl = reinterpret_cast<SystemTrayStateImpl*>(
        GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        if (cs != nullptr) {
            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    if (impl != nullptr) {
        if (impl->taskbar_created_msg != 0 && msg == impl->taskbar_created_msg) {
            SystemTrayState state;
            if (impl->callbacks.query_state) {
                try {
                    state = impl->callbacks.query_state();
                } catch (...) {
                }
            }
            auto nid = make_notify_icon_data(*impl, state.tooltip);
            Shell_NotifyIconW(NIM_ADD, &nid);
            return 0;
        }
        if (msg == kTrayCallbackMessage) {
            if (lparam == WM_LBUTTONDBLCLK) {
                enqueue_action(*impl, impl->callbacks.on_open_web_ui);
                return 0;
            }
            if (lparam == WM_RBUTTONUP || lparam == WM_CONTEXTMENU) {
                show_context_menu(*impl);
                return 0;
            }
            return 0;
        }
        if (msg == kTrayRefreshMessage) {
            SystemTrayState state;
            if (impl->callbacks.query_state) {
                try {
                    state = impl->callbacks.query_state();
                } catch (...) {
                }
            }
            auto nid = make_notify_icon_data(*impl, state.tooltip);
            nid.uFlags = NIF_TIP;
            Shell_NotifyIconW(NIM_MODIFY, &nid);
            return 0;
        }
        if (msg == WM_SETTINGCHANGE && lparam != 0) {
            const auto* setting = reinterpret_cast<const wchar_t*>(lparam);
            if (_wcsicmp(setting, L"ImmersiveColorSet") == 0) {
                const auto& api = uxtheme_api();
                if (api.flush_menu_themes != nullptr) {
                    api.flush_menu_themes();
                }
            }
        }
        if (msg == WM_CLOSE) {
            DestroyWindow(hwnd);
            return 0;
        }
        if (msg == WM_DESTROY) {
            impl->active.store(false, std::memory_order_release);
            NOTIFYICONDATAW nid{};
            nid.cbSize = sizeof(nid);
            nid.hWnd = hwnd;
            nid.uID = kTrayIconId;
            Shell_NotifyIconW(NIM_DELETE, &nid);
            impl->hwnd.store(nullptr, std::memory_order_release);
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

void load_tray_icon(SystemTrayStateImpl& impl, HINSTANCE hinst) noexcept {
    if (const auto exe = current_executable_path()) {
        HICON extracted = ExtractIconW(hinst, exe->c_str(), 0);
        if (reinterpret_cast<std::uintptr_t>(extracted) > 1U) {
            impl.icon = extracted;
            impl.owns_icon = true;
            return;
        }
    }
    impl.icon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512));
    impl.owns_icon = false;
}

void ui_thread_main(SystemTrayStateImpl& impl,
                    std::promise<std::expected<void, std::string>> ready) {
    enable_native_menu_theme();
    HINSTANCE hinst = GetModuleHandleW(nullptr);
    impl.taskbar_created_msg = RegisterWindowMessageW(L"TaskbarCreated");

    const std::wstring class_name =
        L"KasumiTrayWindow_" +
        std::to_wstring(reinterpret_cast<std::uintptr_t>(&impl));
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &tray_wnd_proc;
    wc.hInstance = hinst;
    wc.lpszClassName = class_name.c_str();
    if (RegisterClassExW(&wc) == 0) {
        ready.set_value(std::unexpected("RegisterClassExW failed"));
        return;
    }

    HWND hwnd = CreateWindowExW(0,
                                class_name.c_str(),
                                L"KasumiTray",
                                0,
                                0,
                                0,
                                0,
                                0,
                                nullptr,
                                nullptr,
                                hinst,
                                &impl);
    if (hwnd == nullptr) {
        UnregisterClassW(class_name.c_str(), hinst);
        ready.set_value(std::unexpected("CreateWindowExW failed"));
        return;
    }
    impl.hwnd.store(hwnd, std::memory_order_release);
    load_tray_icon(impl, hinst);

    SystemTrayState initial_state;
    if (impl.callbacks.query_state) {
        try {
            initial_state = impl.callbacks.query_state();
        } catch (...) {
        }
    }
    auto nid = make_notify_icon_data(impl, initial_state.tooltip);
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        DestroyWindow(hwnd);
        if (impl.owns_icon && impl.icon != nullptr) {
            DestroyIcon(impl.icon);
            impl.icon = nullptr;
            impl.owns_icon = false;
        }
        UnregisterClassW(class_name.c_str(), hinst);
        ready.set_value(std::unexpected(
            "Shell_NotifyIconW failed to register system tray icon"));
        return;
    }

    impl.active.store(true, std::memory_order_release);
    ready.set_value({});

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    impl.active.store(false, std::memory_order_release);
    if (impl.owns_icon && impl.icon != nullptr) {
        DestroyIcon(impl.icon);
        impl.icon = nullptr;
        impl.owns_icon = false;
    }
    UnregisterClassW(class_name.c_str(), hinst);
}

} // namespace

void destroy_system_tray(SystemTrayStateImpl* impl) noexcept {
    if (impl == nullptr) {
        return;
    }
    if (HWND hwnd = impl->hwnd.load(std::memory_order_acquire); hwnd != nullptr) {
        PostMessageW(hwnd, WM_CANCELMODE, 0, 0);
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    if (impl->ui_thread.joinable()) {
        if (impl->ui_thread.get_id() == std::this_thread::get_id()) {
            impl->ui_thread.detach();
        } else {
            impl->ui_thread.join();
        }
    }
    {
        std::lock_guard lock(impl->mutex);
        impl->worker_stop = true;
    }
    impl->cv.notify_all();
    if (impl->action_thread.joinable()) {
        if (impl->action_thread.get_id() == std::this_thread::get_id()) {
            impl->action_thread.detach();
        } else {
            impl->action_thread.join();
        }
    }
    delete impl;
}

SystemTraySupport query_system_tray_support() noexcept {
    return SystemTraySupport{
        .supported = true,
        .method = "windows-shell-notify-icon",
        .detail = "Windows notification area",
    };
}

std::expected<SystemTrayHandle, std::string>
start_system_tray(SystemTrayCallbacks callbacks) {
    auto impl = std::unique_ptr<SystemTrayStateImpl,
                                void (*)(SystemTrayStateImpl*) noexcept>(
        new SystemTrayStateImpl{.callbacks = std::move(callbacks)},
        &destroy_system_tray);
    try {
        impl->action_thread = std::thread([ptr = impl.get()] {
            action_worker_loop(*ptr);
        });
        std::promise<std::expected<void, std::string>> ready_promise;
        auto ready_future = ready_promise.get_future();
        impl->ui_thread = std::thread(
            [ptr = impl.get(), p = std::move(ready_promise)]() mutable {
                ui_thread_main(*ptr, std::move(p));
            });
        const auto status = ready_future.get();
        if (!status) {
            return std::unexpected(status.error());
        }
    } catch (const std::exception& ex) {
        return std::unexpected(ex.what());
    }
    return SystemTrayHandle{.impl = std::move(impl)};
}

void refresh_system_tray(SystemTrayHandle& handle) noexcept {
    if (!handle.impl || !handle.impl->active.load(std::memory_order_acquire)) {
        return;
    }
    if (HWND hwnd = handle.impl->hwnd.load(std::memory_order_acquire);
        hwnd != nullptr) {
        PostMessageW(hwnd, kTrayRefreshMessage, 0, 0);
    }
}

void stop_system_tray(SystemTrayHandle& handle) noexcept {
    handle.impl.reset();
}

bool is_system_tray_running(const SystemTrayHandle& handle) noexcept {
    return is_system_tray_active(handle);
}

bool is_system_tray_active(const SystemTrayHandle& handle) noexcept {
    return handle.impl && handle.impl->active.load(std::memory_order_acquire);
}

bool open_desktop_url(std::string_view url) noexcept {
    try {
        const auto wide = utf8_to_wide(url);
        return shell_open_wide(wide.c_str());
    } catch (...) {
        return false;
    }
}

bool open_desktop_folder(const std::filesystem::path& path) noexcept {
    try {
        if (path.empty()) {
            return false;
        }
        static_cast<void>(private_storage::ensure_directory(path));
        return shell_open_wide(path.c_str());
    } catch (...) {
        return false;
    }
}

bool open_desktop_log_file(const std::filesystem::path& log_path,
                           const std::filesystem::path& fallback_dir) noexcept {
    try {
        std::error_code ec;
        if (!log_path.empty() && std::filesystem::exists(log_path, ec)) {
            if (shell_open_wide(log_path.c_str())) {
                return true;
            }
            const std::wstring params = L"\"" + log_path.wstring() + L"\"";
            return shell_open_wide(L"notepad.exe", params.c_str());
        }
        return open_desktop_folder(fallback_dir);
    } catch (...) {
        return false;
    }
}

} // namespace kasumi::platform
