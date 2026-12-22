#include "detail.hpp"
#include "platform/path.hpp"
#include "platform/perf_trace.hpp"
#include "platform/random.hpp"

#if defined(_WIN32)
// clang-format off
#include <winsock2.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
// clang-format on
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <cwchar>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <iterator>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#if !defined(_WIN32)
extern char** environ;
#endif

namespace kasumi::transport::rclone_detail {
namespace {

using detail::make_error;

bool environment_name_equal(std::string_view left,
                            std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
#if defined(_WIN32)
    return std::ranges::equal(left, right, [](char a, char b) {
        const auto fold = [](char value) {
            return value >= 'a' && value <= 'z'
                       ? static_cast<char>(value - ('a' - 'A'))
                       : value;
        };
        return fold(a) == fold(b);
    });
#else
    return left == right;
#endif
}

bool environment_name_starts_with(std::string_view name,
                                  std::string_view prefix) noexcept {
    return name.size() >= prefix.size() &&
           environment_name_equal(name.substr(0, prefix.size()), prefix);
}

bool excluded_environment_name(std::string_view name,
                               const ChildEnvironment& controlled) noexcept {
    const bool allowed_ambient_rclone =
        environment_name_equal(name, "RCLONE_CONFIG") ||
        environment_name_equal(name, "RCLONE_CONFIG_PASS") ||
        environment_name_equal(name, "RCLONE_PASSWORD_COMMAND");
    return environment_name_starts_with(name, "KASUMI_") ||
           std::ranges::any_of(controlled,
                               [&](const auto& entry) {
                                   return environment_name_equal(name,
                                                                 entry.first);
                               }) ||
           (environment_name_starts_with(name, "RCLONE_") &&
            !allowed_ambient_rclone);
}

std::optional<std::filesystem::path>
normalized_regular_executable(const std::filesystem::path& candidate) {
    std::error_code error;
    const auto canonical = std::filesystem::canonical(candidate, error);
    if (error) {
        return std::nullopt;
    }
    const auto status = std::filesystem::status(canonical, error);
    if (error || !std::filesystem::is_regular_file(status)) {
        return std::nullopt;
    }
#if !defined(_WIN32)
    if (::access(canonical.c_str(), X_OK) != 0) {
        return std::nullopt;
    }
#endif
    return canonical;
}

bool path_is_within(const std::filesystem::path& candidate,
                    const std::filesystem::path& root) {
    if (root.empty()) {
        return false;
    }
    std::error_code error;
    const auto absolute_root = std::filesystem::absolute(root, error);
    if (error) {
        return false;
    }
    const auto canonical_root =
        std::filesystem::weakly_canonical(absolute_root, error);
    if (error) {
        return false;
    }
    auto candidate_component = candidate.begin();
    for (auto root_component = canonical_root.begin();
         root_component != canonical_root.end();
         ++root_component, ++candidate_component) {
        if (candidate_component == candidate.end()) {
            return false;
        }
#if defined(_WIN32)
        const auto left = candidate_component->wstring();
        const auto right = root_component->wstring();
        if (CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) !=
            CSTR_EQUAL) {
            return false;
        }
#else
        if (*candidate_component != *root_component) {
            return false;
        }
#endif
    }
    return true;
}

std::filesystem::path executable_name(std::filesystem::path value) {
#if defined(_WIN32)
    if (!value.has_extension()) {
        value += ".exe";
    }
#endif
    return value;
}

std::filesystem::path::string_type executable_search_path() {
    auto value = platform::path::environment_value("PATH");
    return value ? value->native() : std::filesystem::path::string_type{};
}

ChildEnvironment controlled_environment(const State& state) {
    ChildEnvironment result{
        {"RCLONE_RC_ADDR", "127.0.0.1:" + std::to_string(state.port)},
        {"RCLONE_RC_USER", state.username},
        {"RCLONE_RC_PASS", state.password},
        {"RCLONE_RC_BASEURL", state.base_url},
        {"RCLONE_RC_NO_AUTH", "false"},
        {"RCLONE_RC_SERVE", "false"},
        {"RCLONE_RC_WEB_GUI", "false"},
        {"RCLONE_RC_ENABLE_METRICS", "false"},
        {"RCLONE_RC_FILES", ""},
        {"RCLONE_RC_HTPASSWD", ""},
        {"RCLONE_RC_USER_FROM_HEADER", ""},
        {"RCLONE_RC_ALLOW_ORIGIN", ""},
        {"RCLONE_RC_CERT", ""},
        {"RCLONE_RC_KEY", ""},
        {"RCLONE_RC_CLIENT_CA", ""},
        {"RCLONE_RC_MAX_HEADER_BYTES", "4096"},
        {"RCLONE_LOG_LEVEL", "ERROR"},
        {"RCLONE_STATS", "0"},
    };
    if (state.configuration.config_path) {
        result.emplace_back(
            "RCLONE_CONFIG",
            platform::path::to_utf8(*state.configuration.config_path));
    }
    if (state.configuration.bandwidth_limit &&
        !state.configuration.bandwidth_limit->empty()) {
        result.emplace_back("RCLONE_BWLIMIT",
                            *state.configuration.bandwidth_limit);
    }
    return result;
}

#if defined(_WIN32)

std::expected<std::string, Error> utf8(std::wstring_view text) {
    if (text.empty()) {
        return std::string{};
    }
    if (text.size() >
        static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return std::unexpected(make_error(ErrorCode::ProcessFailure,
                                          "environment variable is too large"));
    }
    const auto size = WideCharToMultiByte(CP_UTF8,
                                          WC_ERR_INVALID_CHARS,
                                          text.data(),
                                          static_cast<int>(text.size()),
                                          nullptr,
                                          0,
                                          nullptr,
                                          nullptr);
    if (size <= 0) {
        return std::unexpected(make_error(ErrorCode::ProcessFailure,
                                          "could not encode rclone environment",
                                          static_cast<int>(GetLastError())));
    }
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8,
                            WC_ERR_INVALID_CHARS,
                            text.data(),
                            static_cast<int>(text.size()),
                            result.data(),
                            size,
                            nullptr,
                            nullptr) != size) {
        return std::unexpected(make_error(ErrorCode::ProcessFailure,
                                          "could not encode rclone environment",
                                          static_cast<int>(GetLastError())));
    }
    return result;
}

#endif

std::expected<void, Error>
validate_configuration(const detail::RcloneConfiguration& configuration) {
    if (configuration.executable.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidContext,
                                          "rclone executable cannot be empty"));
    }
    if (configuration.config_path && configuration.config_path->empty()) {
        return std::unexpected(
            make_error(ErrorCode::InvalidContext,
                       "rclone configuration path cannot be empty"));
    }
    return {};
}

std::expected<std::uint16_t, Error> find_available_loopback_port() {
#if defined(_WIN32)
    WSADATA data{};
    if (const int startup = WSAStartup(MAKEWORD(2, 2), &data); startup != 0) {
        return std::unexpected(make_error(
            ErrorCode::ProcessFailure, "WSAStartup failed", startup));
    }
    struct WinsockScope {
        SOCKET handle{INVALID_SOCKET};
        ~WinsockScope() {
            if (handle != INVALID_SOCKET) {
                closesocket(handle);
            }
            WSACleanup();
        }
    } guard{::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
    using AddrLen = int;
    const auto last_err = [] {
        return WSAGetLastError();
    };
    if (guard.handle == INVALID_SOCKET) {
        return std::unexpected(
            make_error(ErrorCode::ProcessFailure, "socket failed", last_err()));
    }
#else
    struct SocketScope {
        int handle{-1};
        ~SocketScope() {
            if (handle >= 0) {
                ::close(handle);
            }
        }
    } guard{::socket(AF_INET, SOCK_STREAM, 0)};
    using AddrLen = socklen_t;
    const auto last_err = [] {
        return errno;
    };
    if (guard.handle < 0) {
        return std::unexpected(
            make_error(ErrorCode::ProcessFailure, "socket failed", last_err()));
    }
#endif
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(0);
    if (::bind(guard.handle,
               reinterpret_cast<const sockaddr*>(&address),
               sizeof(address)) != 0) {
        return std::unexpected(make_error(
            ErrorCode::ProcessFailure, "loopback bind failed", last_err()));
    }
    AddrLen address_length = sizeof(address);
    if (::getsockname(guard.handle,
                      reinterpret_cast<sockaddr*>(&address),
                      &address_length) != 0 ||
        address.sin_port == 0) {
        return std::unexpected(make_error(
            ErrorCode::ProcessFailure, "getsockname failed", last_err()));
    }
    return ntohs(address.sin_port);
}

std::error_code drain_process_output(State& state) {
    std::uint8_t buffer[4096]{};
    bool poll_exit_event = true;
    for (;;) {
        if (state.stop_drain.load()) {
            return {};
        }
        if (!poll_exit_event && child_process_exited(state)) {
            return {};
        }
        int events = 0;
        std::error_code poll_error;
        std::error_code read_error;
        {
            std::lock_guard process_lock(state.process_mutex);
            const int interests = reproc::event::out | reproc::event::err |
                                  (poll_exit_event ? reproc::event::exit : 0);
            std::tie(events, poll_error) =
                state.process.poll(interests, reproc::milliseconds(100));
            if (poll_error) {
                if (poll_error == reproc::error::timed_out) {
                    continue;
                }
                if (poll_error == reproc::error::broken_pipe) {
                    return {};
                }
                return poll_error;
            }
            if ((events & (reproc::event::out | reproc::event::err)) != 0) {
                const auto stream = (events & reproc::event::out) != 0
                                        ? reproc::stream::out
                                        : reproc::stream::err;
                std::tie(std::ignore, read_error) =
                    state.process.read(stream, buffer, sizeof(buffer));
            }
        }

        if (read_error && read_error != reproc::error::broken_pipe) {
            return read_error;
        }
        if ((events & reproc::event::exit) != 0 &&
            (events & (reproc::event::out | reproc::event::err)) == 0) {
#if defined(_WIN32)
            if (child_process_exited(state)) {
                return {};
            }
            // Guard against premature Windows pipe.exit notifications while
            // rclone is still alive so the drain loop neither terminates early
            // nor busy-spins on event::exit.
            poll_exit_event = false;
#else
            return {};
#endif
        }
    }
}

void wait_for_drain(State& state) noexcept {
    if (!state.drain_future.valid()) {
        return;
    }
    try {
        static_cast<void>(state.drain_future.get());
    } catch (...) {
    }
}

void close_job_handle(State& state) noexcept {
#if defined(_WIN32)
    if (state.job_handle != nullptr) {
        CloseHandle(static_cast<HANDLE>(state.job_handle));
        state.job_handle = nullptr;
    }
#else
    static_cast<void>(state);
#endif
}

void attach_kill_on_close_job(State& state, int child_pid) noexcept {
#if defined(_WIN32)
    close_job_handle(state);
    if (child_pid <= 0) {
        return;
    }
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job == nullptr) {
        return;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        CloseHandle(job);
        return;
    }
    HANDLE process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE,
                                 FALSE,
                                 static_cast<DWORD>(child_pid));
    if (process == nullptr) {
        CloseHandle(job);
        return;
    }
    const BOOL assigned = AssignProcessToJobObject(job, process);
    CloseHandle(process);
    if (!assigned) {
        CloseHandle(job);
        return;
    }
    state.job_handle = static_cast<void*>(job);
#else
    static_cast<void>(state);
    static_cast<void>(child_pid);
#endif
}

void wipe_secret_string(std::string& value) noexcept {
    volatile char* data = value.data();
    for (std::size_t index = 0; index < value.size(); ++index) {
        data[index] = '\0';
    }
    value.clear();
}

bool stop_process(State& state, bool quit_acknowledged) noexcept {
    if (!state.process_started) {
        return true;
    }
    bool stopped = false;
#if defined(_WIN32)
    const auto wait_os_process = [&](DWORD timeout_ms) noexcept {
        return state.process_wait_handle != nullptr &&
               WaitForSingleObject(
                   static_cast<HANDLE>(state.process_wait_handle),
                   timeout_ms) == WAIT_OBJECT_0;
    };
    if (state.process_wait_handle != nullptr) {
        stopped = wait_os_process(0);
        if (!stopped && quit_acknowledged) {
            // Give core/quit a brief bounded window to finish cleanly.
            stopped = wait_os_process(250);
        }
        if (!stopped) {
            try {
                std::lock_guard process_lock(state.process_mutex);
                (void)state.process.kill();
            } catch (...) {
            }
            stopped = wait_os_process(2000);
        }
        if (!stopped) {
            close_job_handle(state);
            stopped = wait_os_process(2000);
        }
        if (stopped) {
            try {
                std::lock_guard process_lock(state.process_mutex);
                // Safe only after kernel signaled exit: avoids reproc_wait
                // calling WaitForSingleObject(..., INFINITE) on a live child.
                (void)state.process.wait(reproc::milliseconds(0));
            } catch (...) {
            }
        }
    } else {
        try {
            std::lock_guard process_lock(state.process_mutex);
            (void)state.process.kill();
            const auto waited = state.process.wait(reproc::milliseconds(2000));
            stopped = !waited.second;
        } catch (...) {
            stopped = false;
        }
    }
#else
    try {
        std::lock_guard process_lock(state.process_mutex);
        const reproc::stop_actions actions =
            quit_acknowledged
                ? reproc::stop_actions{
                      {reproc::stop::kill, reproc::milliseconds(2000)},
                      {reproc::stop::noop, reproc::milliseconds(0)},
                      {reproc::stop::noop, reproc::milliseconds(0)},
                  }
                : reproc::stop_actions{
                      {reproc::stop::terminate, reproc::milliseconds(2000)},
                      {reproc::stop::kill, reproc::milliseconds(2000)},
                      {reproc::stop::noop, reproc::milliseconds(0)},
                  };
        const auto result = state.process.stop(actions);
        stopped = !result.second;
    } catch (...) {
    }
    if (!stopped) {
        try {
            std::lock_guard process_lock(state.process_mutex);
            (void)state.process.kill();
            const auto waited = state.process.wait(reproc::milliseconds(2000));
            stopped = !waited.second;
        } catch (...) {
            stopped = false;
        }
    }
#endif
    try {
        std::lock_guard process_lock(state.process_mutex);
        (void)state.process.close(reproc::stream::out);
        (void)state.process.close(reproc::stream::err);
    } catch (...) {
    }
    if (stopped) {
        state.process_started = false;
    }
    return stopped;
}

void clear_secrets(State& state) noexcept {
    wipe_secret_string(state.username);
    wipe_secret_string(state.password);
    wipe_secret_string(state.base_url);
}

bool shutdown_state(State& state) noexcept {
    const bool quit_acknowledged = request_core_quit_best_effort(state);
    state.stop_drain.store(true);
    wait_for_drain(state);
    stop_rc_runtime(state);
    const bool stopped = stop_process(state, quit_acknowledged);
    close_job_handle(state);
#if defined(_WIN32)
    if (state.process_wait_handle) {
        CloseHandle(state.process_wait_handle);
        state.process_wait_handle = nullptr;
    }
#endif
    clear_secrets(state);
    return stopped;
}

bool is_ascii_iequal(std::string_view left, std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t i = 0; i < left.size(); ++i) {
        const auto a = static_cast<unsigned char>(left[i]);
        const auto b = static_cast<unsigned char>(right[i]);
        if (std::tolower(a) != std::tolower(b)) {
            return false;
        }
    }
    return true;
}

std::string trim_ascii_ws(std::string_view value) noexcept {
    while (!value.empty() &&
           std::isspace(static_cast<unsigned char>(value.front())) != 0) {
        value.remove_prefix(1);
    }
    while (!value.empty() &&
           std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.remove_suffix(1);
    }
    return std::string{value};
}

bool rclone_config_remote_is_local(const std::filesystem::path& config_path,
                                   std::string_view remote_name) {
    std::ifstream in(config_path);
    if (!in) {
        return true; // Conservative: do not guess if config cannot be read.
    }
    std::string line;
    bool in_target_section = false;
    while (std::getline(in, line)) {
        const auto trimmed = trim_ascii_ws(line);
        if (trimmed.empty() || trimmed.front() == '#' ||
            trimmed.front() == ';') {
            continue;
        }
        if (trimmed.front() == '[' && trimmed.back() == ']') {
            const auto section = trim_ascii_ws(
                std::string_view{trimmed}.substr(1, trimmed.size() - 2));
            in_target_section = section == remote_name;
            continue;
        }
        if (!in_target_section) {
            continue;
        }
        const auto eq = trimmed.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const auto key = trim_ascii_ws(std::string_view{trimmed}.substr(0, eq));
        if (is_ascii_iequal(key, "type")) {
            const auto val =
                trim_ascii_ws(std::string_view{trimmed}.substr(eq + 1));
            return is_ascii_iequal(val, "local") ||
                   is_ascii_iequal(val, "alias");
        }
    }
    return false;
}

bool working_directory_required_for_remote(
    const detail::RcloneConfiguration& config) {
    const auto root_path = platform::path::from_utf8(config.remote_root);
    if (root_path.is_absolute()) {
        return false;
    }
    if (is_ascii_iequal(config.remote_name, "local")) {
        return true;
    }
    if (config.config_path && !config.config_path->empty()) {
        return rclone_config_remote_is_local(*config.config_path,
                                             config.remote_name);
    }
    // Check default rclone config only when present; cloud remotes (e.g.
    // gdrive:folder) do not depend on process CWD.
    return false;
}

std::expected<int, Error> start_process(State& state) {
    auto environment = make_child_environment(state);
    if (!environment) {
        return std::unexpected(environment.error());
    }
    reproc::options options;
    std::string working_directory;
    if (state.configuration.working_directory &&
        !state.configuration.working_directory->empty()) {
        std::error_code dir_ec;
        if (std::filesystem::is_directory(
                *state.configuration.working_directory, dir_ec)) {
            working_directory =
                platform::path::to_utf8(*state.configuration.working_directory);
            if (!working_directory.empty()) {
                options.working_directory = working_directory.c_str();
            }
        } else if (working_directory_required_for_remote(state.configuration)) {
            return std::unexpected(
                make_error(ErrorCode::ProcessFailure,
                           "rclone working directory '" +
                               platform::path::to_utf8(
                                   *state.configuration.working_directory) +
                               "' does not exist"));
        }
    }
    options.env.behavior = reproc::env::empty;
    options.env.extra = reproc::env{*environment};
    options.redirect.in.type = reproc::redirect::discard;
    options.redirect.out.type = reproc::redirect::pipe;
    options.redirect.err.type = reproc::redirect::pipe;
    options.stop = reproc::stop_actions{
        {reproc::stop::kill, reproc::milliseconds(2000)},
        {reproc::stop::noop, reproc::milliseconds(0)},
        {reproc::stop::noop, reproc::milliseconds(0)},
    };
    const std::vector<std::string> arguments{
        platform::path::to_utf8(state.configuration.executable), "rcd"};
    const auto result = state.process.start(arguments, options);
    if (result) {
        return std::unexpected(make_error(
            ErrorCode::ProcessFailure,
            "could not start rclone process at " +
                platform::path::to_utf8(state.configuration.executable),
            result.value()));
    }
    state.process_started = true;
    const auto child_pid = state.process.pid();
    if (child_pid.second) {
        return std::unexpected(make_error(ErrorCode::ProcessFailure,
                                          "could not query rclone PID",
                                          child_pid.second.value()));
    }
#if defined(_WIN32)
    state.process_wait_handle =
        OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(child_pid.first));
#endif
    attach_kill_on_close_job(state, child_pid.first);
    try {
        state.drain_future = std::async(std::launch::async, [&state]() {
            return drain_process_output(state);
        });
    } catch (const std::exception& exception) {
        return std::unexpected(make_error(
            ErrorCode::ProcessFailure,
            std::string{"could not drain rclone output: "} + exception.what()));
    }
    return child_pid.first;
}

std::expected<void, Error> prepare_attempt(State& state) {
    const auto port = find_available_loopback_port();
    if (!port) {
        return std::unexpected(port.error());
    }
    state.port = *port;
    const auto username = platform::random::hex_id(16);
    const auto password = platform::random::hex_id(32);
    const auto base_id = platform::random::hex_id(16);
    if (!username || !password || !base_id) {
        return std::unexpected(
            make_error(ErrorCode::ProcessFailure,
                       "could not generate ephemeral credentials for RC"));
    }
    state.username = *username;
    state.password = *password;
    state.base_url = "/kasumi-" + *base_id;
    const auto process_trace = platform::perf_trace::begin();
    const auto started = start_process(state);
    platform::perf_trace::finish("rclone/process-start", process_trace);
    if (!started) {
        return std::unexpected(started.error());
    }
    state.child_pid = *started;
    const auto readiness_trace = platform::perf_trace::begin();
    const auto connected = establish_rc_connection(state, *started);
    platform::perf_trace::finish("rclone/readiness", readiness_trace);
    if (!connected) {
        return std::unexpected(connected.error());
    }
    return {};
}

bool definitely_missing_executable(const Error& error) noexcept {
    return error.code == ErrorCode::ProcessFailure &&
           (error.native_code ==
                static_cast<int>(std::errc::no_such_file_or_directory) ||
            error.native_code ==
                static_cast<int>(std::errc::permission_denied));
}

} // namespace

std::expected<std::filesystem::path, Error>
resolve_rclone_executable(const detail::RcloneConfiguration& configuration) {
    if (configuration.executable.empty()) {
        return std::unexpected(make_error(ErrorCode::InvalidContext,
                                          "rclone executable cannot be empty"));
    }

    const auto accept =
        [&](const std::filesystem::path& candidate,
            bool found_through_path) -> std::optional<std::filesystem::path> {
        auto normalized = normalized_regular_executable(candidate);
        if (!normalized ||
            path_is_within(*normalized,
                           configuration.forbidden_executable_root)) {
            return std::nullopt;
        }
        if (found_through_path) {
            std::error_code error;
            const auto current = std::filesystem::current_path(error);
            if (!error) {
                if (std::filesystem::equivalent(
                        candidate.parent_path(), current, error) ||
                    std::filesystem::equivalent(
                        normalized->parent_path(), current, error)) {
                    return std::nullopt;
                }
            }
        }
        return normalized;
    };

    const auto configured = executable_name(configuration.executable);
    if (configured.is_absolute() || configured.has_parent_path()) {
        std::error_code error;
        const auto candidate =
            configured.is_absolute()
                ? configured
                : std::filesystem::absolute(configured, error);
        if (!error) {
            if (auto accepted = accept(candidate, false)) {
                return *accepted;
            }
        }
        return std::unexpected(make_error(
            ErrorCode::ProcessFailure,
            "invalid rclone executable, outside allowed root or not "
            "regular: " +
                platform::path::to_utf8(configured),
            std::make_error_code(std::errc::permission_denied).value()));
    }

    const auto native_paths = executable_search_path();
    if (!native_paths.empty()) {
#if defined(_WIN32)
        constexpr wchar_t separator = L';';
#else
        constexpr char separator = ':';
#endif
        const std::basic_string_view paths{native_paths};
        std::size_t begin = 0;
        while (begin <= paths.size()) {
            const auto end = paths.find(separator, begin);
            auto entry = paths.substr(
                begin, end == paths.npos ? paths.size() - begin : end - begin);
            if (entry.size() >= 2 && entry.front() == '"' &&
                entry.back() == '"') {
                entry.remove_prefix(1);
                entry.remove_suffix(1);
            }
            const std::filesystem::path directory{entry};
            if (!directory.empty() && directory.is_absolute()) {
                if (auto accepted = accept(directory / configured, true)) {
                    return *accepted;
                }
            }
            if (end == paths.npos) {
                break;
            }
            begin = end + 1;
        }
    }

    return std::unexpected(make_error(
        ErrorCode::ProcessFailure,
        "rclone not found in an absolute and allowed PATH directory",
        std::make_error_code(std::errc::no_such_file_or_directory).value()));
}

std::expected<ChildEnvironment, Error>
build_sanitized_environment(const ChildEnvironment& controlled) {
    try {
        ChildEnvironment result;
#if defined(_WIN32)
        using EnvironmentBlock =
            std::unique_ptr<wchar_t, decltype(&FreeEnvironmentStringsW)>;
        EnvironmentBlock block{GetEnvironmentStringsW(),
                               &FreeEnvironmentStringsW};
        if (!block) {
            return std::unexpected(
                make_error(ErrorCode::ProcessFailure,
                           "could not read process environment",
                           static_cast<int>(GetLastError())));
        }
        for (const wchar_t* entry = block.get(); *entry != L'\0';
             entry += std::wcslen(entry) + 1) {
            const std::wstring_view text{entry};
            if (text.empty() || text.front() == L'=') {
                continue;
            }
            const auto separator = text.find(L'=');
            if (separator == std::wstring_view::npos || separator == 0) {
                continue;
            }
            auto name = utf8(text.substr(0, separator));
            auto value = utf8(text.substr(separator + 1));
            if (!name || !value) {
                return std::unexpected(!name ? name.error() : value.error());
            }
            if (!excluded_environment_name(*name, controlled)) {
                result.emplace_back(std::move(*name), std::move(*value));
            }
        }
#else
        for (char** entry = ::environ; entry != nullptr && *entry != nullptr;
             ++entry) {
            const std::string_view text{*entry};
            const auto separator = text.find('=');
            if (separator == std::string_view::npos || separator == 0) {
                continue;
            }
            const auto name = text.substr(0, separator);
            if (!excluded_environment_name(name, controlled)) {
                result.emplace_back(std::string{name},
                                    std::string{text.substr(separator + 1)});
            }
        }
#endif
        return result;
    } catch (const std::bad_alloc&) {
        return std::unexpected(
            make_error(ErrorCode::Io, "could not copy rclone environment"));
    }
}

std::expected<ChildEnvironment, Error>
make_child_environment(const State& state) {
    try {
        auto controlled = controlled_environment(state);
        auto result = build_sanitized_environment(controlled);
        if (!result) {
            return result;
        }
        result->insert(result->end(),
                       std::make_move_iterator(controlled.begin()),
                       std::make_move_iterator(controlled.end()));
        return result;
    } catch (const std::bad_alloc&) {
        return std::unexpected(
            make_error(ErrorCode::Io, "could not copy rclone environment"));
    }
}

std::expected<State*, Error>
start_state(detail::RcloneConfiguration configuration) {
    if (const auto valid = validate_configuration(configuration); !valid) {
        return std::unexpected(valid.error());
    }
    auto executable = resolve_rclone_executable(configuration);
    if (!executable) {
        return std::unexpected(executable.error());
    }
    configuration.executable = std::move(*executable);
    Error last_error = make_error(ErrorCode::Unknown, "RC startup failed");
    for (int attempt = 0; attempt < 3; ++attempt) {
        bool cleaned = false;
        const auto dispose = [&cleaned](State* state) noexcept {
            cleaned = shutdown_state(*state);
            delete state;
        };
        try {
            // Each attempt owns a single-use reproc handle and its own RC pool.
            std::unique_ptr<State, decltype(dispose)> state{new State, dispose};
            state->configuration = configuration;
            auto result = prepare_attempt(*state);
            if (result) {
                return state.release();
            }
            last_error = std::move(result.error());
        } catch (const std::bad_alloc&) {
            return std::unexpected(
                make_error(ErrorCode::Io, "could not allocate RC session"));
        }
        const bool missing_executable =
            definitely_missing_executable(last_error);
        const bool unsupported_version =
            last_error.code == ErrorCode::BackendUnavailable;
        const bool cancelled = last_error.code == ErrorCode::Cancelled;
        if (!cleaned || missing_executable || unsupported_version ||
            cancelled) {
            if (!cleaned) {
                last_error =
                    make_error(ErrorCode::ProcessFailure,
                               "could not safely terminate previous rclone "
                               "attempt");
            }
            break;
        }
    }
    last_error.message += " (rclone executable: " +
                          platform::path::to_utf8(configuration.executable) +
                          ")";
    return std::unexpected(std::move(last_error));
}

bool child_process_exited(const State& state) noexcept {
    if (!state.process_started) {
        return false;
    }
#if defined(_WIN32)
    if (state.process_wait_handle != nullptr) {
        return WaitForSingleObject(
                   static_cast<HANDLE>(state.process_wait_handle), 0) ==
               WAIT_OBJECT_0;
    }
#endif
    return state.drain_future.valid() &&
           state.drain_future.wait_for(std::chrono::milliseconds(0)) ==
               std::future_status::ready;
}

void destroy_state(void* context) noexcept {
    auto* state = static_cast<State*>(context);
    if (state == nullptr) {
        return;
    }
    if (state->shared_daemon != nullptr) {
        touch_rc_activity(*state->shared_daemon);
        state->shared_daemon.reset();
        delete state;
        return;
    }
    (void)shutdown_state(*state);
    delete state;
}

namespace {

struct RcloneProcessKey {
    std::filesystem::path canonical_executable;
    std::optional<std::filesystem::path> config_path;
    std::optional<std::filesystem::file_time_type> config_stamp;
    std::optional<std::string> bandwidth_limit;
    std::optional<std::filesystem::path> effective_working_dir;

    bool operator==(const RcloneProcessKey&) const = default;
};

struct PooledRcloneEntry {
    RcloneProcessKey key;
    std::shared_ptr<State> daemon;
    std::chrono::steady_clock::time_point last_used{};
};

std::optional<std::filesystem::file_time_type>
query_config_stamp(const std::optional<std::filesystem::path>& path) {
    if (!path || path->empty()) {
        return std::nullopt;
    }
    std::error_code ec;
    const auto stamp = std::filesystem::last_write_time(*path, ec);
    return ec ? std::nullopt : std::optional{stamp};
}

std::optional<std::filesystem::path>
resolve_effective_config_path(const detail::RcloneConfiguration& config) {
    if (config.config_path && !config.config_path->empty()) {
        return config.config_path;
    }
    if (auto ambient = platform::path::environment_value("RCLONE_CONFIG");
        ambient && !ambient->empty()) {
        return ambient;
    }
    return std::nullopt;
}

RcloneProcessKey make_process_key(const std::filesystem::path& executable,
                                  const detail::RcloneConfiguration& config) {
    auto config_path = resolve_effective_config_path(config);
    auto stamp = query_config_stamp(config_path);
    std::optional<std::filesystem::path> effective_wd;
    if (working_directory_required_for_remote(config) &&
        config.working_directory && !config.working_directory->empty()) {
        std::error_code ec;
        auto canon =
            std::filesystem::weakly_canonical(*config.working_directory, ec);
        effective_wd = ec ? *config.working_directory : std::move(canon);
    }
    std::optional<std::string> bw;
    if (config.bandwidth_limit && !config.bandwidth_limit->empty()) {
        bw = config.bandwidth_limit;
    }
    return RcloneProcessKey{
        .canonical_executable = executable,
        .config_path = std::move(config_path),
        .config_stamp = stamp,
        .bandwidth_limit = std::move(bw),
        .effective_working_dir = std::move(effective_wd),
    };
}

std::chrono::steady_clock::time_point
entry_last_activity(const PooledRcloneEntry& entry) noexcept {
    const auto ns =
        entry.daemon->last_activity_ns.load(std::memory_order_relaxed);
    const auto atomic_tp =
        std::chrono::steady_clock::time_point{std::chrono::nanoseconds{ns}};
    return atomic_tp > entry.last_used ? atomic_tp : entry.last_used;
}

State* make_pooled_view(detail::RcloneConfiguration configuration,
                        std::shared_ptr<State> daemon) {
    auto view = std::make_unique<State>();
    view->configuration = std::move(configuration);
    view->configuration.executable = daemon->configuration.executable;
    view->shared_daemon = std::move(daemon);
    view->ready.store(true, std::memory_order_release);
    touch_rc_activity(*view->shared_daemon);
    return view.release();
}

} // namespace

} // namespace kasumi::transport::rclone_detail

namespace kasumi::transport {

struct SharedRclonePoolState {
    std::mutex mutex;
    std::chrono::milliseconds idle_ttl{std::chrono::seconds{60}};
    bool shutting_down = false;
    std::vector<rclone_detail::PooledRcloneEntry> entries;
};

void destroy_shared_rclone_pool(SharedRclonePoolState* state) noexcept {
    if (state == nullptr) {
        return;
    }
    std::vector<std::shared_ptr<rclone_detail::State>> to_stop;
    {
        std::lock_guard lock(state->mutex);
        state->shutting_down = true;
        to_stop.reserve(state->entries.size());
        for (auto& entry : state->entries) {
            to_stop.push_back(std::move(entry.daemon));
        }
        state->entries.clear();
    }
    to_stop.clear();
    delete state;
}

SharedRclonePool
create_shared_rclone_pool(std::chrono::milliseconds idle_ttl) {
    auto state = std::unique_ptr<SharedRclonePoolState,
                                 void (*)(SharedRclonePoolState*) noexcept>{
        new SharedRclonePoolState{}, &destroy_shared_rclone_pool};
    state->idle_ttl =
        idle_ttl < std::chrono::milliseconds{0} ? std::chrono::milliseconds{0}
                                                : idle_ttl;
    return SharedRclonePool{.state = std::move(state)};
}

void evict_idle_rclone_processes(
    SharedRclonePool& pool,
    std::chrono::steady_clock::time_point now) noexcept {
    if (!pool.state) {
        return;
    }
    auto& ps = *pool.state;
    std::vector<std::shared_ptr<rclone_detail::State>> to_stop;
    {
        std::lock_guard lock(ps.mutex);
        for (auto it = ps.entries.begin(); it != ps.entries.end();) {
            if (!it->daemon) {
                it = ps.entries.erase(it);
                continue;
            }
            const bool dead =
                !it->daemon->ready.load(std::memory_order_acquire) ||
                rclone_detail::child_process_exited(*it->daemon);
            if (it->daemon.use_count() == 1 &&
                (dead ||
                 now - rclone_detail::entry_last_activity(*it) >=
                     ps.idle_ttl)) {
                to_stop.push_back(std::move(it->daemon));
                it = ps.entries.erase(it);
            } else {
                ++it;
            }
        }
    }
    to_stop.clear();
}

std::size_t active_rclone_process_count(const SharedRclonePool& pool) noexcept {
    if (!pool.state) {
        return 0;
    }
    auto& ps = *pool.state;
    std::lock_guard lock(ps.mutex);
    return ps.entries.size();
}

void shutdown_shared_rclone_pool(SharedRclonePool& pool) noexcept {
    pool.state.reset();
}

} // namespace kasumi::transport

namespace kasumi::transport::rclone_detail {

std::expected<State*, Error>
acquire_pooled_state(detail::RcloneConfiguration configuration) {
    if (configuration.shared_pool == nullptr ||
        !configuration.shared_pool->state) {
        return start_state(std::move(configuration));
    }
    if (const auto valid = validate_configuration(configuration); !valid) {
        return std::unexpected(valid.error());
    }
    auto executable = resolve_rclone_executable(configuration);
    if (!executable) {
        return std::unexpected(executable.error());
    }
    auto& pool = *configuration.shared_pool->state;
    const auto key = make_process_key(*executable, configuration);
    const auto now = std::chrono::steady_clock::now();

    std::vector<std::shared_ptr<State>> stale;
    std::shared_ptr<State> found_daemon;
    {
        std::lock_guard lock(pool.mutex);
        if (pool.shutting_down) {
            return std::unexpected(
                make_error(ErrorCode::Cancelled, "rclone pool is shutting down"));
        }
        for (auto it = pool.entries.begin(); it != pool.entries.end();) {
            if (it->key == key) {
                if (it->daemon &&
                    it->daemon->ready.load(std::memory_order_acquire) &&
                    !child_process_exited(*it->daemon)) {
                    it->last_used = now;
                    found_daemon = it->daemon;
                    break;
                }
                if (it->daemon) {
                    stale.push_back(std::move(it->daemon));
                }
                it = pool.entries.erase(it);
                continue;
            }
            ++it;
        }
    }
    stale.clear();
    if (found_daemon) {
        return make_pooled_view(std::move(configuration),
                                std::move(found_daemon));
    }

    detail::RcloneConfiguration daemon_cfg = configuration;
    daemon_cfg.executable = *executable;
    daemon_cfg.shared_pool = nullptr;
    if (!key.effective_working_dir) {
        daemon_cfg.working_directory.reset();
    }
    auto started = start_state(std::move(daemon_cfg));
    if (!started) {
        return std::unexpected(started.error());
    }
    std::shared_ptr<State> daemon(*started, [](State* raw) noexcept {
        destroy_state(raw);
    });

    std::shared_ptr<State> discard;
    std::shared_ptr<State> chosen;
    {
        std::lock_guard lock(pool.mutex);
        if (pool.shutting_down) {
            discard = std::move(daemon);
        } else {
            const auto existing =
                std::ranges::find(pool.entries, key, &PooledRcloneEntry::key);
            if (existing != pool.entries.end() && existing->daemon &&
                existing->daemon->ready.load(std::memory_order_acquire) &&
                !child_process_exited(*existing->daemon)) {
                existing->last_used = std::chrono::steady_clock::now();
                chosen = existing->daemon;
                discard = std::move(daemon);
            } else {
                if (existing != pool.entries.end()) {
                    discard = std::move(existing->daemon);
                    existing->daemon = daemon;
                    existing->last_used = std::chrono::steady_clock::now();
                } else {
                    pool.entries.push_back(PooledRcloneEntry{
                        .key = key,
                        .daemon = daemon,
                        .last_used = std::chrono::steady_clock::now(),
                    });
                }
                chosen = std::move(daemon);
            }
        }
    }
    discard.reset();
    if (!chosen) {
        return std::unexpected(
            make_error(ErrorCode::Cancelled, "rclone pool is shutting down"));
    }
    return make_pooled_view(std::move(configuration), std::move(chosen));
}

std::expected<std::string, std::string> run_rclone_readonly_cli(
    const std::filesystem::path& executable,
    std::string_view subcommand,
    std::size_t max_output_bytes = 65536U,
    const std::optional<std::filesystem::path>& rclone_config = std::nullopt) {
    ChildEnvironment controlled;
    if (rclone_config && !rclone_config->empty()) {
        controlled.emplace_back("RCLONE_CONFIG",
                                platform::path::to_utf8(*rclone_config));
    }
    auto environment = rclone_detail::build_sanitized_environment(controlled);
    if (!environment) {
        return std::unexpected(environment.error().message);
    }
    environment->insert(environment->end(),
                        std::make_move_iterator(controlled.begin()),
                        std::make_move_iterator(controlled.end()));

    reproc::process proc;
    reproc::options options;
    options.env.behavior = reproc::env::empty;
    options.env.extra = reproc::env{*environment};
    options.redirect.in.type = reproc::redirect::discard;
    options.redirect.out.type = reproc::redirect::pipe;
    options.redirect.err.type = reproc::redirect::discard;
    options.stop = reproc::stop_actions{
        {reproc::stop::kill, reproc::milliseconds(1000)},
        {reproc::stop::noop, reproc::milliseconds(0)},
        {reproc::stop::noop, reproc::milliseconds(0)},
    };
    const std::vector<std::string> args{platform::path::to_utf8(executable),
                                        std::string{subcommand}};
    if (const auto err = proc.start(args, options)) {
        return std::unexpected(std::format(
            "could not execute rclone {}: {}", subcommand, err.message()));
    }

#if defined(_WIN32)
    HANDLE wait_handle = nullptr;
    if (const auto [pid, pid_err] = proc.pid(); !pid_err && pid > 0) {
        wait_handle =
            OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                        FALSE,
                        static_cast<DWORD>(pid));
    }
#endif

    std::string output;
    std::uint8_t buffer[512]{};
    bool poll_exit_event = true;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (std::chrono::steady_clock::now() < deadline &&
           output.size() < max_output_bytes) {
#if defined(_WIN32)
        if (!poll_exit_event && wait_handle != nullptr &&
            WaitForSingleObject(wait_handle, 0) == WAIT_OBJECT_0) {
            break;
        }
#endif
        const int interests =
            reproc::event::out | (poll_exit_event ? reproc::event::exit : 0);
        auto [events, poll_err] =
            proc.poll(interests, reproc::milliseconds(50));
        if (poll_err) {
            if (poll_err == reproc::error::timed_out) {
                continue;
            }
            break;
        }
        if ((events & reproc::event::out) != 0) {
            auto [count, read_err] =
                proc.read(reproc::stream::out, buffer, sizeof(buffer));
            if (read_err) {
                break;
            }
            if (count > 0) {
                output.append(
                    reinterpret_cast<const char*>(buffer),
                    std::min<std::size_t>({count,
                                           sizeof(buffer),
                                           max_output_bytes - output.size()}));
            }
        }
        if ((events & reproc::event::exit) != 0 &&
            (events & reproc::event::out) == 0) {
#if defined(_WIN32)
            if (wait_handle == nullptr ||
                WaitForSingleObject(wait_handle, 0) == WAIT_OBJECT_0) {
                break;
            }
            poll_exit_event = false;
#else
            break;
#endif
        }
    }

    int status = -1;
    bool wait_failed = false;
#if defined(_WIN32)
    if (wait_handle != nullptr) {
        bool exited = WaitForSingleObject(wait_handle, 1000) == WAIT_OBJECT_0;
        if (!exited) {
            (void)proc.kill();
            exited = WaitForSingleObject(wait_handle, 500) == WAIT_OBJECT_0;
        }
        DWORD exit_code = 1;
        if (exited && GetExitCodeProcess(wait_handle, &exit_code) != 0) {
            status = static_cast<int>(exit_code);
        } else {
            wait_failed = true;
        }
        if (exited) {
            (void)proc.wait(reproc::milliseconds(0));
        }
        CloseHandle(wait_handle);
    } else {
        const auto [stop_status, stop_err] = proc.stop(reproc::stop_actions{
            {reproc::stop::wait, reproc::milliseconds(1000)},
            {reproc::stop::terminate, reproc::milliseconds(500)},
            {reproc::stop::kill, reproc::milliseconds(500)},
        });
        status = stop_status;
        wait_failed = static_cast<bool>(stop_err);
    }
#else
    const auto [stop_status, stop_err] = proc.stop(reproc::stop_actions{
        {reproc::stop::wait, reproc::milliseconds(1000)},
        {reproc::stop::terminate, reproc::milliseconds(500)},
        {reproc::stop::kill, reproc::milliseconds(500)},
    });
    status = stop_status;
    wait_failed = static_cast<bool>(stop_err);
#endif
    if (wait_failed || status != 0) {
        return std::unexpected(
            std::format("rclone {} exited with status {}", subcommand, status));
    }
    return output;
}

} // namespace kasumi::transport::rclone_detail

namespace kasumi::transport {

std::optional<RcloneVersion>
parse_rclone_version(std::string_view text) noexcept {
    const auto trim_ws = [](std::string_view sv) noexcept {
        while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' ||
                               sv.front() == '\r' || sv.front() == '\n')) {
            sv.remove_prefix(1);
        }
        while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' ||
                               sv.back() == '\r' || sv.back() == '\n')) {
            sv.remove_suffix(1);
        }
        return sv;
    };
    const auto line_end = text.find_first_of("\r\n");
    auto line = trim_ws(text.substr(0, line_end));
    if (line.empty()) {
        return std::nullopt;
    }
    if (line.starts_with("rclone")) {
        line.remove_prefix(6);
        line = trim_ws(line);
    }
    const auto token_end = line.find_first_of(" \t");
    const auto token = line.substr(0, token_end);
    if (token.empty()) {
        return std::nullopt;
    }
    std::string_view nums = token;
    if (nums.front() == 'v' || nums.front() == 'V') {
        nums.remove_prefix(1);
    }
    int major = 0;
    int minor = 0;
    int patch = 0;
    const auto parse_int = [](std::string_view& sv, int& out) noexcept {
        const auto* begin = sv.data();
        const auto* end = sv.data() + sv.size();
        const auto res = std::from_chars(begin, end, out);
        if (res.ec != std::errc{} || res.ptr == begin || out < 0) {
            return false;
        }
        sv.remove_prefix(static_cast<std::size_t>(res.ptr - begin));
        return true;
    };
    if (!parse_int(nums, major) || nums.empty() || nums.front() != '.') {
        return std::nullopt;
    }
    nums.remove_prefix(1);
    if (!parse_int(nums, minor)) {
        return std::nullopt;
    }
    if (!nums.empty() && nums.front() == '.') {
        nums.remove_prefix(1);
        if (!parse_int(nums, patch)) {
            return std::nullopt;
        }
    }
    return RcloneVersion{
        .major = major,
        .minor = minor,
        .patch = patch,
        .raw = std::string{token},
    };
}

bool meets_minimum_rclone_version(const RcloneVersion& version) noexcept {
    if (version.major != minimum_rclone_major) {
        return version.major > minimum_rclone_major;
    }
    if (version.minor != minimum_rclone_minor) {
        return version.minor > minimum_rclone_minor;
    }
    return version.patch >= minimum_rclone_patch;
}

RcloneProbeResult probe_rclone_installation(
    const std::filesystem::path& forbidden_executable_root) {
    auto resolved =
        rclone_detail::resolve_rclone_executable(detail::RcloneConfiguration{
            .forbidden_executable_root = forbidden_executable_root});
    if (!resolved) {
        return RcloneProbeResult{
            .found = false,
            .detail = resolved.error().message,
        };
    }

    RcloneProbeResult result{
        .found = true,
        .executable = *resolved,
    };
    const auto output =
        rclone_detail::run_rclone_readonly_cli(*resolved, "version", 4096U);
    if (!output) {
        result.detail = output.error();
        return result;
    }

    result.version = parse_rclone_version(*output);
    if (!result.version) {
        result.detail = "could not parse rclone version output";
        return result;
    }
    result.meets_minimum = meets_minimum_rclone_version(*result.version);
    if (!result.meets_minimum) {
        result.detail = std::format(
            "unsupported rclone version {} (minimum required: v{}.{}.{})",
            result.version->raw,
            minimum_rclone_major,
            minimum_rclone_minor,
            minimum_rclone_patch);
    }
    return result;
}

std::vector<std::string> parse_rclone_listremotes(std::string_view text) {
    const auto trim_ws = [](std::string_view sv) noexcept {
        while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' ||
                               sv.front() == '\r')) {
            sv.remove_prefix(1);
        }
        while (!sv.empty() &&
               (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r')) {
            sv.remove_suffix(1);
        }
        return sv;
    };
    std::vector<std::string> remotes;
    while (!text.empty()) {
        const auto nl = text.find('\n');
        auto line = nl == std::string_view::npos ? text : text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{}
                                            : text.substr(nl + 1);
        line = trim_ws(line);
        if (line.size() >= 2U && line.back() == ':') {
            line.remove_suffix(1);
            if (!line.empty()) {
                remotes.emplace_back(line);
            }
        }
    }
    std::ranges::sort(remotes);
    const auto dupes = std::ranges::unique(remotes);
    remotes.erase(dupes.begin(), dupes.end());
    return remotes;
}

RcloneRemotesResult
list_rclone_remotes(const std::filesystem::path& forbidden_executable_root,
                    const std::optional<std::filesystem::path>& rclone_config) {
    const auto probe = probe_rclone_installation(forbidden_executable_root);
    if (!probe.found || !probe.meets_minimum) {
        return RcloneRemotesResult{.available = false, .detail = probe.detail};
    }
    const auto output = rclone_detail::run_rclone_readonly_cli(
        probe.executable, "listremotes", 65536U, rclone_config);
    if (!output) {
        return RcloneRemotesResult{
            .available = false,
            .detail = output.error(),
        };
    }
    return RcloneRemotesResult{
        .available = true,
        .remotes = parse_rclone_listremotes(*output),
    };
}

} // namespace kasumi::transport

namespace kasumi::transport::detail {

std::expected<Transport, Error>
open_rclone_backend(RcloneConfiguration configuration) {
    auto state = (configuration.shared_pool != nullptr &&
                  configuration.shared_pool->state != nullptr)
                     ? rclone_detail::acquire_pooled_state(
                           std::move(configuration))
                     : rclone_detail::start_state(std::move(configuration));
    if (!state) {
        return std::unexpected(state.error());
    }
    return Transport{
        .state = TransportStateHandle{*state, rclone_detail::destroy_state},
        .storage = rclone_detail::make_storage_operations(),
    };
}

} // namespace kasumi::transport::detail
