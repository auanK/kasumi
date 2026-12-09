#include "cli/credentials.hpp"

#include "application/profile.hpp"
#include "cli/i18n.hpp"
#include "cli/style.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/cancellation.hpp"
#include "platform/terminal.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string_view>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace kasumi::cli::credentials {
namespace {

constexpr std::size_t maximum_secret_size = 4096;

template <typename String> void wipe(String& value) noexcept {
    using Char = typename String::value_type;
    value.resize(value.capacity(), Char{});
    crypto::secure_memory::wipe(value.data(), value.size() * sizeof(Char));
    value.clear();
}

#if defined(_WIN32)

std::string utf8(std::wstring_view text) {
    if (text.empty()) {
        return {};
    }
    if (text.size() >
        static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return {};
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
        return {};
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
        wipe(result);
        return {};
    }
    return result;
}

std::string read_console_secret() {
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    std::wstring secret;
    secret.reserve(maximum_secret_size);
    struct SecretGuard {
        std::wstring& value;
        ~SecretGuard() noexcept {
            wipe(value);
        }
    } secret_guard{secret};
    while (!platform::cancellation::requested()) {
        const auto ready = WaitForSingleObject(input, 25);
        if (ready == WAIT_TIMEOUT) {
            continue;
        }
        INPUT_RECORD record{};
        crypto::secure_memory::WipeGuard record_guard{record};
        DWORD read = 0;
        if (ready != WAIT_OBJECT_0 ||
            !ReadConsoleInputW(input, &record, 1, &read)) {
            platform::cancellation::request();
            break;
        }
        if (read == 0 || record.EventType != KEY_EVENT ||
            !record.Event.KeyEvent.bKeyDown) {
            continue;
        }
        const auto& key = record.Event.KeyEvent;
        const auto character = key.uChar.UnicodeChar;
        if (character == L'\r' || character == L'\n') {
            break;
        }
        if (character == 3 || platform::cancellation::requested()) {
            platform::cancellation::request();
            break;
        }
        if (character == L'\b') {
            for (WORD repeat = 0; repeat < key.wRepeatCount && !secret.empty();
                 ++repeat) {
                const auto last = secret.back();
                secret.pop_back();
                if (last >= 0xDC00 && last <= 0xDFFF && !secret.empty() &&
                    secret.back() >= 0xD800 && secret.back() <= 0xDBFF) {
                    secret.pop_back();
                }
            }
            continue;
        }
        if (character != L'\0') {
            secret.append(
                std::min<std::size_t>(key.wRepeatCount,
                                      maximum_secret_size - secret.size()),
                character);
        }
    }
    return platform::cancellation::requested() ? std::string{} : utf8(secret);
}

#else

bool hide_echo(termios& original) noexcept {
    if (::isatty(STDIN_FILENO) == 0 ||
        ::tcgetattr(STDIN_FILENO, &original) != 0) {
        return false;
    }
    auto hidden = original;
    hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
    return ::tcsetattr(STDIN_FILENO, TCSANOW, &hidden) == 0;
}

void restore_echo(const termios& original) noexcept {
    static_cast<void>(::tcsetattr(STDIN_FILENO, TCSANOW, &original));
}

std::string read_console_secret() {
    std::string secret;
    secret.reserve(maximum_secret_size);
    termios original{};
    if (!hide_echo(original)) {
        platform::cancellation::request();
        return {};
    }
    try {
        while (!platform::cancellation::requested()) {
            pollfd input{.fd = STDIN_FILENO, .events = POLLIN, .revents = 0};
            const auto ready = ::poll(&input, 1, 50);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                platform::cancellation::request();
                break;
            }
            if (ready == 0) {
                continue;
            }
            if ((input.revents & (POLLERR | POLLNVAL)) != 0) {
                platform::cancellation::request();
                break;
            }
            char buffer[512]{};
            crypto::secure_memory::WipeGuard buffer_guard{buffer};
            const auto count = ::read(STDIN_FILENO, buffer, sizeof(buffer));
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count <= 0) {
                platform::cancellation::request();
                break;
            }
            const std::string_view bytes{buffer,
                                         static_cast<std::size_t>(count)};
            const auto newline = bytes.find('\n');
            const auto available =
                newline == std::string_view::npos ? bytes.size() : newline;
            const auto remaining = maximum_secret_size - secret.size();
            secret.append(bytes.substr(0, std::min(available, remaining)));
            if (newline != std::string_view::npos) {
                break;
            }
        }
    } catch (...) {
        wipe(secret);
        restore_echo(original);
        throw;
    }
    if (!secret.empty() && secret.back() == '\r') {
        secret.pop_back();
    }
    if (platform::cancellation::requested()) {
        wipe(secret);
    }
    restore_echo(original);
    return secret;
}

#endif

bool interactive_terminal() noexcept {
#if defined(_WIN32)
    DWORD mode = 0;
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    return input != nullptr && input != INVALID_HANDLE_VALUE &&
           GetConsoleMode(input, &mode) != 0;
#else
    return ::isatty(STDIN_FILENO) != 0;
#endif
}

} // namespace

std::string read_secret(const char* environment_name,
                        const std::string& prompt) {
    if (environment_name != nullptr) {
        if (const char* env_p = std::getenv(environment_name)) {
            return std::string(env_p);
        }
    }
    const bool interactive = interactive_terminal();
    std::cout << prompt << std::flush;
    std::string secret;
    if (interactive) {
        secret = read_console_secret();
    } else if (!std::getline(std::cin, secret)) {
        platform::cancellation::request();
    }
    std::cout << '\n';
    return secret;
}

application::Credentials from_environment() {
    if (const char* env = std::getenv("KASUMI_MASTER_KEY")) {
        return application::MasterKeyHex{std::string(env)};
    }
    return application::NoCredentials{};
}

application::Credentials read_vault_credentials(bool prompt_master_key) {
    auto env_creds = from_environment();
    if (!std::holds_alternative<application::NoCredentials>(env_creds)) {
        return env_creds;
    }
    if (prompt_master_key) {
        auto key_hex = read_secret(
            "KASUMI_MASTER_KEY",
            std::string{i18n::tr(i18n::Key::PromptMasterKey)});
        if (platform::cancellation::requested()) {
            wipe(key_hex);
            return application::NoCredentials{};
        }
        application::Credentials creds{
            application::MasterKeyHex{std::move(key_hex)}};
        wipe(key_hex);
        return creds;
    }
    auto password = read_secret(
        "KASUMI_PASSWORD", std::string{i18n::tr(i18n::Key::PromptPassword)});
    if (platform::cancellation::requested()) {
        wipe(password);
        return application::NoCredentials{};
    }
    auto salt = read_secret("KASUMI_PASSWORD2",
                            std::string{i18n::tr(i18n::Key::PromptSalt)});
    if (platform::cancellation::requested()) {
        wipe(password);
        wipe(salt);
        return application::NoCredentials{};
    }
    application::Credentials creds{
        application::PasswordPair{std::move(password), std::move(salt)}};
    wipe(password);
    wipe(salt);
    return creds;
}

application::Credentials
for_profile(const application::ExecutionEnvironment& environment,
            std::string_view profile_name) {
    auto env_creds = from_environment();
    if (!std::holds_alternative<application::NoCredentials>(env_creds)) {
        return env_creds;
    }
    const auto profiles = application::list_profiles(environment);
    if (!profiles) {
        return application::NoCredentials{};
    }
    const auto it =
        std::ranges::find(*profiles, profile_name, &application::Profile::name);
    if (it == profiles->end() ||
        it->key_storage != application::KeyStorage::Memory) {
        return application::NoCredentials{};
    }
    auto password = read_secret(
        "KASUMI_PASSWORD", std::string{i18n::tr(i18n::Key::PromptPassword)});
    if (platform::cancellation::requested()) {
        wipe(password);
        return application::NoCredentials{};
    }
    auto salt = read_secret("KASUMI_PASSWORD2",
                            std::string{i18n::tr(i18n::Key::PromptSalt)});
    if (platform::cancellation::requested()) {
        wipe(password);
        wipe(salt);
        return application::NoCredentials{};
    }
    application::Credentials creds{
        application::PasswordPair{std::move(password), std::move(salt)}};
    wipe(password);
    wipe(salt);
    return creds;
}

application::PasswordPair read_password_pair() {
    return read_password_pair([](const std::string& prompt) {
        return read_secret(nullptr, prompt);
    });
}

application::PasswordPair read_password_pair(const SecretPrompt& prompt) {
    const auto confirmed = [&](const char* environment_name,
                               const std::string& first_prompt,
                               const std::string& confirmation_prompt,
                               const std::string& mismatch,
                               std::size_t minimum_size) {
        std::string accepted;
        if (const char* value = std::getenv(environment_name)) {
            accepted = value;
            return accepted;
        }
        while (!platform::cancellation::requested()) {
            auto first = prompt(first_prompt);
            if (platform::cancellation::requested()) {
                wipe(first);
                return accepted;
            }
            if (first.size() < minimum_size) {
                wipe(first);
                i18n::println(i18n::Key::PasswordTooShort, minimum_size);
                continue;
            }
            auto confirmation = prompt(confirmation_prompt);
            const bool matches =
                !platform::cancellation::requested() && (first == confirmation);
            wipe(confirmation);
            if (matches) {
                accepted = std::move(first);
                wipe(first);
                std::cout << '\n';
                return accepted;
            }
            wipe(first);
            if (platform::stdout_terminal().ansi) {
                std::cout << style::red << mismatch << style::reset << '\n';
            } else {
                std::cout << mismatch << '\n';
            }
        }
        return accepted;
    };

    auto password =
        confirmed("KASUMI_PASSWORD",
                  std::string{i18n::tr(i18n::Key::PromptPassword)},
                  std::string{i18n::tr(i18n::Key::PromptConfirmPassword)},
                  std::string{i18n::tr(i18n::Key::PasswordsDoNotMatch)},
                  application::minimum_password_size());
    if (platform::cancellation::requested()) {
        wipe(password);
        return application::PasswordPair{};
    }
    auto salt = confirmed("KASUMI_PASSWORD2",
                          std::string{i18n::tr(i18n::Key::PromptSalt)},
                          std::string{i18n::tr(i18n::Key::PromptConfirmSalt)},
                          std::string{i18n::tr(i18n::Key::SaltsDoNotMatch)},
                          application::minimum_password_salt_size());

    application::PasswordPair pair{std::move(password), std::move(salt)};
    wipe(password);
    wipe(salt);
    return pair;
}

} // namespace kasumi::cli::credentials
