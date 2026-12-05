#pragma once

#include "cli/i18n.hpp"

#include <array>
#include <string>
#include <string_view>
#include <utility>

namespace kasumi::cli {

template <typename Enum, std::size_t N>
constexpr i18n::Key
enum_key(Enum value,
         const std::array<std::pair<Enum, i18n::Key>, N>& table,
         i18n::Key fallback) noexcept {
    for (const auto& [candidate, key] : table) {
        if (candidate == value) {
            return key;
        }
    }
    return fallback;
}

template <typename Enum, std::size_t N>
std::string_view enum_tr(Enum value,
                         const std::array<std::pair<Enum, i18n::Key>, N>& table,
                         i18n::Key fallback) {
    return i18n::tr(enum_key(value, table, fallback));
}

std::string single_line_text(std::string_view text);

} // namespace kasumi::cli
