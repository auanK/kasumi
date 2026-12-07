#include "core/node.hpp"
#include "core/wire.hpp"

#include <algorithm>
#include <array>
#include <blake3.h>
#include <cstdlib>
#include <memory>
#include <utf8proc.h>
#include <utility>
#include <vector>

namespace kasumi {

static_assert(UTF8PROC_VERSION_MAJOR == 2);
static_assert(UTF8PROC_VERSION_MINOR == 11);
static_assert(UTF8PROC_VERSION_PATCH == 3);
static_assert(BLAKE3_OUT_LEN == HASH_SIZE);

namespace {

bool is_windows_reserved_device_name(std::string_view base) noexcept {
    if (base.size() < 3 || base.size() > 5) {
        return false;
    }
    const auto ascii_lower = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    };
    const char c0 = ascii_lower(base[0]);
    const char c1 = ascii_lower(base[1]);
    const char c2 = ascii_lower(base[2]);
    const bool com_or_lpt = (c0 == 'c' && c1 == 'o' && c2 == 'm') ||
                            (c0 == 'l' && c1 == 'p' && c2 == 't');

    if (base.size() == 3) {
        return (c0 == 'c' && c1 == 'o' && c2 == 'n') ||
               (c0 == 'p' && c1 == 'r' && c2 == 'n') ||
               (c0 == 'a' && c1 == 'u' && c2 == 'x') ||
               (c0 == 'n' && c1 == 'u' && c2 == 'l');
    }
    if (!com_or_lpt) {
        return false;
    }
    if (base.size() == 4) {
        return base[3] >= '1' && base[3] <= '9';
    }
    const auto b3 = static_cast<unsigned char>(base[3]);
    const auto b4 = static_cast<unsigned char>(base[4]);
    return b3 == 0xC2 && (b4 == 0xB9 || b4 == 0xB2 || b4 == 0xB3);
}

} // namespace

bool valid_logical_path_component(std::string_view name) noexcept {
    if (name.empty() || name == "." || name == ".." ||
        name.size() > maximum_logical_component_length) {
        return false;
    }

    if (name.back() == '.' || name.back() == ' ') {
        return false;
    }

    const auto* ptr = reinterpret_cast<const utf8proc_uint8_t*>(name.data());
    auto remaining = static_cast<utf8proc_ssize_t>(name.size());
    while (remaining > 0) {
        utf8proc_int32_t codepoint = 0;
        const utf8proc_ssize_t bytes_read =
            utf8proc_iterate(ptr, remaining, &codepoint);
        if (bytes_read <= 0 ||
            (codepoint <= 0x7F &&
             (codepoint < 0x20 || codepoint == 0x7F ||
              std::string_view{"<>:\"/\\|?*"}.find(
                  static_cast<char>(codepoint)) != std::string_view::npos))) {
            return false;
        }
        ptr += bytes_read;
        remaining -= bytes_read;
    }

    const auto dot = name.find('.');
    const auto base =
        dot == std::string_view::npos ? name : name.substr(0, dot);
    return !is_windows_reserved_device_name(base);
}

bool valid_logical_path(std::string_view path) noexcept {
    if (path.empty() || path.front() == '/' || path.back() == '/') {
        return false;
    }
    std::size_t start = 0;
    while (start < path.size()) {
        const auto slash = path.find('/', start);
        const auto component =
            path.substr(start,
                        slash == std::string_view::npos ? path.size() - start
                                                        : slash - start);
        if (!valid_logical_path_component(component)) {
            return false;
        }
        if (slash == std::string_view::npos) {
            break;
        }
        start = slash + 1;
    }
    return true;
}

std::string portable_case_key(std::string_view logical_path) {
    std::string key;
    key.reserve(logical_path.size());

    auto append_fallback = [&](std::string_view segment) {
        const auto* ptr =
            reinterpret_cast<const utf8proc_uint8_t*>(segment.data());
        utf8proc_ssize_t remaining =
            static_cast<utf8proc_ssize_t>(segment.size());
        while (remaining > 0) {
            utf8proc_int32_t codepoint = 0;
            const utf8proc_ssize_t bytes_read =
                utf8proc_iterate(ptr, remaining, &codepoint);
            if (bytes_read <= 0) {
                key.push_back(static_cast<char>(*ptr));
                ptr += 1;
                remaining -= 1;
                continue;
            }
            ptr += bytes_read;
            remaining -= bytes_read;
            const utf8proc_int32_t lower = utf8proc_tolower(codepoint);
            utf8proc_uint8_t encoded[4];
            const utf8proc_ssize_t encoded_bytes =
                utf8proc_encode_char(lower, encoded);
            if (encoded_bytes > 0) {
                key.append(reinterpret_cast<const char*>(encoded),
                           static_cast<std::size_t>(encoded_bytes));
            } else {
                key.append(reinterpret_cast<const char*>(ptr - bytes_read),
                           static_cast<std::size_t>(bytes_read));
            }
        }
    };

    std::size_t start = 0;
    while (start <= logical_path.size()) {
        if (start > 0) {
            key.push_back('/');
        }
        const auto slash = logical_path.find('/', start);
        const auto segment = logical_path.substr(
            start,
            slash == std::string_view::npos ? logical_path.size() - start
                                            : slash - start);
        if (!segment.empty()) {
            utf8proc_uint8_t* mapped = nullptr;
            const utf8proc_ssize_t mapped_bytes = utf8proc_map(
                reinterpret_cast<const utf8proc_uint8_t*>(segment.data()),
                static_cast<utf8proc_ssize_t>(segment.size()),
                &mapped,
                static_cast<utf8proc_option_t>(
                    UTF8PROC_STABLE | UTF8PROC_COMPOSE | UTF8PROC_CASEFOLD));
            std::unique_ptr<utf8proc_uint8_t, decltype(&std::free)> guard{
                mapped, &std::free};
            if (mapped_bytes >= 0 && mapped != nullptr) {
                key.append(reinterpret_cast<const char*>(mapped),
                           static_cast<std::size_t>(mapped_bytes));
            } else {
                append_fallback(segment);
            }
        }
        if (slash == std::string_view::npos) {
            break;
        }
        start = slash + 1;
    }
    return key;
}

std::string_view unicode_version() noexcept {
    return utf8proc_unicode_version();
}

std::string make_conflict_path(std::string_view original_path,
                               std::string_view suffix) {
    const auto parent = row_parent(original_path);
    const auto orig_name = row_name(original_path);

    const std::size_t suffix_len =
        std::min(suffix.size(), maximum_logical_component_length);

    auto truncate_utf8 = [](std::string_view s,
                            std::size_t max_bytes) -> std::string_view {
        if (s.size() <= max_bytes) {
            return s;
        }
        std::size_t len = max_bytes;
        while (len > 0 && (static_cast<unsigned char>(s[len]) & 0xC0) == 0x80) {
            --len;
        }
        return s.substr(0, len);
    };

    auto suffix_part = truncate_utf8(suffix, suffix_len);
    const std::size_t unprefixed_orig_len =
        maximum_logical_component_length - suffix_part.size();
    auto orig_truncated = truncate_utf8(orig_name, unprefixed_orig_len);
    std::string candidate_name =
        std::string(orig_truncated) + std::string(suffix_part);

    const auto dot = candidate_name.find('.');
    const auto base = dot == std::string_view::npos
                          ? std::string_view(candidate_name)
                          : std::string_view(candidate_name).substr(0, dot);
    if (is_windows_reserved_device_name(base)) {
        const std::size_t max_with_prefix =
            maximum_logical_component_length - 1;
        suffix_part =
            truncate_utf8(suffix, std::min(suffix.size(), max_with_prefix));
        const std::size_t safe_max_orig_len =
            max_with_prefix - suffix_part.size();
        orig_truncated = truncate_utf8(orig_name, safe_max_orig_len);
        candidate_name =
            "_" + std::string(orig_truncated) + std::string(suffix_part);
    }

    if (parent.empty()) {
        return candidate_name;
    }
    return std::string(parent) + '/' + candidate_name;
}

bool path_less(std::string_view left, std::string_view right) {
    std::size_t left_offset = 0;
    std::size_t right_offset = 0;
    while (true) {
        const auto left_end = left.find('/', left_offset);
        const auto right_end = right.find('/', right_offset);
        const auto left_part = left.substr(left_offset, left_end - left_offset);
        const auto right_part =
            right.substr(right_offset, right_end - right_offset);
        if (left_part < right_part)
            return true;
        if (right_part < left_part)
            return false;
        if (left_end == std::string_view::npos ||
            right_end == std::string_view::npos)
            return right_end != std::string_view::npos;
        left_offset = left_end + 1;
        right_offset = right_end + 1;
    }
}

bool valid_snapshot(const Snapshot& snapshot, bool allow_empty) {
    if (snapshot.rows.empty()) {
        return allow_empty;
    }

    const auto& root = snapshot.rows.front();
    if (!root.path.empty() || !root.is_directory) {
        return false;
    }

    std::vector<std::string> case_keys;
    case_keys.reserve(snapshot.rows.size());
    case_keys.push_back(portable_case_key(root.path));
    std::vector<std::string_view> directories{root.path};

    for (std::size_t index = 1; index < snapshot.rows.size(); ++index) {
        const auto& row = snapshot.rows[index];
        if (!path_less(snapshot.rows[index - 1].path, row.path) ||
            !valid_logical_path(row.path)) {
            return false;
        }
        const auto parent = row_parent(row.path);
        while (!directories.empty() && directories.back() != parent) {
            directories.pop_back();
        }
        if (directories.empty()) {
            return false;
        }
        if (row.is_directory) {
            directories.push_back(row.path);
        }
        case_keys.push_back(portable_case_key(row.path));
    }

    std::ranges::sort(case_keys);
    if (std::ranges::adjacent_find(case_keys) != case_keys.end()) {
        return false;
    }

    return true;
}

const NodeRow* find_row(const Snapshot& snapshot, std::string_view path) {
    const auto row = std::ranges::lower_bound(
        snapshot.rows, path, path_less, &NodeRow::path);
    return row != snapshot.rows.end() && row->path == path ? &*row : nullptr;
}

NodeRow* find_row(Snapshot& snapshot, std::string_view path) {
    return const_cast<NodeRow*>(find_row(std::as_const(snapshot), path));
}

bool is_descendant(std::string_view path, std::string_view parent) {
    if (parent.empty())
        return !path.empty();
    return path.size() > parent.size() && path.starts_with(parent) &&
           path[parent.size()] == '/';
}

std::string_view row_name(std::string_view path) {
    const auto separator = path.rfind('/');
    return separator == std::string_view::npos ? path
                                               : path.substr(separator + 1);
}

std::string_view row_parent(std::string_view path) {
    const auto separator = path.rfind('/');
    return separator == std::string_view::npos ? std::string_view{}
                                               : path.substr(0, separator);
}

void finalize_snapshot(Snapshot& snapshot) {
    std::ranges::sort(snapshot.rows, path_less, &NodeRow::path);
    std::vector<std::size_t> directories;
    std::vector<blake3_hasher> states;
    const auto init_dir_hasher = [](blake3_hasher& state) {
        blake3_hasher_init(&state);
        static constexpr char domain[] = "KASUMI_K2_DIR_V2";
        blake3_hasher_update(&state, domain, sizeof(domain));
    };
    const auto append = [&](blake3_hasher& state, const NodeRow& row) {
        const auto name = row_name(row.path);
        std::array<std::byte, sizeof(std::uint32_t)> len_le{};
        wire::encode_le<std::uint32_t>(
            static_cast<std::uint32_t>(name.size()), len_le.data());
        blake3_hasher_update(&state, len_le.data(), len_le.size());
        blake3_hasher_update(&state, name.data(), name.size());
        const std::uint8_t is_dir = row.is_directory ? 1U : 0U;
        blake3_hasher_update(&state, &is_dir, sizeof(is_dir));
        blake3_hasher_update(&state, row.hash.data(), row.hash.size());
    };
    const auto close = [&] {
        auto& row = snapshot.rows[directories.back()];
        blake3_hasher_finalize(&states.back(),
                               reinterpret_cast<uint8_t*>(row.hash.data()),
                               row.hash.size());
        directories.pop_back();
        states.pop_back();
        if (!states.empty()) {
            append(states.back(), row);
            snapshot.rows[directories.back()].size += row.size;
        }
    };

    for (std::size_t i = 0; i < snapshot.rows.size(); ++i) {
        auto& row = snapshot.rows[i];
        while (!directories.empty() &&
               row_parent(row.path) != snapshot.rows[directories.back()].path)
            close();
        if (row.is_directory) {
            row.size = 0;
            directories.push_back(i);
            states.emplace_back();
            init_dir_hasher(states.back());
        } else if (!states.empty()) {
            append(states.back(), row);
            snapshot.rows[directories.back()].size += row.size;
        }
    }
    while (!directories.empty())
        close();
}

} // namespace kasumi
