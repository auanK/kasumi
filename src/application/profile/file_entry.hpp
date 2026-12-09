#pragma once

#include <cstdint>
#include <filesystem>
#include <system_error>

namespace kasumi::application::profile_detail {

enum class EntryState {
    Absent,
    Present,
    Error
};

struct EntryInfo {
    EntryState state = EntryState::Error;
    bool directory = false;
    bool regular = false;
    bool link = false;
    std::uintmax_t size = 0;
};

inline bool is_plain_dir(const EntryInfo& info) noexcept {
    return info.state == EntryState::Present && info.directory && !info.link;
}

inline bool is_plain_file(const EntryInfo& info) noexcept {
    return info.state == EntryState::Present && info.regular && !info.link;
}

inline bool path_missing(const std::error_code& error) noexcept {
    return error == std::errc::no_such_file_or_directory;
}

bool has_reparse_point(const std::filesystem::path& path) noexcept;
EntryInfo query_entry(const std::filesystem::path& path);

} // namespace kasumi::application::profile_detail
