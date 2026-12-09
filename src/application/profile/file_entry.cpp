#include "application/profile/file_entry.hpp"

#ifdef KASUMI_MUTATION_FAULT_TESTS
#include "application/profile_fault_test.hpp"
#endif

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace kasumi::application::profile_detail {

bool has_reparse_point(const std::filesystem::path& path) noexcept {
#if defined(_WIN32)
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = GetLastError();
        return code != ERROR_FILE_NOT_FOUND && code != ERROR_PATH_NOT_FOUND;
    }
    return (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    static_cast<void>(path);
    return false;
#endif
}

// Filesystem presence must be distinguished from access errors: an unreadable
// artifact is never treated as absent.
EntryInfo query_entry(const std::filesystem::path& path) {
#ifdef KASUMI_MUTATION_FAULT_TESTS
    if (fault_test::g_inspect_fault_stage ==
            fault_test::InspectFaultStage::FailMetadataQuery &&
        fault_test::g_inspect_fault_path == path) {
        return EntryInfo{.state = EntryState::Error};
    }
#endif
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (path_missing(error) ||
        (!error && status.type() == std::filesystem::file_type::not_found)) {
        return EntryInfo{.state = EntryState::Absent};
    }
    if (error) {
        return EntryInfo{.state = EntryState::Error};
    }
    EntryInfo info{.state = EntryState::Present,
                   .directory = std::filesystem::is_directory(status),
                   .regular = std::filesystem::is_regular_file(status),
                   .link = std::filesystem::is_symlink(status)};
    if (!info.link && has_reparse_point(path)) {
        info.link = true;
    }
    if (info.regular) {
        error.clear();
        const auto size = std::filesystem::file_size(path, error);
        if (error) {
            return EntryInfo{.state = EntryState::Error};
        }
        info.size = size;
    }
    return info;
}

} // namespace kasumi::application::profile_detail
