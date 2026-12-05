#ifndef KASUMI_APPLICATION_LOCAL_ROOTS_HPP
#define KASUMI_APPLICATION_LOCAL_ROOTS_HPP

#include "platform/path.hpp"
#include "runtime/resolver.hpp"

#include <expected>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <utility>

namespace kasumi::application {

// Wraps the synchronized user directory for a profile.
struct LocalRoots {
    std::filesystem::path local_dir;

    LocalRoots() = default;
    LocalRoots(std::filesystem::path local) : local_dir(std::move(local)) {
    }

    static LocalRoots from_runtime(const runtime::RuntimeData& runtime_data) {
        return LocalRoots{runtime_data.local_dir};
    }

    std::filesystem::path resolve(std::string_view logical_path) const {
        return logical_path.empty()
                   ? local_dir
                   : (local_dir / platform::path::from_utf8(logical_path));
    }

    std::filesystem::path resolve(const std::filesystem::path& relative) const {
        return relative.empty() ? local_dir : (local_dir / relative);
    }
};

enum class LocalPathErrorCode {
    UnsafePath,
    Io
};

struct LocalPathError {
    LocalPathErrorCode code;
    std::string detail;
    std::filesystem::path path;
};

std::expected<std::filesystem::file_status, LocalPathError>
read_local_path_status(const std::filesystem::path& path);

// Rejects escape paths and linked components. A caller may authorize an
// existing non-directory parent that its plan will replace before use.
std::expected<std::filesystem::path, LocalPathError>
resolve_local_path(const std::filesystem::path& local_root,
                   const std::filesystem::path& relative,
                   const std::function<bool(const std::filesystem::path&)>&
                       allow_blocked_parent = {});

} // namespace kasumi::application

#endif
