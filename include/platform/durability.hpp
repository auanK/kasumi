#ifndef KASUMI_PLATFORM_DURABILITY_HPP
#define KASUMI_PLATFORM_DURABILITY_HPP

#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace kasumi::platform::durability {

// Flushes file data to durable storage.
std::expected<void, std::string> sync_file(const std::filesystem::path& path);

// Flushes parent directory when supported by the platform.
std::expected<void, std::string>
sync_parent_directory(const std::filesystem::path& path);

// Atomically replaces target with source.
std::expected<void, std::string>
replace_atomically(const std::filesystem::path& source,
                   const std::filesystem::path& target);

enum class ExistingTarget {
    Reject,
    Replace
};

// Atomic rename on one filesystem. Caller flushes affected directories.
std::expected<void, std::string>
move_regular_file(const std::filesystem::path& source,
                  const std::filesystem::path& target,
                  ExistingTarget existing);

// Moves a regular sibling file without replacing target; caller flushes data
// before and its parent after. Failure never cleans up target.
std::expected<void, std::error_code>
install_without_overwrite(const std::filesystem::path& source,
                          const std::filesystem::path& target);

// Atomically installs a directory on the same filesystem if target is absent.
// The caller flushes the destination parent after publication.
std::expected<void, std::string>
install_directory_without_overwrite(const std::filesystem::path& source,
                                    const std::filesystem::path& target);

// Renames a physical directory to an absent sibling; caller syncs its parent.
std::expected<void, std::string>
retire_directory(const std::filesystem::path& source,
                 const std::filesystem::path& target);

} // namespace kasumi::platform::durability

#endif
