#include "platform/folder_icon.hpp"

#if defined(__linux__)
#include "platform/private_storage.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <semaphore>
#include <spawn.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#endif

namespace kasumi::platform {

#if defined(__linux__)
namespace {

using private_storage::PrivateHandle;
using private_storage::RegularFileInput;

constexpr char kDecoder[] = "/usr/bin/ffmpeg";
constexpr std::uint64_t kMaxThumbnailBytes = 8ULL * 1024ULL * 1024ULL;

struct SpawnActions {
    posix_spawn_file_actions_t value{};
    bool ready = posix_spawn_file_actions_init(&value) == 0;

    ~SpawnActions() {
        if (ready)
            posix_spawn_file_actions_destroy(&value);
    }
};

bool wait_for_decoder(pid_t child) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds{5};
    int status = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto result = ::waitpid(child, &status, WNOHANG);
        if (result == child)
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (result < 0 && errno != EINTR)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    ::kill(child, SIGKILL);
    while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
    return false;
}

std::optional<ThumbnailResult> decode_fd(int input, std::uint32_t size) {
    if (::access(kDecoder, X_OK) != 0 || ::lseek(input, 0, SEEK_SET) < 0)
        return std::nullopt;
    static std::counting_semaphore<4> decoder_slots{4};
    decoder_slots.acquire();
    struct ReleaseSlot {
        std::counting_semaphore<4>& slots;
        ~ReleaseSlot() {
            slots.release();
        }
    } release_slot{decoder_slots};
    const PrivateHandle source{::fcntl(input, F_DUPFD_CLOEXEC, 3)};
    const PrivateHandle output{::memfd_create("kasumi-thumbnail", MFD_CLOEXEC)};
    const PrivateHandle sink{
        ::fcntl(static_cast<int>(output.value), F_DUPFD_CLOEXEC, 3)};
    if (source.value < 0 || sink.value < 0)
        return std::nullopt;

    SpawnActions actions;
    if (!actions.ready ||
        posix_spawn_file_actions_adddup2(&actions.value,
                                         static_cast<int>(source.value),
                                         STDIN_FILENO) != 0 ||
        posix_spawn_file_actions_adddup2(
            &actions.value, static_cast<int>(sink.value), STDOUT_FILENO) != 0 ||
        posix_spawn_file_actions_addopen(
            &actions.value, STDERR_FILENO, "/dev/null", O_WRONLY, 0) != 0 ||
        posix_spawn_file_actions_addclosefrom_np(&actions.value, 3) != 0) {
        return std::nullopt;
    }

    const auto dimension = std::to_string(std::clamp(size, 1U, 1400U));
    const std::string scale = "scale=w='min(iw," + dimension + ")':h='min(ih," +
                              dimension +
                              ")':force_original_aspect_ratio=decrease";
    // Only self-contained containers are admitted. The seekable input is an
    // already-open file descriptor; network and playlist protocols are absent.
    const std::array arguments{
        kDecoder,
        "-nostdin",
        "-loglevel",
        "error",
        "-max_alloc",
        "67108864",
        "-filter_threads",
        "1",
        "-threads",
        "1",
        "-max_pixels",
        "16777216",
        "-format_whitelist",
        "bmp_pipe,png_pipe,jpeg_pipe,webp_pipe,gif,gif_pipe,ico,tiff_pipe,"
        "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,ogg,avi,mpeg,mpegts,asf,flv",
        "-protocol_whitelist",
        "fd",
        "-i",
        "fd:",
        "-map",
        "0:v:0",
        "-an",
        "-sn",
        "-dn",
        "-frames:v",
        "1",
        "-vf",
        scale.c_str(),
        "-threads",
        "1",
        "-c:v",
        "png",
        "-fs",
        "8388608",
        "-f",
        "image2pipe",
        "pipe:1"};
    std::array<char*, arguments.size() + 1> argv{};
    std::ranges::transform(arguments, argv.begin(), [](const char* value) {
        // posix_spawn takes a mutable pointer array and leaves strings intact.
        return const_cast<char*>(value);
    });
    char locale[] = "LC_ALL=C";
    char* env[] = {locale, nullptr};
    pid_t child{};
    if (::posix_spawn(
            &child, kDecoder, &actions.value, nullptr, argv.data(), env) != 0 ||
        !wait_for_decoder(child)) {
        return std::nullopt;
    }
    struct stat stat_buffer{};
    if (::fstat(static_cast<int>(output.value), &stat_buffer) != 0 ||
        stat_buffer.st_size <= 0 ||
        static_cast<std::uint64_t>(stat_buffer.st_size) > kMaxThumbnailBytes) {
        return std::nullopt;
    }
    const auto length = static_cast<std::uint64_t>(stat_buffer.st_size);
    auto result = ThumbnailResult{
        .bytes = std::vector<std::uint8_t>(static_cast<std::size_t>(length)),
        .mime = "image/png",
    };
    RegularFileInput produced{
        .handle = PrivateHandle{::fcntl(
            static_cast<int>(output.value), F_DUPFD_CLOEXEC, 3)},
        .size = length,
    };
    if (produced.handle.value < 0 ||
        !private_storage::seek_regular_file(produced, 0) ||
        !private_storage::read_regular_file_exact(produced, result.bytes)) {
        return std::nullopt;
    }
    return result;
}

} // namespace
#endif

bool media_thumbnail_decoder_available() noexcept {
#if defined(__linux__)
    return ::access(kDecoder, X_OK) == 0;
#else
    return false;
#endif
}

std::optional<ThumbnailResult>
decode_media_thumbnail(const private_storage::RegularFileInput& input,
                       std::uint32_t max_dimension) {
#if defined(__linux__)
    return decode_fd(static_cast<int>(input.handle.value), max_dimension);
#else
    static_cast<void>(input);
    static_cast<void>(max_dimension);
    return std::nullopt;
#endif
}

std::optional<ThumbnailResult>
decode_media_thumbnail(std::span<const std::uint8_t> encoded_media,
                       std::uint32_t max_dimension) {
#if defined(__linux__)
    const PrivateHandle input{::memfd_create("kasumi-media", MFD_CLOEXEC)};
    if (input.value < 0)
        return std::nullopt;
    while (!encoded_media.empty()) {
        const auto count = ::write(static_cast<int>(input.value),
                                   encoded_media.data(),
                                   encoded_media.size());
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return std::nullopt;
        encoded_media = encoded_media.subspan(static_cast<std::size_t>(count));
    }
    return decode_fd(static_cast<int>(input.value), max_dimension);
#else
    static_cast<void>(encoded_media);
    static_cast<void>(max_dimension);
    return std::nullopt;
#endif
}

} // namespace kasumi::platform
