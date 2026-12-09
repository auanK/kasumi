#ifndef KASUMI_CRYPTO_PHYSICAL_HASH_HPP
#define KASUMI_CRYPTO_PHYSICAL_HASH_HPP

#include <array>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace kasumi::crypto::physical {

enum class Algorithm : std::uint8_t {
    Sha256,
    Blake3,
    Dropbox,
    Sha1,
    Md5,
    QuickXor
};

// Describes the complete encrypted envelope, including its authenticated
// header.
struct Digest {
    Algorithm algorithm = Algorithm::Sha256;
    std::string hex;
    std::uint64_t size = 0;
};

constexpr std::string_view algorithm_name(Algorithm algorithm) noexcept {
    switch (algorithm) {
        case Algorithm::Sha256:
            return "sha256";
        case Algorithm::Blake3:
            return "blake3";
        case Algorithm::Dropbox:
            return "dropbox";
        case Algorithm::Sha1:
            return "sha1";
        case Algorithm::Md5:
            return "md5";
        case Algorithm::QuickXor:
            return "quickxor";
    }
    return {};
}

// Incremental state for SHA-256 computation.
struct Sha256State {
    // Internal state words of the algorithm.
    std::array<std::uint32_t, 8> hash{};
    // Unprocessed partial block.
    std::array<std::uint8_t, 64> block{};
    // Total number of bytes processed.
    std::uint64_t size = 0;
    // Number of valid bytes in block.
    std::size_t buffered = 0;
};

// Creates an empty SHA-256 state.
Sha256State sha256_init() noexcept;

// Appends bytes to the SHA-256 computation.
void sha256_update(Sha256State& state,
                   std::span<const std::uint8_t> bytes) noexcept;

// Finalizes a copy of the state and returns the hexadecimal digest.
std::string sha256_finish(Sha256State state);

// Captures the algorithm, digest and byte count from the same hash stream.
Digest ciphertext_digest(const Sha256State& state);

// Accepts only "sha256".
std::expected<std::string, std::string>
hash_file(const std::filesystem::path& path, std::string_view algorithm);

} // namespace kasumi::crypto::physical

#endif
