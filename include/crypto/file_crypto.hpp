#ifndef KASUMI_CRYPTO_FILE_CRYPTO_HPP
#define KASUMI_CRYPTO_FILE_CRYPTO_HPP

#include "core/hasher.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/physical_hash.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kasumi::crypto {

// Maximum plaintext size of each authenticated chunk in Protocol K2 (1 MiB).
inline constexpr std::size_t CHUNK_SIZE = 1U * 1024U * 1024U;

// Fixed key, nonce, prefix, and MAC sizes for the encrypted format.
inline constexpr std::size_t NONCE_SIZE = 24;
inline constexpr std::size_t MAC_SIZE = 16;
inline constexpr std::size_t CHUNK_PREFIX_SIZE = 5;
inline constexpr std::size_t FILE_MAGIC_SIZE = 8;
inline constexpr std::size_t FILE_HEADER_SIZE =
    FILE_MAGIC_SIZE + 1 + NONCE_SIZE + sizeof(std::uint64_t) + MAC_SIZE;
inline constexpr std::size_t MAXIMUM_AUX_FILENAME_BYTES = 255U;
inline constexpr std::size_t LOOSE_HEADER_PREFIX_SIZE = 6U;
inline constexpr std::size_t MAX_LOOSE_HEADER_SIZE =
    LOOSE_HEADER_PREFIX_SIZE + MAXIMUM_AUX_FILENAME_BYTES;

enum class FilePurpose : std::uint8_t {
    LooseFile = 0,
    Chunk = 1,
    Anchor = 2,
    Pack = 3,
    History = 4,
    Head = 5,
    Activity = 6,
};

struct FileHeaderInfo {
    FilePurpose purpose = FilePurpose::LooseFile;
    std::uint64_t envelope_plaintext_size = 0;
    bool authenticated = false;
};

// Metadata computed during file encryption.
struct EncryptionResult {
    // BLAKE3 hash of the original plaintext content.
    Hash plaintext_hash{};
    // Original plaintext size in bytes.
    std::uint64_t plaintext_size = 0;
    physical::Digest ciphertext_digest;
};

// Validates an auxiliary filename (<= 255 bytes, valid UTF-8, no control chars
// or path separators).
bool is_valid_aux_filename(std::string_view name) noexcept;

// Extracts a safe UTF-8 auxiliary basename (<= 255 bytes) from a logical path.
std::string sanitize_aux_filename(std::string_view logical_path);

// Encodes and decodes KLOS v2 auxiliary filename headers for loose files.
std::vector<std::uint8_t> encode_loose_header(std::string_view aux_filename);
bool decode_loose_header(std::span<const std::uint8_t> bytes,
                         std::string& out_aux_filename,
                         std::size_t& out_header_size);

// Inspects a KASUMI v2 object header without reading the full payload; when
// master_key is provided, verifies header_mac and sets authenticated.
std::optional<FileHeaderInfo> inspect_file_header(
    const std::filesystem::path& input_path,
    std::optional<std::span<const std::uint8_t, KEY_SIZE>> master_key =
        std::nullopt);

// Upper-bound encoded size (header + uncompressed chunk framing and MACs);
// rejects overflow. Compressed chunks are smaller than this bound.
std::optional<std::uint64_t>
encoded_file_size(std::uint64_t plaintext_size) noexcept;

// Encrypts and authenticates an in-memory buffer using KASUMI K2 framing with
// a caller-provided base nonce.
std::optional<std::vector<std::uint8_t>>
encrypt_bytes_deterministic(std::span<const std::uint8_t> plaintext,
                            std::span<const std::uint8_t, KEY_SIZE> master_key,
                            FilePurpose purpose,
                            std::span<const std::uint8_t, NONCE_SIZE> base_nonce);

// Encrypts and authenticates an in-memory buffer using KASUMI K2 framing.
std::optional<std::vector<std::uint8_t>>
encrypt_bytes(std::span<const std::uint8_t> plaintext,
              std::span<const std::uint8_t, KEY_SIZE> master_key,
              FilePurpose purpose = FilePurpose::LooseFile);

// Authenticates and decrypts an in-memory KASUMI K2 buffer.
std::optional<std::vector<std::uint8_t>>
decrypt_bytes(std::span<const std::uint8_t> ciphertext,
              std::span<const std::uint8_t, KEY_SIZE> master_key,
              FilePurpose purpose = FilePurpose::LooseFile);

// Encrypts and computes hashes; removes partial output on failure.
// For FilePurpose::LooseFile, prepends authenticated KLOS v2 metadata while
// keeping EncryptionResult::{plaintext_hash, plaintext_size} over raw bytes.
std::optional<EncryptionResult>
encrypt_file_with_hashes(const std::filesystem::path& input_path,
                         const std::filesystem::path& output_path,
                         std::span<const std::uint8_t, KEY_SIZE> master_key,
                         FilePurpose purpose = FilePurpose::LooseFile,
                         std::string* error_detail = nullptr,
                         std::string_view aux_filename = {});

// Streams and encrypts a [offset, offset + length) file slice using KASUMI K2
// framing, verifying its plaintext BLAKE3 before publishing output_path.
std::optional<EncryptionResult>
encrypt_file_slice(const std::filesystem::path& input_path,
                   std::uint64_t offset,
                   std::uint64_t length,
                   const Hash& expected_slice_hash,
                   const std::filesystem::path& output_path,
                   std::span<const std::uint8_t, KEY_SIZE> master_key,
                   FilePurpose purpose = FilePurpose::Chunk,
                   std::string* error_detail = nullptr);

// Encrypts with chunk-level authentication; removes partial output on failure.
bool encrypt_file(const std::filesystem::path& input_path,
                  const std::filesystem::path& output_path,
                  std::span<const std::uint8_t, KEY_SIZE> master_key,
                  FilePurpose purpose = FilePurpose::LooseFile,
                  std::string_view aux_filename = {});

using DecryptedSink = std::function<bool(std::span<const std::uint8_t>)>;

// Authenticates and decrypts the file; removes partial output on failure.
// For FilePurpose::LooseFile, strips KLOS v2 framing and optionally outputs the
// authenticated auxiliary filename.
bool decrypt_file(const std::filesystem::path& input_path,
                  const std::filesystem::path& output_path,
                  std::span<const std::uint8_t, KEY_SIZE> master_key,
                  FilePurpose purpose = FilePurpose::LooseFile,
                  std::string* out_aux_filename = nullptr);

// Streams and authenticates a KASUMI K2 encrypted regular file directly into
// sink without creating a plaintext scratch file; verifies optional size and
// BLAKE3 digest when supplied.
bool decrypt_file_to_sink(
    const std::filesystem::path& input_path,
    std::span<const std::uint8_t, KEY_SIZE> master_key,
    const DecryptedSink& sink,
    FilePurpose purpose = FilePurpose::LooseFile,
    std::optional<std::uint64_t> expected_plaintext_size = std::nullopt,
    const Hash* expected_plaintext_hash = nullptr,
    std::string* out_aux_filename = nullptr);

} // namespace kasumi::crypto

#endif
