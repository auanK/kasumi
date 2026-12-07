#include "crypto/pack.hpp"

#include "core/wire.hpp"
#include "crypto/content.hpp"
#include "crypto/physical_hash.hpp"
#include "crypto/secure_memory.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "platform/random.hpp"

#include <algorithm>
#include <array>
#include <blake3.h>
#include <cstring>
#include <fstream>
#include <limits>
#include <system_error>
#include <vector>

namespace kasumi::crypto::pack {
namespace {

inline constexpr std::array<std::uint8_t, 4> kpak_magic{'K', 'P', 'A', 'K'};
inline constexpr std::uint8_t kpak_version = 2;
inline constexpr std::size_t kpak_header_size = 9;
inline constexpr std::size_t kpak_fixed_entry_size = HASH_SIZE + 9;

inline constexpr std::array<std::uint8_t, 4> kanc_magic{'K', 'A', 'N', 'C'};
inline constexpr std::uint8_t kanc_version = 2;
inline constexpr std::size_t kanc_fixed_header_size =
    6 + HASH_SIZE + sizeof(std::uint64_t) + 2 * sizeof(std::uint32_t);
inline constexpr std::size_t kanc_chunk_entry_size = HASH_SIZE + sizeof(std::uint32_t);

const std::array<std::uint64_t, 256>& fastcdc_gear_table() noexcept {
    static const auto table = []() {
        std::array<std::uint64_t, 256> result{};
        constexpr std::string_view seed = "KASUMI_FASTCDC_GEAR_V1";
        std::array<std::uint8_t, 256 * sizeof(std::uint64_t)> raw{};
        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, seed.data(), seed.size());
        blake3_hasher_finalize(&hasher, raw.data(), raw.size());
        for (std::size_t i = 0; i < result.size(); ++i) {
            result[i] = wire::decode_le<std::uint64_t>(
                raw.data() + i * sizeof(std::uint64_t));
        }
        return result;
    }();
    return table;
}

bool scan_fastcdc_range(std::span<const std::uint8_t> bytes,
                        std::size_t& pos,
                        std::size_t end,
                        std::uint64_t& fingerprint,
                        std::uint64_t mask,
                        const std::array<std::uint64_t, 256>& gear) noexcept {
    while (end - pos >= 2) {
        const auto first_gear = gear[bytes[pos]];
        const auto first = (fingerprint << 1) + first_gear;
        const auto second =
            (fingerprint << 2) + (first_gear << 1) + gear[bytes[pos + 1]];
        const bool cut_first = (first & mask) == 0;
        const bool cut_second = (second & mask) == 0;
        if (cut_first | cut_second) {
            fingerprint = cut_first ? first : second;
            pos += cut_first ? 1 : 2;
            return true;
        }
        fingerprint = second;
        pos += 2;
    }
    if (pos == end) {
        return false;
    }
    fingerprint = (fingerprint << 1) + gear[bytes[pos++]];
    return (fingerprint & mask) == 0;
}

Hash hash_span(std::span<const std::uint8_t> bytes) noexcept {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    secure_memory::WipeGuard guard{hasher};
    if (!bytes.empty()) {
        blake3_hasher_update(&hasher, bytes.data(), bytes.size());
    }
    Hash digest{};
    blake3_hasher_finalize(
        &hasher, reinterpret_cast<std::uint8_t*>(digest.data()), digest.size());
    return digest;
}

std::expected<physical::Digest, std::string>
write_ciphertext_atomically(const std::filesystem::path& output_path,
                            std::span<const std::uint8_t> ciphertext) {
    if (output_path.empty()) {
        return std::unexpected("output path is empty");
    }
    const auto target_path = output_path.has_parent_path()
                                 ? output_path
                                 : (std::filesystem::path(".") / output_path);
    std::error_code ec;
    const auto dest_status = std::filesystem::symlink_status(target_path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
        return std::unexpected("failed to inspect output path: " +
                               ec.message());
    }
    if (!ec &&
        (std::filesystem::is_directory(dest_status) ||
         std::filesystem::is_symlink(dest_status) ||
         platform::private_storage::is_reparse_or_symlink(target_path))) {
        return std::unexpected("output path is an invalid directory or link");
    }

    auto sha = physical::sha256_init();
    physical::sha256_update(sha, ciphertext);
    auto digest = physical::ciphertext_digest(sha);

    platform::private_storage::PrivateOutputFile temp_file;
    bool reserved = false;
    for (std::size_t attempt = 0; attempt < 32; ++attempt) {
        auto id = platform::random::hex_id();
        if (!id) {
            return std::unexpected("failed to generate temporary file id");
        }
        const auto candidate =
            target_path.native().size() + 16 < 260
                ? platform::path::temporary_sibling_path(
                      target_path, ".k_", "." + id->substr(0, 8))
                : target_path.parent_path() /
                      platform::path::from_utf8(".k_" + id->substr(0, 16));
        auto created =
            platform::private_storage::create_private_file(candidate);
        if (created) {
            temp_file = std::move(*created);
            reserved = true;
            break;
        }
        if (!created.error().is_collision) {
            return std::unexpected(created.error().message);
        }
    }
    if (!reserved) {
        return std::unexpected("failed to reserve exclusive temporary file");
    }

    if (!ciphertext.empty()) {
        auto written = platform::private_storage::write_private_file(
            temp_file, ciphertext.data(), ciphertext.size());
        if (!written) {
            static_cast<void>(
                platform::private_storage::remove_private_file_if_owned(
                    temp_file));
            return std::unexpected(written.error());
        }
    }
    auto published =
        platform::private_storage::publish_private_file(temp_file, target_path);
    if (!published) {
        if (!temp_file.published) {
            static_cast<void>(
                platform::private_storage::remove_private_file_if_owned(
                    temp_file));
        }
        return std::unexpected(published.error());
    }
    return digest;
}

std::expected<void, std::string> read_regular_file_checked(
    const std::filesystem::path& path,
    std::uint64_t max_bytes,
    std::vector<std::uint8_t>& out,
    std::optional<std::uint64_t> expected_size = std::nullopt) {
    // Wipe the old contents before shrinking or reallocating the buffer.
    secure_memory::wipe(out.data(), out.size());
    out.clear();
    if (path.empty()) {
        return std::unexpected("input path is empty");
    }
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec || std::filesystem::is_symlink(status) ||
        platform::private_storage::is_reparse_or_symlink(path) ||
        !std::filesystem::is_regular_file(status)) {
        return std::unexpected(
            "input path is missing, redirected, or not a regular file");
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        return std::unexpected("failed to read file size: " + ec.message());
    }
    if (size > max_bytes || size > out.max_size() ||
        (expected_size && size != *expected_size)) {
        return std::unexpected("input file size exceeds bounds or mismatches");
    }
    out.resize(static_cast<std::size_t>(size));
    std::vector<std::uint8_t> scratch(256U * 1024U);
    secure_memory::WipeGuard scratch_guard{scratch};
    std::size_t copied = 0;
    auto streamed = platform::private_storage::stream_regular_file(
        path,
        scratch,
        [&](std::span<const std::uint8_t> chunk) {
            if (chunk.size() > out.size() - copied) {
                return false;
            }
            std::ranges::copy(chunk, out.data() + copied);
            copied += chunk.size();
            return true;
        },
        size);
    if (!streamed) {
        return std::unexpected(streamed.error().detail);
    }
    if (copied != out.size()) {
        return std::unexpected("input file size changed while reading");
    }
    return {};
}

} // namespace

std::optional<Hash> compute_pack_hash(
    std::span<const PackMemberDescriptor> sorted_members) noexcept {
    if (sorted_members.empty() ||
        sorted_members.size() > MAXIMUM_PACK_MEMBERS) {
        return std::nullopt;
    }

    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    secure_memory::WipeGuard guard{hasher};
    static constexpr char domain[] = "KASUMI_K2_PACK_V2";
    blake3_hasher_update(&hasher, domain, sizeof(domain));

    std::array<std::uint8_t, 4> count_le{};
    wire::encode_le<std::uint32_t>(
        static_cast<std::uint32_t>(sorted_members.size()), count_le.data());
    blake3_hasher_update(&hasher, count_le.data(), count_le.size());

    std::uint64_t total_payload = 0;
    for (std::size_t i = 0; i < sorted_members.size(); ++i) {
        const auto& member = sorted_members[i];
        if (i > 0 && !(sorted_members[i - 1].hash < member.hash)) {
            return std::nullopt;
        }
        if (member.size > MAXIMUM_PACK_PLAINTEXT_SIZE - total_payload) {
            return std::nullopt;
        }
        total_payload += member.size;
        blake3_hasher_update(&hasher, member.hash.data(), member.hash.size());
        std::array<std::uint8_t, 4> size_le{};
        wire::encode_le<std::uint32_t>(member.size, size_le.data());
        blake3_hasher_update(&hasher, size_le.data(), size_le.size());
    }

    Hash digest{};
    blake3_hasher_finalize(
        &hasher, reinterpret_cast<std::uint8_t*>(digest.data()), digest.size());
    return digest;
}

std::expected<PackEncryptionResult, std::string>
write_encrypted_pack(std::span<const PackMemberSource> members,
                     const std::filesystem::path& output_path,
                     std::span<const std::uint8_t, KEY_SIZE> master_key) {
    if (members.empty() || members.size() > MAXIMUM_PACK_MEMBERS) {
        return std::unexpected("invalid Micro-Pack member count");
    }

    std::vector<PackMemberSource> sorted(members.begin(), members.end());
    std::ranges::sort(sorted, [](const auto& a, const auto& b) {
        return a.hash < b.hash;
    });

    std::vector<PackMemberDescriptor> descriptors;
    descriptors.reserve(sorted.size());
    std::uint64_t total_payload = 0;
    std::uint64_t directory_bytes = kpak_header_size;
    for (std::size_t i = 0; i < sorted.size(); ++i) {
        if (i > 0 && sorted[i - 1].hash == sorted[i].hash) {
            return std::unexpected("duplicate member hash in Micro-Pack");
        }
        if (sorted[i].size > MAXIMUM_PACK_PLAINTEXT_SIZE - total_payload) {
            return std::unexpected("Micro-Pack payload exceeds size budget");
        }
        auto safe_name = sanitize_aux_filename(sorted[i].aux_filename);
        const auto entry_bytes = pack_member_entry_size(safe_name.size());
        if (directory_bytes > MAXIMUM_PACK_SERIALIZED_SIZE - entry_bytes) {
            return std::unexpected(
                "Micro-Pack serialized directory exceeds size budget");
        }
        directory_bytes += entry_bytes;
        total_payload += sorted[i].size;
        if (total_payload > MAXIMUM_PACK_SERIALIZED_SIZE - directory_bytes) {
            return std::unexpected(
                "Micro-Pack serialized object exceeds 24 MiB budget");
        }
        descriptors.push_back(PackMemberDescriptor{
            .hash = sorted[i].hash,
            .size = sorted[i].size,
            .aux_filename = std::move(safe_name),
        });
    }

    const auto pack_hash = compute_pack_hash(descriptors);
    if (!pack_hash) {
        return std::unexpected("failed to compute canonical pack hash");
    }

    const std::size_t data_offset = static_cast<std::size_t>(directory_bytes);
    const std::size_t total_size =
        data_offset + static_cast<std::size_t>(total_payload);

    std::vector<std::uint8_t> plain(total_size, 0);
    secure_memory::WipeGuard plain_guard{plain};

    std::memcpy(plain.data(), kpak_magic.data(), kpak_magic.size());
    plain[4] = kpak_version;
    wire::encode_le<std::uint32_t>(static_cast<std::uint32_t>(sorted.size()),
                                   plain.data() + 5);

    std::size_t dir_cursor = kpak_header_size;
    std::uint32_t payload_cursor = 0;
    std::vector<std::uint8_t> member_bytes;
    secure_memory::WipeGuard member_guard{member_bytes};
    for (std::size_t i = 0; i < sorted.size(); ++i) {
        const auto& member = sorted[i];
        const auto& aux_name = descriptors[i].aux_filename;
        auto read = read_regular_file_checked(
            member.source_path, member.size, member_bytes, member.size);
        if (!read) {
            return std::unexpected("failed to read pack member '" +
                                   platform::path::to_utf8(member.source_path) +
                                   "': " + read.error());
        }
        if (hash_span(member_bytes) != member.hash) {
            return std::unexpected("pack member content hash mismatch: " +
                                   platform::path::to_utf8(member.source_path));
        }

        std::uint8_t* entry = plain.data() + dir_cursor;
        std::memcpy(entry, member.hash.data(), HASH_SIZE);
        wire::encode_le<std::uint32_t>(payload_cursor, entry + HASH_SIZE);
        wire::encode_le<std::uint32_t>(member.size, entry + HASH_SIZE + 4);
        entry[HASH_SIZE + 8] = static_cast<std::uint8_t>(aux_name.size());
        if (!aux_name.empty()) {
            std::memcpy(
                entry + kpak_fixed_entry_size, aux_name.data(), aux_name.size());
        }
        dir_cursor += kpak_fixed_entry_size + aux_name.size();
        if (!member_bytes.empty()) {
            std::memcpy(plain.data() + data_offset + payload_cursor,
                        member_bytes.data(),
                        member_bytes.size());
        }
        payload_cursor += member.size;
    }

    auto cipher = encrypt_bytes(plain, master_key, FilePurpose::Pack);
    if (!cipher) {
        return std::unexpected("failed to encrypt Micro-Pack");
    }
    auto digest = write_ciphertext_atomically(output_path, *cipher);
    if (!digest) {
        return std::unexpected(digest.error());
    }

    return PackEncryptionResult{
        .pack_hash = *pack_hash,
        .pack_plaintext_size = total_size,
        .ciphertext_digest = std::move(*digest),
    };
}

std::expected<VerifiedPack, std::string>
decode_verified_pack_plaintext(std::vector<std::uint8_t> plaintext,
                               std::optional<Hash> expected_pack_hash) {
    bool transferred = false;
    secure_memory::WipeGuard plain_guard{plaintext, &transferred};

    if (plaintext.size() < kpak_header_size ||
        plaintext.size() > MAXIMUM_PACK_SERIALIZED_SIZE ||
        !std::equal(kpak_magic.begin(), kpak_magic.end(), plaintext.begin()) ||
        plaintext[4] != kpak_version) {
        return std::unexpected("invalid KPAK header");
    }

    const std::uint32_t count =
        wire::decode_le<std::uint32_t>(plaintext.data() + 5);
    if (count == 0 || count > MAXIMUM_PACK_MEMBERS ||
        static_cast<std::uint64_t>(count) * kpak_fixed_entry_size >
            plaintext.size() - kpak_header_size) {
        return std::unexpected("invalid KPAK member count");
    }

    struct RawPackEntry {
        Hash hash{};
        std::uint32_t offset = 0;
        std::uint32_t size = 0;
        std::string aux_filename;
    };
    std::vector<RawPackEntry> parsed;
    parsed.reserve(count);

    std::size_t cursor = kpak_header_size;
    std::uint64_t expected_cursor = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        if (plaintext.size() - cursor < kpak_fixed_entry_size) {
            return std::unexpected("truncated KPAK member table");
        }
        const std::uint8_t* entry = plaintext.data() + cursor;
        Hash hash{};
        std::memcpy(hash.data(), entry, HASH_SIZE);
        const std::uint32_t offset =
            wire::decode_le<std::uint32_t>(entry + HASH_SIZE);
        const std::uint32_t size =
            wire::decode_le<std::uint32_t>(entry + HASH_SIZE + 4);
        const std::size_t name_len = entry[HASH_SIZE + 8];
        cursor += kpak_fixed_entry_size;
        if (plaintext.size() - cursor < name_len) {
            return std::unexpected("truncated KPAK member aux filename");
        }
        const std::string_view name{
            reinterpret_cast<const char*>(plaintext.data() + cursor), name_len};
        if (!is_valid_aux_filename(name)) {
            return std::unexpected("invalid KPAK member aux filename");
        }
        cursor += name_len;

        if (i > 0 && !(parsed.back().hash < hash)) {
            return std::unexpected(
                "KPAK member hashes are not strictly sorted");
        }
        if (offset != expected_cursor ||
            size > MAXIMUM_PACK_PLAINTEXT_SIZE - expected_cursor) {
            return std::unexpected("KPAK member offsets or sizes are invalid");
        }
        expected_cursor += size;
        parsed.push_back(RawPackEntry{
            .hash = hash,
            .offset = offset,
            .size = size,
            .aux_filename = std::string{name},
        });
    }

    const std::size_t data_offset = cursor;
    if (data_offset + expected_cursor != plaintext.size()) {
        return std::unexpected("KPAK payload size mismatch");
    }

    VerifiedPack pack;
    pack.members.reserve(count);
    pack.slices.reserve(count);
    for (auto& item : parsed) {
        pack.members.push_back(PackMemberDescriptor{
            .hash = item.hash,
            .size = item.size,
            .aux_filename = std::move(item.aux_filename),
        });
        pack.slices.push_back(VerifiedPackSlice{
            .offset = data_offset + item.offset,
            .size = item.size,
        });
    }

    const auto pack_hash = compute_pack_hash(pack.members);
    if (!pack_hash ||
        (expected_pack_hash && *pack_hash != *expected_pack_hash)) {
        return std::unexpected("KPAK pack hash verification failed");
    }

    for (std::size_t i = 0; i < pack.members.size(); ++i) {
        const auto slice = std::span<const std::uint8_t>{
            plaintext.data() + pack.slices[i].offset, pack.slices[i].size};
        if (hash_span(slice) != pack.members[i].hash) {
            return std::unexpected("KPAK member payload BLAKE3 mismatch");
        }
    }

    pack.pack_hash = *pack_hash;
    pack.plaintext = std::move(plaintext);
    transferred = true;
    return pack;
}

std::expected<VerifiedPack, std::string>
load_verified_pack(const std::filesystem::path& encrypted_path,
                   std::span<const std::uint8_t, KEY_SIZE> master_key,
                   std::optional<Hash> expected_pack_hash) {
    const auto max_cipher_wire = encoded_file_size(MAXIMUM_PACK_SERIALIZED_SIZE);
    if (!max_cipher_wire) {
        return std::unexpected("invalid Micro-Pack size ceiling");
    }

    std::vector<std::uint8_t> cipher;
    if (auto read =
            read_regular_file_checked(encrypted_path, *max_cipher_wire, cipher);
        !read) {
        return std::unexpected("could not read encrypted pack: " +
                               read.error());
    }

    auto plain = decrypt_bytes(cipher, master_key, FilePurpose::Pack);
    if (!plain) {
        return std::unexpected("failed to authenticate and decrypt Micro-Pack");
    }
    return decode_verified_pack_plaintext(std::move(*plain),
                                          expected_pack_hash);
}

std::expected<std::vector<PackMemberDescriptor>, std::string>
decrypt_and_verify_pack(const std::filesystem::path& encrypted_path,
                        std::span<const std::uint8_t, KEY_SIZE> master_key,
                        std::optional<Hash> expected_pack_hash,
                        const std::filesystem::path* extract_dir,
                        Hash* out_pack_hash) {
    auto loaded =
        load_verified_pack(encrypted_path, master_key, expected_pack_hash);
    if (!loaded) {
        return std::unexpected(std::move(loaded.error()));
    }

    if (extract_dir != nullptr) {
        auto dir_ok = platform::private_storage::ensure_directory(*extract_dir);
        if (!dir_ok) {
            return std::unexpected("failed to prepare pack extraction dir: " +
                                   dir_ok.error());
        }
        for (std::size_t i = 0; i < loaded->members.size(); ++i) {
            const auto hex = hash_hex(loaded->members[i].hash);
            const auto out_path = *extract_dir / (hex + ".plain");
            std::error_code ec;
            const auto status = std::filesystem::symlink_status(out_path, ec);
            if (!ec && !std::filesystem::is_symlink(status) &&
                !platform::private_storage::is_reparse_or_symlink(out_path) &&
                std::filesystem::is_regular_file(status) &&
                content::verify_file(out_path, hex, loaded->members[i].size)) {
                continue;
            }
            const auto slice =
                find_verified_pack_member(*loaded, loaded->members[i].hash);
            if (!slice) {
                return std::unexpected("invalid KPAK member slice bounds");
            }
            const std::string_view view(
                reinterpret_cast<const char*>(slice->data()), slice->size());
            auto written =
                platform::private_storage::write_atomically(out_path, view);
            if (!written) {
                return std::unexpected("failed to extract pack member: " +
                                       written.error());
            }
        }
    }

    if (out_pack_hash != nullptr) {
        *out_pack_hash = loaded->pack_hash;
    }
    return std::move(loaded->members);
}

namespace {

template <typename ChunkRange>
std::optional<std::uint32_t>
select_anchor_chunk_index_impl(const ChunkRange& chunks) noexcept {
    if (chunks.empty() || chunks.size() > MAXIMUM_ANCHOR_CHUNKS) {
        return std::nullopt;
    }
    std::uint32_t best = 0;
    for (std::size_t i = 1; i < chunks.size(); ++i) {
        if (chunks[i].size < chunks[best].size) {
            best = static_cast<std::uint32_t>(i);
        }
    }
    return best;
}

} // namespace

std::optional<std::uint32_t>
select_anchor_chunk_index(std::span<const FastCdcChunk> chunks) noexcept {
    return select_anchor_chunk_index_impl(chunks);
}

std::optional<std::uint32_t> select_anchor_chunk_index(
    std::span<const AnchorChunkDescriptor> chunks) noexcept {
    return select_anchor_chunk_index_impl(chunks);
}

std::expected<AnchorEncryptionResult, std::string> write_encrypted_anchor(
    const std::filesystem::path& input_path,
    const FastCdcResult& chunked,
    std::string_view aux_filename,
    const std::filesystem::path& output_path,
    std::span<const std::uint8_t, KEY_SIZE> master_key) {
    if (input_path.empty() || output_path.empty() || chunked.chunks.empty() ||
        chunked.chunks.size() > MAXIMUM_ANCHOR_CHUNKS) {
        return std::unexpected("invalid FastCDC Anchor inputs");
    }

    const auto anchor_index = select_anchor_chunk_index(chunked.chunks);
    if (!anchor_index) {
        return std::unexpected("failed to select FastCDC Anchor chunk");
    }
    const auto& anchor = chunked.chunks[*anchor_index];
    if (anchor.size == 0 || anchor.size > FASTCDC_MAX_CHUNK) {
        return std::unexpected("invalid FastCDC Anchor chunk size");
    }

    std::uint64_t expected_offset = 0;
    for (const auto& chunk : chunked.chunks) {
        if (chunk.size == 0 || chunk.size > FASTCDC_MAX_CHUNK ||
            chunk.offset != expected_offset ||
            chunk.size > chunked.file_size - expected_offset) {
            return std::unexpected("inconsistent FastCDC chunk layout");
        }
        expected_offset += chunk.size;
    }
    if (expected_offset != chunked.file_size) {
        return std::unexpected("FastCDC chunk sizes do not match file size");
    }

    const auto safe_name = sanitize_aux_filename(aux_filename);
    const std::uint64_t header_and_table =
        kanc_fixed_header_size + safe_name.size() +
        static_cast<std::uint64_t>(chunked.chunks.size()) *
            kanc_chunk_entry_size;
    if (header_and_table > MAXIMUM_ANCHOR_PLAINTEXT_SIZE ||
        anchor.size > MAXIMUM_ANCHOR_PLAINTEXT_SIZE - header_and_table) {
        return std::unexpected("FastCDC Anchor exceeds plaintext size budget");
    }

    std::error_code ec;
    const auto status = std::filesystem::symlink_status(input_path, ec);
    if (ec || std::filesystem::is_symlink(status) ||
        platform::private_storage::is_reparse_or_symlink(input_path) ||
        !std::filesystem::is_regular_file(status)) {
        return std::unexpected(
            "anchor input path is missing, redirected, or not a regular file");
    }

    const auto pre_identity =
        platform::private_storage::query_file_identity(input_path);
    if (!pre_identity.valid) {
        return std::unexpected("failed to query anchor input file identity");
    }

    auto opened = platform::private_storage::open_regular_file(input_path);
    if (!opened) {
        return std::unexpected(opened.error().detail);
    }
    auto& input = *opened;
    if (anchor.offset > input.size ||
        anchor.size > input.size - anchor.offset) {
        return std::unexpected("anchor slice is outside file bounds");
    }
    if (!platform::private_storage::seek_regular_file(input, anchor.offset)) {
        return std::unexpected("failed to seek to FastCDC Anchor slice");
    }

    const std::size_t payload_offset = static_cast<std::size_t>(header_and_table);
    const std::size_t total_size = payload_offset + anchor.size;
    std::vector<std::uint8_t> plain(total_size, 0);
    secure_memory::WipeGuard plain_guard{plain};

    if (!platform::private_storage::read_regular_file_exact(
            input,
            std::span<std::uint8_t>{plain.data() + payload_offset,
                                    anchor.size})) {
        return std::unexpected("failed to read FastCDC Anchor chunk bytes");
    }
    platform::private_storage::close_private_handle(input.handle);

    const auto post_identity =
        platform::private_storage::query_file_identity(input_path);
    if (!post_identity.valid || !(post_identity == pre_identity) ||
        platform::private_storage::is_reparse_or_symlink(input_path)) {
        return std::unexpected("anchor input file identity changed during read");
    }

    const auto payload_span =
        std::span<const std::uint8_t>{plain.data() + payload_offset, anchor.size};
    if (hash_span(payload_span) != anchor.hash) {
        return std::unexpected("anchor chunk content changed before encryption");
    }

    std::size_t cursor = 0;
    std::memcpy(plain.data() + cursor, kanc_magic.data(), kanc_magic.size());
    cursor += kanc_magic.size();
    plain[cursor++] = kanc_version;
    plain[cursor++] = static_cast<std::uint8_t>(safe_name.size());
    if (!safe_name.empty()) {
        std::memcpy(plain.data() + cursor, safe_name.data(), safe_name.size());
        cursor += safe_name.size();
    }
    std::memcpy(plain.data() + cursor, chunked.file_hash.data(), HASH_SIZE);
    cursor += HASH_SIZE;
    wire::encode_le<std::uint64_t>(chunked.file_size, plain.data() + cursor);
    cursor += sizeof(std::uint64_t);
    wire::encode_le<std::uint32_t>(
        static_cast<std::uint32_t>(chunked.chunks.size()), plain.data() + cursor);
    cursor += sizeof(std::uint32_t);
    wire::encode_le<std::uint32_t>(*anchor_index, plain.data() + cursor);
    cursor += sizeof(std::uint32_t);
    for (const auto& chunk : chunked.chunks) {
        std::memcpy(plain.data() + cursor, chunk.hash.data(), HASH_SIZE);
        cursor += HASH_SIZE;
        wire::encode_le<std::uint32_t>(chunk.size, plain.data() + cursor);
        cursor += sizeof(std::uint32_t);
    }

    auto cipher = encrypt_bytes(plain, master_key, FilePurpose::Anchor);
    if (!cipher) {
        return std::unexpected("failed to encrypt FastCDC Anchor");
    }
    auto digest = write_ciphertext_atomically(output_path, *cipher);
    if (!digest) {
        return std::unexpected(digest.error());
    }

    return AnchorEncryptionResult{
        .file_hash = chunked.file_hash,
        .anchor_chunk_hash = anchor.hash,
        .anchor_index = *anchor_index,
        .anchor_plaintext_size = total_size,
        .ciphertext_digest = std::move(*digest),
    };
}

std::expected<VerifiedAnchor, std::string> decode_verified_anchor_plaintext(
    std::vector<std::uint8_t> plaintext,
    std::optional<Hash> expected_file_hash) {
    bool transferred = false;
    secure_memory::WipeGuard plain_guard{plaintext, &transferred};

    if (plaintext.size() < kanc_fixed_header_size ||
        plaintext.size() > MAXIMUM_ANCHOR_PLAINTEXT_SIZE ||
        !std::equal(kanc_magic.begin(), kanc_magic.end(), plaintext.begin()) ||
        plaintext[4] != kanc_version) {
        return std::unexpected("invalid KANC header");
    }

    const std::size_t aux_len = plaintext[5];
    if (plaintext.size() - kanc_fixed_header_size < aux_len) {
        return std::unexpected("truncated KANC auxiliary filename");
    }
    std::size_t cursor = 6;
    const std::string_view aux_name{
        reinterpret_cast<const char*>(plaintext.data() + cursor), aux_len};
    if (!is_valid_aux_filename(aux_name)) {
        return std::unexpected("invalid KANC auxiliary filename");
    }
    cursor += aux_len;

    AnchorMetadata meta;
    meta.aux_filename.assign(aux_name);
    std::memcpy(meta.file_hash.data(), plaintext.data() + cursor, HASH_SIZE);
    cursor += HASH_SIZE;
    meta.file_size = wire::decode_le<std::uint64_t>(plaintext.data() + cursor);
    cursor += sizeof(std::uint64_t);
    const std::uint32_t chunk_count =
        wire::decode_le<std::uint32_t>(plaintext.data() + cursor);
    cursor += sizeof(std::uint32_t);
    meta.anchor_index =
        wire::decode_le<std::uint32_t>(plaintext.data() + cursor);
    cursor += sizeof(std::uint32_t);

    if (chunk_count == 0 || chunk_count > MAXIMUM_ANCHOR_CHUNKS ||
        meta.anchor_index >= chunk_count ||
        static_cast<std::uint64_t>(chunk_count) * kanc_chunk_entry_size >
            plaintext.size() - cursor) {
        return std::unexpected("invalid KANC chunk table bounds");
    }

    meta.chunks.reserve(chunk_count);
    std::uint64_t total_file_bytes = 0;
    for (std::uint32_t i = 0; i < chunk_count; ++i) {
        AnchorChunkDescriptor desc;
        std::memcpy(desc.hash.data(), plaintext.data() + cursor, HASH_SIZE);
        cursor += HASH_SIZE;
        desc.size = wire::decode_le<std::uint32_t>(plaintext.data() + cursor);
        cursor += sizeof(std::uint32_t);
        if (desc.size == 0 || desc.size > FASTCDC_MAX_CHUNK ||
            desc.size > meta.file_size - total_file_bytes) {
            return std::unexpected("invalid KANC chunk entry size");
        }
        total_file_bytes += desc.size;
        meta.chunks.push_back(desc);
    }
    if (total_file_bytes != meta.file_size) {
        return std::unexpected("KANC file size mismatch against chunk list");
    }

    const auto expected_anchor = select_anchor_chunk_index(meta.chunks);
    if (!expected_anchor || *expected_anchor != meta.anchor_index) {
        return std::unexpected("KANC anchor_index does not match policy");
    }
    if (expected_file_hash && meta.file_hash != *expected_file_hash) {
        return std::unexpected("KANC file_hash mismatch");
    }

    const std::size_t payload_offset = cursor;
    const auto& anchor_desc = meta.chunks[meta.anchor_index];
    if (plaintext.size() - payload_offset != anchor_desc.size) {
        return std::unexpected("KANC anchor payload size mismatch");
    }
    const auto payload = std::span<const std::uint8_t>{
        plaintext.data() + payload_offset, anchor_desc.size};
    if (hash_span(payload) != anchor_desc.hash) {
        return std::unexpected("KANC anchor chunk BLAKE3 digest mismatch");
    }

    VerifiedAnchor verified;
    verified.metadata = std::move(meta);
    verified.payload_offset = payload_offset;
    verified.plaintext = std::move(plaintext);
    transferred = true;
    return verified;
}

std::expected<VerifiedAnchor, std::string>
load_verified_anchor(const std::filesystem::path& encrypted_path,
                     std::span<const std::uint8_t, KEY_SIZE> master_key,
                     std::optional<Hash> expected_file_hash) {
    const auto max_cipher_wire =
        encoded_file_size(MAXIMUM_ANCHOR_PLAINTEXT_SIZE);
    if (!max_cipher_wire) {
        return std::unexpected("invalid FastCDC Anchor size ceiling");
    }

    std::vector<std::uint8_t> cipher;
    if (auto read =
            read_regular_file_checked(encrypted_path, *max_cipher_wire, cipher);
        !read) {
        return std::unexpected("could not read encrypted anchor: " +
                               read.error());
    }

    auto plain = decrypt_bytes(cipher, master_key, FilePurpose::Anchor);
    if (!plain) {
        return std::unexpected(
            "failed to authenticate and decrypt FastCDC Anchor");
    }
    return decode_verified_anchor_plaintext(std::move(*plain),
                                            expected_file_hash);
}

std::expected<FastCdcResult, std::string>
chunk_file_fastcdc(const std::filesystem::path& path) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec || std::filesystem::is_symlink(status) ||
        platform::private_storage::is_reparse_or_symlink(path) ||
        !std::filesystem::is_regular_file(status)) {
        return std::unexpected(
            "path is missing, redirected, or not a regular file");
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        return std::unexpected("failed to inspect file size: " + ec.message());
    }
    return chunk_file_fastcdc(path, fastcdc_profile_for_size(size));
}

std::expected<FastCdcResult, std::string>
chunk_file_fastcdc(const std::filesystem::path& path, FastCdcProfile profile) {
    if (path.empty()) {
        return std::unexpected("input path is empty");
    }
    if (profile.min_chunk == 0 || profile.min_chunk > profile.avg_chunk ||
        profile.avg_chunk > profile.max_chunk ||
        profile.max_chunk > FASTCDC_MAX_CHUNK) {
        return std::unexpected("invalid FastCDC chunk profile");
    }
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec || std::filesystem::is_symlink(status) ||
        platform::private_storage::is_reparse_or_symlink(path) ||
        !std::filesystem::is_regular_file(status)) {
        return std::unexpected(
            "path is missing, redirected, or not a regular file");
    }

    const auto& gear = fastcdc_gear_table();
    blake3_hasher file_hasher;
    blake3_hasher_init(&file_hasher);
    blake3_hasher chunk_hasher;
    blake3_hasher_init(&chunk_hasher);
    secure_memory::WipeGuard file_guard{file_hasher};
    secure_memory::WipeGuard chunk_guard{chunk_hasher};

    FastCdcResult result;
    std::uint64_t chunk_offset = 0;
    std::uint32_t chunk_len = 0;
    std::uint64_t fp = 0;

    const auto flush_chunk = [&]() {
        if (chunk_len == 0) {
            return;
        }
        Hash chunk_hash{};
        blake3_hasher_finalize(
            &chunk_hasher,
            reinterpret_cast<std::uint8_t*>(chunk_hash.data()),
            chunk_hash.size());
        result.chunks.push_back(FastCdcChunk{
            .hash = chunk_hash,
            .offset = chunk_offset,
            .size = chunk_len,
        });
        chunk_offset += chunk_len;
        chunk_len = 0;
        fp = 0;
        blake3_hasher_reset(&chunk_hasher);
    };

    std::vector<std::uint8_t> scratch(256U * 1024U);
    secure_memory::WipeGuard scratch_guard{scratch};
    auto streamed = platform::private_storage::stream_regular_file(
        path, scratch, [&](std::span<const std::uint8_t> slab) {
            if (slab.empty()) {
                return;
            }
            blake3_hasher_update(&file_hasher, slab.data(), slab.size());
            result.file_size += slab.size();

            std::size_t pos = 0;
            while (pos < slab.size()) {
                const std::uint32_t to_max = profile.max_chunk - chunk_len;
                const std::size_t avail =
                    std::min<std::size_t>(slab.size() - pos, to_max);
                if (chunk_len < profile.min_chunk) {
                    const std::size_t skip = std::min<std::size_t>(
                        avail,
                        static_cast<std::size_t>(profile.min_chunk -
                                                 chunk_len));
                    blake3_hasher_update(
                        &chunk_hasher, slab.data() + pos, skip);
                    chunk_len += static_cast<std::uint32_t>(skip);
                    pos += skip;
                    if (chunk_len < profile.min_chunk) {
                        continue;
                    }
                }

                const std::size_t start_pos = pos;
                const std::size_t scan_end =
                    start_pos +
                    std::min<std::size_t>(slab.size() - pos,
                                          profile.max_chunk - chunk_len);
                std::size_t cur = start_pos;
                const std::size_t normal_end =
                    chunk_len < profile.avg_chunk
                        ? std::min(scan_end,
                                   start_pos +
                                       static_cast<std::size_t>(
                                           profile.avg_chunk - chunk_len))
                        : start_pos;

                const bool cut =
                    scan_fastcdc_range(
                        slab, cur, normal_end, fp, profile.mask_s, gear) ||
                    scan_fastcdc_range(
                        slab, cur, scan_end, fp, profile.mask_l, gear);
                const std::size_t consumed = cur - start_pos;
                if (consumed > 0) {
                    blake3_hasher_update(
                        &chunk_hasher, slab.data() + start_pos, consumed);
                    chunk_len += static_cast<std::uint32_t>(consumed);
                    pos = cur;
                }
                if (cut || chunk_len == profile.max_chunk) {
                    flush_chunk();
                }
            }
        });
    if (!streamed) {
        return std::unexpected(streamed.error().detail);
    }

    flush_chunk();
    blake3_hasher_finalize(
        &file_hasher,
        reinterpret_cast<std::uint8_t*>(result.file_hash.data()),
        result.file_hash.size());
    return result;
}

std::optional<EncryptionResult> encrypt_file_slice_with_hashes(
    const std::filesystem::path& input_path,
    std::uint64_t offset,
    std::uint32_t length,
    const Hash& expected_slice_hash,
    const std::filesystem::path& output_path,
    std::span<const std::uint8_t, KEY_SIZE> master_key,
    std::string* error_detail) {
    const auto fail =
        [&](std::string_view msg) -> std::optional<EncryptionResult> {
        if (error_detail != nullptr) {
            *error_detail = std::string(msg);
        }
        return std::nullopt;
    };

    if (input_path.empty() || output_path.empty() || length == 0 ||
        length > FASTCDC_MAX_CHUNK) {
        return fail("invalid slice parameters");
    }

    std::error_code ec;
    const auto status = std::filesystem::symlink_status(input_path, ec);
    if (ec || std::filesystem::is_symlink(status) ||
        platform::private_storage::is_reparse_or_symlink(input_path) ||
        !std::filesystem::is_regular_file(status)) {
        return fail(
            "slice input is missing, redirected, or not a regular file");
    }

    const auto pre_identity =
        platform::private_storage::query_file_identity(input_path);
    if (!pre_identity.valid) {
        return fail("failed to query slice input file identity");
    }

    auto result = encrypt_file_slice(input_path,
                                     offset,
                                     length,
                                     expected_slice_hash,
                                     output_path,
                                     master_key,
                                     FilePurpose::Chunk,
                                     error_detail);
    if (!result) {
        return std::nullopt;
    }

    const auto post_identity =
        platform::private_storage::query_file_identity(input_path);
    if (!post_identity.valid || !(post_identity == pre_identity) ||
        platform::private_storage::is_reparse_or_symlink(input_path)) {
        std::filesystem::remove(output_path, ec);
        return fail("slice input file identity changed during read");
    }
    return result;
}

} // namespace kasumi::crypto::pack
