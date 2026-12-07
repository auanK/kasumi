#include "core/hasher.hpp"
#include "crypto/content.hpp"
#if defined(_WIN32)
#include <windows.h>
#endif
#include "crypto/file_crypto.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/pack.hpp"
#include "crypto/physical_hash.hpp"
#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/private_storage.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <filesystem>
#include <future>
#include <gtest/gtest.h>
#include <limits>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace {

TEST(CryptoFileTest, EncodedSizeIncludesEveryChunkMacAndRejectsOverflow) {
    using namespace kasumi::crypto;
    constexpr std::uint64_t chunk_overhead = CHUNK_PREFIX_SIZE + MAC_SIZE;
    EXPECT_EQ(encoded_file_size(0), FILE_HEADER_SIZE);
    EXPECT_EQ(encoded_file_size(CHUNK_SIZE),
              FILE_HEADER_SIZE + CHUNK_SIZE + chunk_overhead);
    EXPECT_EQ(encoded_file_size(CHUNK_SIZE + 1),
              FILE_HEADER_SIZE + CHUNK_SIZE + 1 + 2 * chunk_overhead);
    constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    EXPECT_FALSE(encoded_file_size(maximum));
    EXPECT_FALSE(encoded_file_size(maximum - FILE_HEADER_SIZE));
}

TEST(CryptoFileTest, EncryptionAndDecryptionRejectRedirectedInputs) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-input-link");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto plaintext = root / "clear";
    const auto ciphertext = root / "encrypted";
    const auto alias = root / "input-link";
    const auto destination = root / "untouched";
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    kasumi::test::write_text(plaintext, "payload");
    kasumi::test::write_text(destination, "original");
    std::error_code error;
    std::filesystem::create_symlink(plaintext, alias, error);
    if (error) {
        GTEST_SKIP() << error.message();
    }
    EXPECT_FALSE(kasumi::crypto::encrypt_file(alias, destination, key));
    ASSERT_TRUE(std::filesystem::remove(alias));
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plaintext, ciphertext, key));
    std::filesystem::create_symlink(ciphertext, alias);
    EXPECT_FALSE(kasumi::crypto::decrypt_file(alias, destination, key));
    EXPECT_EQ(kasumi::test::read_text(destination), "original");
    EXPECT_TRUE(std::filesystem::remove(alias));
}

TEST(CryptoContentTest, MissingFileReturnsAControlledError) {
    auto workspace = kasumi::test::make_temp_workspace("content-missing");
    const auto result = kasumi::crypto::content::hash_file(
        kasumi::test::workspace_path(workspace, "missing.bin"));
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(result.error().empty());
    EXPECT_NE(result.error().find("could not open file"), std::string::npos);
}

TEST(CryptoContentTest, DirectoryReadReturnsAControlledError) {
    auto workspace = kasumi::test::make_temp_workspace("content-directory");
    const auto directory = kasumi::test::workspace_path(workspace, "directory");
    std::filesystem::create_directory(directory);

    const auto result = kasumi::crypto::content::hash_file(directory);

    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(result.error().empty());
}

TEST(CryptoContentTest, AccessDeniedReturnsAControlledError) {
    auto workspace = kasumi::test::make_temp_workspace("content-access-denied");
    const auto file = kasumi::test::workspace_path(workspace, "locked.bin");
    kasumi::test::write_binary(file, {std::byte{0x01}});
#if defined(_WIN32)
    HANDLE lock_handle = ::CreateFileW(file.c_str(),
                                       GENERIC_READ | GENERIC_WRITE,
                                       0,
                                       nullptr,
                                       OPEN_EXISTING,
                                       FILE_ATTRIBUTE_NORMAL,
                                       nullptr);
    ASSERT_NE(lock_handle, INVALID_HANDLE_VALUE);
    const auto result = kasumi::crypto::content::hash_file(file);
    ::CloseHandle(lock_handle);
#else
    std::filesystem::permissions(file,
                                 std::filesystem::perms::none,
                                 std::filesystem::perm_options::replace);
    const auto result = kasumi::crypto::content::hash_file(file);
    std::filesystem::permissions(file,
                                 std::filesystem::perms::all,
                                 std::filesystem::perm_options::replace);
#endif
    ASSERT_FALSE(result.has_value());
    EXPECT_FALSE(result.error().empty());
}

TEST(CryptoPhysicalHashTest, Sha256MatchesKnownVector) {
    auto workspace = kasumi::test::make_temp_workspace("physical-sha256");
    const auto file = kasumi::test::workspace_path(workspace, "payload.bin");
    const std::array<std::byte, 3> payload{static_cast<std::byte>('a'),
                                           static_cast<std::byte>('b'),
                                           static_cast<std::byte>('c')};
    kasumi::test::write_binary(file, payload);

    const auto result = kasumi::crypto::physical::hash_file(file, "sha256");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(
        *result,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(CryptoPhysicalHashTest,
     IncrementalSha256MatchesVectorsCopyMoveAndFileHash) {
    {
        auto empty = kasumi::crypto::physical::sha256_init();
        EXPECT_EQ(
            kasumi::crypto::physical::sha256_finish(std::move(empty)),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    {
        auto abc = kasumi::crypto::physical::sha256_init();
        kasumi::crypto::physical::sha256_update(abc, {});
        const std::array<std::uint8_t, 1> a{'a'};
        const std::array<std::uint8_t, 1> b{'b'};
        const std::array<std::uint8_t, 1> c{'c'};
        kasumi::crypto::physical::sha256_update(abc, a);
        kasumi::crypto::physical::sha256_update(abc, b);
        kasumi::crypto::physical::sha256_update(abc, c);
        kasumi::crypto::physical::sha256_update(abc, {});
        EXPECT_EQ(
            kasumi::crypto::physical::sha256_finish(std::move(abc)),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    {
        auto workspace = kasumi::test::make_temp_workspace("inc-sha256");
        std::vector<std::byte> payload(140U * 1024U);
        for (std::size_t i = 0; i < payload.size(); ++i) {
            payload[i] = static_cast<std::byte>((i * 31U + 7U) & 0xFFU);
        }
        const auto file = kasumi::test::workspace_path(workspace, "large.bin");
        kasumi::test::write_binary(file, payload);
        const auto expected =
            kasumi::crypto::physical::hash_file(file, "sha256");
        ASSERT_TRUE(expected.has_value());

        auto state = kasumi::crypto::physical::sha256_init();
        std::size_t offset = 0;
        const std::array<std::size_t, 5> strides{1U, 17U, 64U, 4096U, 32771U};
        std::size_t sidx = 0;
        while (offset < payload.size()) {
            const auto take = std::min(strides[sidx % strides.size()],
                                       payload.size() - offset);
            kasumi::crypto::physical::sha256_update(
                state,
                std::span<const std::uint8_t>{
                    reinterpret_cast<const std::uint8_t*>(payload.data()) +
                        offset,
                    take});
            offset += take;
            ++sidx;
        }
        EXPECT_EQ(kasumi::crypto::physical::sha256_finish(state), *expected);

        auto moved = std::move(state);
        auto forked = moved;
        const std::array<std::uint8_t, 1> one{'1'};
        const std::array<std::uint8_t, 1> two{'2'};
        kasumi::crypto::physical::sha256_update(moved, one);
        kasumi::crypto::physical::sha256_update(forked, two);

        auto payload1 = payload;
        payload1.push_back(std::byte{'1'});
        const auto file1 =
            kasumi::test::workspace_path(workspace, "large1.bin");
        kasumi::test::write_binary(file1, payload1);
        const auto expected1 =
            kasumi::crypto::physical::hash_file(file1, "sha256");
        ASSERT_TRUE(expected1.has_value());

        auto payload2 = payload;
        payload2.push_back(std::byte{'2'});
        const auto file2 =
            kasumi::test::workspace_path(workspace, "large2.bin");
        kasumi::test::write_binary(file2, payload2);
        const auto expected2 =
            kasumi::crypto::physical::hash_file(file2, "sha256");
        ASSERT_TRUE(expected2.has_value());

        EXPECT_EQ(kasumi::crypto::physical::sha256_finish(std::move(moved)),
                  *expected1);
        EXPECT_EQ(kasumi::crypto::physical::sha256_finish(std::move(forked)),
                  *expected2);
    }
}

TEST(CryptoContentTest, EncryptionReportsHashesOfTheBytesItProcessed) {
    auto workspace = kasumi::test::make_temp_workspace("encrypted-hashes");
    const auto plaintext =
        kasumi::test::workspace_path(workspace, "plaintext.bin");
    const auto ciphertext =
        kasumi::test::workspace_path(workspace, "ciphertext.bin");
    for (const std::string& contents :
         {std::string("exact bytes"), std::string{}, std::string(8192, 'a')}) {
        SCOPED_TRACE(contents.size());
        kasumi::test::write_text(plaintext, contents);
        const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

        const auto encrypted = kasumi::crypto::encrypt_file_with_hashes(
            plaintext, ciphertext, key);

        ASSERT_TRUE(encrypted.has_value());
        EXPECT_EQ(encrypted->plaintext_hash,
                  kasumi::hasher::hash_string(contents));
        EXPECT_EQ(encrypted->plaintext_size, contents.size());
        const auto ciphertext_hash =
            kasumi::crypto::physical::hash_file(ciphertext, "sha256");
        ASSERT_TRUE(ciphertext_hash.has_value());
        EXPECT_EQ(encrypted->ciphertext_digest.algorithm,
                  kasumi::crypto::physical::Algorithm::Sha256);
        EXPECT_EQ(encrypted->ciphertext_digest.hex, *ciphertext_hash);
        EXPECT_EQ(encrypted->ciphertext_digest.size,
                  std::filesystem::file_size(ciphertext));
        if (contents.empty()) {
            const auto expected_empty_loose = kasumi::crypto::encoded_file_size(
                kasumi::crypto::LOOSE_HEADER_PREFIX_SIZE);
            ASSERT_TRUE(expected_empty_loose.has_value());
            EXPECT_EQ(encrypted->ciphertext_digest.size,
                      *expected_empty_loose);
        }
    }
}

TEST(CryptoFileTest, RoundTripsEmptyAndChunkedFilesWithSeparatedKeys) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-round-trip");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto other_key = key;
    other_key[0] = 1;

    const auto empty = kasumi::test::workspace_path(workspace, "empty");
    const auto empty_cipher =
        kasumi::test::workspace_path(workspace, "empty.enc");
    const auto empty_output =
        kasumi::test::workspace_path(workspace, "empty.out");
    kasumi::test::write_binary(empty, {});
    ASSERT_TRUE(kasumi::crypto::encrypt_file(empty, empty_cipher, key));
    ASSERT_TRUE(kasumi::crypto::decrypt_file(empty_cipher, empty_output, key));
    EXPECT_TRUE(kasumi::test::read_binary(empty_output).empty());

    std::vector<std::byte> payload(kasumi::crypto::CHUNK_SIZE + 257U);
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] = static_cast<std::byte>(index % 251U);
    }
    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto first = kasumi::test::workspace_path(workspace, "first.enc");
    const auto second = kasumi::test::workspace_path(workspace, "second.enc");
    const auto output = kasumi::test::workspace_path(workspace, "output");
    kasumi::test::write_binary(plain, payload);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, first, key));
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, second, key));

    const auto first_bytes = kasumi::test::read_binary(first);
    const auto second_bytes = kasumi::test::read_binary(second);
    ASSERT_GE(first_bytes.size(), kasumi::crypto::FILE_HEADER_SIZE);
    ASSERT_GE(second_bytes.size(), kasumi::crypto::FILE_HEADER_SIZE);
    EXPECT_FALSE(std::ranges::equal(
        std::span{first_bytes}.subspan(kasumi::crypto::FILE_MAGIC_SIZE,
                                       kasumi::crypto::NONCE_SIZE),
        std::span{second_bytes}.subspan(kasumi::crypto::FILE_MAGIC_SIZE,
                                        kasumi::crypto::NONCE_SIZE)));

    ASSERT_TRUE(kasumi::crypto::decrypt_file(first, output, key));
    EXPECT_EQ(kasumi::test::read_binary(output), payload);
    // Under the transactional safety contract (Etapa 5), a failed decryption
    // must never delete or overwrite a pre-existing destination file.
    EXPECT_FALSE(kasumi::crypto::decrypt_file(first, output, other_key));
    EXPECT_TRUE(std::filesystem::exists(output));
    EXPECT_EQ(kasumi::test::read_binary(output), payload);

    const auto history = kasumi::test::workspace_path(workspace, "history.enc");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        plain, history, key, kasumi::crypto::FilePurpose::History));
    EXPECT_FALSE(kasumi::crypto::decrypt_file(history, output, key));
    ASSERT_TRUE(kasumi::crypto::decrypt_file(
        history, output, key, kasumi::crypto::FilePurpose::History));
    EXPECT_EQ(kasumi::test::read_binary(output), payload);
}

TEST(CryptoFileTest, RejectsTamperingTruncationAppendingAndChunkReordering) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-tampering");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    std::vector<std::byte> payload(2U * kasumi::crypto::CHUNK_SIZE);
    std::uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (auto& b : payload) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        b = static_cast<std::byte>(rng & 0xFFU);
    }
    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher");
    kasumi::test::write_binary(plain, payload);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        plain, cipher, key, kasumi::crypto::FilePurpose::Chunk));
    const auto original = kasumi::test::read_binary(cipher);
    const auto record_size = kasumi::crypto::CHUNK_PREFIX_SIZE +
                             kasumi::crypto::MAC_SIZE +
                             kasumi::crypto::CHUNK_SIZE;
    ASSERT_EQ(original.size(),
              kasumi::crypto::FILE_HEADER_SIZE + 2U * record_size);

    std::vector<std::pair<std::string, std::vector<std::byte>>> corruptions;
    auto magic = original;
    magic[0] ^= std::byte{1};
    corruptions.emplace_back("magic", std::move(magic));
    auto purpose = original;
    purpose[kasumi::crypto::FILE_MAGIC_SIZE] ^= std::byte{1};
    corruptions.emplace_back("purpose", std::move(purpose));
    auto size = original;
    size[kasumi::crypto::FILE_MAGIC_SIZE + 1U + kasumi::crypto::NONCE_SIZE] ^=
        std::byte{1};
    corruptions.emplace_back("size", std::move(size));
    auto header_mac = original;
    header_mac[kasumi::crypto::FILE_HEADER_SIZE - 1] ^= std::byte{1};
    corruptions.emplace_back("header-mac", std::move(header_mac));
    auto chunk = original;
    chunk[kasumi::crypto::FILE_HEADER_SIZE + kasumi::crypto::CHUNK_PREFIX_SIZE +
          kasumi::crypto::MAC_SIZE] ^= std::byte{1};
    corruptions.emplace_back("chunk", std::move(chunk));
    auto truncated = original;
    truncated.pop_back();
    corruptions.emplace_back("truncated", std::move(truncated));
    auto appended = original;
    appended.push_back(std::byte{0});
    corruptions.emplace_back("appended", std::move(appended));
    auto reordered = original;
    std::swap_ranges(
        reordered.begin() + kasumi::crypto::FILE_HEADER_SIZE,
        reordered.begin() + kasumi::crypto::FILE_HEADER_SIZE + record_size,
        reordered.begin() + kasumi::crypto::FILE_HEADER_SIZE + record_size);
    corruptions.emplace_back("reordered", std::move(reordered));

    for (const auto& [name, bytes] : corruptions) {
        const auto damaged =
            kasumi::test::workspace_path(workspace, name + ".enc");
        const auto output =
            kasumi::test::workspace_path(workspace, name + ".out");
        kasumi::test::write_binary(damaged, bytes);
        EXPECT_FALSE(kasumi::crypto::decrypt_file(
            damaged, output, key, kasumi::crypto::FilePurpose::Chunk))
            << name;
        EXPECT_FALSE(std::filesystem::exists(output)) << name;
    }
}

TEST(CryptoFileTest, CoversEveryChunkBoundaryWithPayloadSizedScratch) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-chunk-boundaries");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const std::array<std::size_t, 7> sizes{0U,
                                           1U,
                                           4U * 1024U,
                                           kasumi::crypto::CHUNK_SIZE - 1U,
                                           kasumi::crypto::CHUNK_SIZE,
                                           kasumi::crypto::CHUNK_SIZE + 1U,
                                           2U * kasumi::crypto::CHUNK_SIZE +
                                               257U};

    for (const auto size : sizes) {
        SCOPED_TRACE(std::to_string(size));
        std::vector<std::byte> payload(size);
        std::uint64_t rng = 0xD1B54A32D192ED03ULL ^ size;
        for (auto& b : payload) {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            b = static_cast<std::byte>(rng & 0xFFU);
        }
        const auto suffix = std::to_string(size);
        const auto plaintext =
            kasumi::test::workspace_path(workspace, "plain-" + suffix);
        const auto ciphertext =
            kasumi::test::workspace_path(workspace, "cipher-" + suffix);
        const auto restored =
            kasumi::test::workspace_path(workspace, "restored-" + suffix);
        kasumi::test::write_binary(plaintext, payload);

        const auto encrypted = kasumi::crypto::encrypt_file_with_hashes(
            plaintext, ciphertext, key);

        ASSERT_TRUE(encrypted.has_value());
        const auto expected_hash =
            payload.empty()
                ? kasumi::hasher::hash_string({})
                : kasumi::hasher::hash_bytes(payload.data(), payload.size());
        EXPECT_EQ(encrypted->plaintext_hash, expected_hash);
        EXPECT_EQ(encrypted->plaintext_size, size);

        const auto expected_ciphertext_size =
            kasumi::crypto::encoded_file_size(
                size + kasumi::crypto::LOOSE_HEADER_PREFIX_SIZE);
        ASSERT_TRUE(expected_ciphertext_size.has_value());
        const auto ciphertext_bytes = kasumi::test::read_binary(ciphertext);
        ASSERT_EQ(ciphertext_bytes.size(), *expected_ciphertext_size);
        const std::array<std::byte, kasumi::crypto::FILE_MAGIC_SIZE> magic{
            std::byte{'K'},
            std::byte{'A'},
            std::byte{'S'},
            std::byte{'U'},
            std::byte{'M'},
            std::byte{'I'},
            std::byte{2},
            std::byte{0}};
        EXPECT_TRUE(std::ranges::equal(
            std::span{ciphertext_bytes}.first(magic.size()), magic));

        ASSERT_TRUE(kasumi::crypto::decrypt_file(ciphertext, restored, key));
        const auto restored_bytes = kasumi::test::read_binary(restored);
        EXPECT_EQ(restored_bytes, payload);
        EXPECT_EQ(kasumi::crypto::content::hash_file(restored), expected_hash);
        EXPECT_EQ(kasumi::test::read_binary(ciphertext), ciphertext_bytes);
    }
}

TEST(CryptoContentTest, HashesReadBufferBoundaries) {
    auto workspace =
        kasumi::test::make_temp_workspace("content-read-boundaries");
    constexpr std::size_t new_buffer_size = 64U * 1024U;
    constexpr std::size_t one_mib = 1024U * 1024U;
    const std::array<std::size_t, 10> sizes{0U,
                                            1U,
                                            4U * 1024U,
                                            new_buffer_size - 1U,
                                            new_buffer_size,
                                            new_buffer_size + 1U,
                                            one_mib - 1U,
                                            one_mib,
                                            one_mib + 1U,
                                            2U * one_mib + 257U};
    for (const auto size : sizes) {
        SCOPED_TRACE(std::to_string(size));
        std::vector<std::byte> payload(size);
        for (std::size_t index = 0; index < payload.size(); ++index) {
            payload[index] = static_cast<std::byte>((index * 17U + 3U) % 251U);
        }
        const auto file = kasumi::test::workspace_path(
            workspace, "hash-" + std::to_string(size));
        kasumi::test::write_binary(file, payload);

        const auto expected =
            payload.empty()
                ? kasumi::hasher::hash_string({})
                : kasumi::hasher::hash_bytes(payload.data(), payload.size());
        const auto result = kasumi::crypto::content::hash_file(file);
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(*result, expected);
    }
}

TEST(CryptoFileTest, OpenFailuresLeaveNoPartialOutputOrModifiedInput) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-open-failures");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    const auto missing = kasumi::test::workspace_path(workspace, "missing.bin");
    const auto missing_output =
        kasumi::test::workspace_path(workspace, "missing.enc");

    std::string detail;
    auto encrypted = kasumi::crypto::encrypt_file_with_hashes(
        missing,
        missing_output,
        key,
        kasumi::crypto::FilePurpose::LooseFile,
        &detail);
    EXPECT_FALSE(encrypted.has_value());
    EXPECT_NE(detail.find("opening plaintext input failed"), std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(missing_output));

    const auto plaintext =
        kasumi::test::workspace_path(workspace, "plaintext.bin");
    const std::vector<std::byte> payload(4096U, std::byte{0x5a});
    kasumi::test::write_binary(plaintext, payload);
    const auto unavailable_output =
        kasumi::test::workspace_path(workspace, "absent-parent");
    const auto invalid_output = unavailable_output / "ciphertext.bin";

    detail.clear();
    encrypted = kasumi::crypto::encrypt_file_with_hashes(
        plaintext,
        invalid_output,
        key,
        kasumi::crypto::FilePurpose::LooseFile,
        &detail);
    EXPECT_FALSE(encrypted.has_value());
    EXPECT_NE(detail.find("creating ciphertext output failed"),
              std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(invalid_output));
    EXPECT_EQ(kasumi::test::read_binary(plaintext), payload);

    const auto restored =
        kasumi::test::workspace_path(workspace, "restored.bin");
    EXPECT_FALSE(kasumi::crypto::decrypt_file(missing, restored, key));
    EXPECT_FALSE(std::filesystem::exists(restored));
}

TEST(CryptoFileTest, RejectsLegacyV2CiphertextFixture) {
    constexpr std::array<std::uint8_t, 98> legacy_ciphertext{
        0x4b, 0x41, 0x53, 0x55, 0x4d, 0x49, 0x02, 0x00, 0x67, 0x01, 0x3a,
        0x08, 0x97, 0x8d, 0x43, 0xb9, 0x26, 0x2a, 0x34, 0x67, 0x59, 0x91,
        0x80, 0x75, 0xa2, 0x60, 0x9d, 0x98, 0x3a, 0x8a, 0x58, 0xcd, 0x1a,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0xfa, 0xfe, 0x81,
        0x23, 0xbe, 0xec, 0xcb, 0x58, 0x71, 0x19, 0x94, 0xa8, 0x17, 0x02,
        0xbe, 0xfa, 0x67, 0x15, 0xff, 0x6d, 0xa2, 0xe0, 0x60, 0xce, 0x82,
        0x63, 0x21, 0xb9, 0x72, 0x56, 0xa3, 0xbd, 0x73, 0x33, 0xab, 0x86,
        0xc7, 0x59, 0x52, 0x42, 0x16, 0x9b, 0x07, 0x4c, 0xfe, 0x94, 0x9c,
        0x81, 0x3e, 0x04, 0xb3, 0xe2, 0xd7, 0xce, 0x99, 0xa8, 0xc4};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto workspace = kasumi::test::make_temp_workspace("crypto-legacy-fixture");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher");
    const auto restored = kasumi::test::workspace_path(workspace, "restored");
    std::vector<std::byte> fixture;
    fixture.reserve(legacy_ciphertext.size());
    for (const auto byte : legacy_ciphertext) {
        fixture.push_back(static_cast<std::byte>(byte));
    }
    kasumi::test::write_binary(cipher, fixture);

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, restored, key));
    EXPECT_FALSE(std::filesystem::exists(restored));
    EXPECT_FALSE(
        kasumi::crypto::decrypt_bytes(legacy_ciphertext, key).has_value());
    EXPECT_EQ(kasumi::test::read_binary(cipher), fixture);
}

TEST(CryptoFileTest,
     RejectsDecryptionWhenInputEqualsOutputWithoutDestroyingCiphertext) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-same-input-output");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");

    kasumi::test::write_text(plain, "do not destroy self");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));
    const auto cipher_bytes_before = kasumi::test::read_binary(cipher);

    // In-place decryption where input == output must fail safely without wiping
    // input.
    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, cipher, key));
    ASSERT_TRUE(std::filesystem::exists(cipher));
    EXPECT_EQ(kasumi::test::read_binary(cipher), cipher_bytes_before);
}

TEST(CryptoFileTest, PreventsPartialPlaintextPublicationOnMultiChunkFailure) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-multi-chunk-failure");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    std::vector<std::byte> payload(2U * kasumi::crypto::CHUNK_SIZE);
    std::fill_n(payload.begin(), kasumi::crypto::CHUNK_SIZE, std::byte{0xaa});
    std::fill(payload.begin() + kasumi::crypto::CHUNK_SIZE,
              payload.end(),
              std::byte{0xbb});

    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto destination =
        kasumi::test::workspace_path(workspace, "destination.bin");

    kasumi::test::write_binary(plain, payload);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));

    auto cipher_bytes = kasumi::test::read_binary(cipher);
    ASSERT_GT(cipher_bytes.size(),
              kasumi::crypto::FILE_HEADER_SIZE +
                  kasumi::crypto::CHUNK_PREFIX_SIZE);
    const std::size_t wire_len_0 =
        static_cast<std::size_t>(std::to_integer<std::uint8_t>(
            cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 1])) |
        (static_cast<std::size_t>(std::to_integer<std::uint8_t>(
             cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 2]))
         << 8U) |
        (static_cast<std::size_t>(std::to_integer<std::uint8_t>(
             cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 3]))
         << 16U) |
        (static_cast<std::size_t>(std::to_integer<std::uint8_t>(
             cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 4]))
         << 24U);
    const std::size_t second_chunk_mac_offset =
        kasumi::crypto::FILE_HEADER_SIZE + kasumi::crypto::CHUNK_PREFIX_SIZE +
        kasumi::crypto::MAC_SIZE + wire_len_0 +
        kasumi::crypto::CHUNK_PREFIX_SIZE;
    ASSERT_LT(second_chunk_mac_offset, cipher_bytes.size());
    cipher_bytes[second_chunk_mac_offset] ^= std::byte{0xff};
    kasumi::test::write_binary(cipher, cipher_bytes);

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, destination, key));
    EXPECT_FALSE(std::filesystem::exists(destination));

    for (const auto& entry :
         std::filesystem::directory_iterator(destination.parent_path())) {
        EXPECT_NE(entry.path(), destination);
        EXPECT_TRUE(entry.path() == plain || entry.path() == cipher);
    }
}

TEST(CryptoFileTest,
     SafelyReplacesPreexistingDestinationOnSuccessfulDecryption) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-replace-success");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto destination =
        kasumi::test::workspace_path(workspace, "destination.txt");

    kasumi::test::write_text(plain, "new freshly decrypted data");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));

    kasumi::test::write_text(destination, "old stale data to be replaced");

    ASSERT_TRUE(kasumi::crypto::decrypt_file(cipher, destination, key));
    EXPECT_TRUE(std::filesystem::exists(destination));
    EXPECT_EQ(kasumi::test::read_text(destination),
              "new freshly decrypted data");
}

TEST(CryptoFileTest,
     PreservesPreexistingDestinationWhenMultiChunkDecryptionFails) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-multi-chunk-preserve");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    std::vector<std::byte> payload(2U * kasumi::crypto::CHUNK_SIZE);
    std::fill_n(payload.begin(), kasumi::crypto::CHUNK_SIZE, std::byte{0x33});
    std::fill(payload.begin() + kasumi::crypto::CHUNK_SIZE,
              payload.end(),
              std::byte{0x44});

    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto destination =
        kasumi::test::workspace_path(workspace, "destination.bin");

    kasumi::test::write_binary(plain, payload);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));

    auto cipher_bytes = kasumi::test::read_binary(cipher);
    ASSERT_GT(cipher_bytes.size(),
              kasumi::crypto::FILE_HEADER_SIZE +
                  kasumi::crypto::CHUNK_PREFIX_SIZE);
    const std::size_t wire_len_0 =
        static_cast<std::size_t>(std::to_integer<std::uint8_t>(
            cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 1])) |
        (static_cast<std::size_t>(std::to_integer<std::uint8_t>(
             cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 2]))
         << 8U) |
        (static_cast<std::size_t>(std::to_integer<std::uint8_t>(
             cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 3]))
         << 16U) |
        (static_cast<std::size_t>(std::to_integer<std::uint8_t>(
             cipher_bytes[kasumi::crypto::FILE_HEADER_SIZE + 4]))
         << 24U);
    const std::size_t second_chunk_mac_offset =
        kasumi::crypto::FILE_HEADER_SIZE + kasumi::crypto::CHUNK_PREFIX_SIZE +
        kasumi::crypto::MAC_SIZE + wire_len_0 +
        kasumi::crypto::CHUNK_PREFIX_SIZE;
    ASSERT_LT(second_chunk_mac_offset, cipher_bytes.size());
    cipher_bytes[second_chunk_mac_offset] ^= std::byte{0xff};
    kasumi::test::write_binary(cipher, cipher_bytes);

    const std::vector<std::byte> sentinel_payload{
        std::byte{0xde}, std::byte{0xad}, std::byte{0xbe}, std::byte{0xef}};
    kasumi::test::write_binary(destination, sentinel_payload);

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, destination, key));
    ASSERT_TRUE(std::filesystem::exists(destination));
    EXPECT_EQ(kasumi::test::read_binary(destination), sentinel_payload);
}

TEST(CryptoFileTest, RejectsDecryptionWhenDestinationIsDirectory) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-dest-is-dir");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto dir_dest = kasumi::test::workspace_path(workspace, "target_dir");

    kasumi::test::write_text(plain, "content for dir test");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));
    std::filesystem::create_directories(dir_dest);

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, dir_dest, key));
    EXPECT_TRUE(std::filesystem::is_directory(dir_dest));
}

TEST(CryptoFileTest,
     ConcurrentDecryptionsToSameDestinationPreserveIntegrityWithoutColliding) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-concurrent-decrypt");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain1 = kasumi::test::workspace_path(workspace, "plain1.txt");
    const auto plain2 = kasumi::test::workspace_path(workspace, "plain2.txt");
    const auto cipher1 = kasumi::test::workspace_path(workspace, "cipher1.enc");
    const auto cipher2 = kasumi::test::workspace_path(workspace, "cipher2.enc");
    const auto destination =
        kasumi::test::workspace_path(workspace, "destination.txt");

    const std::string content1(4096, 'A');
    const std::string content2(4096, 'B');
    kasumi::test::write_text(plain1, content1);
    kasumi::test::write_text(plain2, content2);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain1, cipher1, key));
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain2, cipher2, key));

    std::atomic<bool> start_gate{false};
    bool res1 = false;
    bool res2 = false;

    std::thread t1([&] {
        while (!start_gate.load(std::memory_order_acquire)) {
        }
        res1 = kasumi::crypto::decrypt_file(cipher1, destination, key);
    });

    std::thread t2([&] {
        while (!start_gate.load(std::memory_order_acquire)) {
        }
        res2 = kasumi::crypto::decrypt_file(cipher2, destination, key);
    });

    start_gate.store(true, std::memory_order_release);
    t1.join();
    t2.join();

    // In a concurrent publication race on the same destination, at least one
    // operation must succeed, and neither operation may corrupt the destination
    // or publish partial plaintext. Any failed publication fails closed.
    EXPECT_TRUE(res1 || res2);
    ASSERT_TRUE(std::filesystem::exists(destination));
    const auto final_content = kasumi::test::read_text(destination);
    EXPECT_TRUE(final_content == content1 || final_content == content2);

    for (const auto& entry :
         std::filesystem::directory_iterator(destination.parent_path())) {
        const auto p = entry.path();
        EXPECT_TRUE(p == plain1 || p == plain2 || p == cipher1 ||
                    p == cipher2 || p == destination);
    }
}

TEST(CryptoFileTest,
     CleanupRefusesToRemoveSubstitutedFileWithMismatchedIdentity) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-cleanup-identity");
    const auto temp_path = kasumi::test::workspace_path(workspace, "temp.bin");
    const auto victim_path =
        kasumi::test::workspace_path(workspace, "victim.bin");

    kasumi::test::write_text(victim_path, "do not delete this external file");

    auto created =
        kasumi::platform::private_storage::create_private_file(temp_path);
    ASSERT_TRUE(created.has_value());
    ASSERT_TRUE(created->identity.valid);

    // Close the handle and simulate substitution of temp_path with victim_path
    // (or hard link)
    kasumi::platform::private_storage::close_private_file(*created);
    std::error_code ec;
    std::filesystem::remove(temp_path, ec);
    ASSERT_FALSE(ec);
    std::filesystem::create_hard_link(victim_path, temp_path, ec);
    ASSERT_FALSE(ec);

    // Now invoke cleanup on created:
    const auto cleanup_result =
        kasumi::platform::private_storage::remove_private_file_if_owned(
            *created);
    EXPECT_EQ(
        cleanup_result,
        kasumi::platform::private_storage::CleanupResult::IdentityMismatch);
    ASSERT_TRUE(std::filesystem::exists(victim_path));
    EXPECT_EQ(kasumi::test::read_text(victim_path),
              "do not delete this external file");
    ASSERT_TRUE(std::filesystem::exists(temp_path));
}

TEST(CryptoFileTest, MissingDestinationParentFailsWithoutCreatingOutput) {
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    auto workspace = kasumi::test::make_temp_workspace("retry-policy");
    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    kasumi::test::write_text(plain, "retry test content");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));
    const auto cipher_before = kasumi::test::read_text(cipher);

    // Target parent directory does not exist
    const auto destination = kasumi::test::workspace_path(
        workspace, "nonexistent_parent_dir/destination.txt");

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, destination, key));
    EXPECT_FALSE(std::filesystem::exists(destination));
    EXPECT_EQ(kasumi::test::read_text(cipher), cipher_before);

    std::size_t entry_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             kasumi::test::workspace_root(workspace))) {
        (void)entry;
        ++entry_count;
    }
    EXPECT_EQ(entry_count, 2U);
}

TEST(CryptoFileTest, RejectsDestinationInspectionFailureWithoutMutation) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-dest-inspection-failure");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto regular_comp =
        kasumi::test::workspace_path(workspace, "regular_file_as_dir");
    const auto destination = regular_comp / "child.txt";

    kasumi::test::write_text(plain, "plain text payload");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));
    kasumi::test::write_text(regular_comp, "do not overwrite component");
    const auto cipher_before = kasumi::test::read_text(cipher);

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, destination, key));
    EXPECT_TRUE(std::filesystem::is_regular_file(regular_comp));
    EXPECT_EQ(kasumi::test::read_text(regular_comp),
              "do not overwrite component");
    EXPECT_EQ(kasumi::test::read_text(cipher), cipher_before);
    EXPECT_FALSE(std::filesystem::exists(destination));

    std::size_t entry_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             kasumi::test::workspace_root(workspace))) {
        (void)entry;
        ++entry_count;
    }
    EXPECT_EQ(entry_count, 3U);
}

TEST(CryptoFileTest, RejectsSameFileThroughAlias) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-same-file-alias");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto alias =
        kasumi::test::workspace_path(workspace, "cipher_hardlink.enc");

    kasumi::test::write_text(plain, "alias safety check payload");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));

    std::error_code link_ec;
    std::filesystem::create_hard_link(cipher, alias, link_ec);
    if (link_ec) {
        GTEST_SKIP() << "Hard links not supported in this filesystem: "
                     << link_ec.message();
    }

    const auto cipher_before = kasumi::test::read_text(cipher);
    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, alias, key));
    EXPECT_TRUE(std::filesystem::exists(cipher));
    EXPECT_EQ(kasumi::test::read_text(cipher), cipher_before);
    EXPECT_EQ(kasumi::test::read_text(alias), cipher_before);
}

TEST(CryptoFileTest, RejectsSymlinkDestinationWithoutChangingTarget) {
    auto workspace =
        kasumi::test::make_temp_workspace("crypto-dest-symlink-reject");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    const auto cipher = kasumi::test::workspace_path(workspace, "cipher.enc");
    const auto victim_target =
        kasumi::test::workspace_path(workspace, "victim_target.txt");
    const auto symlink_dest =
        kasumi::test::workspace_path(workspace, "symlink_dest.lnk");

    kasumi::test::write_text(plain, "payload meant for destination");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, cipher, key));
    kasumi::test::write_text(victim_target, "victim content untouched");

    std::error_code symlink_ec;
    std::filesystem::create_symlink(victim_target, symlink_dest, symlink_ec);
    if (symlink_ec) {
        GTEST_SKIP()
            << "Symlink creation not supported without elevated privileges: "
            << symlink_ec.message();
    }

    EXPECT_FALSE(kasumi::crypto::decrypt_file(cipher, symlink_dest, key));
    EXPECT_TRUE(std::filesystem::is_symlink(
        std::filesystem::symlink_status(symlink_dest)));
    EXPECT_EQ(kasumi::test::read_text(victim_target),
              "victim content untouched");
}

TEST(CryptoFileTest, EncryptionPreservesExistingCiphertextWhenInputIsMissing) {
    auto workspace = kasumi::test::make_temp_workspace(
        "encrypt-missing-input-preserves-dest");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto missing_plain =
        kasumi::test::workspace_path(workspace, "nonexistent.txt");
    const auto existing_cipher =
        kasumi::test::workspace_path(workspace, "existing_cipher.bin");
    const std::string original_content =
        "original pre-existing ciphertext payload";
    kasumi::test::write_text(existing_cipher, original_content);

    std::string error_detail;
    auto res = kasumi::crypto::encrypt_file_with_hashes(
        missing_plain,
        existing_cipher,
        key,
        kasumi::crypto::FilePurpose::LooseFile,
        &error_detail);

    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(std::filesystem::exists(existing_cipher));
    EXPECT_EQ(kasumi::test::read_text(existing_cipher), original_content);

    std::size_t entry_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             kasumi::test::workspace_root(workspace))) {
        (void)entry;
        ++entry_count;
    }
    EXPECT_EQ(entry_count, 1U);
}

TEST(CryptoFileTest, EncryptionRejectsSameInputAndOutputWithoutMutation) {
    auto workspace =
        kasumi::test::make_temp_workspace("encrypt-same-input-output");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto file_path =
        kasumi::test::workspace_path(workspace, "same_file.txt");
    const std::string original_content =
        "important plaintext that must never be destroyed";
    kasumi::test::write_text(file_path, original_content);

    std::string error_detail;
    auto res = kasumi::crypto::encrypt_file_with_hashes(
        file_path,
        file_path,
        key,
        kasumi::crypto::FilePurpose::LooseFile,
        &error_detail);

    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(std::filesystem::exists(file_path));
    EXPECT_EQ(kasumi::test::read_text(file_path), original_content);

    std::size_t entry_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             kasumi::test::workspace_root(workspace))) {
        (void)entry;
        ++entry_count;
    }
    EXPECT_EQ(entry_count, 1U);
}

TEST(CryptoFileTest, EncryptionRejectsHardlinkAliasWithoutModifyingPlaintext) {
    auto workspace =
        kasumi::test::make_temp_workspace("encrypt-hardlink-alias");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    const auto alias = kasumi::test::workspace_path(workspace, "alias.enc");
    const std::string original_content = "plain text with hardlink alias";
    kasumi::test::write_text(plain, original_content);

    std::error_code link_ec;
    std::filesystem::create_hard_link(plain, alias, link_ec);
    if (link_ec) {
        GTEST_SKIP() << "Hard links not supported in this filesystem: "
                     << link_ec.message();
    }

    std::string error_detail;
    auto res = kasumi::crypto::encrypt_file_with_hashes(
        plain, alias, key, kasumi::crypto::FilePurpose::LooseFile, &error_detail);

    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(std::filesystem::exists(plain));
    EXPECT_TRUE(std::filesystem::exists(alias));
    EXPECT_EQ(kasumi::test::read_text(plain), original_content);
    EXPECT_EQ(kasumi::test::read_text(alias), original_content);
}

TEST(CryptoFileTest,
     EncryptionRejectsDirectoryDestinationWithoutModifyingDirectory) {
    auto workspace =
        kasumi::test::make_temp_workspace("encrypt-rejects-dir-dest");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    kasumi::test::write_text(plain, "content for dir reject");

    const auto dest_dir = kasumi::test::workspace_path(workspace, "target_dir");
    std::filesystem::create_directory(dest_dir);
    const auto child_file = dest_dir / "child.txt";
    kasumi::test::write_text(child_file, "child content");

    std::string error_detail;
    auto res = kasumi::crypto::encrypt_file_with_hashes(
        plain,
        dest_dir,
        key,
        kasumi::crypto::FilePurpose::LooseFile,
        &error_detail);

    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(std::filesystem::is_directory(dest_dir));
    EXPECT_TRUE(std::filesystem::exists(child_file));
    EXPECT_EQ(kasumi::test::read_text(child_file), "child content");
    EXPECT_TRUE(std::filesystem::exists(plain));
}

TEST(CryptoFileTest, EncryptionRejectsSymlinkDestinationWithoutChangingTarget) {
    auto workspace =
        kasumi::test::make_temp_workspace("encrypt-dest-symlink-reject");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.txt");
    const auto victim_target =
        kasumi::test::workspace_path(workspace, "victim_target.txt");
    const auto symlink_dest =
        kasumi::test::workspace_path(workspace, "symlink_dest.lnk");

    kasumi::test::write_text(plain, "payload meant for destination");
    kasumi::test::write_text(victim_target, "victim content untouched");

    std::error_code symlink_ec;
    std::filesystem::create_symlink(victim_target, symlink_dest, symlink_ec);
    if (symlink_ec) {
        GTEST_SKIP()
            << "Symlink creation not supported without elevated privileges: "
            << symlink_ec.message();
    }

    std::string error_detail;
    auto res = kasumi::crypto::encrypt_file_with_hashes(
        plain,
        symlink_dest,
        key,
        kasumi::crypto::FilePurpose::LooseFile,
        &error_detail);

    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(std::filesystem::is_symlink(
        std::filesystem::symlink_status(symlink_dest)));
    EXPECT_EQ(kasumi::test::read_text(victim_target),
              "victim content untouched");
}

TEST(CryptoFileTest, EncryptionAtomicallyReplacesExistingCiphertextOnSuccess) {
    auto workspace =
        kasumi::test::make_temp_workspace("encrypt-replaces-existing");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain_a = kasumi::test::workspace_path(workspace, "plain_a.txt");
    const auto plain_b = kasumi::test::workspace_path(workspace, "plain_b.txt");
    const auto destination =
        kasumi::test::workspace_path(workspace, "shared.enc");
    const auto decrypted =
        kasumi::test::workspace_path(workspace, "decrypted.txt");

    kasumi::test::write_text(plain_a, "plaintext A content before replacement");
    kasumi::test::write_text(plain_b, "plaintext B content after replacement");

    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain_a, destination, key));
    EXPECT_TRUE(std::filesystem::exists(destination));

    ASSERT_TRUE(kasumi::crypto::encrypt_file(plain_b, destination, key));
    EXPECT_TRUE(std::filesystem::exists(destination));

    ASSERT_TRUE(kasumi::crypto::decrypt_file(destination, decrypted, key));
    EXPECT_EQ(kasumi::test::read_text(decrypted),
              "plaintext B content after replacement");

    std::size_t entry_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             kasumi::test::workspace_root(workspace))) {
        (void)entry;
        ++entry_count;
    }
    EXPECT_EQ(entry_count, 4U);
}

TEST(CryptoFileTest, ConcurrentEncryptionsToSameDestinationPreserveIntegrity) {
    auto workspace = kasumi::test::make_temp_workspace("encrypt-concurrent");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};

    const auto plain_a = kasumi::test::workspace_path(workspace, "plain_a.txt");
    const auto plain_b = kasumi::test::workspace_path(workspace, "plain_b.txt");
    const auto destination =
        kasumi::test::workspace_path(workspace, "shared_dest.enc");
    const auto decrypted =
        kasumi::test::workspace_path(workspace, "decrypted.txt");

    const std::string text_a = "Concurrent worker A payload content string!";
    const std::string text_b = "Concurrent worker B payload content string!";
    kasumi::test::write_text(plain_a, text_a);
    kasumi::test::write_text(plain_b, text_b);

    std::promise<void> start_promise;
    std::shared_future<void> start_future(start_promise.get_future());

    auto worker = [&](const std::filesystem::path& input) {
        start_future.wait();
        return kasumi::crypto::encrypt_file(input, destination, key);
    };

    auto future_a = std::async(std::launch::async, worker, plain_a);
    auto future_b = std::async(std::launch::async, worker, plain_b);

    start_promise.set_value();

    const bool res_a = future_a.get();
    const bool res_b = future_b.get();

    EXPECT_TRUE(res_a || res_b);

    ASSERT_TRUE(std::filesystem::exists(destination));
    ASSERT_TRUE(kasumi::crypto::decrypt_file(destination, decrypted, key));
    const auto decrypted_text = kasumi::test::read_text(decrypted);
    EXPECT_TRUE(decrypted_text == text_a || decrypted_text == text_b);

    EXPECT_EQ(kasumi::test::read_text(plain_a), text_a);
    EXPECT_EQ(kasumi::test::read_text(plain_b), text_b);

    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             kasumi::test::workspace_root(workspace))) {
        (void)entry;
        ++count;
    }
    EXPECT_EQ(count, 4U);
}

TEST(CryptoKeyDerivationTest, SeparatesEveryDomainAndKeysRemoteIdentifiers) {
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> other_key{};
    other_key[0] = 1;
    const auto content = kasumi::crypto::derive_key(
        key, kasumi::crypto::KeyPurpose::LooseFile);
    const auto history =
        kasumi::crypto::derive_key(key, kasumi::crypto::KeyPurpose::History);
    const auto head =
        kasumi::crypto::derive_key(key, kasumi::crypto::KeyPurpose::Head);
    const auto journal =
        kasumi::crypto::derive_key(key, kasumi::crypto::KeyPurpose::Journal);
    const auto identifiers = kasumi::crypto::derive_key(
        key, kasumi::crypto::KeyPurpose::RemoteIdentifier);
    EXPECT_NE(content, history);
    EXPECT_NE(content, head);
    EXPECT_NE(content, journal);
    EXPECT_NE(content, identifiers);
    EXPECT_NE(history, head);
    EXPECT_NE(history, journal);
    EXPECT_NE(history, identifiers);
    EXPECT_NE(head, journal);
    EXPECT_NE(head, identifiers);
    EXPECT_NE(journal, identifiers);

    const auto plaintext_hash = kasumi::hasher::hash_string("known file");
    const auto first = kasumi::crypto::content_identifier(key, plaintext_hash);
    EXPECT_EQ(first, kasumi::crypto::content_identifier(key, plaintext_hash));
    EXPECT_NE(first, kasumi::hash_hex(plaintext_hash));
    EXPECT_NE(first,
              kasumi::crypto::content_identifier(other_key, plaintext_hash));
    const std::array<std::uint8_t, 32> bytes{};
    EXPECT_NE(first, kasumi::crypto::commit_identifier(key, bytes));
    EXPECT_NE(first, kasumi::crypto::head_identifier(key, bytes));
    EXPECT_NE(kasumi::crypto::commit_identifier(key, bytes),
              kasumi::crypto::head_identifier(key, bytes));
    const auto pack_key =
        kasumi::crypto::derive_key(key, kasumi::crypto::KeyPurpose::Pack);
    EXPECT_NE(pack_key, content);
    EXPECT_NE(pack_key, history);
    EXPECT_NE(first, kasumi::crypto::pack_identifier(key, plaintext_hash));
}

TEST(CryptoFileTest, V3CompressesRepetitivePayloadsAndSeparatesPurposes) {
    std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    key[0] = 42;
    const std::string line =
        "2026-11-18T05:00:00Z INFO kasumi.sync chunk-transfer OK status=200\n";
    std::vector<std::uint8_t> payload;
    payload.reserve(2U * 1024U * 1024U);
    while (payload.size() < 2U * 1024U * 1024U) {
        payload.insert(payload.end(), line.begin(), line.end());
    }

    const auto cipher = kasumi::crypto::encrypt_bytes(
        payload, key, kasumi::crypto::FilePurpose::Pack);
    ASSERT_TRUE(cipher.has_value());
    EXPECT_LT(cipher->size(), payload.size() / 4U);

    const auto decrypted = kasumi::crypto::decrypt_bytes(
        *cipher, key, kasumi::crypto::FilePurpose::Pack);
    ASSERT_TRUE(decrypted.has_value());
    EXPECT_EQ(*decrypted, payload);

    EXPECT_FALSE(kasumi::crypto::decrypt_bytes(
                     *cipher, key, kasumi::crypto::FilePurpose::LooseFile)
                     .has_value());
    EXPECT_FALSE(kasumi::crypto::decrypt_bytes(
                     *cipher, key, kasumi::crypto::FilePurpose::History)
                     .has_value());
}

TEST(CryptoFileTest, DecryptFileToSinkStreamsAndVerifiesHashAndSize) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-decrypt-sink");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{
        9, 10, 11, 12, 13};
    const std::size_t payload_size = kasumi::crypto::CHUNK_SIZE + 4096U;
    std::string payload(payload_size, '\0');
    for (std::size_t i = 0; i < payload_size; ++i) {
        payload[i] = static_cast<char>((i * 31U) & 0xffU);
    }

    const auto plain_path = kasumi::test::workspace_path(workspace, "plain");
    const auto cipher_path = kasumi::test::workspace_path(workspace, "cipher");
    kasumi::test::write_text(plain_path, payload);
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        plain_path, cipher_path, key, kasumi::crypto::FilePurpose::LooseFile));

    const auto expected_hash = kasumi::hasher::hash_string(payload);
    std::string streamed;
    streamed.reserve(payload_size);
    const auto sink = [&](std::span<const std::uint8_t> bytes) {
        streamed.append(reinterpret_cast<const char*>(bytes.data()),
                        bytes.size());
        return true;
    };
    EXPECT_TRUE(kasumi::crypto::decrypt_file_to_sink(
        cipher_path,
        key,
        sink,
        kasumi::crypto::FilePurpose::LooseFile,
        payload_size,
        &expected_hash));
    EXPECT_EQ(streamed, payload);

    EXPECT_FALSE(kasumi::crypto::decrypt_file_to_sink(
        cipher_path,
        key,
        [](std::span<const std::uint8_t>) {
            return true;
        },
        kasumi::crypto::FilePurpose::LooseFile,
        payload_size - 1U,
        &expected_hash));

    auto wrong_hash = expected_hash;
    wrong_hash[0] ^= std::byte{0x01};
    EXPECT_FALSE(kasumi::crypto::decrypt_file_to_sink(
        cipher_path,
        key,
        [](std::span<const std::uint8_t>) {
            return true;
        },
        kasumi::crypto::FilePurpose::LooseFile,
        payload_size,
        &wrong_hash));

    EXPECT_FALSE(kasumi::crypto::decrypt_file_to_sink(
        cipher_path,
        key,
        [](std::span<const std::uint8_t>) {
            return true;
        },
        kasumi::crypto::FilePurpose::Pack,
        payload_size,
        &expected_hash));

    auto raw_cipher = kasumi::test::read_binary(cipher_path);
    ASSERT_GT(raw_cipher.size(), kasumi::crypto::FILE_HEADER_SIZE + 8U);
    raw_cipher[raw_cipher.size() - 5U] ^= std::byte{0xff};
    kasumi::test::write_binary(cipher_path, raw_cipher);
    EXPECT_FALSE(kasumi::crypto::decrypt_file_to_sink(
        cipher_path,
        key,
        [](std::span<const std::uint8_t>) {
            return true;
        },
        kasumi::crypto::FilePurpose::LooseFile,
        payload_size,
        &expected_hash));
}

TEST(CryptoPackTest, MicroPackRoundTripExtractsAndRejectsTamper) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-micropack");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{
        7, 8, 9, 10, 11};
    const auto path_a = kasumi::test::workspace_path(workspace, "a.txt");
    const auto path_b = kasumi::test::workspace_path(workspace, "b.txt");
    const std::string content_a = "alpha payload in pack";
    const std::string content_b = "beta payload with different length 12345";
    kasumi::test::write_text(path_a, content_a);
    kasumi::test::write_text(path_b, content_b);

    const auto hash_a = kasumi::hasher::hash_string(content_a);
    const auto hash_b = kasumi::hasher::hash_string(content_b);
    const std::array sources{
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_a,
            .size = static_cast<std::uint32_t>(content_a.size()),
            .source_path = path_a},
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_b,
            .size = static_cast<std::uint32_t>(content_b.size()),
            .source_path = path_b},
    };
    const auto pack_path = kasumi::test::workspace_path(workspace, "pack.bin");
    const auto encrypted =
        kasumi::crypto::pack::write_encrypted_pack(sources, pack_path, key);
    ASSERT_TRUE(encrypted.has_value()) << encrypted.error();

    const auto digest =
        kasumi::crypto::physical::hash_file(pack_path, "sha256");
    ASSERT_TRUE(digest) << digest.error();
    EXPECT_EQ(encrypted->ciphertext_digest.hex, *digest);
    EXPECT_EQ(encrypted->ciphertext_digest.size,
              std::filesystem::file_size(pack_path));

    const auto extract_dir =
        kasumi::test::workspace_path(workspace, "extracted");
    const auto verified = kasumi::crypto::pack::decrypt_and_verify_pack(
        pack_path, key, encrypted->pack_hash, &extract_dir);
    ASSERT_TRUE(verified.has_value()) << verified.error();
    EXPECT_EQ(verified->size(), 2U);
    EXPECT_EQ(kasumi::test::read_text(extract_dir /
                                      (kasumi::hash_hex(hash_a) + ".plain")),
              content_a);
    EXPECT_EQ(kasumi::test::read_text(extract_dir /
                                      (kasumi::hash_hex(hash_b) + ".plain")),
              content_b);

    auto wrong_hash = encrypted->pack_hash;
    wrong_hash[0] ^= std::byte{0x01};
    EXPECT_FALSE(kasumi::crypto::pack::decrypt_and_verify_pack(
                     pack_path, key, wrong_hash, nullptr)
                     .has_value());

    auto raw_cipher = kasumi::test::read_binary(pack_path);
    ASSERT_GT(raw_cipher.size(), kasumi::crypto::FILE_HEADER_SIZE + 8U);
    raw_cipher[raw_cipher.size() - 5U] ^= std::byte{0xff};
    kasumi::test::write_binary(pack_path, raw_cipher);
    EXPECT_FALSE(kasumi::crypto::pack::decrypt_and_verify_pack(
                     pack_path, key, encrypted->pack_hash, nullptr)
                     .has_value());
}

TEST(CryptoPackTest, LoadVerifiedPackReturnsAuthenticatedMemberSlices) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-verified-pack");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{
        3, 5, 7, 11, 13};
    const auto path_a = kasumi::test::workspace_path(workspace, "a.txt");
    const auto path_b = kasumi::test::workspace_path(workspace, "b.txt");
    const std::string content_a = "alpha in memory pack";
    const std::string content_b = "beta in memory pack with extra bytes";
    kasumi::test::write_text(path_a, content_a);
    kasumi::test::write_text(path_b, content_b);

    const auto hash_a = kasumi::hasher::hash_string(content_a);
    const auto hash_b = kasumi::hasher::hash_string(content_b);
    const std::array sources{
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_a,
            .size = static_cast<std::uint32_t>(content_a.size()),
            .source_path = path_a},
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_b,
            .size = static_cast<std::uint32_t>(content_b.size()),
            .source_path = path_b},
    };
    const auto pack_path = kasumi::test::workspace_path(workspace, "pack.bin");
    const auto encrypted =
        kasumi::crypto::pack::write_encrypted_pack(sources, pack_path, key);
    ASSERT_TRUE(encrypted.has_value()) << encrypted.error();

    const auto verified = kasumi::crypto::pack::load_verified_pack(
        pack_path, key, encrypted->pack_hash);
    ASSERT_TRUE(verified.has_value()) << verified.error();
    EXPECT_EQ(verified->pack_hash, encrypted->pack_hash);
    EXPECT_EQ(verified->members.size(), 2U);

    const auto to_string = [](std::span<const std::uint8_t> bytes) {
        return std::string{reinterpret_cast<const char*>(bytes.data()),
                           bytes.size()};
    };
    const auto slice_a =
        kasumi::crypto::pack::find_verified_pack_member(*verified, hash_a);
    ASSERT_TRUE(slice_a.has_value());
    EXPECT_EQ(to_string(*slice_a), content_a);

    const auto slice_b =
        kasumi::crypto::pack::find_verified_pack_member(*verified, hash_b);
    ASSERT_TRUE(slice_b.has_value());
    EXPECT_EQ(to_string(*slice_b), content_b);

    EXPECT_FALSE(kasumi::crypto::pack::find_verified_pack_member(
                     *verified, kasumi::hasher::hash_string("missing"))
                     .has_value());

    auto wrong_hash = encrypted->pack_hash;
    wrong_hash[0] ^= std::byte{0x01};
    EXPECT_FALSE(
        kasumi::crypto::pack::load_verified_pack(pack_path, key, wrong_hash)
            .has_value());

    auto raw_cipher = kasumi::test::read_binary(pack_path);
    ASSERT_GT(raw_cipher.size(), kasumi::crypto::FILE_HEADER_SIZE + 8U);
    raw_cipher[raw_cipher.size() - 5U] ^= std::byte{0xff};
    kasumi::test::write_binary(pack_path, raw_cipher);
    EXPECT_FALSE(kasumi::crypto::pack::load_verified_pack(
                     pack_path, key, encrypted->pack_hash)
                     .has_value());
}

TEST(CryptoPackTest, FastCdcReusesMajorityOfChunksAfterSmallMidFileEdit) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-fastcdc");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{1, 2, 3, 4};

    constexpr std::size_t file_bytes = 16U * 1024U * 1024U;
    std::vector<std::byte> data(file_bytes);
    std::uint32_t rng = 0x12345678U;
    for (std::size_t i = 0; i < file_bytes; i += 4U) {
        rng = rng * 1664525U + 1013904223U;
        data[i + 0] = static_cast<std::byte>(rng & 0xffU);
        data[i + 1] = static_cast<std::byte>((rng >> 8U) & 0xffU);
        data[i + 2] = static_cast<std::byte>((rng >> 16U) & 0xffU);
        data[i + 3] = static_cast<std::byte>((rng >> 24U) & 0xffU);
    }

    const auto file_v1 = kasumi::test::workspace_path(workspace, "v1.bin");
    const auto file_v2 = kasumi::test::workspace_path(workspace, "v2.bin");
    kasumi::test::write_binary(file_v1, data);
    for (std::size_t i = 0; i < 4096U; ++i) {
        data[7U * 1024U * 1024U + i] ^= std::byte{0x5a};
    }
    kasumi::test::write_binary(file_v2, data);

    const auto cdc1 = kasumi::crypto::pack::chunk_file_fastcdc(file_v1);
    const auto cdc2 = kasumi::crypto::pack::chunk_file_fastcdc(file_v2);
    ASSERT_TRUE(cdc1.has_value()) << cdc1.error();
    ASSERT_TRUE(cdc2.has_value()) << cdc2.error();
    EXPECT_EQ(cdc1->file_size, file_bytes);
    // Preserve the boundaries produced by the original byte-by-byte scan.
    const std::vector<std::uint32_t> expected_sizes{
        1775981,
        1997939,
        2230258,
        2435390,
        2435227,
        2259170,
        1997719,
        560316,
        1067243,
        17973,
    };
    std::vector<std::uint32_t> chunk_sizes;
    for (const auto& chunk : cdc1->chunks) {
        chunk_sizes.push_back(chunk.size);
    }
    EXPECT_EQ(chunk_sizes, expected_sizes);

    kasumi::HashSet chunks_v1{0, kasumi::hash_key};
    for (const auto& c : cdc1->chunks) {
        chunks_v1.insert(c.hash);
    }
    std::size_t reused = 0;
    for (const auto& c : cdc2->chunks) {
        if (chunks_v1.contains(c.hash)) {
            ++reused;
        }
    }
    EXPECT_GE(reused * 100U, cdc2->chunks.size() * 80U);

    const auto slice_enc = kasumi::test::workspace_path(workspace, "slice.enc");
    const auto slice_dec = kasumi::test::workspace_path(workspace, "slice.dec");
    const auto& first_chunk = cdc1->chunks.front();
    const auto slice_res =
        kasumi::crypto::pack::encrypt_file_slice_with_hashes(file_v1,
                                                             first_chunk.offset,
                                                             first_chunk.size,
                                                             first_chunk.hash,
                                                             slice_enc,
                                                             key);
    ASSERT_TRUE(slice_res.has_value());
    ASSERT_TRUE(kasumi::crypto::decrypt_file(
        slice_enc, slice_dec, key, kasumi::crypto::FilePurpose::Chunk));
    const auto plain_slice_hash = kasumi::crypto::content::hash_file(slice_dec);
    ASSERT_TRUE(plain_slice_hash.has_value());
    EXPECT_EQ(*plain_slice_hash, first_chunk.hash);
}

TEST(CryptoPackTest, ZstdCompressesRepetitiveAndBypassesIncompressibleStreams) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-zstd-bypass");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{9, 8, 7, 6};

    // 1. Repetitive data should shrink heavily with zstd and round-trip.
    {
        const auto plain = kasumi::test::workspace_path(workspace, "comp.bin");
        const auto enc = kasumi::test::workspace_path(workspace, "comp.enc");
        const auto dec = kasumi::test::workspace_path(workspace, "comp.dec");
        std::vector<std::byte> zeros(6U * 1024U * 1024U, std::byte{0x41});
        kasumi::test::write_binary(plain, zeros);
        ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, enc, key));
        EXPECT_LT(std::filesystem::file_size(enc), zeros.size() / 4U);
        ASSERT_TRUE(kasumi::crypto::decrypt_file(enc, dec, key));
        EXPECT_EQ(kasumi::test::read_binary(dec), zeros);
    }

    // 2. High-entropy incompressible header (2 MiB) followed by 18 MiB of
    // zeros:
    //    bypass triggers after 2 incompressible chunks, then the periodic
    //    chunk_index % 16 probe catches the compressible trailing region.
    {
        const auto plain = kasumi::test::workspace_path(workspace, "mixed.bin");
        const auto enc = kasumi::test::workspace_path(workspace, "mixed.enc");
        const auto dec = kasumi::test::workspace_path(workspace, "mixed.dec");
        constexpr std::size_t total = 20U * 1024U * 1024U;
        std::vector<std::byte> mixed(total, std::byte{0});
        std::uint64_t x = 0x9e3779b97f4a7c15ULL;
        for (std::size_t i = 0; i < 2U * 1024U * 1024U; i += 8U) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            const auto v = x * 0x2545F4914F6CDD1DULL;
            for (std::size_t b = 0; b < 8U; ++b) {
                mixed[i + b] = static_cast<std::byte>((v >> (8U * b)) & 0xffU);
            }
        }
        kasumi::test::write_binary(plain, mixed);
        ASSERT_TRUE(kasumi::crypto::encrypt_file(plain, enc, key));
        // Frames 16..19 (4 MiB) are compressed cleanly once the probe hits.
        EXPECT_LT(std::filesystem::file_size(enc), 17U * 1024U * 1024U);
        ASSERT_TRUE(kasumi::crypto::decrypt_file(enc, dec, key));
        EXPECT_EQ(kasumi::crypto::content::hash_file(dec),
                  kasumi::crypto::content::hash_file(plain));
    }
}

TEST(CryptoPackTest, AdaptiveFastCdcSelectsTiersAndStreamsLargeSlices) {
    using namespace kasumi::crypto::pack;
    const auto t1 = fastcdc_profile_for_size(16ULL * 1024ULL * 1024ULL);
    const auto t2 = fastcdc_profile_for_size(128ULL * 1024ULL * 1024ULL);
    const auto t3 = fastcdc_profile_for_size(1024ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(t1.max_chunk, 4U * 1024U * 1024U);
    EXPECT_EQ(t2.avg_chunk, 4U * 1024U * 1024U);
    EXPECT_EQ(t2.max_chunk, 16U * 1024U * 1024U);
    EXPECT_EQ(t3.avg_chunk, 16U * 1024U * 1024U);
    EXPECT_EQ(t3.max_chunk, 32U * 1024U * 1024U);

    auto workspace = kasumi::test::make_temp_workspace("crypto-adaptive-cdc");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{5, 4, 3, 2};
    constexpr std::size_t file_bytes = 68U * 1024U * 1024U; // Tier 2 (> 64 MiB)
    std::vector<std::byte> data(file_bytes);
    std::uint32_t rng = 0xabcdef01U;
    for (std::size_t i = 0; i < file_bytes; i += 4U) {
        rng = rng * 1664525U + 1013904223U;
        data[i + 0] = static_cast<std::byte>(rng & 0xffU);
        data[i + 1] = static_cast<std::byte>((rng >> 8U) & 0xffU);
        data[i + 2] = static_cast<std::byte>((rng >> 16U) & 0xffU);
        data[i + 3] = static_cast<std::byte>((rng >> 24U) & 0xffU);
    }
    const auto file_v1 = kasumi::test::workspace_path(workspace, "tier2.bin");
    kasumi::test::write_binary(file_v1, data);

    const auto cdc = chunk_file_fastcdc(file_v1);
    ASSERT_TRUE(cdc.has_value()) << cdc.error();
    EXPECT_EQ(cdc->file_size, file_bytes);
    EXPECT_GE(cdc->chunks.size(), 5U);
    EXPECT_LT(cdc->chunks.size(), 40U);
    for (std::size_t i = 0; i + 1 < cdc->chunks.size(); ++i) {
        EXPECT_GE(cdc->chunks[i].size, t2.min_chunk);
        EXPECT_LE(cdc->chunks[i].size, t2.max_chunk);
    }

    const auto& first_chunk = cdc->chunks.front();
    const auto slice_enc = kasumi::test::workspace_path(workspace, "slice.enc");
    const auto slice_dec = kasumi::test::workspace_path(workspace, "slice.dec");
    const auto encrypted = encrypt_file_slice_with_hashes(file_v1,
                                                          first_chunk.offset,
                                                          first_chunk.size,
                                                          first_chunk.hash,
                                                          slice_enc,
                                                          key);
    ASSERT_TRUE(encrypted.has_value());
    ASSERT_TRUE(kasumi::crypto::decrypt_file(
        slice_enc, slice_dec, key, kasumi::crypto::FilePurpose::Chunk));
    EXPECT_EQ(kasumi::crypto::content::hash_file(slice_dec), first_chunk.hash);
}

TEST(CryptoContentTest, ActivityPurposeIsCryptographicallyIsolated) {
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{7, 8, 9};
    const std::vector<std::uint8_t> payload{'K', 'A', 'C', 'T', 1, 2, 3, 4};
    const auto cipher = kasumi::crypto::encrypt_bytes(
        payload, key, kasumi::crypto::FilePurpose::Activity);
    ASSERT_TRUE(cipher.has_value());

    const auto back = kasumi::crypto::decrypt_bytes(
        *cipher, key, kasumi::crypto::FilePurpose::Activity);
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(*back, payload);

    EXPECT_FALSE(kasumi::crypto::decrypt_bytes(
                     *cipher, key, kasumi::crypto::FilePurpose::LooseFile)
                     .has_value());
    EXPECT_FALSE(kasumi::crypto::decrypt_bytes(
                     *cipher, key, kasumi::crypto::FilePurpose::History)
                     .has_value());
    EXPECT_FALSE(kasumi::crypto::decrypt_bytes(
                     *cipher, key, kasumi::crypto::FilePurpose::Pack)
                     .has_value());
}

TEST(CryptoK2Test, SeparatesAllBlake3DomainsAndPurposes) {
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{
        1, 2, 3, 4, 5, 6, 7};
    const std::array purposes{
        kasumi::crypto::KeyPurpose::LooseFile,
        kasumi::crypto::KeyPurpose::Chunk,
        kasumi::crypto::KeyPurpose::Anchor,
        kasumi::crypto::KeyPurpose::History,
        kasumi::crypto::KeyPurpose::Head,
        kasumi::crypto::KeyPurpose::Journal,
        kasumi::crypto::KeyPurpose::RemoteIdentifier,
        kasumi::crypto::KeyPurpose::Pack,
        kasumi::crypto::KeyPurpose::Activity,
    };
    std::vector<kasumi::crypto::Key> derived;
    for (const auto p : purposes) {
        derived.push_back(kasumi::crypto::derive_key(key, p));
    }
    for (std::size_t i = 0; i < derived.size(); ++i) {
        for (std::size_t j = i + 1; j < derived.size(); ++j) {
            EXPECT_NE(derived[i], derived[j]);
        }
    }

    const auto digest = kasumi::hasher::hash_string("k2-domain-input");
    const auto id_content = kasumi::crypto::content_identifier(key, digest);
    const auto id_anchor = kasumi::crypto::anchor_identifier(key, digest);
    const auto id_pack = kasumi::crypto::pack_identifier(key, digest);
    const std::span<const std::uint8_t> digest_bytes{
        reinterpret_cast<const std::uint8_t*>(digest.data()), digest.size()};
    const auto id_commit = kasumi::crypto::commit_identifier(key, digest_bytes);
    const auto id_head = kasumi::crypto::head_identifier(key, digest_bytes);
    const auto ret_anchor =
        kasumi::crypto::retention_anchor_commitment(key, digest_bytes);
    const auto ret_state =
        kasumi::crypto::retention_state_identifier(key, digest_bytes);
    EXPECT_NE(id_content, id_anchor);
    EXPECT_NE(id_content, id_pack);
    EXPECT_NE(id_anchor, id_pack);
    EXPECT_NE(id_anchor, id_commit);
    EXPECT_NE(id_anchor, id_head);
    EXPECT_NE(id_commit, id_head);
    EXPECT_NE(ret_anchor, ret_state);
    EXPECT_NE(ret_anchor, digest);
    EXPECT_NE(ret_state, digest);
}

TEST(CryptoK2Test, InspectFileHeaderAndDeterministicNonceWork) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-k2-header");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{8, 9, 10};
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> wrong_key{99, 1};

    const auto plain = kasumi::test::workspace_path(workspace, "plain.bin");
    const auto loose_enc =
        kasumi::test::workspace_path(workspace, "loose.enc");
    kasumi::test::write_text(plain, "payload bytes");
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        plain, loose_enc, key, kasumi::crypto::FilePurpose::LooseFile,
        "docs/report.txt"));

    const auto info_no_key = kasumi::crypto::inspect_file_header(loose_enc);
    ASSERT_TRUE(info_no_key.has_value());
    EXPECT_EQ(info_no_key->purpose, kasumi::crypto::FilePurpose::LooseFile);
    EXPECT_FALSE(info_no_key->authenticated);
    EXPECT_GT(info_no_key->envelope_plaintext_size, 13U);

    const auto info_good_key =
        kasumi::crypto::inspect_file_header(loose_enc, key);
    ASSERT_TRUE(info_good_key.has_value());
    EXPECT_TRUE(info_good_key->authenticated);

    const auto info_wrong_key =
        kasumi::crypto::inspect_file_header(loose_enc, wrong_key);
    ASSERT_TRUE(info_wrong_key.has_value());
    EXPECT_FALSE(info_wrong_key->authenticated);

    auto bad_magic = kasumi::test::workspace_path(workspace, "bad.enc");
    kasumi::test::write_text(bad_magic, "not-a-kasumi-object");
    EXPECT_FALSE(kasumi::crypto::inspect_file_header(bad_magic, key).has_value());

    const std::array<std::uint8_t, kasumi::crypto::NONCE_SIZE> nonce{1, 2, 3};
    const std::vector<std::uint8_t> head_plain{'K', 'H', 'E', 'D', 2, 99};
    const auto det_a = kasumi::crypto::encrypt_bytes_deterministic(
        head_plain, key, kasumi::crypto::FilePurpose::Head, nonce);
    const auto det_b = kasumi::crypto::encrypt_bytes_deterministic(
        head_plain, key, kasumi::crypto::FilePurpose::Head, nonce);
    ASSERT_TRUE(det_a.has_value());
    ASSERT_TRUE(det_b.has_value());
    EXPECT_EQ(*det_a, *det_b);
    const auto back = kasumi::crypto::decrypt_bytes(
        *det_a, key, kasumi::crypto::FilePurpose::Head);
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(*back, head_plain);
    EXPECT_FALSE(kasumi::crypto::decrypt_bytes(
                     *det_a, key, kasumi::crypto::FilePurpose::History)
                     .has_value());
}

TEST(CryptoK2Test, LooseAuxFilenameIsAuthenticatedSanitizedAndHashIndependent) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-k2-klos");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{4, 5, 6};

    const auto plain = kasumi::test::workspace_path(workspace, "data.bin");
    std::string payload(kasumi::crypto::CHUNK_SIZE + 512U, 'x');
    kasumi::test::write_text(plain, payload);

    const auto enc_a = kasumi::test::workspace_path(workspace, "a.enc");
    const auto enc_b = kasumi::test::workspace_path(workspace, "b.enc");
    const auto res_a = kasumi::crypto::encrypt_file_with_hashes(
        plain, enc_a, key, kasumi::crypto::FilePurpose::LooseFile, nullptr,
        "folder/relatorio-\xC3\xA7\n\x01.txt");
    const std::string long_name(320U, 'a');
    const auto res_b = kasumi::crypto::encrypt_file_with_hashes(
        plain, enc_b, key, kasumi::crypto::FilePurpose::LooseFile, nullptr,
        long_name);
    ASSERT_TRUE(res_a.has_value());
    ASSERT_TRUE(res_b.has_value());
    EXPECT_EQ(res_a->plaintext_hash, res_b->plaintext_hash);
    EXPECT_EQ(res_a->plaintext_size, payload.size());
    EXPECT_EQ(res_b->plaintext_size, payload.size());

    const auto dec_a = kasumi::test::workspace_path(workspace, "dec_a.bin");
    std::string aux_a;
    ASSERT_TRUE(kasumi::crypto::decrypt_file(
        enc_a, dec_a, key, kasumi::crypto::FilePurpose::LooseFile, &aux_a));
    EXPECT_EQ(aux_a, "relatorio-\xC3\xA7.txt");
    EXPECT_EQ(kasumi::test::read_text(dec_a), payload);

    std::string streamed;
    std::string aux_b;
    ASSERT_TRUE(kasumi::crypto::decrypt_file_to_sink(
        enc_b,
        key,
        [&](std::span<const std::uint8_t> bytes) {
            streamed.append(reinterpret_cast<const char*>(bytes.data()),
                            bytes.size());
            return true;
        },
        kasumi::crypto::FilePurpose::LooseFile,
        payload.size(),
        &res_b->plaintext_hash,
        &aux_b));
    EXPECT_EQ(aux_b.size(), kasumi::crypto::MAXIMUM_AUX_FILENAME_BYTES);
    EXPECT_EQ(streamed, payload);
}

TEST(CryptoK2Test, MicroPackV2PreservesAuxNamesAndKeepsPackHashIndependent) {
    auto workspace = kasumi::test::make_temp_workspace("crypto-k2-kpak");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{11, 12, 13};
    const auto path_a = kasumi::test::workspace_path(workspace, "a.bin");
    const auto path_b = kasumi::test::workspace_path(workspace, "b.bin");
    kasumi::test::write_text(path_a, "alpha-pack");
    kasumi::test::write_text(path_b, "beta-pack");
    const auto hash_a = kasumi::hasher::hash_string("alpha-pack");
    const auto hash_b = kasumi::hasher::hash_string("beta-pack");

    const std::array src_named{
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_a,
            .size = 10,
            .source_path = path_a,
            .aux_filename = "docs/alpha.txt"},
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_b,
            .size = 9,
            .source_path = path_b,
            .aux_filename = "img/beta.png"},
    };
    const std::array src_renamed{
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_a,
            .size = 10,
            .source_path = path_a,
            .aux_filename = "other_a.md"},
        kasumi::crypto::pack::PackMemberSource{
            .hash = hash_b,
            .size = 9,
            .source_path = path_b,
            .aux_filename = "other_b.dat"},
    };
    const auto p1 = kasumi::test::workspace_path(workspace, "p1.enc");
    const auto p2 = kasumi::test::workspace_path(workspace, "p2.enc");
    const auto r1 = kasumi::crypto::pack::write_encrypted_pack(src_named, p1, key);
    const auto r2 =
        kasumi::crypto::pack::write_encrypted_pack(src_renamed, p2, key);
    ASSERT_TRUE(r1.has_value()) << r1.error();
    ASSERT_TRUE(r2.has_value()) << r2.error();
    EXPECT_EQ(r1->pack_hash, r2->pack_hash);

    const auto loaded =
        kasumi::crypto::pack::load_verified_pack(p1, key, r1->pack_hash);
    ASSERT_TRUE(loaded.has_value()) << loaded.error();
    bool saw_alpha = false;
    bool saw_beta = false;
    for (const auto& m : loaded->members) {
        if (m.hash == hash_a) {
            EXPECT_EQ(m.aux_filename, "alpha.txt");
            saw_alpha = true;
        }
        if (m.hash == hash_b) {
            EXPECT_EQ(m.aux_filename, "beta.png");
            saw_beta = true;
        }
    }
    EXPECT_TRUE(saw_alpha && saw_beta);

    // Build an oversized pack plaintext (> 24 MiB serialized limit) using 65k
    // tiny entries with max 255B aux names -> must be rejected cleanly.
    std::vector<kasumi::crypto::pack::PackMemberSource> huge_sources;
    huge_sources.reserve(kasumi::crypto::pack::MAXIMUM_PACK_MEMBERS);
    const std::string max_name(kasumi::crypto::pack::MAXIMUM_AUX_NAME_BYTES, 'z');
    for (std::uint32_t i = 0; i < kasumi::crypto::pack::MAXIMUM_PACK_MEMBERS;
         ++i) {
        kasumi::Hash h{};
        h[0] = static_cast<std::byte>(i & 0xFFU);
        h[1] = static_cast<std::byte>((i >> 8U) & 0xFFU);
        huge_sources.push_back(kasumi::crypto::pack::PackMemberSource{
            .hash = h,
            .size = 160,
            .source_path = path_a,
            .aux_filename = max_name,
        });
    }
    const auto p_huge = kasumi::test::workspace_path(workspace, "huge.enc");
    EXPECT_FALSE(
        kasumi::crypto::pack::write_encrypted_pack(huge_sources, p_huge, key)
            .has_value());
}

TEST(CryptoK2Test, FastCdcAnchorSelectionRoundTripAndTamperRejection) {
    using namespace kasumi::crypto::pack;
    auto workspace = kasumi::test::make_temp_workspace("crypto-k2-anchor");
    const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{21, 22, 23};

    // Tie-breaking check: first occurrence of smallest chunk size wins.
    const std::array tie_chunks{
        AnchorChunkDescriptor{.size = 300},
        AnchorChunkDescriptor{.size = 100},
        AnchorChunkDescriptor{.size = 200},
        AnchorChunkDescriptor{.size = 100},
    };
    EXPECT_EQ(select_anchor_chunk_index(tie_chunks), 1U);

    // Multi-chunk 12 MiB file -> FastCDC + Anchor generation + verification.
    constexpr std::size_t file_bytes = 12U * 1024U * 1024U;
    std::vector<std::byte> data(file_bytes);
    std::uint32_t rng = 0x517cc1b7U;
    for (std::size_t i = 0; i < file_bytes; i += 4U) {
        rng = rng * 1664525U + 1013904223U;
        data[i + 0] = static_cast<std::byte>(rng & 0xffU);
        data[i + 1] = static_cast<std::byte>((rng >> 8U) & 0xffU);
        data[i + 2] = static_cast<std::byte>((rng >> 16U) & 0xffU);
        data[i + 3] = static_cast<std::byte>((rng >> 24U) & 0xffU);
    }
    const auto large_path = kasumi::test::workspace_path(workspace, "video.mkv");
    kasumi::test::write_binary(large_path, data);

    const auto cdc = chunk_file_fastcdc(large_path);
    ASSERT_TRUE(cdc.has_value()) << cdc.error();
    const auto expected_idx = select_anchor_chunk_index(cdc->chunks);
    ASSERT_TRUE(expected_idx.has_value());

    const auto anchor_path =
        kasumi::test::workspace_path(workspace, "anchor.enc");
    const auto enc_anchor = write_encrypted_anchor(
        large_path, *cdc, "movies/holiday/video.mkv", anchor_path, key);
    ASSERT_TRUE(enc_anchor.has_value()) << enc_anchor.error();
    EXPECT_EQ(enc_anchor->file_hash, cdc->file_hash);
    EXPECT_EQ(enc_anchor->anchor_index, *expected_idx);
    EXPECT_EQ(enc_anchor->anchor_chunk_hash, cdc->chunks[*expected_idx].hash);

    const auto hdr = kasumi::crypto::inspect_file_header(anchor_path, key);
    ASSERT_TRUE(hdr.has_value());
    EXPECT_EQ(hdr->purpose, kasumi::crypto::FilePurpose::Anchor);
    EXPECT_TRUE(hdr->authenticated);

    const auto loaded = load_verified_anchor(anchor_path, key, cdc->file_hash);
    ASSERT_TRUE(loaded.has_value()) << loaded.error();
    EXPECT_EQ(loaded->metadata.aux_filename, "video.mkv");
    EXPECT_EQ(loaded->metadata.file_hash, cdc->file_hash);
    EXPECT_EQ(loaded->metadata.file_size, cdc->file_size);
    EXPECT_EQ(loaded->metadata.anchor_index, *expected_idx);
    ASSERT_EQ(loaded->metadata.chunks.size(), cdc->chunks.size());

    const auto span = anchor_payload(*loaded);
    ASSERT_TRUE(span.has_value());
    EXPECT_EQ(span->size(), cdc->chunks[*expected_idx].size);
    const auto& offset = cdc->chunks[*expected_idx].offset;
    for (std::size_t i = 0; i < span->size(); ++i) {
        ASSERT_EQ((*span)[i], static_cast<std::uint8_t>(data[offset + i]));
    }

    // Wrong expected file_hash fails.
    auto bad_file_hash = cdc->file_hash;
    bad_file_hash[0] ^= std::byte{1};
    EXPECT_FALSE(load_verified_anchor(anchor_path, key, bad_file_hash)
                     .has_value());

    // Tampered plaintext payload inside KANC is rejected even if validly
    // re-encrypted under the wrong digest or wrong anchor_index.
    std::vector<std::uint8_t> tampered_plain = loaded->plaintext;
    tampered_plain.back() ^= 0xffU;
    EXPECT_FALSE(decode_verified_anchor_plaintext(std::move(tampered_plain))
                     .has_value());
}

} // namespace
