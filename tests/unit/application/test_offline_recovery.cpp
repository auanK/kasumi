#include "application/execute.hpp"
#include "application/inspection/inspect.hpp"
#include "application/profile.hpp"
#include "core/hasher.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/key_derivation.hpp"
#include "crypto/pack.hpp"
#include "history_storage/remote_layout.hpp"
#include "kasumi/test/history_storage.hpp"
#include "platform/path.hpp"
#include "runtime/vault.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace {

using kasumi::application::Credentials;
using kasumi::application::ExecutionEnvironment;
using kasumi::application::InspectionErrorCode;
using kasumi::application::MasterKeyHex;
using kasumi::application::OfflineRecoveryInput;
using kasumi::application::OfflineRecoveryItemKind;
using kasumi::application::OfflineRecoveryRequest;
using kasumi::application::Operation;
using kasumi::application::PasswordPair;
using kasumi::application::Request;
using kasumi::test::TempWorkspace;

std::vector<std::uint8_t> make_pattern_bytes(std::size_t size,
                                             std::uint8_t seed) {
    std::vector<std::uint8_t> data(size);
    std::uint32_t state = 0x9E3779B9U ^ static_cast<std::uint32_t>(seed);
    for (std::size_t i = 0; i < size; ++i) {
        state = state * 1664525U + 1013904223U;
        data[i] = static_cast<std::uint8_t>((state >> 24U) & 0xFFU);
    }
    return data;
}

void write_binary(const std::filesystem::path& path,
                  std::span<const std::uint8_t> bytes) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(out.is_open());
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    ASSERT_TRUE(out.good());
}

std::vector<std::uint8_t> read_binary(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.is_open());
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(in),
                                     std::istreambuf_iterator<char>());
}

std::array<std::uint8_t, kasumi::crypto::KEY_SIZE>
derive_password_key(std::string_view password, std::string_view salt) {
    auto derived = kasumi::runtime::vault::derive(password, salt);
    EXPECT_TRUE(derived.has_value());
    return *derived;
}

} // namespace

TEST(OfflineRecoveryTest,
     RecoversLooseMicroPackAndFastCdcAnchorWithoutHistoryProfilesOrDatabase) {
    const auto workspace = kasumi::test::make_temp_workspace("kasumi-offline-recovery-full");
    const auto app_dir = kasumi::test::workspace_path(workspace, "app");
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto vault_dir = kasumi::test::workspace_path(workspace, "vault");
    const auto out_dir = kasumi::test::workspace_path(workspace, "recovered");
    std::filesystem::create_directories(app_dir);
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(vault_dir);

    const PasswordPair creds{.password = "correct-horse-battery-staple",
                             .salt_password = "vault-salt-0123456789"};

    auto created = kasumi::application::create_profile(
        ExecutionEnvironment{app_dir},
        kasumi::application::Profile{
            .name = "demo",
            .local_dir = local_dir,
            .remote_dir = kasumi::platform::path::to_utf8(vault_dir),
            .min_history_depth = 5,
            .min_history_age_hours = 6,
            .key_storage = kasumi::application::KeyStorage::Memory,
        },
        kasumi::application::ProfileCredentials{creds});
    ASSERT_TRUE(created.has_value()) << created.error().detail;

    const auto small_a = make_pattern_bytes(4096U, 11U);
    const auto small_b = make_pattern_bytes(16384U, 22U);
    const auto medium_loose = make_pattern_bytes(400U * 1024U, 33U);
    const auto large_chunked =
        make_pattern_bytes(9U * 1024U * 1024U + 12345U, 44U);

    write_binary(local_dir / "small_a.txt", small_a);
    write_binary(local_dir / "nested/small_b.dat", small_b);
    write_binary(local_dir / "medium_loose.bin", medium_loose);
    write_binary(local_dir / "large_chunked.bin", large_chunked);

    auto synced = kasumi::application::execute(
        {.request = Request{.operation = Operation::Sync,
                            .profile_name = "demo"},
         .credentials = Credentials{creds},
         .environment = ExecutionEnvironment{app_dir}});
    ASSERT_TRUE(synced.has_value()) << synced.error().detail;

    // Bundle the two small loose files into a Micro-Pack via Repack so
    // the vault contains all three content types: Micro-Pack, LooseFile, and
    // FastCDC Anchor + Chunks.
    auto repacked = kasumi::application::execute(
        {.request = Request{.operation = Operation::Repack,
                            .profile_name = "demo"},
         .credentials = Credentials{creds},
         .environment = ExecutionEnvironment{app_dir}});
    ASSERT_TRUE(repacked.has_value()) << repacked.error().detail;

    // Destroy all profile configs, SQLite database, and remote history/control
    // directories so only encrypted content objects remain in the vault.
    std::filesystem::remove_all(app_dir);
    const auto key = derive_password_key(creds.password, creds.salt_password);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    std::filesystem::remove_all(vault_dir / layout.commits_prefix);
    std::filesystem::remove_all(vault_dir / layout.heads_prefix);
    std::filesystem::remove_all(vault_dir / layout.gc_prefix);
    for (const auto& small_rel : {"small_a.txt", "nested/small_b.dat"}) {
        const auto h = kasumi::crypto::content::hash_file(local_dir / small_rel);
        ASSERT_TRUE(h.has_value());
        std::filesystem::remove(
            vault_dir / kasumi::application::history_storage::content_object(
                            layout, kasumi::crypto::content_identifier(key, *h)));
    }
    ASSERT_FALSE(std::filesystem::exists(app_dir));
    ASSERT_FALSE(std::filesystem::exists(vault_dir / layout.commits_prefix));
    ASSERT_FALSE(std::filesystem::exists(vault_dir / layout.heads_prefix));

    // Dry-run plans all 4 files without touching out_dir.
    auto dry = kasumi::application::recover_offline_vault(OfflineRecoveryInput{
        .request =
            OfflineRecoveryRequest{
                .source_location = kasumi::platform::path::to_utf8(vault_dir),
                .destination_path = kasumi::platform::path::to_utf8(out_dir),
                .dry_run = true,
            },
        .credentials = Credentials{creds},
    });
    ASSERT_TRUE(dry.has_value()) << dry.error().detail;
    EXPECT_TRUE(dry->dry_run);
    EXPECT_FALSE(std::filesystem::exists(out_dir));
    EXPECT_EQ(dry->loose_files_recovered, 1U);
    EXPECT_EQ(dry->pack_members_recovered, 2U);
    EXPECT_EQ(dry->chunked_files_recovered, 1U);
    EXPECT_TRUE(dry->issues.empty());

    // Actual offline recovery writes byte-exact files.
    auto recovered = kasumi::application::recover_offline_vault(
        OfflineRecoveryInput{
            .request =
                OfflineRecoveryRequest{
                    .source_location =
                        kasumi::platform::path::to_utf8(vault_dir),
                    .destination_path = kasumi::platform::path::to_utf8(out_dir),
                    .dry_run = false,
                },
            .credentials = Credentials{MasterKeyHex{kasumi::hash_hex(
                kasumi::Hash{[&] {
                    kasumi::Hash h{};
                    std::ranges::copy(key, reinterpret_cast<std::uint8_t*>(h.data()));
                    return h;
                }()})}},
        });
    ASSERT_TRUE(recovered.has_value()) << recovered.error().detail;
    EXPECT_FALSE(recovered->dry_run);
    EXPECT_EQ(recovered->loose_files_recovered, 1U);
    EXPECT_EQ(recovered->pack_members_recovered, 2U);
    EXPECT_EQ(recovered->chunked_files_recovered, 1U);
    EXPECT_EQ(recovered->total_recovered_bytes,
              small_a.size() + small_b.size() + medium_loose.size() +
                  large_chunked.size());
    EXPECT_TRUE(recovered->issues.empty());

    EXPECT_EQ(read_binary(out_dir / "small_a.txt"), small_a);
    EXPECT_EQ(read_binary(out_dir / "small_b.dat"), small_b);
    EXPECT_EQ(read_binary(out_dir / "medium_loose.bin"), medium_loose);
    EXPECT_EQ(read_binary(out_dir / "large_chunked.bin"), large_chunked);
}

TEST(OfflineRecoveryTest, FailsClosedOnWrongCredentialsAndUnsafeDestinations) {
    const auto workspace = kasumi::test::make_temp_workspace("kasumi-offline-recovery-fail-closed");
    const auto vault_dir = kasumi::test::workspace_path(workspace, "vault");
    const auto src_plain = kasumi::test::workspace_path(workspace, "plain.bin");
    std::filesystem::create_directories(vault_dir);

    const auto key = test_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    const auto data = make_pattern_bytes(32U * 1024U, 55U);
    write_binary(src_plain, data);

    const auto hash = kasumi::crypto::content::hash_file(src_plain);
    ASSERT_TRUE(hash.has_value());
    const auto cid = kasumi::crypto::content_identifier(key, *hash);
    const auto obj_path =
        vault_dir /
        kasumi::application::history_storage::content_object(layout, cid);
    std::filesystem::create_directories(obj_path.parent_path());
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        src_plain, obj_path, key, kasumi::crypto::FilePurpose::LooseFile,
        "secret.txt"));

    // Missing credentials.
    const auto out_dir = kasumi::test::workspace_path(workspace, "out");
    auto no_creds = kasumi::application::recover_offline_vault(
        OfflineRecoveryInput{
            .request =
                OfflineRecoveryRequest{
                    .source_location =
                        kasumi::platform::path::to_utf8(vault_dir),
                    .destination_path = kasumi::platform::path::to_utf8(out_dir),
                },
            .credentials = kasumi::application::NoCredentials{},
        });
    ASSERT_FALSE(no_creds.has_value());
    EXPECT_EQ(no_creds.error().code, InspectionErrorCode::CredentialsRequired);

    // Wrong master key fails closed.
    auto wrong_key = key;
    wrong_key[0] ^= 0xFFU;
    kasumi::Hash wrong_hash{};
    std::ranges::copy(wrong_key,
                      reinterpret_cast<std::uint8_t*>(wrong_hash.data()));
    auto bad_creds = kasumi::application::recover_offline_vault(
        OfflineRecoveryInput{
            .request =
                OfflineRecoveryRequest{
                    .source_location =
                        kasumi::platform::path::to_utf8(vault_dir),
                    .destination_path = kasumi::platform::path::to_utf8(out_dir),
                },
            .credentials = Credentials{MasterKeyHex{kasumi::hash_hex(wrong_hash)}},
        });
    ASSERT_FALSE(bad_creds.has_value());
    EXPECT_EQ(bad_creds.error().code, InspectionErrorCode::CredentialFailure);
    EXPECT_FALSE(std::filesystem::exists(out_dir));

    // Overlapping destination fails closed.
    auto overlap = kasumi::application::validate_offline_recovery_destination(
        kasumi::platform::path::to_utf8(vault_dir / "nested-out"),
        kasumi::platform::path::to_utf8(vault_dir));
    ASSERT_FALSE(overlap.has_value());
    EXPECT_EQ(overlap.error().code, InspectionErrorCode::DestinationFailure);

    // Non-empty destination fails closed.
    const auto non_empty =
        kasumi::test::workspace_path(workspace, "non-empty-out");
    write_binary(non_empty / "existing.txt", data);
    auto non_empty_res =
        kasumi::application::validate_offline_recovery_destination(
            kasumi::platform::path::to_utf8(non_empty),
            kasumi::platform::path::to_utf8(vault_dir));
    ASSERT_FALSE(non_empty_res.has_value());
    EXPECT_EQ(non_empty_res.error().code,
              InspectionErrorCode::DestinationFailure);
}

TEST(OfflineRecoveryTest,
     ReportsIncompleteAnchorsAndCorruptedObjectsWhileRecoveringIntactFiles) {
    const auto workspace = kasumi::test::make_temp_workspace("kasumi-offline-recovery-partial");
    const auto vault_dir = kasumi::test::workspace_path(workspace, "vault");
    const auto out_dir = kasumi::test::workspace_path(workspace, "out");
    const auto staging = kasumi::test::workspace_path(workspace, "staging");
    std::filesystem::create_directories(vault_dir);
    std::filesystem::create_directories(staging);

    const auto key = test_key();
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);

    // 1. Healthy loose file.
    const auto intact_bytes = make_pattern_bytes(32U * 1024U, 77U);
    const auto intact_src = staging / "intact.bin";
    write_binary(intact_src, intact_bytes);
    const auto intact_hash = *kasumi::crypto::content::hash_file(intact_src);
    const auto intact_obj =
        vault_dir / kasumi::application::history_storage::content_object(
                        layout,
                        kasumi::crypto::content_identifier(key, intact_hash));
    std::filesystem::create_directories(intact_obj.parent_path());
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        intact_src, intact_obj, key, kasumi::crypto::FilePurpose::LooseFile,
        "intact.bin"));

    // 2. Corrupted content object under namespace.
    const auto bogus_id = std::string(64, 'a');
    const auto corrupt_obj =
        vault_dir /
        kasumi::application::history_storage::content_object(layout, bogus_id);
    std::filesystem::create_directories(corrupt_obj.parent_path());
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        intact_src, corrupt_obj, key, kasumi::crypto::FilePurpose::LooseFile,
        "tampered.bin"));
    {
        auto bytes = read_binary(corrupt_obj);
        bytes.back() ^= 0x5AU;
        write_binary(corrupt_obj, bytes);
    }

    // 3. FastCDC Anchor whose non-anchor chunk is missing.
    const auto big_bytes = make_pattern_bytes(9U * 1024U * 1024U, 88U);
    const auto big_src = staging / "big.bin";
    write_binary(big_src, big_bytes);
    const auto chunked = kasumi::crypto::pack::chunk_file_fastcdc(big_src);
    ASSERT_TRUE(chunked.has_value());
    ASSERT_GE(chunked->chunks.size(), 2U);
    const auto anchor_obj =
        vault_dir / kasumi::application::history_storage::content_object(
                        layout,
                        kasumi::crypto::anchor_identifier(key, chunked->file_hash));
    std::filesystem::create_directories(anchor_obj.parent_path());
    ASSERT_TRUE(kasumi::crypto::pack::write_encrypted_anchor(
                    big_src, *chunked, "incomplete_big.bin", anchor_obj, key)
                    .has_value());

    kasumi::Hash key_hash{};
    std::ranges::copy(key, reinterpret_cast<std::uint8_t*>(key_hash.data()));
    auto report = kasumi::application::recover_offline_vault(
        OfflineRecoveryInput{
            .request =
                OfflineRecoveryRequest{
                    .source_location =
                        kasumi::platform::path::to_utf8(vault_dir),
                    .destination_path = kasumi::platform::path::to_utf8(out_dir),
                },
            .credentials = Credentials{MasterKeyHex{kasumi::hash_hex(key_hash)}},
        });
    ASSERT_TRUE(report.has_value()) << report.error().detail;
    EXPECT_EQ(report->loose_files_recovered, 1U);
    EXPECT_EQ(report->chunked_files_recovered, 0U);
    EXPECT_EQ(read_binary(out_dir / "intact.bin"), intact_bytes);

    bool saw_incomplete_anchor = false;
    bool saw_corrupted = false;
    for (const auto& issue : report->issues) {
        if (issue.kind == "incomplete_anchor" && issue.missing_chunks >= 1U) {
            saw_incomplete_anchor = true;
        }
        if (issue.kind == "corrupted_object") {
            saw_corrupted = true;
        }
    }
    EXPECT_TRUE(saw_incomplete_anchor);
    EXPECT_TRUE(saw_corrupted);
}

TEST(OfflineRecoveryTest,
     SanitizesFilenamesDisambiguatesCollisionsAndScansRawFlatFolders) {
    const auto workspace = kasumi::test::make_temp_workspace("kasumi-offline-recovery-names-flat");
    const auto raw_dir = kasumi::test::workspace_path(workspace, "raw_objects");
    const auto out_dir = kasumi::test::workspace_path(workspace, "out");
    const auto staging = kasumi::test::workspace_path(workspace, "staging");
    std::filesystem::create_directories(raw_dir);
    std::filesystem::create_directories(staging);

    const auto key = test_key();

    const auto bytes_a = make_pattern_bytes(4096U, 101U);
    const auto bytes_b = make_pattern_bytes(4096U, 102U);
    const auto path_a = staging / "a.bin";
    const auto path_b = staging / "b.bin";
    write_binary(path_a, bytes_a);
    write_binary(path_b, bytes_b);

    const auto hash_b = *kasumi::crypto::content::hash_file(path_b);

    // Put raw objects directly into a flat directory without objects/.
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        path_a, raw_dir / "obj_1.bin", key,
        kasumi::crypto::FilePurpose::LooseFile, "CON.txt"));
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        path_b, raw_dir / "obj_2.bin", key,
        kasumi::crypto::FilePurpose::LooseFile, "dir/nested/../CON.txt"));
    // Duplicate of object A with identical content & name should deduplicate.
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        path_a, raw_dir / "obj_1_copy.bin", key,
        kasumi::crypto::FilePurpose::LooseFile, "CON.txt"));

    kasumi::Hash key_hash{};
    std::ranges::copy(key, reinterpret_cast<std::uint8_t*>(key_hash.data()));
    auto report = kasumi::application::recover_offline_vault(
        OfflineRecoveryInput{
            .request =
                OfflineRecoveryRequest{
                    .source_location =
                        kasumi::platform::path::to_utf8(raw_dir),
                    .destination_path = kasumi::platform::path::to_utf8(out_dir),
                },
            .credentials = Credentials{MasterKeyHex{kasumi::hash_hex(key_hash)}},
        });
    ASSERT_TRUE(report.has_value()) << report.error().detail;
    EXPECT_EQ(report->loose_files_recovered, 2U);
    EXPECT_EQ(report->duplicate_contents_deduplicated, 1U);
    EXPECT_TRUE(report->issues.empty());

    const auto hex_b = kasumi::hash_hex(hash_b);
    EXPECT_EQ(read_binary(out_dir / "_CON.txt"), bytes_a);
    EXPECT_EQ(read_binary(out_dir / ("_CON__" + hex_b.substr(0, 8U) + ".txt")),
              bytes_b);
}

TEST(OfflineRecoveryTest,
     RecoversDirectObjectsDirectoryAndReportsCorruptedHexHeader) {
    const auto workspace =
        kasumi::test::make_temp_workspace("kasumi-offline-recovery-objects-dir");
    const auto app_dir = kasumi::test::workspace_path(workspace, "app");
    const auto local_dir = kasumi::test::workspace_path(workspace, "local");
    const auto vault_dir = kasumi::test::workspace_path(workspace, "vault");
    const auto out_dir = kasumi::test::workspace_path(workspace, "out");
    std::filesystem::create_directories(app_dir);
    std::filesystem::create_directories(local_dir);
    std::filesystem::create_directories(vault_dir);

    const PasswordPair creds{.password = "correct-horse-battery-staple",
                             .salt_password = "vault-salt-0123456789"};
    ASSERT_TRUE(kasumi::application::create_profile(
        ExecutionEnvironment{app_dir},
        kasumi::application::Profile{
            .name = "demo",
            .local_dir = local_dir,
            .remote_dir = kasumi::platform::path::to_utf8(vault_dir),
            .min_history_depth = 5,
            .min_history_age_hours = 6,
            .key_storage = kasumi::application::KeyStorage::Memory,
        },
        kasumi::application::ProfileCredentials{creds}));

    const auto small_a = make_pattern_bytes(4096U, 15U);
    const auto small_b = make_pattern_bytes(8192U, 25U);
    const auto medium_loose = make_pattern_bytes(400U * 1024U, 35U);
    const auto large_chunked =
        make_pattern_bytes(9U * 1024U * 1024U + 54321U, 45U);
    write_binary(local_dir / "small_a.txt", small_a);
    write_binary(local_dir / "nested/small_b.dat", small_b);
    write_binary(local_dir / "medium_loose.bin", medium_loose);
    write_binary(local_dir / "large_chunked.bin", large_chunked);

    ASSERT_TRUE(kasumi::application::execute(
        {.request = Request{.operation = Operation::Sync,
                            .profile_name = "demo"},
         .credentials = Credentials{creds},
         .environment = ExecutionEnvironment{app_dir}}));
    ASSERT_TRUE(kasumi::application::execute(
        {.request = Request{.operation = Operation::Repack,
                            .profile_name = "demo"},
         .credentials = Credentials{creds},
         .environment = ExecutionEnvironment{app_dir}}));

    const auto key = derive_password_key(creds.password, creds.salt_password);
    const auto layout =
        kasumi::application::history_storage::derive_remote_layout(key);
    for (const auto& small_rel : {"small_a.txt", "nested/small_b.dat"}) {
        const auto h = kasumi::crypto::content::hash_file(local_dir / small_rel);
        ASSERT_TRUE(h.has_value());
        std::filesystem::remove(
            vault_dir / kasumi::application::history_storage::content_object(
                            layout, kasumi::crypto::content_identifier(key, *h)));
    }
    const auto objects_dir = vault_dir / "objects";
    ASSERT_TRUE(std::filesystem::is_directory(objects_dir));

    // Drop one 64-hex vault object with a corrupted authenticated header
    // directly into objects/ to verify flat 64-hex issue reporting.
    const auto bogus_hex_path = objects_dir / std::string(64, 'f');
    const auto tmp_plain = kasumi::test::workspace_path(workspace, "tmp.bin");
    write_binary(tmp_plain, make_pattern_bytes(2048U, 99U));
    ASSERT_TRUE(kasumi::crypto::encrypt_file(
        tmp_plain, bogus_hex_path, key, kasumi::crypto::FilePurpose::LooseFile,
        "header_corrupt.bin"));
    {
        auto bytes = read_binary(bogus_hex_path);
        ASSERT_GT(bytes.size(), 24U);
        bytes[20] ^= 0xFFU;
        write_binary(bogus_hex_path, bytes);
    }

    auto report = kasumi::application::recover_offline_vault(OfflineRecoveryInput{
        .request =
            OfflineRecoveryRequest{
                .source_location = kasumi::platform::path::to_utf8(objects_dir),
                .destination_path = kasumi::platform::path::to_utf8(out_dir),
                .dry_run = false,
            },
        .credentials = Credentials{creds},
    });
    ASSERT_TRUE(report.has_value()) << report.error().detail;
    EXPECT_EQ(report->loose_files_recovered, 1U);
    EXPECT_EQ(report->pack_members_recovered, 2U);
    EXPECT_EQ(report->chunked_files_recovered, 1U);
    EXPECT_EQ(report->skipped_non_vault_objects, 0U);
    ASSERT_EQ(report->issues.size(), 1U);
    EXPECT_EQ(report->issues[0].kind, "corrupted_object");
    EXPECT_EQ(report->issues[0].object_identifier, std::string(64, 'f'));

    EXPECT_EQ(read_binary(out_dir / "small_a.txt"), small_a);
    EXPECT_EQ(read_binary(out_dir / "small_b.dat"), small_b);
    EXPECT_EQ(read_binary(out_dir / "medium_loose.bin"), medium_loose);
    EXPECT_EQ(read_binary(out_dir / "large_chunked.bin"), large_chunked);
}
