#include "kasumi/test/filesystem.hpp"
#include "kasumi/test/provider_scenarios.hpp"
#include "kasumi/test/temp_workspace.hpp"
#include "platform/cancellation.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <filesystem>
#include <gtest/gtest.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using kasumi::test::TempWorkspace;
using kasumi::transport::ErrorCode;
using kasumi::transport::Presence;
using kasumi::transport::Removal;
using kasumi::transport::Transport;

TEST(LocalTransportTest, InitializesStorageAndComposesValidOperations) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-initialize");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& transport = *opened;

    EXPECT_TRUE(kasumi::transport::valid(transport));
    ASSERT_TRUE(kasumi::transport::initialize(transport));
    EXPECT_TRUE(std::filesystem::is_directory(
        kasumi::test::workspace_path(workspace, "storage")));
    EXPECT_FALSE(std::filesystem::exists(
        kasumi::test::workspace_path(workspace, "storage/control")));
}

TEST(LocalTransportTest, StoresListsAndRemovesObjects) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-storage");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& transport = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto result = kasumi::test::scenarios::transport_round_trip(
        transport, kasumi::test::workspace_root(workspace));
    ASSERT_TRUE(result.passed);
    EXPECT_TRUE(result.diagnostics.empty());
}

TEST(LocalTransportTest, BoundedDownloadPreservesDestinationOnFailure) {
    namespace transport = kasumi::transport;
    auto workspace = kasumi::test::make_temp_workspace("local-bounded-get");
    const auto root = kasumi::test::workspace_root(workspace);
    auto storage = transport::open_transport((root / "store").string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(transport::initialize(*storage));
    kasumi::test::write_text(root / "source", "abcd");
    ASSERT_TRUE(transport::put(*storage, root / "source", "object"));

    const auto destination = root / "copy";
    kasumi::test::write_text(destination, "previous");
    const auto too_large =
        transport::get_bounded(*storage, "object", destination, 3);
    ASSERT_FALSE(too_large);
    EXPECT_EQ(too_large.error().code, ErrorCode::SizeLimitExceeded);
    EXPECT_EQ(kasumi::test::read_text(destination), "previous");
    ASSERT_TRUE(transport::get_bounded(*storage, "object", destination, 4));
    EXPECT_EQ(kasumi::test::read_text(destination), "abcd");

    ASSERT_TRUE(std::filesystem::create_directory(root / "batch"));
    const auto batch = transport::get_batch(
        *storage, {.destination_root = root / "batch",
                   .identifiers = {"object"}, .max_bytes = 3});
    ASSERT_FALSE(batch);
    EXPECT_EQ(batch.error().code, ErrorCode::SizeLimitExceeded);
    EXPECT_FALSE(std::filesystem::exists(root / "batch" / "object"));
}

#if defined(_WIN32)
TEST(LocalTransportTest, ReadOnlySourceDoesNotMakeStoredCopyReadOnly) {
    auto workspace = kasumi::test::make_temp_workspace("local-readonly-copy");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto source = root / "source";
    const auto replacement = root / "replacement";
    kasumi::test::write_text(source, "read-only source");
    kasumi::test::write_text(replacement, "replacement");
    using namespace std::filesystem;
    permissions(source,
                perms::owner_write | perms::group_write | perms::others_write,
                perm_options::remove);
    auto storage = kasumi::transport::open_transport((root / "store").string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    ASSERT_TRUE(kasumi::transport::put(*storage, source, "object"));
    ASSERT_TRUE(kasumi::transport::put(*storage, replacement, "object"));
    EXPECT_EQ(kasumi::test::read_text(root / "store" / "object"),
              "replacement");
    EXPECT_EQ(status(source).permissions() & perms::owner_write, perms::none);
    EXPECT_EQ(
        std::distance(directory_iterator(root / "store"), directory_iterator{}),
        1);
}
#else
TEST(LocalTransportTest, ListingFailsWhenNestedDirectoryIsUnreadable) {
    auto workspace = kasumi::test::make_temp_workspace("local-denied-list");
    const auto root = kasumi::test::workspace_path(workspace, "store");
    auto storage = kasumi::transport::open_transport(root.string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const auto blocked = root / "a";
    kasumi::test::write_text(blocked / "hidden", "object");
    std::filesystem::permissions(blocked, std::filesystem::perms::none);
    std::error_code accessed;
    std::filesystem::directory_iterator probe(blocked, accessed);
    const auto listed = kasumi::transport::list(*storage);
    std::filesystem::permissions(blocked, std::filesystem::perms::owner_all);
    if (!accessed) {
        GTEST_SKIP() << "current account can read the restricted directory";
    }
    ASSERT_FALSE(listed);
    EXPECT_EQ(listed.error().code, ErrorCode::PermissionDenied);
}
#endif

TEST(LocalTransportTest, ReportsBytesDuringSingleAndBatchCopies) {
    auto workspace = kasumi::test::make_temp_workspace("local-copy-progress");
    const auto root = kasumi::test::workspace_root(workspace);
    auto storage =
        kasumi::transport::open_transport((root / "remote").string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    constexpr std::size_t size = 640U * 1024U;
    kasumi::test::write_text(root / "large", std::string(size, 'x'));
    std::vector<kasumi::transport::TransferProgress> progress;
    ASSERT_TRUE(kasumi::transport::put_with_progress(
        *storage, root / "large", "large", [&](const auto& event) {
            progress.push_back(event);
            throw std::runtime_error("observer failure");
        }));
    ASSERT_GT(progress.size(), 2U);
    EXPECT_GT(progress[1].bytes_transferred, 0U);
    EXPECT_LT(progress[1].bytes_transferred, size);
    EXPECT_EQ(progress.back().bytes_transferred, size);
    EXPECT_EQ(progress.back().objects_completed, 1U);

    progress.clear();
    ASSERT_TRUE(std::filesystem::create_directory(root / "download"));
    ASSERT_TRUE(
        kasumi::transport::get_batch(*storage,
                                     {.destination_root = root / "download",
                                      .identifiers = {"large"},
                                      .on_progress = [&](const auto& event) {
                                          progress.push_back(event);
                                      }}));
    ASSERT_GT(progress.size(), 2U);
    EXPECT_EQ(progress.back().total_bytes, size);
    EXPECT_EQ(progress.back().objects_completed, 1U);

    progress.clear();
    const auto staging = root / "upload";
    ASSERT_TRUE(std::filesystem::create_directory(staging));
    kasumi::test::write_text(staging / "large", std::string(size, 'x'));
    kasumi::test::write_text(staging / "other", "another file");
    ASSERT_TRUE(kasumi::transport::put_batch(*storage,
                                             {.source_root = staging,
                                              .identifiers = {"other", "large"},
                                              .on_progress =
                                                  [&](const auto& event) {
                                                      progress.push_back(event);
                                                  },
                                              .progress_identifier = "large"}));
    const auto item = std::ranges::find_if(progress, [](const auto& event) {
        return event.item && event.item->bytes > 0;
    });
    ASSERT_NE(item, progress.end());
    EXPECT_EQ(item->item->total_bytes, size);
    EXPECT_GT(item->bytes_transferred, item->item->bytes);
    EXPECT_FALSE(progress.front().item);
    EXPECT_FALSE(progress.back().item);
}

TEST(LocalTransportTest, ListsOnlyDirectFilesUnderValidatedPrefix) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-prefix");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& transport = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto source = kasumi::test::workspace_path(workspace, "object.bin");
    kasumi::test::write_text(source, "object");
    ASSERT_TRUE(
        kasumi::transport::put(transport, source, "history/heads/head-a"));
    ASSERT_TRUE(
        kasumi::transport::put(transport, source, "history/heads/head-b"));
    ASSERT_TRUE(kasumi::transport::put(transport,
                                       source,
                                       "history/commits/"
                                       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                       "aaaaaaaaaaaaaaaaaaaaaaaaa/var-a"));
    ASSERT_TRUE(kasumi::transport::put(transport, source, "irrelevant"));

    EXPECT_EQ(kasumi::transport::list(transport, "history/heads").value(),
              (std::vector<std::string>{"head-a", "head-b"}));
    EXPECT_EQ(
        kasumi::transport::list(
            transport,
            "history/commits/"
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .value(),
        (std::vector<std::string>{"var-a"}));
    EXPECT_EQ(
        kasumi::transport::list(transport, "history/heads/head-a").error().code,
        ErrorCode::StorageNotFound);
    EXPECT_EQ(kasumi::transport::list(transport, "../history").error().code,
              ErrorCode::InvalidIdentifier);
}

TEST(LocalTransportTest, RejectsInvalidContextsAndIdentifiers) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-validation");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& transport = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    for (const auto identifier :
         {"../escape", "/absolute", ".", "segment/../escape", "a\\b"}) {
        const auto result = kasumi::transport::presence(transport, identifier);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().code, ErrorCode::InvalidIdentifier);
    }

    Transport invalid{};
    const auto result = kasumi::transport::list(invalid);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::InvalidContext);
}

TEST(LocalTransportTest, PhysicalHashReadsOnlyTheFinalPublishedObject) {
    auto workspace = kasumi::test::make_temp_workspace("local-final-hash");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto store = root / "store";
    auto storage = kasumi::transport::open_transport(store.string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(kasumi::transport::initialize(*storage));

    const auto source = root / "source";
    kasumi::test::write_text(source, std::string(1000000, 'a'));
    constexpr auto id = "nested/object";
    ASSERT_TRUE(kasumi::transport::put(*storage, source, id));
    ASSERT_TRUE(std::filesystem::remove(source));
    const auto hash = [&] {
        return kasumi::transport::physical_hash(*storage, id, "sha256");
    };
    const auto original = hash();
    ASSERT_TRUE(original) << original.error().message;
    EXPECT_EQ(
        *original,
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    auto changed = std::string(1000000, 'a');
    changed.back() = 'b';
    kasumi::test::write_text(store / id, changed);
    const auto modified = hash();
    ASSERT_TRUE(modified);
    EXPECT_NE(*modified, *original);

    std::filesystem::resize_file(store / id, 0);
    const auto truncated = hash();
    ASSERT_TRUE(truncated);
    EXPECT_EQ(
        *truncated,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    std::stop_source stop;
    stop.request_stop();
    {
        kasumi::platform::cancellation::ScopedStopToken token(stop.get_token());
        const auto cancelled = hash();
        ASSERT_FALSE(cancelled);
        EXPECT_EQ(cancelled.error().code, ErrorCode::Cancelled);
    }
    const auto unsupported =
        kasumi::transport::physical_hash(*storage, id, "md5");
    ASSERT_FALSE(unsupported);
    EXPECT_EQ(unsupported.error().code, ErrorCode::Unsupported);

    ASSERT_TRUE(std::filesystem::remove(store / id));
    const auto missing = hash();
    ASSERT_FALSE(missing);
    EXPECT_EQ(missing.error().code, ErrorCode::ObjectNotFound);
    for (const auto invalid : {"../source", ".kasumi-staging/object"}) {
        const auto result =
            kasumi::transport::physical_hash(*storage, invalid, "sha256");
        ASSERT_FALSE(result);
        EXPECT_EQ(result.error().code, ErrorCode::InvalidIdentifier);
    }
}

TEST(LocalTransportTest, PhysicalHashRejectsLinkedObjectAndParent) {
    auto workspace = kasumi::test::make_temp_workspace("local-hash-symlink");
    const auto root = kasumi::test::workspace_root(workspace);
    const auto store = root / "store";
    auto storage = kasumi::transport::open_transport(store.string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const auto outside = root / "outside";
    kasumi::test::write_text(outside / "object", "payload");
    std::error_code ec;
    std::filesystem::create_directory_symlink(
        outside, store / "linked-dir", ec);
    if (ec) {
        GTEST_SKIP() << ec.message();
    }
    std::filesystem::create_symlink(outside / "object", store / "linked-file");
    for (const auto id : {"linked-file", "linked-dir/object"}) {
        const auto result =
            kasumi::transport::physical_hash(*storage, id, "sha256");
        ASSERT_FALSE(result);
        EXPECT_EQ(result.error().code, ErrorCode::InvalidContext);
    }
}

TEST(LocalTransportTest, RejectsRelativeStoragePath) {
    const auto result = kasumi::transport::open_transport("relative");
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::InvalidContext);
}

TEST(LocalTransportTest, RejectsStorageBelowRegularFile) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-file-root");
    const auto file = kasumi::test::workspace_path(workspace, "file");
    kasumi::test::write_text(file, "content");

    const auto result =
        kasumi::transport::open_transport((file / "storage").string());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::InvalidContext);
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

TEST(LocalTransportTest, PhysicalHashDiscardsPartialReadOnSharingError) {
    auto workspace =
        kasumi::test::make_temp_workspace("local-hash-interrupted");
    const auto store = kasumi::test::workspace_path(workspace, "store");
    auto storage = kasumi::transport::open_transport(store.string());
    ASSERT_TRUE(storage);
    ASSERT_TRUE(kasumi::transport::initialize(*storage));
    const auto object = store / "object";
    kasumi::test::write_text(object, std::string(1024U * 1024U, 'x'));
    const auto handle = CreateFileW(object.c_str(),
                                    GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    ASSERT_NE(handle, INVALID_HANDLE_VALUE);
    OVERLAPPED region{};
    region.Offset = 768U * 1024U;
    const auto locked =
        LockFileEx(handle,
                   LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                   0,
                   1,
                   0,
                   &region);
    const auto result =
        kasumi::transport::physical_hash(*storage, "object", "sha256");
    CloseHandle(handle);
    ASSERT_TRUE(locked);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code, ErrorCode::Io);
    EXPECT_TRUE(kasumi::transport::physical_hash(*storage, "object", "sha256"));
}

TEST(LocalTransportTest, RejectsUnavailableDrive) {
    std::filesystem::path unavailable;
    for (char letter = 'Z'; letter >= 'D'; --letter) {
        const auto root_str = std::string{letter} + ":\\";
        if (::GetDriveTypeA(root_str.c_str()) == DRIVE_NO_ROOT_DIR) {
            unavailable = std::filesystem::path{std::string{letter} + ":/"};
            break;
        }
    }
    if (unavailable.empty()) {
        GTEST_SKIP() << "no unavailable drive letter";
    }

    const auto result =
        kasumi::transport::open_transport((unavailable / "kasumi").string());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, ErrorCode::StorageNotFound);
}
#endif

TEST(LocalTransportTest, PutBatchFallbackAndValidation) {
    auto workspace = kasumi::test::make_temp_workspace("transport-local-batch");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& transport = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto source_root = kasumi::test::workspace_path(workspace, "batch");
    std::filesystem::create_directories(source_root);
    kasumi::test::write_text(source_root / "a", "alpha");
    kasumi::test::write_text(source_root / "b", "beta");

    // Test 1 - empty batch
    const auto empty_root =
        kasumi::test::workspace_path(workspace, "empty-batch");
    std::filesystem::create_directories(empty_root);
    kasumi::transport::PutBatch empty_batch{.source_root = empty_root,
                                            .identifiers = {}};
    EXPECT_TRUE(
        kasumi::transport::put_batch(transport, empty_batch).has_value());

    // Test 3 - multiple files
    kasumi::transport::PutBatch valid_batch{.source_root = source_root,
                                            .identifiers = {"a", "b"}};
    EXPECT_TRUE(
        kasumi::transport::put_batch(transport, valid_batch).has_value());
    EXPECT_EQ(kasumi::transport::presence(transport, "a").value(),
              Presence::Present);
    EXPECT_EQ(kasumi::transport::presence(transport, "b").value(),
              Presence::Present);

    // Test 4 - duplicate identifier
    kasumi::transport::PutBatch duplicate_batch{.source_root = source_root,
                                                .identifiers = {"a", "a"}};
    EXPECT_FALSE(
        kasumi::transport::put_batch(transport, duplicate_batch).has_value());

    // Test 5 - path traversal
    kasumi::transport::PutBatch traversal_batch{.source_root = source_root,
                                                .identifiers = {"../a"}};
    EXPECT_FALSE(
        kasumi::transport::put_batch(transport, traversal_batch).has_value());

    // Test 6 - missing file
    kasumi::transport::PutBatch missing_batch{.source_root = source_root,
                                              .identifiers = {"a", "c"}};
    EXPECT_FALSE(
        kasumi::transport::put_batch(transport, missing_batch).has_value());

    // Test 7 - unexpected file
    kasumi::test::write_text(source_root / "unexpected", "surprise");
    EXPECT_FALSE(
        kasumi::transport::put_batch(transport, valid_batch).has_value());
    std::filesystem::remove(source_root / "unexpected");

    // Test 8 - symlink (only if supported, safe fallback via omission on
    // Windows if error)
    std::error_code ec;
    std::filesystem::create_symlink(
        source_root / "a", source_root / "symlink", ec);
    if (!ec) {
        kasumi::transport::PutBatch symlink_batch{
            .source_root = source_root, .identifiers = {"a", "symlink"}};
        EXPECT_FALSE(
            kasumi::transport::put_batch(transport, symlink_batch).has_value());
        std::filesystem::remove(source_root / "symlink");
    }
}

TEST(LocalTransportTest, GetBatchFallsBackAndValidatesIdentifiers) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-get-batch");
    const auto storage_root =
        kasumi::test::workspace_path(workspace, "storage");
    auto opened = kasumi::transport::open_transport(storage_root.string());
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    kasumi::test::write_text(storage_root / "nested/object", "payload");

    const auto destination =
        kasumi::test::workspace_path(workspace, "destination");
    std::filesystem::create_directories(destination);
    EXPECT_TRUE(kasumi::transport::get_batch(*opened,
                                             {.source_prefix = "nested",
                                              .destination_root = destination,
                                              .identifiers = {"object"}}));
    EXPECT_EQ(kasumi::test::read_text(destination / "object"), "payload");

    EXPECT_FALSE(
        kasumi::transport::get_batch(*opened,
                                     {.source_prefix = "nested",
                                      .destination_root = destination,
                                      .identifiers = {"object", "object"}}));
    EXPECT_FALSE(kasumi::transport::get_batch(*opened,
                                              {.source_prefix = "nested",
                                               .destination_root = destination,
                                               .identifiers = {"../object"}}));
    EXPECT_FALSE(kasumi::transport::get_batch(*opened,
                                              {.source_prefix = "../nested",
                                               .destination_root = destination,
                                               .identifiers = {"object"}}));
}

TEST(LocalTransportTest, PhysicalHashBatchIsUnsupportedWithoutCapability) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-bulk-hash");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    kasumi::transport::PhysicalHashBatchRequest request{
        .scratch_root = kasumi::test::workspace_root(workspace),
        .objects = {{"a", std::string(64, 'a')}},
        .algorithm = "sha256",
    };
    const auto result =
        kasumi::transport::physical_hash_batch(*opened, request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, kasumi::transport::ErrorCode::Unsupported);
}

TEST(LocalTransportTest, ControlReadBatchIsUnsupportedWithoutCapability) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-control-batch");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    kasumi::transport::ControlReadBatchRequest request{
        .list_prefixes = {"history/gc/v1/writers"},
        .presence_identifiers = {"history/gc/v1/barrier"},
    };
    const auto result = kasumi::transport::control_read_batch(*opened, request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, kasumi::transport::ErrorCode::Unsupported);
}

TEST(LocalTransportTest,
     ListMetadataReturnsSortedIdentifiersSizesAndTimestamps) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-list-metadata");
    auto opened = kasumi::transport::open_transport(
        kasumi::test::workspace_path(workspace, "storage").string());
    ASSERT_TRUE(opened.has_value());
    auto& transport = *opened;
    ASSERT_TRUE(kasumi::transport::initialize(transport));

    const auto empty = kasumi::transport::list_metadata(transport);
    ASSERT_TRUE(empty.has_value()) << empty.error().message;
    EXPECT_TRUE(empty->empty());

    const auto src_a = kasumi::test::workspace_path(workspace, "src_a");
    const auto src_b = kasumi::test::workspace_path(workspace, "src_b");
    kasumi::test::write_text(src_a, "alpha");
    kasumi::test::write_text(src_b, "beta-nine");
    ASSERT_TRUE(kasumi::transport::put(transport, src_b, "beta/two"));
    ASSERT_TRUE(kasumi::transport::put(transport, src_a, "alpha/one"));

    const auto listed = kasumi::transport::list_metadata(transport);
    ASSERT_TRUE(listed.has_value()) << listed.error().message;
    ASSERT_EQ(listed->size(), 2U);
    EXPECT_EQ((*listed)[0].identifier, "alpha/one");
    EXPECT_EQ((*listed)[0].size, std::optional<std::uint64_t>{5});
    ASSERT_TRUE((*listed)[0].modified_at_unix.has_value());
    EXPECT_GT(*(*listed)[0].modified_at_unix, 1'000'000'000);
    EXPECT_EQ((*listed)[1].identifier, "beta/two");
    EXPECT_EQ((*listed)[1].size, std::optional<std::uint64_t>{9});
    ASSERT_TRUE((*listed)[1].modified_at_unix.has_value());
    EXPECT_GT(*(*listed)[1].modified_at_unix, 1'000'000'000);
}

TEST(LocalTransportTest, HealthCheckAndNonOwningBorrowWork) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-borrow");
    const auto storage_root =
        kasumi::test::workspace_path(workspace, "storage");
    auto opened = kasumi::transport::open_transport(storage_root.string());
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*opened));
    EXPECT_TRUE(kasumi::transport::check_health(*opened).has_value());

    const auto src = kasumi::test::workspace_path(workspace, "src");
    kasumi::test::write_text(src, "borrowed-payload");
    {
        auto borrowed = kasumi::transport::borrow_transport(*opened);
        EXPECT_TRUE(kasumi::transport::check_health(borrowed).has_value());
        EXPECT_TRUE(kasumi::transport::put(borrowed, src, "obj-1").has_value());
    }
    EXPECT_TRUE(kasumi::transport::check_health(*opened).has_value());
    EXPECT_EQ(kasumi::transport::presence(*opened, "obj-1").value(),
              Presence::Present);
}

TEST(LocalTransportTest,
     StagingRemainsIsolatedFromListingAndRejectsDirectAccess) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-staging-iso");
    const auto storage_root =
        kasumi::test::workspace_path(workspace, "storage");
    auto opened = kasumi::transport::open_transport(storage_root.string());
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    // Normal put removes empty .kasumi-staging when idle.
    const auto src = kasumi::test::workspace_path(workspace, "src.bin");
    kasumi::test::write_text(src, "payload-data");
    ASSERT_TRUE(kasumi::transport::put(*opened, src, "barriers/published"));
    EXPECT_FALSE(std::filesystem::exists(storage_root / ".kasumi-staging"));

    // A crashed put leaves a temporary inside .kasumi-staging; listings and
    // prefix queries must never return it.
    std::filesystem::create_directories(storage_root / ".kasumi-staging");
    kasumi::test::write_text(storage_root / ".kasumi-staging" /
                                 "put-0123456789abcdef.tmp",
                             "partial-temp-bytes");

    const auto listed = kasumi::transport::list(*opened);
    ASSERT_TRUE(listed.has_value()) << listed.error().message;
    EXPECT_EQ(*listed, (std::vector<std::string>{"barriers/published"}));

    const auto listed_meta = kasumi::transport::list_metadata(*opened);
    ASSERT_TRUE(listed_meta.has_value()) << listed_meta.error().message;
    ASSERT_EQ(listed_meta->size(), 1U);
    EXPECT_EQ((*listed_meta)[0].identifier, "barriers/published");

    const auto listed_prefix = kasumi::transport::list(*opened, "barriers");
    ASSERT_TRUE(listed_prefix.has_value()) << listed_prefix.error().message;
    EXPECT_EQ(*listed_prefix, (std::vector<std::string>{"published"}));

    // Subsequent puts/gets continue working cleanly despite leftover staging.
    ASSERT_TRUE(kasumi::transport::put(*opened, src, "barriers/second"));
    const auto out = kasumi::test::workspace_path(workspace, "out.bin");
    ASSERT_TRUE(kasumi::transport::get(*opened, "barriers/second", out));
    EXPECT_EQ(kasumi::test::read_text(out), "payload-data");

    // Direct access to reserved .kasumi-staging paths fails with
    // InvalidIdentifier.
    for (const auto* reserved :
         {".kasumi-staging", ".kasumi-staging/put-0123456789abcdef.tmp"}) {
        const auto p = kasumi::transport::presence(*opened, reserved);
        ASSERT_FALSE(p.has_value());
        EXPECT_EQ(p.error().code, ErrorCode::InvalidIdentifier);
        const auto put_res = kasumi::transport::put(*opened, src, reserved);
        ASSERT_FALSE(put_res.has_value());
        EXPECT_EQ(put_res.error().code, ErrorCode::InvalidIdentifier);
    }
    const auto list_reserved =
        kasumi::transport::list(*opened, ".kasumi-staging");
    ASSERT_FALSE(list_reserved.has_value());
    EXPECT_EQ(list_reserved.error().code, ErrorCode::InvalidIdentifier);
}

TEST(LocalTransportTest, CountsMetricsForContentIdentifiersAndPrefixBatch) {
    auto workspace =
        kasumi::test::make_temp_workspace("transport-local-metrics");
    const auto storage_root =
        kasumi::test::workspace_path(workspace, "storage");
    auto opened = kasumi::transport::open_transport(storage_root.string());
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(kasumi::transport::initialize(*opened));

    kasumi::transport::TransferMetrics metrics;
    opened->metrics = &metrics;

    const std::string objects_prefix = "objects";
    const std::string item_hex = std::string(64, 'a');
    const std::string object_id = objects_prefix + "/" + item_hex;
    const auto src = kasumi::test::workspace_path(workspace, "content.bin");
    kasumi::test::write_text(src, "1234567890");
    ASSERT_TRUE(kasumi::transport::put(*opened, src, object_id));
    EXPECT_EQ(metrics.upload.objects.load(), 1U);
    EXPECT_EQ(metrics.upload.bytes.load(), 10U);

    const auto out_single =
        kasumi::test::workspace_path(workspace, "single.bin");
    ASSERT_TRUE(kasumi::transport::get(*opened, object_id, out_single));
    EXPECT_EQ(metrics.download.objects.load(), 1U);
    EXPECT_EQ(metrics.download.bytes.load(), 10U);

    const auto batch_dir =
        kasumi::test::workspace_path(workspace, "batch-downloads");
    std::filesystem::create_directories(batch_dir);
    kasumi::transport::GetBatch batch{
        .source_prefix = objects_prefix,
        .destination_root = batch_dir,
        .identifiers = {item_hex},
    };
    ASSERT_TRUE(kasumi::transport::get_batch(*opened, batch));
    EXPECT_EQ(metrics.download.objects.load(), 2U);
    EXPECT_EQ(metrics.download.bytes.load(), 20U);

    // Non-content HEAD object is excluded from payload metrics.
    const std::string head_id =
        "heads/" + std::string(64, 'b') + "-" + std::string(16, 'c');
    ASSERT_TRUE(kasumi::transport::put(*opened, src, head_id));
    EXPECT_EQ(metrics.upload.objects.load(), 1U);
    EXPECT_EQ(metrics.upload.bytes.load(), 10U);
}

} // namespace
