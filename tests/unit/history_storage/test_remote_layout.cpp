#include "history_storage/remote_layout.hpp"

#include <array>
#include <gtest/gtest.h>
#include <string_view>

namespace kasumi::application::history_storage {
namespace {

constexpr crypto::Key TEST_KEY_A = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
    0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};

constexpr crypto::Key TEST_KEY_B = {
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
    0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};

TEST(RemoteLayoutTest, DeriveLayoutIsDeterministic) {
    const auto layout1 = derive_remote_layout(TEST_KEY_A);
    const auto layout2 = derive_remote_layout(TEST_KEY_A);

    EXPECT_EQ(layout1.history_prefix, layout2.history_prefix);
    EXPECT_EQ(layout1.commits_prefix, layout2.commits_prefix);
    EXPECT_EQ(layout1.heads_prefix, layout2.heads_prefix);
    EXPECT_EQ(layout1.epochs_prefix, layout2.epochs_prefix);
    EXPECT_EQ(layout1.gc_prefix, layout2.gc_prefix);
    EXPECT_EQ(layout1.barriers_prefix, layout2.barriers_prefix);
    EXPECT_EQ(layout1.writers_prefix, layout2.writers_prefix);
    EXPECT_EQ(layout1.probes_prefix, layout2.probes_prefix);
}

TEST(RemoteLayoutTest, DistinctKeysProduceDistinctLayouts) {
    const auto layout_a = derive_remote_layout(TEST_KEY_A);
    const auto layout_b = derive_remote_layout(TEST_KEY_B);

    EXPECT_NE(layout_a.history_prefix, layout_b.history_prefix);
    EXPECT_NE(layout_a.commits_prefix, layout_b.commits_prefix);
    EXPECT_NE(layout_a.heads_prefix, layout_b.heads_prefix);
    EXPECT_NE(layout_a.epochs_prefix, layout_b.epochs_prefix);
    EXPECT_NE(layout_a.barriers_prefix, layout_b.barriers_prefix);
}

TEST(RemoteLayoutTest, PrefixesAreWellFormedAndNestedUnderHistory) {
    const auto layout = derive_remote_layout(TEST_KEY_A);

    EXPECT_TRUE(layout.history_prefix.ends_with('/'));
    EXPECT_TRUE(layout.commits_prefix.starts_with(layout.history_prefix));
    EXPECT_TRUE(layout.commits_prefix.ends_with('/'));
    EXPECT_TRUE(layout.heads_prefix.starts_with(layout.history_prefix));
    EXPECT_TRUE(layout.heads_prefix.ends_with('/'));
    EXPECT_TRUE(layout.epochs_prefix.starts_with(layout.history_prefix));
    EXPECT_TRUE(layout.epochs_prefix.ends_with('/'));
    EXPECT_TRUE(layout.gc_prefix.starts_with(layout.history_prefix));
    EXPECT_TRUE(layout.gc_prefix.ends_with('/'));
    EXPECT_TRUE(layout.barriers_prefix.starts_with(layout.gc_prefix));
    EXPECT_TRUE(layout.barriers_prefix.ends_with('/'));
    EXPECT_TRUE(layout.writers_prefix.starts_with(layout.gc_prefix));
    EXPECT_TRUE(layout.writers_prefix.ends_with('/'));
    EXPECT_TRUE(layout.probes_prefix.starts_with(layout.gc_prefix));
    EXPECT_TRUE(layout.probes_prefix.ends_with('/'));
}

TEST(RemoteLayoutTest, WriterIdentifierRequiresProtocolShapeAndVaultPrefix) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const std::string identifier =
        layout.writers_prefix + "f51c45986e4bf1accbf45b9e2a14c8ab";
    EXPECT_TRUE(valid_writer_identifier(identifier));
    EXPECT_TRUE(valid_writer_identifier(layout, identifier));
    EXPECT_FALSE(
        valid_writer_identifier("2796e9c1/99b74a57/8973/0e7f7095/not-hex"));
    EXPECT_FALSE(valid_writer_identifier(
        layout,
        derive_remote_layout(TEST_KEY_B).writers_prefix +
            "f51c45986e4bf1accbf45b9e2a14c8ab"));
}

TEST(RemoteLayoutTest, MarkerObjectRoundTrip) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const HeadReference ref{
        .commit_id =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .ciphertext_id =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"};

    const auto obj = marker_object(layout, ref);
    EXPECT_EQ(obj,
              layout.heads_prefix + ref.commit_id + "-" + ref.ciphertext_id);

    const auto parsed = parse_marker_object(layout, obj);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->commit_id, ref.commit_id);
    EXPECT_EQ(parsed->ciphertext_id, ref.ciphertext_id);

    // Rejection tests
    EXPECT_FALSE(parse_marker_object(layout, "invalid-marker").has_value());
    EXPECT_FALSE(parse_marker_object(layout, obj + "-extra").has_value());
    const auto layout_b = derive_remote_layout(TEST_KEY_B);
    EXPECT_FALSE(parse_marker_object(layout_b, obj).has_value());
}

TEST(RemoteLayoutTest, CommitObjectRoundTrip) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const HeadReference ref{
        .commit_id =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .ciphertext_id =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"};

    const auto obj = commit_object(layout, ref);
    EXPECT_EQ(obj,
              layout.commits_prefix + ref.commit_id + "_" + ref.ciphertext_id);

    const auto parsed = parse_commit_object(layout, obj);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->commit_id, ref.commit_id);
    EXPECT_EQ(parsed->ciphertext_id, ref.ciphertext_id);

    EXPECT_FALSE(parse_commit_object(layout, "invalid").has_value());
    EXPECT_FALSE(parse_commit_object(layout, obj + "/extra").has_value());
    const auto layout_b = derive_remote_layout(TEST_KEY_B);
    EXPECT_FALSE(parse_commit_object(layout_b, obj).has_value());
}

TEST(RemoteLayoutTest, EpochObjectRoundTrip) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const std::string epoch_id =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::uint64_t seq = 42;

    const auto obj = epoch_object(layout, seq, epoch_id);
    EXPECT_EQ(obj, layout.epochs_prefix + "00000000000000000042-" + epoch_id);

    const auto parsed = parse_epoch_object(layout, obj);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->sequence, seq);
    EXPECT_EQ(parsed->epoch_id, epoch_id);

    EXPECT_FALSE(parse_epoch_object(layout, "invalid").has_value());
    EXPECT_FALSE(parse_epoch_object(layout, obj + "-extra").has_value());
    const auto layout_b = derive_remote_layout(TEST_KEY_B);
    EXPECT_FALSE(parse_epoch_object(layout_b, obj).has_value());
}

TEST(RemoteLayoutTest, ControlAndHistoryClassification) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const auto barrier_id =
        layout.barriers_prefix + "0123456789abcdef0123456789abcdef";

    EXPECT_TRUE(is_history_object(layout, barrier_id));
    EXPECT_TRUE(is_control_object(layout, barrier_id));

    const HeadReference ref{
        .commit_id =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .ciphertext_id =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"};
    const auto commit = commit_object(layout, ref);
    EXPECT_TRUE(is_history_object(layout, commit));
    EXPECT_FALSE(is_control_object(layout, commit));

    const auto marker = marker_object(layout, ref);
    EXPECT_TRUE(is_history_object(layout, marker));
    EXPECT_FALSE(is_control_object(layout, marker));

    const std::string content_id =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    EXPECT_FALSE(is_history_object(layout, content_id));
    EXPECT_FALSE(is_control_object(layout, content_id));
    EXPECT_FALSE(is_activity_object(layout, content_id));

    const std::string activity_id =
        layout.activity_prefix +
        "00000000001700000100-0123456789abcdef0123456789abcdef";
    EXPECT_TRUE(is_activity_object(layout, activity_id));
    EXPECT_FALSE(is_history_object(layout, activity_id));
    EXPECT_FALSE(is_control_object(layout, activity_id));
}

} // namespace
} // namespace kasumi::application::history_storage
