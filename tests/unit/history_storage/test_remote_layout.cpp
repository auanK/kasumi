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

TEST(RemoteLayoutTest, DeriveLayoutIsDeterministicAndNamespacedUnderK2) {
    const auto layout1 = derive_remote_layout(TEST_KEY_A);
    const auto layout2 = derive_remote_layout(TEST_KEY_A);

    EXPECT_EQ(layout1.root_prefix, "k2/");
    EXPECT_EQ(layout1.objects_prefix, layout2.objects_prefix);
    EXPECT_EQ(layout1.history_prefix, layout2.history_prefix);
    EXPECT_EQ(layout1.commits_prefix, layout2.commits_prefix);
    EXPECT_EQ(layout1.heads_prefix, layout2.heads_prefix);
    EXPECT_EQ(layout1.gc_prefix, layout2.gc_prefix);
    EXPECT_EQ(layout1.barriers_prefix, layout2.barriers_prefix);
    EXPECT_EQ(layout1.writers_prefix, layout2.writers_prefix);
    EXPECT_EQ(layout1.probes_prefix, layout2.probes_prefix);
    EXPECT_EQ(layout1.activity_prefix, layout2.activity_prefix);
}

TEST(RemoteLayoutTest, DistinctKeysProduceDistinctLayouts) {
    const auto layout_a = derive_remote_layout(TEST_KEY_A);
    const auto layout_b = derive_remote_layout(TEST_KEY_B);

    EXPECT_NE(layout_a.objects_prefix, layout_b.objects_prefix);
    EXPECT_NE(layout_a.commits_prefix, layout_b.commits_prefix);
    EXPECT_NE(layout_a.heads_prefix, layout_b.heads_prefix);
    EXPECT_NE(layout_a.barriers_prefix, layout_b.barriers_prefix);
    EXPECT_NE(layout_a.activity_prefix, layout_b.activity_prefix);
}

TEST(RemoteLayoutTest, PrefixesAreWellFormedAndNestedUnderK2VaultRoot) {
    const auto layout = derive_remote_layout(TEST_KEY_A);

    EXPECT_TRUE(layout.objects_prefix.starts_with(layout.root_prefix));
    EXPECT_TRUE(layout.objects_prefix.ends_with('/'));
    EXPECT_EQ(layout.objects_prefix, layout.history_prefix);
    EXPECT_TRUE(layout.commits_prefix.starts_with(layout.objects_prefix));
    EXPECT_TRUE(layout.commits_prefix.ends_with('/'));
    EXPECT_TRUE(layout.heads_prefix.starts_with(layout.objects_prefix));
    EXPECT_TRUE(layout.heads_prefix.ends_with('/'));
    EXPECT_TRUE(layout.gc_prefix.starts_with(layout.objects_prefix));
    EXPECT_TRUE(layout.gc_prefix.ends_with('/'));
    EXPECT_TRUE(layout.barriers_prefix.starts_with(layout.gc_prefix));
    EXPECT_TRUE(layout.barriers_prefix.ends_with('/'));
    EXPECT_TRUE(layout.writers_prefix.starts_with(layout.gc_prefix));
    EXPECT_TRUE(layout.writers_prefix.ends_with('/'));
    EXPECT_TRUE(layout.probes_prefix.starts_with(layout.gc_prefix));
    EXPECT_TRUE(layout.probes_prefix.ends_with('/'));
    EXPECT_TRUE(layout.activity_prefix.starts_with(layout.objects_prefix));
    EXPECT_TRUE(layout.activity_prefix.ends_with('/'));
}

TEST(RemoteLayoutTest, WriterAndBarrierIdentifiersRequireK2ShapeAndVaultPrefix) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const std::string writer =
        layout.writers_prefix + "f51c45986e4bf1accbf45b9e2a14c8ab";
    EXPECT_TRUE(valid_writer_identifier(writer));
    EXPECT_TRUE(valid_writer_identifier(layout, writer));
    EXPECT_FALSE(
        valid_writer_identifier("2796e9c1/99b74a57/8973/0e7f7095/not-hex"));
    EXPECT_FALSE(valid_writer_identifier(
        layout,
        derive_remote_layout(TEST_KEY_B).writers_prefix +
            "f51c45986e4bf1accbf45b9e2a14c8ab"));

    const std::string barrier =
        layout.barriers_prefix + "0123456789abcdef0123456789abcdef";
    EXPECT_TRUE(valid_barrier_identifier(barrier));
    EXPECT_TRUE(valid_barrier_identifier(layout, barrier));
    EXPECT_FALSE(valid_barrier_identifier(
        layout,
        derive_remote_layout(TEST_KEY_B).barriers_prefix +
            "0123456789abcdef0123456789abcdef"));
}

TEST(RemoteLayoutTest, HeadObjectRoundTrip) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const retention::PhysicalHeadReference ref{
        .head_id =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .ciphertext_tag = "fedcba9876543210"};

    const auto obj = head_object(layout, ref);
    EXPECT_EQ(obj,
              layout.heads_prefix + ref.head_id + "-" + ref.ciphertext_tag);

    const auto parsed = parse_head_object(layout, obj);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->head_id, ref.head_id);
    EXPECT_EQ(parsed->ciphertext_tag, ref.ciphertext_tag);

    EXPECT_FALSE(parse_head_object(layout, "invalid-head").has_value());
    EXPECT_FALSE(parse_head_object(layout, obj + "0").has_value());
    EXPECT_FALSE(
        parse_head_object(derive_remote_layout(TEST_KEY_B), obj).has_value());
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
    EXPECT_FALSE(
        parse_commit_object(derive_remote_layout(TEST_KEY_B), obj).has_value());
}

TEST(RemoteLayoutTest, ContentObjectRoundTripAndClassification) {
    const auto layout = derive_remote_layout(TEST_KEY_A);
    const std::string content_hex =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const auto content = content_object(layout, content_hex);
    EXPECT_EQ(content, layout.objects_prefix + content_hex);
    EXPECT_EQ(parse_content_object(layout, content), content_hex);
    EXPECT_TRUE(is_content_object(layout, content));
    EXPECT_FALSE(is_history_object(layout, content));
    EXPECT_FALSE(is_control_object(layout, content));
    EXPECT_FALSE(is_activity_object(layout, content));
    EXPECT_FALSE(is_unknown_physical_object(layout, content));

    const auto barrier_id =
        layout.barriers_prefix + "0123456789abcdef0123456789abcdef";
    EXPECT_TRUE(is_control_object(layout, barrier_id));
    EXPECT_FALSE(is_history_object(layout, barrier_id));
    EXPECT_FALSE(is_unknown_physical_object(layout, barrier_id));

    const HeadReference ref{
        .commit_id = content_hex,
        .ciphertext_id =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"};
    const auto commit = commit_object(layout, ref);
    EXPECT_TRUE(is_history_object(layout, commit));
    EXPECT_FALSE(is_control_object(layout, commit));
    EXPECT_FALSE(is_content_object(layout, commit));

    const auto head = head_object(
        layout,
        retention::PhysicalHeadReference{.head_id = content_hex,
                                         .ciphertext_tag = "fedcba9876543210"});
    EXPECT_TRUE(is_history_object(layout, head));
    EXPECT_FALSE(is_control_object(layout, head));
    EXPECT_FALSE(is_content_object(layout, head));

    const std::string activity_id =
        layout.activity_prefix +
        "00000000001700000100-0123456789abcdef0123456789abcdef";
    EXPECT_TRUE(is_activity_object(layout, activity_id));
    EXPECT_FALSE(is_history_object(layout, activity_id));
    EXPECT_FALSE(is_control_object(layout, activity_id));

    EXPECT_TRUE(is_unknown_physical_object(layout, content_hex));
    EXPECT_TRUE(
        is_unknown_physical_object(layout, layout.objects_prefix + "stray"));
}

} // namespace
} // namespace kasumi::application::history_storage
