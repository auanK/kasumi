#include "history_storage/retention.hpp"

#include "history_storage/remote_layout.hpp"

#include <algorithm>
#include <array>
#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace kasumi::application::history_storage::retention {
namespace {

constexpr crypto::Key kTestKey = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
    0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
    0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};

constexpr crypto::Key kOtherKey = {
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
    0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5,
    0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf};

std::string hex_id(char ch) {
    return std::string(64, ch);
}

VerifiedHead make_verified_head(const RemoteLayout& layout,
                                std::string commit_id,
                                std::string ciphertext_id,
                                const RetentionState& state) {
    const HeadCertificate cert{
        .commit_id = std::move(commit_id),
        .ciphertext_id = std::move(ciphertext_id),
        .retention = state,
    };
    const auto sealed = seal_head(cert, kTestKey).value();
    const auto obj_id = head_object(layout, sealed.reference);
    return open_head(sealed.bytes, sealed.reference, kTestKey, obj_id).value();
}

TEST(RetentionTest, GenesisRetentionIsDeterministicWithoutIssuedAt) {
    const RetentionPolicy policy{.min_history_depth = 5,
                                 .min_history_age_hours = 6};
    const auto r0a = make_genesis_retention(
        hex_id('1'), policy, hex_id('a'), 0, kTestKey);
    const auto r0b = make_genesis_retention(
        hex_id('1'), policy, hex_id('a'), 0, kTestKey);
    ASSERT_TRUE(r0a.has_value());
    ASSERT_TRUE(r0b.has_value());
    EXPECT_EQ(r0a->sequence(), 0U);
    EXPECT_EQ(r0a->retention_ids.size(), 1U);
    EXPECT_EQ(*r0a, *r0b);

    const auto r0_other_root = make_genesis_retention(
        hex_id('2'), policy, hex_id('a'), 0, kTestKey);
    ASSERT_TRUE(r0_other_root.has_value());
    EXPECT_NE(r0a->reference().retention_id,
              r0_other_root->reference().retention_id);
}

TEST(RetentionTest, AdvancePreservesPrefixIdsEvenAcrossPolicyChanges) {
    const RetentionPolicy initial_policy{.min_history_depth = 5,
                                         .min_history_age_hours = 6};
    const auto r0 = make_genesis_retention(
        hex_id('1'), initial_policy, hex_id('a'), 0, kTestKey);
    ASSERT_TRUE(r0.has_value());

    const auto r1 = advance_retention(
        *r0, {Anchor{.commit_id = hex_id('b'), .height = 4}}, kTestKey);
    ASSERT_TRUE(r1.has_value());
    EXPECT_EQ(r1->sequence(), 1U);
    EXPECT_EQ(r1->retention_ids[0], r0->retention_ids[0]);
    EXPECT_TRUE(is_compatible_prefix(*r0, *r1));

    const RetentionPolicy updated_policy{.min_history_depth = 10,
                                         .min_history_age_hours = 12};
    const auto r2 = advance_retention(
        *r1,
        {Anchor{.commit_id = hex_id('c'), .height = 9},
         Anchor{.commit_id = hex_id('d'), .height = 10}},
        kTestKey,
        updated_policy);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(r2->sequence(), 2U);
    EXPECT_EQ(r2->retention_ids[0], r0->retention_ids[0]);
    EXPECT_EQ(r2->retention_ids[1], r1->retention_ids[1]);
    EXPECT_TRUE(is_compatible_prefix(*r0, *r2));
    EXPECT_TRUE(is_compatible_prefix(*r1, *r2));
    EXPECT_TRUE(matches_checkpoint(*r2, hex_id('1'), r0->reference()));
    EXPECT_TRUE(matches_checkpoint(*r2, hex_id('1'), r1->reference()));
    EXPECT_TRUE(matches_checkpoint(*r2, hex_id('1'), r2->reference()));
    EXPECT_FALSE(matches_checkpoint(*r2, hex_id('2'), r0->reference()));
    EXPECT_FALSE(matches_checkpoint(*r1, hex_id('1'), r2->reference()));
}

TEST(RetentionTest, EncodeDecodeRoundTripAndValidationRejections) {
    const auto r0 = make_genesis_retention(
        hex_id('1'), {}, hex_id('a'), 0, kTestKey);
    ASSERT_TRUE(r0.has_value());
    const auto r1 = advance_retention(
        *r0, {Anchor{.commit_id = hex_id('b'), .height = 2}}, kTestKey);
    ASSERT_TRUE(r1.has_value());

    const HeadCertificate cert{
        .commit_id = hex_id('e'),
        .ciphertext_id = hex_id('f'),
        .retention = r1->state,
    };
    const auto encoded = encode_head(cert);
    ASSERT_TRUE(encoded.has_value());
    EXPECT_EQ((*encoded)[0], 'K');
    EXPECT_EQ((*encoded)[1], 'H');
    EXPECT_EQ((*encoded)[2], 'E');
    EXPECT_EQ((*encoded)[3], 'D');
    EXPECT_EQ((*encoded)[4], head_format_version);

    const auto decoded = decode_head(*encoded);
    ASSERT_TRUE(decoded.has_value()) << decoded.error().detail;
    EXPECT_EQ(*decoded, cert);

    auto trailing = *encoded;
    trailing.push_back(0x00);
    EXPECT_EQ(decode_head(trailing).error().code, ErrorCode::InvalidEncoding);

    auto wrong_version = *encoded;
    wrong_version[4] = 99U;
    EXPECT_EQ(decode_head(wrong_version).error().code,
              ErrorCode::UnsupportedVersion);

    auto truncated = *encoded;
    truncated.pop_back();
    EXPECT_FALSE(decode_head(truncated).has_value());
}

TEST(RetentionTest, SealAndOpenAuthenticatePayloadHeadIdAndCiphertextTag) {
    const auto r0 = make_genesis_retention(
        hex_id('1'), {}, hex_id('a'), 0, kTestKey);
    ASSERT_TRUE(r0.has_value());
    const HeadCertificate cert{
        .commit_id = hex_id('c'),
        .ciphertext_id = hex_id('d'),
        .retention = r0->state,
    };
    const auto s1 = seal_head(cert, kTestKey);
    const auto s2 = seal_head(cert, kTestKey);
    ASSERT_TRUE(s1.has_value() && s2.has_value());
    // Same canonical certificate -> identical head_id, distinct random nonces
    // -> distinct ciphertext_tags!
    EXPECT_EQ(s1->reference.head_id, s2->reference.head_id);
    EXPECT_NE(s1->reference.ciphertext_tag, s2->reference.ciphertext_tag);

    const auto opened = open_head(s1->bytes, s1->reference, kTestKey);
    ASSERT_TRUE(opened.has_value()) << opened.error().detail;
    EXPECT_EQ(opened->certificate, cert);
    EXPECT_EQ(opened->retention, *r0);

    // Wrong ciphertext_tag
    auto bad_tag = s1->reference;
    bad_tag.ciphertext_tag[0] = (bad_tag.ciphertext_tag[0] == '0') ? '1' : '0';
    EXPECT_EQ(open_head(s1->bytes, bad_tag, kTestKey).error().code,
              ErrorCode::AuthenticationFailure);

    // Wrong head_id
    auto bad_head_id = s1->reference;
    bad_head_id.head_id[0] = (bad_head_id.head_id[0] == '0') ? '1' : '0';
    EXPECT_EQ(open_head(s1->bytes, bad_head_id, kTestKey).error().code,
              ErrorCode::AuthenticationFailure);

    // Ciphertext tamper
    auto tampered = s1->bytes;
    tampered.back() ^= 0xffU;
    EXPECT_EQ(open_head(tampered, s1->reference, kTestKey).error().code,
              ErrorCode::AuthenticationFailure);

    // Wrong master key
    EXPECT_EQ(open_head(s1->bytes, s1->reference, kOtherKey).error().code,
              ErrorCode::AuthenticationFailure);
}

TEST(RetentionTest, ConsensusAcceptsPrefixAndRejectsDivergenceAndRegression) {
    const auto layout = derive_remote_layout(kTestKey);
    const auto r0 = make_genesis_retention(
        hex_id('1'), {}, hex_id('a'), 0, kTestKey).value();
    const auto r1 = advance_retention(
        r0, {Anchor{.commit_id = hex_id('b'), .height = 5}}, kTestKey).value();
    const auto r2 = advance_retention(
        r1, {Anchor{.commit_id = hex_id('c'), .height = 10}}, kTestKey).value();

    const auto h_old =
        make_verified_head(layout, hex_id('b'), hex_id('2'), r0.state);
    const auto h_new_1 =
        make_verified_head(layout, hex_id('c'), hex_id('3'), r2.state);
    const auto h_new_2 =
        make_verified_head(layout, hex_id('d'), hex_id('4'), r2.state);

    // Mixed R0 + R2 + R2 -> consensus R2!
    {
        const std::vector<VerifiedHead> heads{h_old, h_new_1, h_new_2};
        const auto consensus =
            select_retention_consensus(heads, hex_id('1'), r0.reference());
        ASSERT_TRUE(consensus.has_value()) << consensus.error().detail;
        EXPECT_EQ(*consensus, r2);
    }

    // Wrong expected history_root -> Conflict
    {
        const std::vector<VerifiedHead> heads{h_new_1};
        const auto err = select_retention_consensus(heads, hex_id('9'));
        EXPECT_EQ(err.error().code, ErrorCode::Conflict);
    }

    // Regression below local checkpoint -> Conflict
    {
        const std::vector<VerifiedHead> heads{h_old};
        const auto err =
            select_retention_consensus(heads, hex_id('1'), r1.reference());
        EXPECT_EQ(err.error().code, ErrorCode::Conflict);
    }

    // Divergent R1' vs R1 at max_seq -> Conflict
    const auto r1_fork = advance_retention(
        r0, {Anchor{.commit_id = hex_id('e'), .height = 5}}, kTestKey).value();
    const auto h_fork =
        make_verified_head(layout, hex_id('e'), hex_id('5'), r1_fork.state);
    const auto h_r1 =
        make_verified_head(layout, hex_id('c'), hex_id('3'), r1.state);
    {
        const std::vector<VerifiedHead> heads{h_r1, h_fork};
        EXPECT_EQ(select_retention_consensus(heads).error().code,
                  ErrorCode::Conflict);
    }

    // Incompatible earlier branch R1_fork alongside R2 -> Conflict
    {
        const std::vector<VerifiedHead> heads{h_new_1, h_fork};
        EXPECT_EQ(select_retention_consensus(heads).error().code,
                  ErrorCode::Conflict);
    }
}

TEST(RetentionTest, SafeHeadCleanupPreservesRMaxAndActiveLogicalHeads) {
    const auto layout = derive_remote_layout(kTestKey);
    const auto r0 = make_genesis_retention(
        hex_id('1'), {}, hex_id('a'), 0, kTestKey).value();
    const auto r1 = advance_retention(
        r0, {Anchor{.commit_id = hex_id('b'), .height = 2}}, kTestKey).value();

    // Linear history: a -> b -> c; active head is c.
    // Suppose b has head(R0) and head(R1), while c ONLY has head(R0)!
    // Cleanup MUST NOT remove b's head(R1) if it is the sole bearer of R_max!
    const auto h_b_r0 =
        make_verified_head(layout, hex_id('b'), hex_id('2'), r0.state);
    const auto h_b_r1 =
        make_verified_head(layout, hex_id('b'), hex_id('3'), r1.state);
    const auto h_c_r0 =
        make_verified_head(layout, hex_id('c'), hex_id('4'), r0.state);

    const auto strict_ancestor = [&](std::string_view anc,
                                     std::string_view desc) -> bool {
        if (anc == hex_id('a') &&
            (desc == hex_id('b') || desc == hex_id('c'))) {
            return true;
        }
        if (anc == hex_id('b') && desc == hex_id('c')) {
            return true;
        }
        return false;
    };

    {
        const std::vector<VerifiedHead> all{h_b_r0, h_b_r1, h_c_r0};
        const std::vector<std::string> active{hex_id('c')};
        const auto plan =
            plan_safe_head_cleanup(all, r1, active, strict_ancestor);
        ASSERT_TRUE(plan.has_value());
        // h_b_r1 is sole bearer of R1, h_c_r0 is sole head for active commit c,
        // and h_c_r0 has sequence 0 >= h_b_r0.retention.sequence() 0 so h_b_r0
        // CAN be removed while both h_b_r1 and h_c_r0 survive!
        EXPECT_EQ(*plan, std::vector<std::string>{h_b_r0.object_identifier});
    }

    // Now suppose active commit c ALSO has an R1 head (published by GC),
    // and we also have another duplicate physical HEAD on c at R0.
    const auto h_c_r1 =
        make_verified_head(layout, hex_id('c'), hex_id('4'), r1.state);
    {
        const std::vector<VerifiedHead> all{h_b_r0, h_b_r1, h_c_r0, h_c_r1};
        const std::vector<std::string> active{hex_id('c')};
        const auto plan =
            plan_safe_head_cleanup(all, r1, active, strict_ancestor);
        ASSERT_TRUE(plan.has_value());
        std::vector<std::string> expected{
            h_b_r0.object_identifier,
            h_b_r1.object_identifier,
            h_c_r0.object_identifier,
        };
        std::ranges::sort(expected);
        EXPECT_EQ(*plan, expected);
    }

    // Multi-head active: {b, c} with R1 on both (say concurrent branches).
    // Cleanup must keep at least 1 head for b AND 1 head for c!
    {
        const auto h_c_r1_dup =
            make_verified_head(layout, hex_id('c'), hex_id('4'), r1.state);
        const std::vector<VerifiedHead> all{h_b_r0, h_b_r1, h_c_r1, h_c_r1_dup};
        const std::vector<std::string> active{hex_id('b'), hex_id('c')};
        const auto plan =
            plan_safe_head_cleanup(all, r1, active, strict_ancestor);
        ASSERT_TRUE(plan.has_value());
        // Removes h_b_r0 (superseded by h_b_r1) and the lexicographically later
        // duplicate on c; preserves h_b_r1 and one h_c_r1.
        EXPECT_EQ(plan->size(), 2U);
        EXPECT_NE(
            std::ranges::find(*plan, h_b_r0.object_identifier), plan->end());
    }
}

} // namespace
} // namespace kasumi::application::history_storage::retention
