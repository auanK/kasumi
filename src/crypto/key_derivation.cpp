#include "crypto/key_derivation.hpp"

#include "crypto/secure_memory.hpp"

#include <blake3.h>
#include <string_view>

namespace kasumi::crypto {

static_assert(KEY_SIZE == BLAKE3_KEY_LEN);
static_assert(HASH_SIZE == BLAKE3_OUT_LEN);

namespace {

constexpr std::string_view domain(KeyPurpose purpose) noexcept {
    switch (purpose) {
        case KeyPurpose::LooseFile:
            return "kasumi/k2/key/loose";
        case KeyPurpose::Chunk:
            return "kasumi/k2/key/chunk";
        case KeyPurpose::Anchor:
            return "kasumi/k2/key/anchor";
        case KeyPurpose::History:
            return "kasumi/k2/key/history";
        case KeyPurpose::Head:
            return "kasumi/k2/key/head";
        case KeyPurpose::Journal:
            return "kasumi/k2/key/journal";
        case KeyPurpose::RemoteIdentifier:
            return "kasumi/k2/key/remote-id";
        case KeyPurpose::Pack:
            return "kasumi/k2/key/pack";
        case KeyPurpose::Activity:
            return "kasumi/k2/key/activity";
    }
    return {};
}

constexpr std::string_view domain(IdentifierPurpose purpose) noexcept {
    switch (purpose) {
        case IdentifierPurpose::Content:
            return "kasumi/k2/id/content";
        case IdentifierPurpose::Anchor:
            return "kasumi/k2/id/anchor";
        case IdentifierPurpose::Commit:
            return "kasumi/k2/id/commit";
        case IdentifierPurpose::Head:
            return "kasumi/k2/id/head";
        case IdentifierPurpose::RetentionAnchor:
            return "kasumi/k2/id/retention-anchor";
        case IdentifierPurpose::RetentionState:
            return "kasumi/k2/id/retention-state";
        case IdentifierPurpose::Namespace:
            return "kasumi/k2/id/namespace";
        case IdentifierPurpose::Pack:
            return "kasumi/k2/id/pack";
    }
    return {};
}

} // namespace

Key derive_key(std::span<const std::uint8_t, KEY_SIZE> master_key,
               KeyPurpose purpose) noexcept {
    const auto context = domain(purpose);
    Key result{};
    blake3_hasher state;
    blake3_hasher_init_keyed(&state, master_key.data());
    secure_memory::WipeGuard state_guard{state};
    blake3_hasher_update(&state, context.data(), context.size());
    blake3_hasher_finalize(&state, result.data(), result.size());
    return result;
}

Hash derive_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                       IdentifierPurpose purpose,
                       std::span<const std::uint8_t> value) noexcept {
    auto identifier_key = derive_key(master_key, KeyPurpose::RemoteIdentifier);
    secure_memory::WipeGuard key_guard{identifier_key};
    const auto context = domain(purpose);
    blake3_hasher state;
    blake3_hasher_init_keyed(&state, identifier_key.data());
    secure_memory::WipeGuard state_guard{state};
    blake3_hasher_update(&state, context.data(), context.size());
    constexpr std::uint8_t separator = 0;
    blake3_hasher_update(&state, &separator, sizeof(separator));
    if (!value.empty()) {
        blake3_hasher_update(&state, value.data(), value.size());
    }
    Hash result{};
    blake3_hasher_finalize(
        &state, reinterpret_cast<std::uint8_t*>(result.data()), result.size());
    return result;
}

std::string
content_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                   const Hash& plaintext_hash) {
    const std::span<const std::uint8_t> bytes{
        reinterpret_cast<const std::uint8_t*>(plaintext_hash.data()),
        plaintext_hash.size()};
    return hash_hex(
        derive_identifier(master_key, IdentifierPurpose::Content, bytes));
}

std::string
anchor_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                  const Hash& file_hash) {
    const std::span<const std::uint8_t> bytes{
        reinterpret_cast<const std::uint8_t*>(file_hash.data()),
        file_hash.size()};
    return hash_hex(
        derive_identifier(master_key, IdentifierPurpose::Anchor, bytes));
}

std::string pack_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                            const Hash& pack_hash) {
    const std::span<const std::uint8_t> bytes{
        reinterpret_cast<const std::uint8_t*>(pack_hash.data()),
        pack_hash.size()};
    return hash_hex(
        derive_identifier(master_key, IdentifierPurpose::Pack, bytes));
}

std::string
commit_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                  std::span<const std::uint8_t> canonical_commit) {
    return hash_hex(derive_identifier(
        master_key, IdentifierPurpose::Commit, canonical_commit));
}

std::string head_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                            std::span<const std::uint8_t> canonical_head) {
    return hash_hex(
        derive_identifier(master_key, IdentifierPurpose::Head, canonical_head));
}

Hash retention_anchor_commitment(
    std::span<const std::uint8_t, KEY_SIZE> master_key,
    std::span<const std::uint8_t> canonical_anchors) noexcept {
    return derive_identifier(
        master_key, IdentifierPurpose::RetentionAnchor, canonical_anchors);
}

Hash retention_state_identifier(
    std::span<const std::uint8_t, KEY_SIZE> master_key,
    std::span<const std::uint8_t> canonical_step) noexcept {
    return derive_identifier(
        master_key, IdentifierPurpose::RetentionState, canonical_step);
}

std::string
namespace_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                     std::string_view component_name,
                     std::size_t hex_chars) {
    const std::span<const std::uint8_t> bytes{
        reinterpret_cast<const std::uint8_t*>(component_name.data()),
        component_name.size()};
    const auto full_hex = hash_hex(
        derive_identifier(master_key, IdentifierPurpose::Namespace, bytes));
    if (hex_chars >= full_hex.size()) {
        return full_hex;
    }
    return full_hex.substr(0, hex_chars);
}

} // namespace kasumi::crypto
