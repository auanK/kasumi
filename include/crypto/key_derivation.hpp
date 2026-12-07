#ifndef KASUMI_CRYPTO_KEY_DERIVATION_HPP
#define KASUMI_CRYPTO_KEY_DERIVATION_HPP

#include "core/hasher.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace kasumi::crypto {

inline constexpr std::size_t KEY_SIZE = 32;

enum class KeyPurpose {
    LooseFile,
    Chunk,
    Anchor,
    History,
    Head,
    Journal,
    RemoteIdentifier,
    Pack,
    Activity,
};

enum class IdentifierPurpose {
    Content,
    Anchor,
    Commit,
    Head,
    RetentionAnchor,
    RetentionState,
    Namespace,
    Pack,
};

using Key = std::array<std::uint8_t, KEY_SIZE>;

Key derive_key(std::span<const std::uint8_t, KEY_SIZE> master_key,
               KeyPurpose purpose) noexcept;

Hash derive_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                       IdentifierPurpose purpose,
                       std::span<const std::uint8_t> value) noexcept;

std::string
content_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                   const Hash& plaintext_hash);

std::string
anchor_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                  const Hash& file_hash);

std::string pack_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                            const Hash& pack_hash);

std::string
commit_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                  std::span<const std::uint8_t> canonical_commit);

std::string head_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                            std::span<const std::uint8_t> canonical_head);

Hash retention_anchor_commitment(
    std::span<const std::uint8_t, KEY_SIZE> master_key,
    std::span<const std::uint8_t> canonical_anchors) noexcept;

Hash retention_state_identifier(
    std::span<const std::uint8_t, KEY_SIZE> master_key,
    std::span<const std::uint8_t> canonical_step) noexcept;

std::string
namespace_identifier(std::span<const std::uint8_t, KEY_SIZE> master_key,
                     std::string_view component_name,
                     std::size_t hex_chars = 32);

} // namespace kasumi::crypto

#endif
