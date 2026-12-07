#include "history_storage/retention.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
    const std::span<const std::uint8_t> bytes{data, size};
    static_cast<void>(
        kasumi::application::history_storage::retention::decode_head(bytes));
    static const std::array<std::uint8_t, kasumi::crypto::KEY_SIZE> key{};
    static const kasumi::application::history_storage::retention::
        PhysicalHeadReference ref{
            .head_id = std::string(64, '0'),
            .ciphertext_tag = std::string(16, '0'),
        };
    static_cast<void>(kasumi::application::history_storage::retention::open_head(
        bytes, ref, key));
    return 0;
}
