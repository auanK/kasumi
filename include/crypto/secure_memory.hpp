#ifndef KASUMI_CRYPTO_SECURE_MEMORY_HPP
#define KASUMI_CRYPTO_SECURE_MEMORY_HPP

#include <cstddef>
#include <type_traits>

namespace kasumi::crypto::secure_memory {

// Overwrites memory without allowing compiler dead-store elimination.
void wipe(void* memory, std::size_t size) noexcept;

template <typename T> struct WipeGuard {
    T* target = nullptr;
    bool* skip = nullptr;

    explicit WipeGuard(T& target_ref, bool* skip_ptr = nullptr) noexcept
        : target(&target_ref), skip(skip_ptr) {
    }
    WipeGuard(const WipeGuard&) = delete;
    WipeGuard& operator=(const WipeGuard&) = delete;
    ~WipeGuard() noexcept {
        if ((skip == nullptr || !*skip) && target != nullptr) {
            if constexpr (requires {
                              target->data();
                              target->size();
                          }) {
                static_assert(
                    std::is_trivially_copyable_v<
                        std::remove_cvref_t<decltype((*target)[0])>>,
                    "WipeGuard container element type must be trivially copyable");
                if (!target->empty()) {
                    wipe(target->data(), target->size() * sizeof((*target)[0]));
                }
            } else {
                static_assert(
                    std::is_trivially_copyable_v<T>,
                    "WipeGuard raw memory wipe requires a trivially copyable type");
                wipe(target, sizeof(T));
            }
        }
    }
};

} // namespace kasumi::crypto::secure_memory

#endif
