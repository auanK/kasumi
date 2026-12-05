#pragma once

#include "application/detail.hpp"
#include "application/profile.hpp"

namespace kasumi::application::profile_detail {

inline std::unexpected<ProfileError> fail_profile(ProfileErrorCode code,
                                                  std::string detail) {
    return std::unexpected(
        ProfileError{.code = code, .detail = std::move(detail)});
}

inline ProfileError map_runtime_error(const runtime::Error& err) {
    return ProfileError{
        .code =
            detail::map_runtime_error_code(err.code,
                                           ProfileErrorCode::InvalidName,
                                           ProfileErrorCode::NotFound,
                                           ProfileErrorCode::CredentialFailure,
                                           ProfileErrorCode::StorageFailure,
                                           ProfileErrorCode::ConfigFailure),
        .detail = err.detail,
    };
}

struct KeyBytesWiper {
    runtime::vault::KeyBytes& key;
    bool active = true;
    ~KeyBytesWiper() {
        if (active) {
            crypto::secure_memory::wipe(key.data(), key.size());
            active = false;
        }
    }
};

inline void
wipe_optional_key(std::optional<runtime::vault::KeyBytes>& key) noexcept {
    if (key) {
        crypto::secure_memory::wipe(key->data(), key->size());
        key.reset();
    }
}

struct OptionalKeyWiper {
    std::optional<runtime::vault::KeyBytes>& key;
    ~OptionalKeyWiper() noexcept {
        wipe_optional_key(key);
    }
};

} // namespace kasumi::application::profile_detail
