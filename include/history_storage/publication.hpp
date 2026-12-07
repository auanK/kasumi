#ifndef KASUMI_APPLICATION_HISTORY_STORAGE_PUBLICATION_HPP
#define KASUMI_APPLICATION_HISTORY_STORAGE_PUBLICATION_HPP

#include "history_storage/history_storage.hpp"
#include "history_storage/retention.hpp"

#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kasumi::application::history_storage {

struct RemoteLayout;

// Published or reused commit object.
struct PublishedCommitObject {
    HeadReference head;
    // SHA-256 of the new object; empty when reused.
    std::string physical_hash;
    // Indicates reuse of an already valid variant.
    bool reused_existing_ciphertext = false;
};

// Published or already existing physical K2 HEAD object.
struct PublishedHeadObject {
    std::string head_object_id;
    retention::PhysicalHeadReference physical;
    // SHA-256 of the new HEAD object; empty when already existed.
    std::string physical_hash;
    bool already_existed = false;
};

// Observed state of a physical K2 HEAD object.
enum class HeadObjectState {
    Absent,
    Valid,
    Invalid,
};

using PublishObjectResult = std::expected<PublishedCommitObject, Error>;
using PublishHeadResult = std::expected<PublishedHeadObject, Error>;
using HeadObjectInspection = std::expected<HeadObjectState, Error>;

// Publishes or reuses the encrypted commit variant.
PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      const RemoteLayout& layout,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const history::Commit& commit,
                      const std::filesystem::path& workspace_root);
PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const history::Commit& commit,
                      const std::filesystem::path& workspace_root);

// Scoped variant avoids inventorying the entire remote storage.
PublishObjectResult publish_commit_object_scoped(
    transport::Transport& storage,
    const RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const history::Commit& commit,
    const std::filesystem::path& workspace_root);
PublishObjectResult publish_commit_object_scoped(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const history::Commit& commit,
    const std::filesystem::path& workspace_root);

// Confirms the physical hash or downloads and validates the commit.
std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     const RemoteLayout& layout,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const history::Commit& commit,
                     const HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash = {});
std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const history::Commit& commit,
                     const HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash = {});

// Publishes a sealed K2 HEAD object after checking inventory.
PublishHeadResult
publish_head(transport::Transport& storage,
             const RemoteLayout& layout,
             std::span<const std::uint8_t, crypto::KEY_SIZE> key,
             const retention::SealedHead& sealed,
             const std::filesystem::path& workspace_root);

// Publishes a sealed K2 HEAD object without inventorying the full remote.
PublishHeadResult
publish_head_scoped(transport::Transport& storage,
                    const RemoteLayout& layout,
                    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                    const retention::SealedHead& sealed,
                    const std::filesystem::path& workspace_root);

// Confirms physical hash or downloads and authenticates the remote K2 HEAD.
std::expected<void, Error>
verify_head(transport::Transport& storage,
            const RemoteLayout& layout,
            std::span<const std::uint8_t, crypto::KEY_SIZE> key,
            const retention::HeadCertificate& expected,
            const retention::PhysicalHeadReference& physical,
            const std::filesystem::path& workspace_root,
            std::string_view local_physical_hash = {});

// Classifies presence and validity of an encrypted K2 HEAD object.
HeadObjectInspection
inspect_head(transport::Transport& storage,
             const RemoteLayout& layout,
             std::span<const std::uint8_t, crypto::KEY_SIZE> key,
             const retention::PhysicalHeadReference& physical,
             const std::filesystem::path& workspace_root);

// Queries physical HEAD identifiers listed under layout.heads_prefix.
std::expected<std::vector<std::string>, Error>
list_remote_head_identifiers(transport::Transport& storage,
                             const RemoteLayout& layout);

} // namespace kasumi::application::history_storage

#endif
