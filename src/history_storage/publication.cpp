#include "history_storage/publication.hpp"

#include "history_storage/detail.hpp"
#include "history_storage/maintenance_protocol.hpp"
#include "history_storage/remote_layout.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/physical_hash.hpp"

#include <limits>
#include <string_view>
#include <utility>

namespace kasumi::application::history_storage::detail {

PublishResult publish_impl(transport::Transport& storage,
                           std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                           const history::Commit& commit,
                           const retention::RetentionState& retention_state,
                           const std::filesystem::path& workspace_root,
                           bool scoped) {
    const auto layout = derive_remote_layout(key);
    auto object = scoped ? publish_commit_object_scoped(
                               storage, layout, key, commit, workspace_root)
                         : publish_commit_object(
                               storage, layout, key, commit, workspace_root);
    if (!object) {
        return std::unexpected(object.error());
    }
    auto object_verified = verify_commit_object(storage,
                                                layout,
                                                key,
                                                commit,
                                                object->head,
                                                workspace_root,
                                                object->physical_hash);
    if (!object_verified) {
        return std::unexpected(object_verified.error());
    }

    const retention::HeadCertificate cert{
        .commit_id = object->head.commit_id,
        .ciphertext_id = object->head.ciphertext_id,
        .retention = retention_state,
    };
    if (cert.retention.history_root != commit.history_root) {
        return std::unexpected(detail::error(
            ErrorCode::InvalidInput,
            "HEAD retention history_root does not match commit history_root"));
    }
    auto sealed = retention::seal_head(cert, key);
    if (!sealed) {
        return std::unexpected(detail::retention_error(sealed.error()));
    }

    auto published_head =
        scoped ? publish_head_scoped(
                     storage, layout, key, *sealed, workspace_root)
               : publish_head(storage, layout, key, *sealed, workspace_root);
    if (!published_head) {
        return std::unexpected(published_head.error());
    }
    auto head_verified = verify_head(storage,
                                     layout,
                                     key,
                                     cert,
                                     sealed->reference,
                                     workspace_root,
                                     published_head->physical_hash);
    if (!head_verified) {
        return std::unexpected(head_verified.error());
    }
    return PublishedCommit{
        .head = object->head,
        .head_object_id = published_head->head_object_id,
        .physical_head = sealed->reference,
        .reused_existing_ciphertext = object->reused_existing_ciphertext,
    };
}

} // namespace kasumi::application::history_storage::detail

namespace kasumi::application::history_storage {

namespace {

inline constexpr std::string_view physical_hash_algorithm = "sha256";

PublishObjectResult
publish_commit_object_impl(transport::Transport& storage,
                           const RemoteLayout& layout,
                           std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                           const history::Commit& commit,
                           const std::filesystem::path& workspace_root,
                           bool scoped) {
    if (!transport::valid(storage)) {
        return std::unexpected(
            detail::error(ErrorCode::InvalidInput, "invalid transport"));
    }
    if (commit.height == std::numeric_limits<std::uint64_t>::max()) {
        return std::unexpected(detail::error(
            ErrorCode::LimitExceeded, "commit height cannot have a child"));
    }

    auto canonical = history::serialize(commit);
    if (!canonical) {
        return std::unexpected(detail::history_error(canonical.error()));
    }
    const auto commit_id = crypto::commit_identifier(key, *canonical);
    auto temporary = detail::make_workspace(workspace_root);
    if (!temporary) {
        return std::unexpected(temporary.error());
    }

    auto inventory = scoped ? std::expected<detail::HistoryInventory,
                                            Error>{detail::HistoryInventory{}}
                            : detail::build_history_inventory(storage, layout);
    if (!inventory) {
        return std::unexpected(inventory.error());
    }

    HeadReference reference{.commit_id = commit_id, .ciphertext_id = {}};
    bool reused = false;
    std::string physical_hash;
    std::size_t sequence = 0;
    if (const auto found = inventory->commit_variants.find(commit_id);
        found != inventory->commit_variants.end()) {
        for (const auto& candidate : found->second) {
            auto loaded = detail::try_load_variant(storage,
                                                   layout,
                                                   key,
                                                   candidate,
                                                   (*temporary)->workspace.root,
                                                   sequence++);
            if (!loaded) {
                return std::unexpected(loaded.error());
            }
            if (loaded->state != detail::VariantState::Valid ||
                !loaded->commit.has_value()) {
                continue;
            }
            auto loaded_bytes = history::serialize(loaded->commit->commit);
            if (loaded_bytes && *loaded_bytes == *canonical) {
                auto candidate_delta =
                    detail::publication_delta(*inventory, candidate, layout);
                auto budget = detail::validate_publication_budget(
                    *inventory, candidate, candidate_delta, !scoped);
                if (!budget) {
                    return std::unexpected(budget.error());
                }
                reference = candidate;
                reused = true;
                break;
            }
        }
    }

    if (!reused) {
        const auto plaintext = (*temporary)->workspace.root / "commit.kcom";
        const auto ciphertext =
            (*temporary)->workspace.root / "commit.ciphertext";
        if (auto written = detail::write_file(plaintext, *canonical);
            !written) {
            return std::unexpected(written.error());
        }
        if (!crypto::encrypt_file(
                plaintext, ciphertext, key, crypto::FilePurpose::History)) {
            return std::unexpected(detail::error(ErrorCode::CryptoFailure,
                                                 "could not encrypt commit"));
        }
        auto ciphertext_hash = crypto::content::hash_file(ciphertext);
        if (!ciphertext_hash) {
            return std::unexpected(detail::error(ErrorCode::CryptoFailure,
                                                 ciphertext_hash.error()));
        }
        reference.ciphertext_id = hash_hex(*ciphertext_hash);
        auto local_physical_hash =
            crypto::physical::hash_file(ciphertext, physical_hash_algorithm);
        if (!local_physical_hash) {
            return std::unexpected(detail::error(ErrorCode::CryptoFailure,
                                                 local_physical_hash.error()));
        }
        physical_hash = std::move(*local_physical_hash);
        auto delta = detail::publication_delta(*inventory, reference, layout);
        if (auto budget = detail::validate_publication_budget(
                *inventory, reference, delta, !scoped);
            !budget) {
            return std::unexpected(budget.error());
        }
        if (auto published = transport::put(
                storage, ciphertext, commit_object(layout, reference));
            !published) {
            if (!transport::mutation_result_is_ambiguous(published.error())) {
                return std::unexpected(
                    detail::transport_error(published.error()));
            }
            if (auto verified = verify_commit_object(storage,
                                                     layout,
                                                     key,
                                                     commit,
                                                     reference,
                                                     workspace_root,
                                                     physical_hash);
                !verified) {
                return std::unexpected(verified.error());
            }
        }
    }

    return PublishedCommitObject{.head = reference,
                                 .physical_hash = std::move(physical_hash),
                                 .reused_existing_ciphertext = reused};
}

PublishHeadResult
publish_head_impl(transport::Transport& storage,
                  const RemoteLayout& layout,
                  std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                  const retention::SealedHead& sealed,
                  const std::filesystem::path& workspace_root,
                  bool scoped) {
    if (!transport::valid(storage) ||
        !retention::valid_physical_head_reference(sealed.reference) ||
        sealed.bytes.empty()) {
        return std::unexpected(detail::error(
            ErrorCode::InvalidInput, "invalid transport or sealed HEAD"));
    }
    auto opened_local = retention::open_head(
        sealed.bytes, sealed.reference, key);
    if (!opened_local) {
        return std::unexpected(detail::retention_error(opened_local.error()));
    }

    const auto object_id = head_object(layout, sealed.reference);
    auto inventory = scoped ? std::expected<detail::HistoryInventory,
                                            Error>{detail::HistoryInventory{}}
                            : detail::build_history_inventory(storage, layout);
    if (!inventory) {
        return std::unexpected(inventory.error());
    }
    if (!scoped) {
        if (auto budget = detail::validate_head_publication_budget(
                *inventory, object_id, true);
            !budget) {
            return std::unexpected(budget.error());
        }
    }

    auto temporary = detail::make_workspace(workspace_root);
    if (!temporary) {
        return std::unexpected(temporary.error());
    }

    if (!scoped && detail::inventory_contains(*inventory, object_id)) {
        std::size_t sequence = 0;
        auto existing = detail::try_load_head(storage,
                                              layout,
                                              key,
                                              sealed.reference,
                                              (*temporary)->workspace.root,
                                              sequence);
        if (!existing) {
            return std::unexpected(existing.error());
        }
        if (existing->state == detail::HeadLoadState::Invalid) {
            return std::unexpected(detail::error(
                ErrorCode::InvalidMarker, "existing remote HEAD is invalid"));
        }
        if (existing->state == detail::HeadLoadState::Valid) {
            if (!existing->head ||
                existing->head->certificate != opened_local->certificate) {
                return std::unexpected(detail::error(
                    ErrorCode::InconsistentInventory,
                    "existing remote HEAD collides with different certificate"));
            }
            return PublishedHeadObject{
                .head_object_id = object_id,
                .physical = sealed.reference,
                .physical_hash = {},
                .already_existed = true,
            };
        }
    }

    const auto source = (*temporary)->workspace.root / "head.sealed";
    if (auto written = detail::write_file(source, sealed.bytes); !written) {
        return std::unexpected(written.error());
    }
    auto local_physical_hash =
        crypto::physical::hash_file(source, physical_hash_algorithm);
    if (!local_physical_hash) {
        return std::unexpected(detail::error(ErrorCode::CryptoFailure,
                                             local_physical_hash.error()));
    }
    std::string physical_hash = std::move(*local_physical_hash);

    if (auto uploaded = transport::put(storage, source, object_id);
        !uploaded) {
        if (!transport::mutation_result_is_ambiguous(uploaded.error())) {
            return std::unexpected(detail::transport_error(uploaded.error()));
        }
        if (auto verified = verify_head(storage,
                                        layout,
                                        key,
                                        opened_local->certificate,
                                        sealed.reference,
                                        workspace_root,
                                        physical_hash);
            !verified) {
            return std::unexpected(verified.error());
        }
    }

    return PublishedHeadObject{
        .head_object_id = object_id,
        .physical = sealed.reference,
        .physical_hash = std::move(physical_hash),
        .already_existed = false,
    };
}

} // namespace

PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      const RemoteLayout& layout,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const history::Commit& commit,
                      const std::filesystem::path& workspace_root) {
    return detail::guard_alloc([&] {
        return publish_commit_object_impl(
            storage, layout, key, commit, workspace_root, false);
    });
}

PublishObjectResult
publish_commit_object(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const history::Commit& commit,
                      const std::filesystem::path& workspace_root) {
    return publish_commit_object(
        storage, derive_remote_layout(key), key, commit, workspace_root);
}

PublishObjectResult publish_commit_object_scoped(
    transport::Transport& storage,
    const RemoteLayout& layout,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const history::Commit& commit,
    const std::filesystem::path& workspace_root) {
    return detail::guard_alloc([&] {
        return publish_commit_object_impl(
            storage, layout, key, commit, workspace_root, true);
    });
}

PublishObjectResult publish_commit_object_scoped(
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    const history::Commit& commit,
    const std::filesystem::path& workspace_root) {
    return publish_commit_object_scoped(
        storage, derive_remote_layout(key), key, commit, workspace_root);
}

std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     const RemoteLayout& layout,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const history::Commit& commit,
                     const HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash) {
    return detail::guard_alloc([&]() -> std::expected<void, Error> {
        if (!valid(reference)) {
            return std::unexpected(detail::error(ErrorCode::InvalidIdentifier,
                                                 "invalid head reference"));
        }
        const auto canonical = history::serialize(commit);
        if (!canonical ||
            crypto::commit_identifier(key, *canonical) != reference.commit_id) {
            return std::unexpected(
                detail::error(ErrorCode::InvalidCommit, "commit ID mismatch"));
        }
        auto physical = detail::verify_remote_physical_hash(
            storage,
            commit_object(layout, reference),
            local_physical_hash,
            "remote physical hash does not match published object");
        if (!physical) {
            return std::unexpected(physical.error());
        }
        if (*physical) {
            return {};
        }
        auto temporary = detail::make_workspace(workspace_root);
        if (!temporary) {
            return std::unexpected(temporary.error());
        }
        std::size_t sequence = 0;
        return detail::verify_published_commit(storage,
                                               layout,
                                               key,
                                               commit,
                                               reference,
                                               (*temporary)->workspace.root,
                                               sequence);
    });
}

std::expected<void, Error>
verify_commit_object(transport::Transport& storage,
                     std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                     const history::Commit& commit,
                     const HeadReference& reference,
                     const std::filesystem::path& workspace_root,
                     std::string_view local_physical_hash) {
    return verify_commit_object(storage,
                                derive_remote_layout(key),
                                key,
                                commit,
                                reference,
                                workspace_root,
                                local_physical_hash);
}

PublishHeadResult
publish_head(transport::Transport& storage,
             const RemoteLayout& layout,
             std::span<const std::uint8_t, crypto::KEY_SIZE> key,
             const retention::SealedHead& sealed,
             const std::filesystem::path& workspace_root) {
    return detail::guard_alloc([&] {
        return publish_head_impl(
            storage, layout, key, sealed, workspace_root, false);
    });
}

PublishHeadResult
publish_head_scoped(transport::Transport& storage,
                    const RemoteLayout& layout,
                    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                    const retention::SealedHead& sealed,
                    const std::filesystem::path& workspace_root) {
    return detail::guard_alloc([&] {
        return publish_head_impl(
            storage, layout, key, sealed, workspace_root, true);
    });
}

std::expected<void, Error>
verify_head(transport::Transport& storage,
            const RemoteLayout& layout,
            std::span<const std::uint8_t, crypto::KEY_SIZE> key,
            const retention::HeadCertificate& expected,
            const retention::PhysicalHeadReference& physical_ref,
            const std::filesystem::path& workspace_root,
            std::string_view local_physical_hash) {
    return detail::guard_alloc([&]() -> std::expected<void, Error> {
        if (!transport::valid(storage) ||
            !retention::valid_physical_head_reference(physical_ref)) {
            return std::unexpected(detail::error(
                ErrorCode::InvalidInput, "invalid transport or HEAD reference"));
        }
        auto physical = detail::verify_remote_physical_hash(
            storage,
            head_object(layout, physical_ref),
            local_physical_hash,
            "remote physical hash does not match published HEAD");
        if (!physical) {
            return std::unexpected(physical.error());
        }
        if (*physical) {
            return {};
        }
        auto temporary = detail::make_workspace(workspace_root);
        if (!temporary) {
            return std::unexpected(temporary.error());
        }
        std::size_t sequence = 0;
        auto loaded = detail::try_load_head(storage,
                                            layout,
                                            key,
                                            physical_ref,
                                            (*temporary)->workspace.root,
                                            sequence,
                                            nullptr,
                                            nullptr,
                                            false);
        if (!loaded) {
            return std::unexpected(loaded.error());
        }
        if (loaded->state != detail::HeadLoadState::Valid || !loaded->head ||
            loaded->head->certificate != expected) {
            return std::unexpected(detail::error(
                ErrorCode::VerificationFailure,
                "remote K2 HEAD failed verification or diverged from expected"));
        }
        return {};
    });
}

HeadObjectInspection
inspect_head(transport::Transport& storage,
             const RemoteLayout& layout,
             std::span<const std::uint8_t, crypto::KEY_SIZE> key,
             const retention::PhysicalHeadReference& physical,
             const std::filesystem::path& workspace_root) {
    return detail::guard_alloc([&]() -> HeadObjectInspection {
        if (!transport::valid(storage) ||
            !retention::valid_physical_head_reference(physical)) {
            return std::unexpected(detail::error(
                ErrorCode::InvalidInput, "invalid transport or HEAD reference"));
        }
        auto temporary = detail::make_workspace(workspace_root);
        if (!temporary) {
            return std::unexpected(temporary.error());
        }
        std::size_t sequence = 0;
        auto loaded = detail::try_load_head(storage,
                                            layout,
                                            key,
                                            physical,
                                            (*temporary)->workspace.root,
                                            sequence,
                                            nullptr,
                                            nullptr,
                                            false);
        if (!loaded) {
            return std::unexpected(loaded.error());
        }
        switch (loaded->state) {
            case detail::HeadLoadState::Missing:
                return HeadObjectState::Absent;
            case detail::HeadLoadState::Valid:
                return HeadObjectState::Valid;
            case detail::HeadLoadState::Invalid:
                return HeadObjectState::Invalid;
        }
        return std::unexpected(
            detail::error(ErrorCode::InvalidMarker, "unknown HEAD state"));
    });
}

std::expected<std::vector<std::string>, Error>
list_remote_head_identifiers(transport::Transport& storage,
                             const RemoteLayout& layout) {
    if (!transport::valid(storage)) {
        return std::unexpected(
            detail::error(ErrorCode::InvalidInput, "invalid transport"));
    }
    auto listing = detail::list_identifiers(storage, layout.heads_prefix);
    if (!listing) {
        return std::unexpected(listing.error());
    }
    std::vector<std::string> heads;
    for (const auto& name : *listing) {
        const auto object_path = name.starts_with(layout.heads_prefix)
                                     ? name
                                     : layout.heads_prefix + name;
        if (maintenance_protocol::is_control_object(layout, object_path)) {
            continue;
        }
        if (parse_head_object(layout, object_path).has_value()) {
            heads.push_back(object_path);
        }
    }
    detail::sort_unique(heads);
    return heads;
}

} // namespace kasumi::application::history_storage
