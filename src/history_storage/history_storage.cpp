#include "history_storage/history_storage.hpp"

#include "history_storage/detail.hpp"

#include <utility>

namespace kasumi::application::history_storage {

using namespace detail;

bool valid(const HeadReference& reference) noexcept {
    return valid_hex_id(reference.commit_id) &&
           valid_hex_id(reference.ciphertext_id);
}

std::expected<std::optional<std::string>, Error>
find_bootstrap_conflict(transport::Transport& storage,
                        const RemoteLayout& layout,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        std::span<const std::string> identifiers,
                        const std::filesystem::path& workspace_root,
                        std::optional<std::string_view> registered_writer) {
    std::optional<detail::TemporaryWorkspace> workspace;
    std::size_t sequence = 0;
    for (const auto& id : identifiers) {
        // A peer using the same key can claim a writer before we register.
        // After admission, only our writer may occupy the fresh destination.
        // A failed first upload can leave K2 content objects without a HEAD.
        if ((registered_writer ? id == *registered_writer
                               : valid_writer_identifier(layout, id)) ||
            is_content_object(layout, id)) {
            continue;
        }
        // A failed first sync can also leave an unreferenced genesis commit.
        // Its namespace and name alone do not authenticate it.
        if (const auto reference = parse_commit_object(layout, id)) {
            if (!workspace) {
                auto created = detail::make_workspace(workspace_root);
                if (!created) {
                    return std::unexpected(std::move(created.error()));
                }
                workspace.emplace(std::move(*created));
            }
            auto loaded = detail::try_load_variant(storage,
                                                   layout,
                                                   key,
                                                   *reference,
                                                   (**workspace).workspace.root,
                                                   sequence++);
            if (!loaded) {
                return std::unexpected(std::move(loaded.error()));
            }
            if (loaded->commit && loaded->commit->commit.height == 0 &&
                loaded->commit->commit.parents.empty()) {
                continue;
            }
        }
        return std::optional{id};
    }
    return std::nullopt;
}

std::expected<FrontierComparison, Error>
compare_remote_frontier(transport::Transport& storage,
                        const RemoteLayout& layout,
                        std::string_view accepted_head_object_id) {
    auto listed_heads =
        list_identifiers(storage, trim_trailing_slash(layout.heads_prefix));
    if (!listed_heads) {
        return std::unexpected(std::move(listed_heads.error()));
    }
    const auto accepted_parsed =
        parse_head_object(layout, accepted_head_object_id);
    if (!accepted_parsed || listed_heads->size() != 1U) {
        return FrontierComparison::HeadsChanged;
    }
    const auto expected_child =
        accepted_head_object_id.substr(layout.heads_prefix.size());
    return (listed_heads->front() == expected_child ||
            listed_heads->front() == accepted_head_object_id)
               ? FrontierComparison::Unchanged
               : FrontierComparison::HeadsChanged;
}

InspectCommitVariantsResult
inspect_commit_variants(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        std::string_view commit_id,
                        const std::filesystem::path& workspace_root,
                        std::optional<HeadReference> authenticated_variant) {
    return guard_alloc([&]() -> InspectCommitVariantsResult {
        if (!transport::valid(storage) || !valid_hex_id(commit_id) ||
            (authenticated_variant &&
             (!valid(*authenticated_variant) ||
              authenticated_variant->commit_id != commit_id))) {
            return std::unexpected(
                error(ErrorCode::InvalidInput, "invalid commit inspection"));
        }
        auto temporary = make_workspace(workspace_root);
        if (!temporary) {
            return std::unexpected(temporary.error());
        }

        const auto layout = derive_remote_layout(key);
        const auto prefix = trim_trailing_slash(layout.commits_prefix);
        auto listed = list_identifiers(storage, prefix);
        if (!listed) {
            return std::unexpected(listed.error());
        }
        if (listed->empty()) {
            return std::vector<PhysicalCommitVariant>{};
        }

        std::vector<HeadReference> references;
        references.reserve(listed->size());
        for (const auto& name : *listed) {
            const auto identifier = name.starts_with(layout.commits_prefix)
                                        ? name
                                        : layout.commits_prefix + name;
            auto reference = parse_commit_object(layout, identifier);
            if (reference && reference->commit_id == commit_id) {
                references.push_back(std::move(*reference));
            }
        }
        sort_unique(references);
        if (references.size() > maximum_ciphertext_variants_per_commit) {
            return std::unexpected(error(ErrorCode::LimitExceeded,
                                         "too many ciphertext variants"));
        }

        std::vector<PhysicalCommitVariant> result;
        result.reserve(references.size());
        std::size_t sequence = 0;
        for (const auto& reference : references) {
            if (authenticated_variant && reference == *authenticated_variant) {
                result.push_back(PhysicalCommitVariant{
                    .reference = reference,
                    .identifier = commit_object(layout, reference),
                    .state = PhysicalCommitVariantState::Valid,
                });
                continue;
            }
            auto loaded = try_load_variant(storage,
                                           layout,
                                           key,
                                           reference,
                                           (*temporary)->workspace.root,
                                           sequence++);
            if (!loaded) {
                return std::unexpected(loaded.error());
            }
            if (loaded->state == VariantState::Missing) {
                continue;
            }
            const auto state =
                loaded->state == VariantState::Valid
                    ? PhysicalCommitVariantState::Valid
                : loaded->state == VariantState::InvalidCommit
                    ? PhysicalCommitVariantState::InvalidCommit
                    : PhysicalCommitVariantState::InvalidCiphertext;
            result.push_back(PhysicalCommitVariant{
                .reference = reference,
                .identifier = commit_object(layout, reference),
                .state = state,
            });
        }
        return result;
    });
}

PublishResult
publish_commit(transport::Transport& storage,
               std::span<const std::uint8_t, crypto::KEY_SIZE> key,
               const history::Commit& commit,
               const retention::RetentionState& retention_state,
               const std::filesystem::path& workspace_root) {
    return guard_alloc([&] {
        return publish_impl(
            storage, key, commit, retention_state, workspace_root);
    });
}

LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        CommitCache* commit_cache) {
    return guard_alloc([&] {
        return load_impl(storage,
                         key,
                         workspace_root,
                         std::nullopt,
                         nullptr,
                         false,
                         {},
                         commit_cache);
    });
}

LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        const KnownHistoryFrontier& frontier,
                        CommitCache* commit_cache) {
    return guard_alloc([&] {
        return detail::load_impl(storage,
                                 key,
                                 workspace_root,
                                 std::nullopt,
                                 &frontier,
                                 false,
                                 {},
                                 commit_cache);
    });
}

LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        std::span<const std::string> identifiers,
                        CommitCache* commit_cache) {
    return guard_alloc([&] {
        return detail::load_impl(storage,
                                 key,
                                 workspace_root,
                                 identifiers,
                                 nullptr,
                                 false,
                                 {},
                                 commit_cache);
    });
}

LoadResult load_history(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const std::filesystem::path& workspace_root,
                        std::span<const std::string> identifiers,
                        const KnownHistoryFrontier& frontier,
                        CommitCache* commit_cache) {
    return guard_alloc([&] {
        return detail::load_impl(storage,
                                 key,
                                 workspace_root,
                                 identifiers,
                                 &frontier,
                                 false,
                                 {},
                                 commit_cache);
    });
}

LoadResult
load_history_scoped(transport::Transport& storage,
                    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                    const std::filesystem::path& workspace_root,
                    const KnownHistoryFrontier* frontier,
                    std::span<const std::string> trusted_head_identifiers,
                    CommitCache* commit_cache) {
    return guard_alloc([&] {
        return detail::load_impl(storage,
                                 key,
                                 workspace_root,
                                 std::nullopt,
                                 frontier,
                                 true,
                                 trusted_head_identifiers,
                                 commit_cache);
    });
}

} // namespace kasumi::application::history_storage
