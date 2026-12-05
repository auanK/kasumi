#include "history_storage/history_storage.hpp"

#include "history_storage/detail.hpp"
#include "core/wire.hpp"

#include <array>
#include <tuple>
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
        // A failed first upload can leave content without a journal or HEAD.
        if ((registered_writer ? id == *registered_writer
                               : valid_writer_identifier(layout, id)) ||
            valid_hex_hash(id)) {
            continue;
        }
        // A failed first sync can also leave an unmarked genesis commit.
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
                        const HeadReference& accepted_head,
                        const std::optional<epoch::Reference>& accepted_epoch) {
    const transport::ControlReadBatchRequest request{
        .list_prefixes =
            {
                std::string{trim_trailing_slash(layout.heads_prefix)},
                std::string{trim_trailing_slash(layout.epochs_prefix)},
            },
    };
    std::vector<std::string> heads;
    std::vector<std::string> epochs;
    auto batch = transport::control_read_batch(storage, request);
    if (batch) {
        if (batch->listings.size() != request.list_prefixes.size()) {
            return std::unexpected(error(ErrorCode::TransportFailure,
                                         "incomplete control read response"));
        }
        heads = std::move(batch->listings[0]);
        epochs = std::move(batch->listings[1]);
    } else if (batch.error().code == transport::ErrorCode::Unsupported) {
        auto listed_heads = list_identifiers(storage, request.list_prefixes[0]);
        if (!listed_heads) {
            return std::unexpected(std::move(listed_heads.error()));
        }
        auto listed_epochs =
            list_identifiers(storage, request.list_prefixes[1]);
        if (!listed_epochs) {
            return std::unexpected(std::move(listed_epochs.error()));
        }
        heads = std::move(*listed_heads);
        epochs = std::move(*listed_epochs);
    } else {
        return std::unexpected(transport_error(batch.error()));
    }

    const auto expected_marker = marker_object(layout, accepted_head);
    if (heads.size() != 1U ||
        heads.front() != std::string_view{expected_marker}.substr(
                             layout.heads_prefix.size())) {
        return FrontierComparison::HeadsChanged;
    }

    std::optional<epoch::Reference> latest;
    for (const auto& name : epochs) {
        auto parsed = parse_epoch_object(layout, layout.epochs_prefix + name);
        if (!parsed) {
            return FrontierComparison::UnrecognizedEpoch;
        }
        if (!latest || std::tie(latest->sequence, latest->epoch_id) <
                           std::tie(parsed->sequence, parsed->epoch_id)) {
            latest = std::move(*parsed);
        }
    }
    if (!accepted_epoch) {
        return latest ? FrontierComparison::NewEpoch
                      : FrontierComparison::Unchanged;
    }
    return latest == accepted_epoch ? FrontierComparison::Unchanged
                                    : FrontierComparison::EpochDiverged;
}

MarkerResult encode_marker(const HeadReference& reference) {
    if (!valid(reference)) {
        return std::unexpected(
            error(ErrorCode::InvalidIdentifier, "invalid head reference"));
    }
    auto commit_hash = hash_from_hex(reference.commit_id);
    auto ciphertext_hash = hash_from_hex(reference.ciphertext_id);
    if (!commit_hash || !ciphertext_hash) {
        return std::unexpected(
            error(ErrorCode::InvalidIdentifier, "invalid head reference"));
    }

    wire::Writer writer;
    wire::write_array(
        writer,
        std::array<std::byte, 4>{
            std::byte{'K'}, std::byte{'H'}, std::byte{'E'}, std::byte{'D'}});
    wire::write(writer, static_cast<std::uint8_t>(1));
    wire::write_array(writer, *commit_hash);
    wire::write_array(writer, *ciphertext_hash);
    if (writer.buffer.size() != marker_size) {
        return std::unexpected(
            error(ErrorCode::InvalidMarker, "invalid marker size"));
    }
    std::vector<std::uint8_t> result(writer.buffer.size());
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::uint8_t>(writer.buffer[index]);
    }
    return result;
}

std::expected<HeadReference, Error>
decode_marker(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != marker_size) {
        return std::unexpected(
            error(ErrorCode::InvalidMarker, "marker size is invalid"));
    }
    std::span<const std::byte> data(
        reinterpret_cast<const std::byte*>(bytes.data()), bytes.size());
    wire::Reader reader{data};
    auto magic = wire::read_array<4>(reader);
    auto version = wire::read<std::uint8_t>(reader);
    if (!magic || !version ||
        *magic != std::array<std::byte, 4>{std::byte{'K'},
                                           std::byte{'H'},
                                           std::byte{'E'},
                                           std::byte{'D'}} ||
        *version != 1) {
        return std::unexpected(
            error(ErrorCode::InvalidMarker, "marker header is invalid"));
    }
    auto commit_bytes = wire::read_array<32>(reader);
    auto ciphertext_bytes = wire::read_array<32>(reader);
    if (!commit_bytes || !ciphertext_bytes || !reader.data.empty()) {
        return std::unexpected(
            error(ErrorCode::InvalidMarker, "marker payload is invalid"));
    }

    HeadReference result{.commit_id = hash_hex(*commit_bytes),
                         .ciphertext_id = hash_hex(*ciphertext_bytes)};
    if (!valid(result)) {
        return std::unexpected(
            error(ErrorCode::InvalidMarker, "marker IDs are invalid"));
    }
    return result;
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
               const std::filesystem::path& workspace_root) {
    return guard_alloc([&] {
        return publish_impl(storage, key, commit, workspace_root);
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
                    std::span<const std::string> trusted_marker_identifiers,
                    CommitCache* commit_cache) {
    return guard_alloc([&] {
        return detail::load_impl(storage,
                                 key,
                                 workspace_root,
                                 std::nullopt,
                                 frontier,
                                 true,
                                 trusted_marker_identifiers,
                                 commit_cache);
    });
}

} // namespace kasumi::application::history_storage
