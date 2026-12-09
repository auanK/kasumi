#include "history_storage/detail.hpp"
#include "history_storage/remote_layout.hpp"

#include <algorithm>
#include <new>

namespace kasumi::application::history_storage {

using namespace detail;

RemoveHeadsResult remove_exact_head_objects(
    transport::Transport& storage,
    const RemoteLayout& layout,
    std::span<const std::string> head_object_identifiers) {
    return guard_alloc([&]() -> RemoveHeadsResult {
        if (!transport::valid(storage)) {
            return std::unexpected(
                error(ErrorCode::InvalidInput, "invalid transport"));
        }
        std::vector<std::string> heads;
        heads.reserve(head_object_identifiers.size());
        for (const auto& identifier : head_object_identifiers) {
            if (!parse_head_object(layout, identifier).has_value()) {
                return std::unexpected(error(
                    ErrorCode::InvalidIdentifier,
                    "refusing to remove non-HEAD or malformed identifier: " +
                        identifier));
            }
            heads.push_back(identifier);
        }
        sort_unique(heads);

        RemovedHeads result;
        constexpr std::size_t kRemoveBatchChunk = 64;
        constexpr std::size_t kRemoveBatchConcurrency = 8;
        bool batch_unsupported = false;
        std::size_t offset = 0;
        while (offset < heads.size() && !batch_unsupported) {
            const auto count =
                std::min(kRemoveBatchChunk, heads.size() - offset);
            transport::RemoveBatch batch{
                .concurrency = kRemoveBatchConcurrency,
            };
            batch.items.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                batch.items.push_back(transport::RemoveBatchItem{
                    .identifier = heads[offset + i]});
            }
            auto removed_batch = transport::remove_batch(storage, batch);
            if (!removed_batch) {
                if (removed_batch.error().code ==
                    transport::ErrorCode::Unsupported) {
                    batch_unsupported = true;
                    break;
                }
                return std::unexpected(transport_error(removed_batch.error()));
            }
            for (const auto& item : removed_batch->items) {
                if (!item.result) {
                    return std::unexpected(
                        transport_error(item.result.error()));
                }
                if (*item.result == transport::Removal::Removed) {
                    ++result.removed;
                }
            }
            offset += count;
        }
        while (offset < heads.size()) {
            auto removed = transport::remove(storage, heads[offset]);
            if (!removed) {
                return std::unexpected(transport_error(removed.error()));
            }
            if (*removed == transport::Removal::Removed) {
                ++result.removed;
            }
            ++offset;
        }
        return result;
    });
}

} // namespace kasumi::application::history_storage
