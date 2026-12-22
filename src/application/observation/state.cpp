#include "application/observation/state.hpp"

#include "history_storage/detail.hpp"
#include "history_storage/remote_layout.hpp"
#include "application/observation/file_metadata.hpp"
#include "application/observation/history.hpp"
#include "application/observation/scanner.hpp"
#include "application/progress.hpp"
#include "core/ignore.hpp"
#include "core/reconciliation/plan.hpp"
#include "crypto/content.hpp"
#include "crypto/file_crypto.hpp"
#include "crypto/pack.hpp"
#include "platform/cancellation.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "state_storage/database.hpp"

#include <algorithm>
#include <exception>
#include <optional>
#include <thread>
#include <unordered_set>

namespace kasumi::application::observation {
namespace {

std::expected<LocalTreeObservation, std::string>
scan_local_tree(const std::filesystem::path& local_root,
                const kasumi::ignore::IgnoreList& ignore_list) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(local_root, error);
    if (error || std::filesystem::is_symlink(status) ||
        !std::filesystem::is_directory(status)) {
        return std::unexpected("missing or invalid local directory");
    }
    auto current = scanner::scan_result(local_root,
                                        {},
                                        scanner::ScanPolicy::FullHash,
                                        cache::read_file_metadata,
                                        ignore_list,
                                        nullptr);
    if (!current) {
        return std::unexpected(scanner::describe(current.error()));
    }
    if (!valid_snapshot(current->snapshot, false)) {
        return std::unexpected("local snapshot has no valid root");
    }
    return LocalTreeObservation{
        .snapshot = std::move(current->snapshot),
        .physical_evidence = std::move(current->physical_evidence),
    };
}

struct IgnoreIdentity {
    bool present = false;
    bool directory = false;
    bool regular_file = false;
    Hash hash{};
    std::uint64_t size = 0;
    bool operator==(const IgnoreIdentity&) const noexcept = default;
};

IgnoreIdentity ignore_identity(const Snapshot& tree) {
    const auto* row = find_row(tree, ".kasumiignore");
    if (row == nullptr) {
        return {};
    }
    return IgnoreIdentity{.present = true,
                          .directory = row->is_directory,
                          .regular_file = !row->is_directory,
                          .hash = row->hash,
                          .size = row->size};
}

std::expected<IgnoreIdentity, std::string>
local_ignore_identity(const std::filesystem::path& local_root) {
    const auto path = local_root / ".kasumiignore";
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error == std::errc::no_such_file_or_directory ||
        (!error && !std::filesystem::exists(status))) {
        return IgnoreIdentity{};
    }
    if (error) {
        return std::unexpected("could not inspect local .kasumiignore: " +
                               error.message());
    }
    IgnoreIdentity identity{.present = true,
                            .directory = std::filesystem::is_directory(status),
                            .regular_file =
                                std::filesystem::is_regular_file(status)};
    if (!identity.regular_file) {
        return identity;
    }
    auto hash = crypto::content::hash_file(path);
    if (!hash) {
        return std::unexpected("could not hash local .kasumiignore: " +
                               hash.error());
    }
    identity.hash = *hash;
    identity.size = std::filesystem::file_size(path, error);
    if (error) {
        return std::unexpected("could not read local .kasumiignore size: " +
                               error.message());
    }
    return identity;
}

std::expected<kasumi::ignore::IgnoreList, std::string>
load_remote_ignore_list(transport::Transport& storage,
                        std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                        const NodeRow& row,
                        const std::filesystem::path& workspace_root) {
    auto temporary = history_storage::detail::make_workspace(workspace_root);
    if (!temporary) {
        return std::unexpected(temporary.error().detail);
    }
    const auto encrypted = temporary->get()->workspace.root / "ignore.enc";
    const auto plaintext = temporary->get()->workspace.root / "ignore.txt";
    const auto layout = history_storage::derive_remote_layout(key);
    const auto identifier = history_storage::content_object(
        layout, crypto::content_identifier(key, row.hash));
    const auto downloaded = transport::get(storage, identifier, encrypted);
    if (!downloaded) {
        return std::unexpected("could not read authenticated remote "
                               ".kasumiignore: " +
                               downloaded.error().message);
    }
    if (!crypto::decrypt_file(
            encrypted, plaintext, key, crypto::FilePurpose::LooseFile) ||
        !crypto::content::verify_file(
            plaintext, hash_hex(row.hash), row.size)) {
        return std::unexpected(
            "authenticated remote .kasumiignore failed content verification");
    }
    return kasumi::ignore::load_ignore_list(plaintext);
}

std::expected<kasumi::ignore::IgnoreList, std::string>
effective_ignore_list(const std::filesystem::path& local_root,
                      const IgnoreIdentity& base_version,
                      const Snapshot& remote_tree,
                      transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      const kasumi::ignore::IgnoreList& local_rules) {
    auto local_version = local_ignore_identity(local_root);
    if (!local_version) {
        return std::unexpected(local_version.error());
    }
    const auto remote_version = ignore_identity(remote_tree);
    const bool local_changed = *local_version != base_version;
    const bool remote_changed = remote_version != base_version;

    // Preserve local-wins behavior for local edits and simultaneous changes.
    if (local_changed) {
        return local_rules;
    }
    if (remote_version.regular_file &&
        (remote_changed || !local_version->regular_file)) {
        const auto* row = find_row(remote_tree, ".kasumiignore");
        auto rules =
            load_remote_ignore_list(storage, key, *row, workspace_root);
        if (!rules) {
            return std::unexpected(rules.error());
        }
        return *rules;
    }
    if (remote_changed) {
        return kasumi::ignore::IgnoreList{};
    }
    return local_rules;
}

reconciliation::Error state_error(reconciliation::ErrorCode code,
                                  std::string detail) {
    return reconciliation::Error{
        .code = code, .detail = std::move(detail), .paths = {}};
}

void ensure_file_cache_loaded(LocalObservationSession& session) {
    if (session.cache_loaded) {
        return;
    }
    if (!session.database_path.empty()) {
        if (auto cache = state_storage::load_file_cache(session.database_path);
            cache) {
            session.cache = std::move(*cache);
        }
    }
    session.cache_loaded = true;
}

reconciliation::StorageState to_storage_state(history::StorageView& observed) {
    reconciliation::StorageState result{
        .tree = std::move(observed.effective_tree),
        .object_identifiers = std::move(observed.content_identifiers),
        .reachable_commits = std::move(observed.reachable_commits),
        .reachable_commit_ids = std::move(observed.reachable_commit_ids),
        .marked_heads = std::move(observed.marked_heads),
        .marked_head_identifiers = std::move(observed.marked_head_identifiers),
        .logical_heads = std::move(observed.logical_heads),
        .ancestral_marked_heads = std::move(observed.ancestral_marked_heads),
        .storage_manifest = std::move(observed.storage_manifest),
        .history_root = std::move(observed.history_root),
        .generation = observed.observed_height,
        .history_present = observed.history_present,
        .history_has_conflicts = observed.has_conflicts,
    };
    if (observed.retention) {
        const auto ref = observed.retention->reference();
        result.retention_id = ref.retention_id;
        result.retention_sequence = ref.sequence;
        result.retention_policy = reconciliation::RetentionPolicy{
            .min_history_depth = observed.retention->state.policy.min_history_depth,
            .min_history_age_hours =
                observed.retention->state.policy.min_history_age_hours};
        result.retention_anchors.reserve(
            observed.retention->state.current_frontier.size());
        for (const auto& anchor : observed.retention->state.current_frontier) {
            result.retention_anchors.push_back(
                {.commit_id = anchor.commit_id, .height = anchor.height});
        }
    }
    return result;
}

DatabaseMetadataStamp
read_database_stamp(const std::filesystem::path& file_path) noexcept {
    try {
        std::error_code ec;
        const auto st = std::filesystem::symlink_status(file_path, ec);
        if (ec || st.type() == std::filesystem::file_type::not_found) {
            return DatabaseMetadataStamp{};
        }
        const auto utf8 = platform::path::to_utf8(file_path);
        const auto meta = cache::read_file_metadata(file_path, utf8);
        if (!meta || !meta->has_value() || !(*meta)->identity.has_value()) {
            return DatabaseMetadataStamp{.present = true};
        }
        const auto& m = **meta;
        return DatabaseMetadataStamp{
            .present = true,
            .size = m.size,
            .mtime_ns = m.mtime_nanoseconds,
            .volume = m.identity->volume,
            .file_low = m.identity->file_low,
            .file_high = m.identity->file_high,
        };
    } catch (...) {
        return DatabaseMetadataStamp{.present = true};
    }
}

std::filesystem::path
sidecar_path_with_suffix(const std::filesystem::path& database_path,
                         std::string_view suffix) {
    auto name = database_path.filename().native();
    name += platform::path::from_utf8(suffix).native();
    return database_path.parent_path() / std::filesystem::path{std::move(name)};
}

} // namespace

bool warm_session_db_matches(
    const LocalObservationSession& session,
    const std::filesystem::path& database_path) noexcept {
    try {
        if (!session.has_db_stamp || session.database_path != database_path) {
            return false;
        }
        const auto current_main = read_database_stamp(database_path);
        const auto current_wal = read_database_stamp(
            sidecar_path_with_suffix(database_path, "-wal"));
        const auto current_journal = read_database_stamp(
            sidecar_path_with_suffix(database_path, "-journal"));
        return current_main.present && current_main == session.main_db_stamp &&
               current_wal == session.wal_stamp &&
               current_journal == session.journal_stamp;
    } catch (...) {
        return false;
    }
}

void refresh_warm_session_db_stamp(
    LocalObservationSession& session,
    const std::filesystem::path& database_path) noexcept {
    session.accepted_frontier.reset();
    try {
        session.database_path = database_path;
        session.main_db_stamp = read_database_stamp(database_path);
        session.wal_stamp = read_database_stamp(
            sidecar_path_with_suffix(database_path, "-wal"));
        session.journal_stamp = read_database_stamp(
            sidecar_path_with_suffix(database_path, "-journal"));
        session.has_db_stamp = session.main_db_stamp.present;
    } catch (...) {
        session.has_db_stamp = false;
    }
}

void release_idle_buffers(LocalObservationSession& session) noexcept {
    if (!session.cache_dirty) {
        std::vector<state_storage::FileCacheRow>().swap(session.cache);
        session.cache_loaded = false;
    }
    session.history_namespace.clear();
    session.history_namespace.shrink_to_fit();
    session.history_reads = {};
    session.observed_retention.reset();
    std::vector<history_storage::retention::VerifiedHead>().swap(
        session.observed_heads);
}

std::expected<LocalTreeObservation, std::string>
collect_local_observation(const std::filesystem::path& local_root,
                          const kasumi::ignore::IgnoreList& ignore_list) {
    return scan_local_tree(local_root, ignore_list);
}

std::expected<LocalTreeObservation, std::string>
collect_local_observation(const std::filesystem::path& local_root,
                          LocalObservationSession* session,
                          const kasumi::ignore::IgnoreList& ignore_list) {
    try {
        if (session == nullptr)
            return scan_local_tree(local_root, ignore_list);

        ensure_file_cache_loaded(*session);
        auto previous = std::move(session->cache);
        const bool cache_was_dirty = session->cache_dirty;
        auto scanned =
            scanner::scan_result(local_root,
                                 previous,
                                 scanner::ScanPolicy::ReuseStrongFingerprint,
                                 cache::read_file_metadata,
                                 ignore_list,
                                 session->progress);
        if (!scanned) {
            session->cache = std::move(previous);
            return std::unexpected(scanner::describe(scanned.error()));
        }
        session->cache_dirty = cache_was_dirty || previous != scanned->cache;
        session->cache = std::move(scanned->cache);
        return LocalTreeObservation{
            .snapshot = std::move(scanned->snapshot),
            .physical_evidence = std::move(scanned->physical_evidence),
        };
    } catch (const std::exception& exception) {
        return std::unexpected(exception.what());
    }
}

std::expected<LocalTreeObservation, std::string>
collect_local_observation(const std::filesystem::path& local_root,
                          LocalObservationSession* session) {
    return collect_local_observation(
        local_root,
        session,
        kasumi::ignore::load_ignore_list(local_root / ".kasumiignore"));
}

std::expected<Snapshot, std::string>
collect_local_tree(const std::filesystem::path& local_root,
                   LocalObservationSession* session) {
    auto observed = collect_local_observation(local_root, session);
    if (!observed) {
        return std::unexpected(observed.error());
    }
    return std::move(observed->snapshot);
}

std::expected<StorageObservation, std::string>
collect_storage_observation(transport::Transport& storage,
                            std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                            const std::filesystem::path& workspace_root,
                            bool audit_storage_objects) {
    auto observed =
        history::observe(storage, key, workspace_root, audit_storage_objects);
    if (!observed) {
        return std::unexpected(observed.error().detail);
    }
    return StorageObservation{
        .state = to_storage_state(*observed),
        .physical_identifiers = std::move(observed->physical_identifiers),
    };
}

std::expected<reconciliation::StorageState, std::string>
collect_storage_state(transport::Transport& storage,
                      std::span<const std::uint8_t, crypto::KEY_SIZE> key,
                      const std::filesystem::path& workspace_root,
                      bool audit_storage_objects) {
    auto observation = collect_storage_observation(
        storage, key, workspace_root, audit_storage_objects);
    if (!observation) {
        return std::unexpected(observation.error());
    }
    return std::move(observation->state);
}

std::expected<reconciliation::Input, reconciliation::Error>
collect_reconciliation_input(
    const runtime::RuntimeData& runtime_data,
    transport::Transport& storage,
    std::span<const std::uint8_t, crypto::KEY_SIZE> key,
    bool audit_storage_objects,
    std::span<const std::string> trusted_head_identifiers,
    LocalObservationSession* session,
    const std::function<void()>& on_proven_local_change,
    history_storage::CommitCache* commit_cache) {
    std::expected<LocalTreeObservation, std::string> local_observation;
    auto persisted = state_storage::load_state(runtime_data.database_path);

    reconciliation::Input input;
    if (persisted && *persisted) {
        input.base_tree = std::move((*persisted)->tree);
        input.pending_materializations =
            std::move((*persisted)->pending_materializations);
        input.local_generation = (*persisted)->height;
        input.base_commit_id = std::move((*persisted)->commit_id);
        input.base_ciphertext_id = std::move((*persisted)->ciphertext_id);
        input.base_state_present = true;
    }
    const auto accepted_ignore_version = ignore_identity(input.base_tree);
    auto local_ignore_list = kasumi::ignore::load_ignore_list(
        runtime_data.local_dir / ".kasumiignore");
    input.ignore_list = local_ignore_list;

    const auto stop_token = platform::cancellation::current_stop_token();
    std::jthread local_scan([&, stop_token] {
        const platform::cancellation::ScopedStopToken stop_scope{stop_token};
        local_observation = collect_local_observation(
            runtime_data.local_dir, session, local_ignore_list);
        if (local_observation && input.base_state_present &&
            input.pending_materializations.empty() &&
            !local_observation->snapshot.rows.empty() &&
            !input.base_tree.rows.empty() && on_proven_local_change) {
            bool changed = local_observation->snapshot.rows.front().hash !=
                           input.base_tree.rows.front().hash;
            if (changed) {
                if (auto projected = reconciliation::project_local_tree(
                        local_observation->snapshot,
                        local_observation->physical_evidence,
                        input.base_tree);
                    projected && !projected->rows.empty()) {
                    changed = projected->rows.front().hash !=
                              input.base_tree.rows.front().hash;
                } else {
                    changed = false;
                }
            }
            if (changed) {
                on_proven_local_change();
            }
        }
    });

    if (!persisted) {
        local_scan.join();
        if (!local_observation) {
            return std::unexpected(
                state_error(reconciliation::ErrorCode::InvalidLocalTree,
                            local_observation.error()));
        }
        return std::unexpected(
            state_error(reconciliation::ErrorCode::InvalidLocalBaseState,
                        persisted.error()));
    }
    auto history_workspace = runtime_data.database_path.parent_path();
    std::error_code workspace_error;
    if (history_workspace.empty() ||
        !std::filesystem::exists(history_workspace, workspace_error)) {
        history_workspace = runtime_data.local_dir.parent_path();
    }
    const auto layout = history_storage::derive_remote_layout(key);
    history::ObservationHints hints;
    if (input.base_state_present) {
        hints = history::make_observation_hints(
            state_storage::StoredState{
                .tree = input.base_tree,
                .height = input.local_generation,
                .commit_id = input.base_commit_id,
                .ciphertext_id = input.base_ciphertext_id,
                .history_root = (*persisted)->history_root,
                .head_object_id = (*persisted)->head_object_id,
                .retention_id = (*persisted)->retention_id,
                .retention_sequence = (*persisted)->retention_sequence,
                .storage_manifest = (*persisted)->storage_manifest},
            layout);
    }
    const auto& derived_trusted_heads = hints.trusted_head_identifiers;
    std::span<const std::string> effective_trusted_heads{};
    if (!audit_storage_objects) {
        effective_trusted_heads =
            derived_trusted_heads.empty()
                ? trusted_head_identifiers
                : std::span<const std::string>{derived_trusted_heads};
    }
    const auto history_namespace = layout.cache_namespace;
    if (session && !audit_storage_objects &&
        session->history_namespace == history_namespace) {
        if (!hints.frontier) {
            hints.frontier.emplace();
        }
        hints.frontier->observed_variants =
            session->history_reads.observed_variants;
        hints.frontier->observed_head_identifiers =
            session->history_reads.observed_head_identifiers;
        if (hints.frontier->history_root.empty()) {
            hints.frontier->history_root = session->history_reads.history_root;
        }
        if (!hints.frontier->accepted_retention) {
            hints.frontier->accepted_retention =
                session->history_reads.accepted_retention;
        }
    }
    if (session && session->progress) {
        session->progress->observing_remote.store(true,
                                                  std::memory_order_relaxed);
    }
    auto observed =
        history::observe(storage,
                         key,
                         history_workspace,
                         audit_storage_objects,
                         hints.frontier ? &*hints.frontier : nullptr,
                         effective_trusted_heads,
                         false,
                         true,
                         commit_cache);
    if (session && session->progress) {
        session->progress->observing_remote.store(false,
                                                  std::memory_order_relaxed);
    }
    local_scan.join();
    if (!local_observation) {
        return std::unexpected(
            state_error(reconciliation::ErrorCode::InvalidLocalTree,
                        local_observation.error()));
    }
    input.local_tree = std::move(local_observation->snapshot);
    input.local_physical_evidence =
        std::move(local_observation->physical_evidence);
    if (!observed) {
        return std::unexpected(
            state_error(reconciliation::ErrorCode::InvalidStorageTree,
                        observed.error().detail));
    }
    if (session && !audit_storage_objects) {
        session->history_namespace = history_namespace;
        session->history_reads.observed_variants =
            observed->authenticated_commit_variants;
        session->history_reads.observed_head_identifiers =
            observed->marked_head_identifiers;
        session->history_reads.history_root = observed->history_root;
        session->history_reads.accepted_retention =
            observed->retention ? std::optional{observed->retention->reference()}
                                : std::nullopt;
        session->observed_retention = observed->retention;
        session->observed_heads = observed->verified_heads;
    }
    input.storage = to_storage_state(*observed);
    if (input.base_state_present) {
        if (!input.storage.history_present) {
            return std::unexpected(state_error(
                reconciliation::ErrorCode::MissingStorageHistory,
                "remote history is missing for the persisted local base"));
        }
        if (!(*persisted)->history_root.empty() &&
            input.storage.history_root != (*persisted)->history_root) {
            return std::unexpected(state_error(
                reconciliation::ErrorCode::StorageHistoryRegression,
                "remote history identity does not match persisted vault history_root"));
        }
        const auto found =
            std::ranges::find(input.storage.reachable_commits,
                              input.base_commit_id,
                              &kasumi::history::LoadedCommit::id);
        if (found == input.storage.reachable_commits.end()) {
            const bool retention_advanced =
                observed->retention &&
                ((*persisted)->retention_id.empty() ||
                 observed->retention->sequence() >
                     (*persisted)->retention_sequence);
            const bool height_could_be_pruned =
                observed->retention &&
                std::ranges::any_of(
                    observed->retention->state.current_frontier,
                    [&](const auto& anchor) {
                        return input.local_generation < anchor.height;
                    });
            if (!retention_advanced || !height_could_be_pruned) {
                return std::unexpected(state_error(
                    reconciliation::ErrorCode::StorageHistoryRegression,
                    "local base commit is not reachable from storage"));
            }
            input.expired_base_tree = std::move(input.base_tree);
            input.base_tree = {};
            input.base_commit_id.clear();
            input.base_ciphertext_id.clear();
            input.base_state_present = false;
            input.pending_materializations.clear();
            input.local_generation = 0;
        } else if (found->commit.height != input.local_generation ||
                   found->commit.tree != input.base_tree) {
            return std::unexpected(state_error(
                reconciliation::ErrorCode::InvalidLocalBaseState,
                "persisted local base identity does not match its commit"));
        }
    }
    auto effective_rules = effective_ignore_list(runtime_data.local_dir,
                                                 accepted_ignore_version,
                                                 input.storage.tree,
                                                 storage,
                                                 key,
                                                 history_workspace,
                                                 local_ignore_list);
    if (!effective_rules) {
        return std::unexpected(
            state_error(reconciliation::ErrorCode::InvalidStorageTree,
                        effective_rules.error()));
    }
    input.ignore_list = std::move(*effective_rules);
    if (input.ignore_list != local_ignore_list) {
        auto projected = collect_local_observation(runtime_data.local_dir,
                                                   input.ignore_list);
        if (!projected) {
            return std::unexpected(
                state_error(reconciliation::ErrorCode::InvalidLocalTree,
                            projected.error()));
        }
        input.local_tree = std::move(projected->snapshot);
        input.local_physical_evidence = std::move(projected->physical_evidence);
    }
    input.audit_storage_objects = audit_storage_objects;
    const bool maybe_disposable_removal =
        input.base_state_present && input.storage.history_present &&
        !input.storage.history_has_conflicts &&
        std::ranges::any_of(
            input.local_physical_evidence.directories,
            [&](const reconciliation::LocalDirectoryEvidence& directory) {
                const auto* base = find_row(input.base_tree, directory.path);
                return !directory.path.empty() && !directory.ignored_entry &&
                       directory.has_disposable_descendants &&
                       base != nullptr && base->is_directory &&
                       find_row(input.storage.tree, directory.path) == nullptr;
            });
    if (maybe_disposable_removal) {
        auto initial_plan = reconciliation::reconcile(input);
        if (initial_plan && !initial_plan->disposable_paths_to_hash.empty()) {
            auto content = scanner::hash_disposable_candidates(
                runtime_data.local_dir,
                input.local_physical_evidence,
                initial_plan->disposable_paths_to_hash,
                input.ignore_list);
            if (!content) {
                return std::unexpected(
                    state_error(reconciliation::ErrorCode::InvalidLocalTree,
                                scanner::describe(content.error())));
            }
            input.disposable_ignored_content = std::move(*content);
        }
    }
    return input;
}

} // namespace kasumi::application::observation
