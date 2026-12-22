#include "state_storage/database.hpp"

#include "core/history.hpp"
#include "core/wire.hpp"
#include "platform/durability.hpp"
#include "platform/path.hpp"
#include "platform/private_storage.hpp"
#include "platform/random.hpp"
#include "state_storage/sqlite.hpp"
#include "state_storage/database_connection.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace kasumi::state_storage {
namespace {

constexpr int schema_version = 1;
constexpr std::size_t maximum_pending_materializations = 1'000'000;
constexpr std::int64_t kUnifiedMetadataKind = 3;

struct ColumnDefinition {
    std::string_view name;
    std::string_view type;
    bool requires_not_null;
    int primary_key;
};

constexpr ColumnDefinition node_columns[]{
    {"path", "TEXT", false, 1},
    {"hash", "BLOB", true, 0},
    {"size", "INTEGER", true, 0},
    {"mtime", "INTEGER", true, 0},
    {"is_dir", "INTEGER", true, 0},
};

constexpr ColumnDefinition pending_columns[]{
    {"path", "TEXT", true, 1},
    {"hash", "BLOB", true, 0},
    {"size", "INTEGER", true, 0},
    {"mtime", "INTEGER", true, 0},
};

constexpr ColumnDefinition metadata_columns[]{
    {"key", "TEXT", false, 1},
    {"value", "BLOB", true, 0},
};

constexpr ColumnDefinition file_cache_columns[]{
    {"path", "TEXT", true, 1},
    {"hash", "BLOB", true, 0},
    {"size", "INTEGER", true, 0},
    {"fingerprint_kind", "INTEGER", true, 0},
    {"fp0", "BLOB", true, 0},
    {"fp1", "BLOB", true, 0},
    {"fp2", "BLOB", true, 0},
    {"fp3", "BLOB", true, 0},
};

constexpr ColumnDefinition local_execution_columns[]{
    {"execution_id", "TEXT", true, 1},
    {"operation", "INTEGER", true, 0},
    {"machine_id", "TEXT", true, 0},
    {"machine_name", "TEXT", true, 0},
    {"started_at", "INTEGER", true, 0},
    {"finished_at", "INTEGER", false, 0},
    {"duration_ms", "INTEGER", true, 0},
    {"status", "INTEGER", true, 0},
    {"recovered", "INTEGER", true, 0},
    {"stage", "TEXT", true, 0},
    {"detail", "TEXT", true, 0},
    {"commit_id", "TEXT", true, 0},
    {"summary_a", "INTEGER", true, 0},
    {"summary_b", "INTEGER", true, 0},
    {"summary_c", "INTEGER", true, 0},
    {"summary_bytes", "INTEGER", true, 0},
    {"flags", "INTEGER", true, 0},
};

constexpr ColumnDefinition accepted_commit_meta_columns[]{
    {"commit_id", "TEXT", true, 1},
    {"height", "INTEGER", true, 0},
    {"created_at", "INTEGER", true, 0},
    {"origin_operation", "INTEGER", true, 0},
    {"machine_id", "TEXT", true, 0},
    {"machine_name", "TEXT", true, 0},
    {"accepted_at", "INTEGER", true, 0},
};

enum class ObjectKind {
    Missing,
    Table,
    Other
};

void require(std::expected<void, std::string> result) {
    if (!result) {
        throw std::runtime_error(result.error());
    }
}

template <typename T> auto sql_arg(const T& value) {
    if constexpr (std::is_same_v<T, bool>) {
        return std::int64_t{value ? 1 : 0};
    } else if constexpr (std::is_integral_v<T>) {
        if constexpr (std::is_unsigned_v<T>) {
            if (value > static_cast<std::uint64_t>(
                            std::numeric_limits<std::int64_t>::max())) {
                throw std::runtime_error(
                    "integer exceeds signed 64-bit SQLite limit");
            }
        }
        return static_cast<std::int64_t>(value);
    } else if constexpr (std::is_same_v<T, Hash>) {
        return std::span<const std::byte>{value};
    } else if constexpr (std::is_same_v<T, std::array<std::uint8_t, 8>> ||
                         std::is_same_v<T, std::vector<std::uint8_t>>) {
        return std::span<const std::uint8_t>{value};
    } else if constexpr (std::is_same_v<T, std::span<const std::uint8_t>> ||
                         std::is_same_v<T, std::span<const std::byte>>) {
        return value;
    } else {
        return std::string_view{value};
    }
}

std::optional<Hash> read_fixed_hash(const sqlite::Statement& query,
                                    int column) noexcept {
    const auto bytes = sqlite::blob_span(query, column);
    if (!bytes || bytes->size() != HASH_SIZE) {
        return std::nullopt;
    }
    Hash hash{};
    std::memcpy(hash.data(), bytes->data(), HASH_SIZE);
    return hash;
}

std::array<std::uint8_t, 8> encode_u64_le(std::uint64_t value) noexcept {
    std::array<std::uint8_t, 8> encoded{};
    ::wire::encode_le(value, encoded.data());
    return encoded;
}

std::optional<std::uint64_t>
decode_u64_le(std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.size() != 8U) {
        return std::nullopt;
    }
    return ::wire::decode_le<std::uint64_t>(bytes.data());
}

template <typename... Args>
sqlite::Statement
prepare_stmt(sqlite3* database, std::string_view sql, const Args&... args) {
    auto stmt = sqlite::prepare(database, sql);
    if (!stmt) {
        throw std::runtime_error(stmt.error());
    }
    if constexpr (sizeof...(Args) > 0) {
        int idx = 0;
        (require(sqlite::bind(*stmt, ++idx, sql_arg(args))), ...);
    }
    return std::move(*stmt);
}

template <typename... Args>
void exec_stmt(sqlite::Statement& stmt, const Args&... args) {
    if constexpr (sizeof...(Args) > 0) {
        int idx = 0;
        (require(sqlite::bind(stmt, ++idx, sql_arg(args))), ...);
    }
    require(sqlite::run(stmt));
    require(sqlite::reset(stmt));
}

bool step_stmt(sqlite::Statement& statement) {
    auto result = sqlite::step(statement);
    if (!result) {
        throw std::runtime_error(result.error());
    }
    return *result;
}

char ascii_lower(char value) noexcept {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A'))
                                        : value;
}

bool same_type(std::string_view left, std::string_view right) noexcept {
    return left.size() == right.size() &&
           std::ranges::equal(left, right, {}, ascii_lower, ascii_lower);
}

ObjectKind object_kind(sqlite3* database, std::string_view name) {
    auto query = prepare_stmt(
        database,
        "SELECT type FROM sqlite_master WHERE name = ? COLLATE NOCASE",
        name);
    if (!step_stmt(query)) {
        return ObjectKind::Missing;
    }
    return sqlite::text(query, 0) == "table" ? ObjectKind::Table
                                             : ObjectKind::Other;
}

int read_schema_version(sqlite3* database) {
    auto query = prepare_stmt(database, "PRAGMA user_version");
    if (!step_stmt(query)) {
        throw std::runtime_error("could not read schema version");
    }
    return static_cast<int>(sqlite::integer(query, 0));
}

bool has_columns(sqlite3* database,
                 std::string_view table,
                 std::span<const ColumnDefinition> expected) {
    auto query = prepare_stmt(database,
                              "PRAGMA table_xinfo(" + std::string{table} + ")");
    std::uint32_t seen_mask = 0;
    std::size_t count = 0;
    while (step_stmt(query)) {
        if (count == expected.size()) {
            return false;
        }
        const auto name = sqlite::text(query, 1);
        const auto match =
            std::ranges::find(expected, name, &ColumnDefinition::name);
        if (match == expected.end()) {
            return false;
        }
        const auto bit = std::uint32_t{1}
                         << std::distance(expected.begin(), match);
        if ((seen_mask & bit) != 0 ||
            !same_type(sqlite::text(query, 2), match->type) ||
            (match->requires_not_null && sqlite::integer(query, 3) == 0) ||
            sqlite::integer(query, 5) != match->primary_key ||
            sqlite::integer(query, 6) != 0) {
            return false;
        }
        seen_mask |= bit;
        ++count;
    }
    return count == expected.size();
}

std::string quote_sql_identifier(std::string_view identifier) {
    std::string quoted;
    quoted.reserve(identifier.size() + 2);
    quoted.push_back('"');
    for (const char ch : identifier) {
        if (ch == '"') {
            quoted.push_back('"');
        }
        quoted.push_back(ch);
    }
    quoted.push_back('"');
    return quoted;
}

bool protect_wal_sidecars(const std::filesystem::path& database_path) {
    for (const auto& suffix : {"-wal", "-shm"}) {
        const auto sidecar =
            platform::path::temporary_sibling_path(database_path, "", suffix);
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(sidecar, ec);
        if (detail::missing_file(status, ec)) {
            continue;
        }
        if (ec || !std::filesystem::is_regular_file(status) ||
            platform::private_storage::is_reparse_or_symlink(sidecar)) {
            return false;
        }
        if (!platform::private_storage::protect_file(sidecar)) {
            const auto after = std::filesystem::symlink_status(sidecar, ec);
            if (!detail::missing_file(after, ec)) {
                return false;
            }
        }
    }
    return true;
}

bool sidecars_absent(const std::filesystem::path& path) {
    for (const auto& suffix : {"-wal", "-shm", "-journal"}) {
        const auto sidecar =
            platform::path::temporary_sibling_path(path, "", suffix);
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(sidecar, ec);
        if (!detail::missing_file(status, ec)) {
            return false;
        }
    }
    return true;
}

bool has_binary_primary_key(sqlite3* database,
                            std::string_view table,
                            std::string_view column) {
    auto indexes =
        prepare_stmt(database, "PRAGMA index_list(" + std::string{table} + ")");
    std::string primary_key_index;
    while (step_stmt(indexes)) {
        if (sqlite::text(indexes, 3) != "pk") {
            continue;
        }
        if (!primary_key_index.empty() || sqlite::integer(indexes, 2) != 1 ||
            sqlite::integer(indexes, 4) != 0) {
            return false;
        }
        primary_key_index = sqlite::text(indexes, 1);
    }
    if (primary_key_index.empty()) {
        return false;
    }
    auto columns = prepare_stmt(
        database,
        "PRAGMA index_xinfo(" + quote_sql_identifier(primary_key_index) + ")");
    std::size_t key_columns = 0;
    while (step_stmt(columns)) {
        if (sqlite::integer(columns, 5) == 0) {
            continue;
        }
        if (++key_columns != 1 || sqlite::text(columns, 2) != column ||
            sqlite::integer(columns, 3) != 0 ||
            !same_type(sqlite::text(columns, 4), "BINARY")) {
            return false;
        }
    }
    return key_columns == 1;
}

bool valid_table(sqlite3* database,
                 std::string_view name,
                 std::string_view primary_key,
                 std::span<const ColumnDefinition> columns) {
    return object_kind(database, name) == ObjectKind::Table &&
           has_columns(database, name, columns) &&
           has_binary_primary_key(database, name, primary_key);
}

bool has_unexpected_schema_objects(sqlite3* database) {
    auto query = prepare_stmt(database,
                              "SELECT 1 FROM sqlite_schema WHERE type = 'view' "
                              "OR (type = 'table' AND upper(coalesce(sql, '')) "
                              "LIKE 'CREATE VIRTUAL TABLE%') "
                              "LIMIT 1");
    return step_stmt(query);
}

bool has_base_tables(sqlite3* database) {
    return !has_unexpected_schema_objects(database) &&
           valid_table(database, "nodes", "path", node_columns) &&
           valid_table(
               database, "pending_materializations", "path", pending_columns) &&
           valid_table(database, "metadata", "key", metadata_columns) &&
           valid_table(database, "file_cache", "path", file_cache_columns);
}

bool has_activity_tables(sqlite3* database) {
    return valid_table(database,
                       "local_executions",
                       "execution_id",
                       local_execution_columns) &&
           valid_table(database,
                       "accepted_commit_meta",
                       "commit_id",
                       accepted_commit_meta_columns);
}

bool valid_schema(sqlite3* database) {
    return read_schema_version(database) == schema_version &&
           has_base_tables(database) && has_activity_tables(database);
}

void create_schema(sqlite3* database) {
    require(sqlite::execute(database, R"(
        CREATE TABLE nodes (
            path TEXT PRIMARY KEY,
            hash BLOB NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            is_dir INTEGER NOT NULL
        );
        CREATE TABLE metadata (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL
        );
        CREATE TABLE pending_materializations (
            path TEXT PRIMARY KEY NOT NULL,
            hash BLOB NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL
        );
        CREATE TABLE file_cache (
            path TEXT PRIMARY KEY NOT NULL,
            hash BLOB NOT NULL,
            size INTEGER NOT NULL,
            fingerprint_kind INTEGER NOT NULL,
            fp0 BLOB NOT NULL,
            fp1 BLOB NOT NULL,
            fp2 BLOB NOT NULL,
            fp3 BLOB NOT NULL
        );
        CREATE TABLE local_executions (
            execution_id TEXT PRIMARY KEY NOT NULL,
            operation INTEGER NOT NULL,
            machine_id TEXT NOT NULL,
            machine_name TEXT NOT NULL,
            started_at INTEGER NOT NULL,
            finished_at INTEGER,
            duration_ms INTEGER NOT NULL,
            status INTEGER NOT NULL,
            recovered INTEGER NOT NULL,
            stage TEXT NOT NULL,
            detail TEXT NOT NULL,
            commit_id TEXT NOT NULL,
            summary_a INTEGER NOT NULL,
            summary_b INTEGER NOT NULL,
            summary_c INTEGER NOT NULL,
            summary_bytes INTEGER NOT NULL,
            flags INTEGER NOT NULL
        );
        CREATE TABLE accepted_commit_meta (
            commit_id TEXT PRIMARY KEY NOT NULL,
            height INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            origin_operation INTEGER NOT NULL,
            machine_id TEXT NOT NULL,
            machine_name TEXT NOT NULL,
            accepted_at INTEGER NOT NULL
        );)"));
}

bool valid_pending_materializations(
    const Snapshot& tree, std::span<const NodeRow> pending_materializations) {
    if (pending_materializations.size() > maximum_pending_materializations) {
        return false;
    }
    const NodeRow* previous = nullptr;
    for (const auto& row : pending_materializations) {
        const auto* accepted = find_row(tree, row.path);
        if (row.is_directory || accepted == nullptr || accepted->is_directory ||
            *accepted != row ||
            row.size > static_cast<std::uint64_t>(
                           std::numeric_limits<std::int64_t>::max()) ||
            (previous != nullptr && !path_less(previous->path, row.path))) {
            return false;
        }
        previous = &row;
    }
    return true;
}

std::vector<NodeRow> load_pending_materializations(sqlite3* database,
                                                   const Snapshot& tree) {
    auto query = prepare_stmt(
        database,
        "SELECT path, hash, size, mtime FROM pending_materializations");
    std::vector<NodeRow> rows;
    while (step_stmt(query)) {
        if (rows.size() == maximum_pending_materializations) {
            throw std::runtime_error("too many pending materializations");
        }
        auto path = sqlite::strict_text(query, 0);
        const auto hash = read_fixed_hash(query, 1);
        const auto size = sqlite::strict_integer(query, 2);
        const auto mtime = sqlite::strict_integer(query, 3);
        if (!path || !hash || !size || *size < 0 || !mtime) {
            throw std::runtime_error("invalid pending materialization row");
        }
        rows.push_back(NodeRow{.path = std::move(*path),
                               .hash = *hash,
                               .size = static_cast<std::uint64_t>(*size),
                               .mtime = *mtime,
                               .is_directory = false});
    }
    std::ranges::sort(rows, path_less, &NodeRow::path);
    if (!valid_pending_materializations(tree, rows)) {
        throw std::runtime_error(
            "pending materializations do not match accepted state");
    }
    return rows;
}

template <typename Row, typename UpsertFn>
void apply_delta(sqlite3* database,
                 std::span<const Row> previous,
                 std::span<const Row> current,
                 std::string_view remove_sql,
                 UpsertFn&& upsert_row) {
    std::unordered_map<std::string_view, const Row*> old;
    old.reserve(previous.size());
    for (const auto& row : previous) {
        old.emplace(row.path, &row);
    }
    for (const auto& row : current) {
        const auto found = old.find(row.path);
        if (found == old.end() || *found->second != row) {
            upsert_row(row);
        }
        old.erase(row.path);
    }
    auto remove = prepare_stmt(database, remove_sql);
    for (const auto& [path, row] : old) {
        exec_stmt(remove, path);
    }
}

void write_pending_materializations(
    sqlite3* database, std::span<const NodeRow> pending_materializations) {
    require(sqlite::execute(database, "DELETE FROM pending_materializations"));
    auto insert = prepare_stmt(
        database,
        "INSERT INTO pending_materializations (path, hash, size, mtime) "
        "VALUES (?, ?, ?, ?)");
    for (const auto& row : pending_materializations) {
        exec_stmt(insert, row.path, row.hash, row.size, row.mtime);
    }
}

void write_tree_delta(sqlite3* database,
                      const Snapshot& previous,
                      const Snapshot& current) {
    auto upsert = prepare_stmt(
        database,
        "INSERT INTO nodes (path, hash, size, mtime, is_dir) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(path) DO UPDATE SET hash=excluded.hash, "
        "size=excluded.size, mtime=excluded.mtime, is_dir=excluded.is_dir");
    apply_delta<NodeRow>(database,
                         previous.rows,
                         current.rows,
                         "DELETE FROM nodes WHERE path = ?",
                         [&](const NodeRow& row) {
                             exec_stmt(upsert,
                                       row.path,
                                       row.hash,
                                       row.size,
                                       row.mtime,
                                       row.is_directory);
                         });
}

std::expected<Snapshot, std::string> load_tree(sqlite3* database) {
    try {
        auto query = prepare_stmt(
            database, "SELECT path, hash, size, mtime, is_dir FROM nodes");
        Snapshot snapshot;
        while (step_stmt(query)) {
            auto path = sqlite::strict_text(query, 0);
            const auto hash = read_fixed_hash(query, 1);
            const auto size = sqlite::strict_integer(query, 2);
            const auto mtime = sqlite::strict_integer(query, 3);
            const auto is_directory = sqlite::strict_integer(query, 4);
            if (!path || !hash || !size || *size < 0 || !mtime ||
                !is_directory || *is_directory < 0 || *is_directory > 1) {
                throw std::runtime_error("invalid node fields");
            }
            snapshot.rows.push_back({.path = std::move(*path),
                                     .hash = *hash,
                                     .size = static_cast<std::uint64_t>(*size),
                                     .mtime = *mtime,
                                     .is_directory = *is_directory == 1});
        }
        std::ranges::sort(snapshot.rows, path_less, &NodeRow::path);
        return snapshot;
    } catch (const std::exception& exception) {
        return std::unexpected(
            std::string{"could not load tree from local database: "} +
            exception.what());
    }
}

std::vector<FileCacheRow> read_cache_rows(sqlite3* database) {
    auto query = prepare_stmt(
        database,
        "SELECT path, hash, size, fingerprint_kind, fp0, fp1, fp2, fp3 "
        "FROM file_cache ORDER BY path");
    std::vector<FileCacheRow> rows;
    while (step_stmt(query)) {
        auto path = sqlite::strict_text(query, 0);
        const auto hash = read_fixed_hash(query, 1);
        const auto size = sqlite::strict_integer(query, 2);
        const auto kind = sqlite::strict_integer(query, 3);
        const auto fp0_bytes = sqlite::blob_span(query, 4);
        const auto fp1_bytes = sqlite::blob_span(query, 5);
        const auto fp2_bytes = sqlite::blob_span(query, 6);
        const auto fp3_bytes = sqlite::blob_span(query, 7);
        if (!path || !hash || !size || *size < 0 || !kind ||
            *kind != kUnifiedMetadataKind || !fp0_bytes || !fp1_bytes ||
            !fp2_bytes || !fp3_bytes) {
            continue;
        }
        const auto fp0 = decode_u64_le(*fp0_bytes);
        const auto fp1 = decode_u64_le(*fp1_bytes);
        const auto fp2 = decode_u64_le(*fp2_bytes);
        const auto fp3 = decode_u64_le(*fp3_bytes);
        if (!fp0 || !fp1 || !fp2 || !fp3) {
            continue;
        }
        rows.push_back(FileCacheRow{.path = std::move(*path),
                                    .hash = *hash,
                                    .size = static_cast<std::uint64_t>(*size),
                                    .mtime_nanoseconds =
                                        static_cast<std::int64_t>(*fp3),
                                    .volume = *fp0,
                                    .file_low = *fp1,
                                    .file_high = *fp2});
    }
    std::ranges::sort(rows, path_less, &FileCacheRow::path);
    return rows;
}

void write_cache_delta(sqlite3* database,
                       const std::vector<FileCacheRow>& previous,
                       std::span<const FileCacheRow> current) {
    auto upsert = prepare_stmt(
        database,
        "INSERT INTO file_cache "
        "(path, hash, size, fingerprint_kind, fp0, fp1, fp2, fp3) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(path) DO UPDATE SET hash=excluded.hash, "
        "size=excluded.size, fingerprint_kind=excluded.fingerprint_kind, "
        "fp0=excluded.fp0, fp1=excluded.fp1, fp2=excluded.fp2, "
        "fp3=excluded.fp3");
    apply_delta<FileCacheRow>(
        database,
        previous,
        current,
        "DELETE FROM file_cache WHERE path = ?",
        [&](const FileCacheRow& row) {
            exec_stmt(
                upsert,
                row.path,
                row.hash,
                row.size,
                kUnifiedMetadataKind,
                encode_u64_le(row.volume),
                encode_u64_le(row.file_low),
                encode_u64_le(row.file_high),
                encode_u64_le(static_cast<std::uint64_t>(row.mtime_nanoseconds)));
        });
}

std::optional<std::uint64_t> parse_canonical_u64(std::string_view value) {
    if (value.empty() || (value.size() > 1 && value.front() == '0')) {
        return std::nullopt;
    }
    std::uint64_t result = 0;
    const auto parsed =
        std::from_chars(value.data(), value.data() + value.size(), result, 10);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size()
               ? std::optional<std::uint64_t>{result}
               : std::nullopt;
}

bool valid_optional_id(std::string_view id) {
    return id.empty() || history::valid_commit_id(id);
}

bool valid_optional_head_object_id(std::string_view head_object_id) noexcept {
    if (head_object_id.empty()) {
        return true;
    }
    if (head_object_id.size() > 256U) {
        return false;
    }
    return std::ranges::all_of(head_object_id, [](char c) {
        const auto uc = static_cast<unsigned char>(c);
        return uc >= 0x20U && uc < 0x7FU;
    });
}

bool valid_state_metadata(std::uint64_t height,
                          std::string_view commit_id,
                          std::string_view ciphertext_id,
                          std::string_view history_root,
                          std::string_view head_object_id,
                          std::string_view retention_id,
                          std::uint64_t retention_sequence) {
    return height != std::numeric_limits<std::uint64_t>::max() &&
           history::valid_commit_id(commit_id) &&
           valid_optional_id(ciphertext_id) &&
           valid_optional_id(history_root) &&
           valid_optional_head_object_id(head_object_id) &&
           valid_optional_id(retention_id) &&
           (!retention_id.empty() || retention_sequence == 0);
}

} // namespace

bool initialize(const std::filesystem::path& database_path) {
    try {
        const auto path = std::filesystem::absolute(database_path);
        std::error_code status_error;
        auto status = std::filesystem::symlink_status(path, status_error);
        if (detail::missing_file(status, status_error) &&
            sidecars_absent(path)) {
            const auto id = platform::random::hex_id();
            if (!id) {
                return false;
            }
            const auto staging = platform::path::temporary_sibling_path(
                path, ".", ".init-" + *id);
            auto created =
                platform::private_storage::create_private_file(staging);
            if (!created) {
                return false;
            }
            struct Cleanup {
                platform::private_storage::PrivateOutputFile& file;
                ~Cleanup() noexcept {
                    static_cast<void>(
                        platform::private_storage::remove_private_file_if_owned(
                            file));
                }
            } cleanup{*created};
            platform::private_storage::close_private_file(*created);
            {
                auto opened =
                    detail::open_state_database(staging, SQLITE_OPEN_READWRITE);
                if (!opened) {
                    return false;
                }
                auto transaction = sqlite::begin(opened->get());
                if (!transaction) {
                    return false;
                }
                create_schema(opened->get());
                require(
                    sqlite::execute(opened->get(), "PRAGMA user_version = 1"));
                if (!valid_schema(opened->get())) {
                    return false;
                }
                require(sqlite::commit(*transaction));
                require(detail::require_wal_mode(opened->get(), true));
            }
            // Publish only a complete database that can be moved on its own.
            if (!sidecars_absent(staging) ||
                !platform::durability::sync_file(staging)) {
                return false;
            }
            const auto installed =
                platform::durability::install_without_overwrite(staging, path);
            if (installed) {
                return platform::durability::sync_parent_directory(path)
                    .has_value();
            }
            if (installed.error() != std::errc::file_exists) {
                return false;
            }
            status = std::filesystem::symlink_status(path, status_error);
        } else if (detail::missing_file(status, status_error)) {
            // A concurrent initializer may have published while we checked
            // sidecars.
            status = std::filesystem::symlink_status(path, status_error);
        }
        if (status_error || !std::filesystem::is_regular_file(status) ||
            platform::private_storage::is_reparse_or_symlink(path) ||
            !validate(path) || !platform::private_storage::protect_file(path)) {
            return false;
        }
        auto opened = detail::open_state_database(path, SQLITE_OPEN_READWRITE);
        if (!opened || !detail::require_wal_mode(opened->get(), true)) {
            return false;
        }
        return protect_wal_sidecars(path);
    } catch (const std::exception&) {
        return false;
    }
}

bool validate(const std::filesystem::path& database_path) {
    try {
        {
            auto opened = detail::open_state_database_readonly(database_path);
            if (!opened) {
                return false;
            }
            try {
                return valid_schema(opened->get());
            } catch (const std::runtime_error&) {
                const auto error = sqlite3_extended_errcode(opened->get());
                if (error != SQLITE_READONLY_RECOVERY &&
                    error != SQLITE_READONLY_CANTINIT &&
                    error != SQLITE_READONLY_CANTLOCK &&
                    error != SQLITE_READONLY_ROLLBACK) {
                    return false;
                }
            }
        }
        auto opened =
            detail::open_state_database(database_path, SQLITE_OPEN_READWRITE);
        return opened && valid_schema(opened->get());
    } catch (const std::exception&) {
        return false;
    }
}

namespace {

struct ParsedStateMetadata {
    bool present = false;
    std::uint64_t height = 0;
    std::string commit_id;
    std::string ciphertext_id;
    std::string history_root;
    std::string head_object_id;
    std::string retention_id;
    std::uint64_t retention_sequence = 0;
    std::vector<std::uint8_t> storage_manifest_bytes;
};

std::expected<ParsedStateMetadata, std::string>
read_state_metadata_in_txn(sqlite3* database,
                           bool include_storage_manifest = false) {
    // Keep the manifest row visible to metadata type/length validation while
    // avoiding loading multi-MB payloads for tree, path and activity queries.
    auto metadata = prepare_stmt(
        database,
        include_storage_manifest
            ? "SELECT key, value FROM metadata ORDER BY key"
            : "SELECT key, CASE "
              "WHEN key = 'storage_manifest' AND typeof(value) = 'blob' AND "
              "length(value) > 0 THEN x'00' "
              "ELSE value END FROM metadata ORDER BY key");
    std::string generation;
    std::string commit_id;
    std::string ciphertext_id;
    std::string history_root;
    std::string head_object_id;
    std::string retention_id;
    std::string retention_sequence;
    std::vector<std::uint8_t> storage_manifest_bytes;
    enum class MetaFieldKind { Text, Hash32Blob, ManifestBlob };
    struct MetaSlot {
        std::string_view key;
        MetaFieldKind kind;
        std::string* target;
    };
    const MetaSlot fields[]{
        {"generation", MetaFieldKind::Text, &generation},
        {"commit_id", MetaFieldKind::Hash32Blob, &commit_id},
        {"ciphertext_id", MetaFieldKind::Hash32Blob, &ciphertext_id},
        {"history_root", MetaFieldKind::Hash32Blob, &history_root},
        {"head_object_id", MetaFieldKind::Text, &head_object_id},
        {"retention_id", MetaFieldKind::Hash32Blob, &retention_id},
        {"retention_sequence", MetaFieldKind::Text, &retention_sequence},
        {"storage_manifest", MetaFieldKind::ManifestBlob, nullptr},
    };
    std::array<bool, std::size(fields)> seen{};
    std::size_t metadata_count = 0;
    while (step_stmt(metadata)) {
        const auto key = sqlite::strict_text(metadata, 0);
        if (!key || sqlite::is_null(metadata, 1)) {
            return std::unexpected("state.db contains NULL or invalid metadata");
        }
        ++metadata_count;
        const auto it = std::ranges::find(fields, *key, &MetaSlot::key);
        if (it == std::end(fields)) {
            return std::unexpected("state.db contains unknown metadata");
        }
        const auto index =
            static_cast<std::size_t>(std::distance(std::begin(fields), it));
        if (seen[index]) {
            return std::unexpected("state.db contains duplicate metadata: " +
                                   *key);
        }
        seen[index] = true;
        if (it->kind == MetaFieldKind::Text) {
            auto text = sqlite::strict_text(metadata, 1);
            if (!text) {
                return std::unexpected("state.db metadata must be text: " +
                                       *key);
            }
            *it->target = std::move(*text);
        } else if (it->kind == MetaFieldKind::Hash32Blob) {
            const auto hash = read_fixed_hash(metadata, 1);
            if (!hash) {
                return std::unexpected("state.db metadata must be 32-byte "
                                       "BLOB: " +
                                       *key);
            }
            *it->target = hash_hex(*hash);
        } else {
            const auto blob = sqlite::blob_span(metadata, 1);
            if (!blob || blob->empty()) {
                return std::unexpected("state.db storage_manifest is invalid");
            }
            if (include_storage_manifest) {
                storage_manifest_bytes.assign(blob->begin(), blob->end());
            }
        }
    }
    if (metadata_count == 0) {
        auto nodes = prepare_stmt(database, "SELECT 1 FROM nodes LIMIT 1");
        if (!step_stmt(nodes)) {
            auto pending = prepare_stmt(
                database, "SELECT 1 FROM pending_materializations LIMIT 1");
            if (step_stmt(pending)) {
                return std::unexpected(
                    "state.db has pending rows without accepted state");
            }
            return ParsedStateMetadata{.present = false};
        }
        return std::unexpected("state.db state metadata is incomplete");
    }
    if (generation.empty()) {
        return std::unexpected("state.db generation is missing");
    }
    if (retention_id.empty() != retention_sequence.empty()) {
        return std::unexpected("state.db retention reference is incomplete");
    }
    const auto height = parse_canonical_u64(generation);
    if (!height) {
        return std::unexpected("state.db generation is invalid");
    }
    std::uint64_t parsed_retention_sequence = 0;
    if (!retention_sequence.empty()) {
        const auto parsed = parse_canonical_u64(retention_sequence);
        if (!parsed) {
            return std::unexpected("state.db retention sequence is invalid");
        }
        parsed_retention_sequence = *parsed;
    }
    if (!valid_state_metadata(*height,
                              commit_id,
                              ciphertext_id,
                              history_root,
                              head_object_id,
                              retention_id,
                              parsed_retention_sequence)) {
        return std::unexpected("state.db state metadata is invalid");
    }
    return ParsedStateMetadata{
        .present = true,
        .height = *height,
        .commit_id = std::move(commit_id),
        .ciphertext_id = std::move(ciphertext_id),
        .history_root = std::move(history_root),
        .head_object_id = std::move(head_object_id),
        .retention_id = std::move(retention_id),
        .retention_sequence = parsed_retention_sequence,
        .storage_manifest_bytes = std::move(storage_manifest_bytes),
    };
}

template <typename Result, typename Fn>
std::expected<Result, std::string>
with_readonly_snapshot_txn(const std::filesystem::path& database_path,
                           std::string_view error_prefix,
                           Result empty_value,
                           Fn&& fn) {
    try {
        std::error_code filesystem_error;
        const auto status =
            std::filesystem::symlink_status(database_path, filesystem_error);
        if (detail::missing_file(status, filesystem_error)) {
            return empty_value;
        }
        auto opened = detail::open_state_database_readonly(database_path);
        if (!opened) {
            return std::unexpected(opened.error());
        }
        auto transaction = sqlite::begin(opened->get(), "BEGIN");
        if (!transaction) {
            return std::unexpected(transaction.error());
        }
        if (!valid_schema(opened->get())) {
            return std::unexpected("state.db schema is unsupported");
        }
        auto res = fn(opened->get());
        if (!res) {
            return std::unexpected(res.error());
        }
        require(sqlite::commit(*transaction));
        return *res;
    } catch (const std::exception& exception) {
        return std::unexpected(std::string{error_prefix} + exception.what());
    }
}

std::expected<LocalMappedEntry, std::string>
decode_mapped_entry_row(sqlite::Statement& query) {
    auto path = sqlite::strict_text(query, 0);
    if (!path || !valid_logical_path(*path)) {
        return std::unexpected("invalid node path");
    }
    const auto hash = read_fixed_hash(query, 1);
    if (!hash) {
        return std::unexpected("invalid node hash");
    }
    const auto size = sqlite::strict_integer(query, 2);
    const auto mtime = sqlite::strict_integer(query, 3);
    const auto is_directory = sqlite::strict_integer(query, 4);
    if (!size || *size < 0 || !mtime || !is_directory || *is_directory < 0 ||
        *is_directory > 1) {
        return std::unexpected("invalid node fields");
    }
    return LocalMappedEntry{
        .path = std::move(*path),
        .is_directory = *is_directory == 1,
        .size = static_cast<std::uint64_t>(*size),
        .mtime = *mtime,
        .hash_hex = hash_hex(*hash),
    };
}

} // namespace

std::expected<std::optional<StoredState>, std::string>
load_state(const std::filesystem::path& database_path) {
    return with_readonly_snapshot_txn<std::optional<StoredState>>(
        database_path,
        "could not load state.db: ",
        std::optional<StoredState>{},
        [](sqlite3* database)
            -> std::expected<std::optional<StoredState>, std::string> {
            auto meta = read_state_metadata_in_txn(
                database, /*include_storage_manifest=*/true);
            if (!meta) {
                return std::unexpected(meta.error());
            }
            if (!meta->present) {
                return std::optional<StoredState>{};
            }
            auto tree = load_tree(database);
            if (!tree) {
                return std::unexpected(tree.error());
            }
            auto pending = load_pending_materializations(database, *tree);
            if (!valid_snapshot(*tree, false)) {
                return std::unexpected("state.db state is invalid");
            }
            history::StorageManifest manifest;
            if (!meta->storage_manifest_bytes.empty()) {
                auto parsed = history::deserialize_storage_manifest(
                    meta->storage_manifest_bytes, *tree);
                if (!parsed || history::is_storage_manifest_empty(*parsed)) {
                    return std::unexpected(
                        "state.db storage_manifest is invalid");
                }
                manifest = std::move(*parsed);
            }
            return std::optional<StoredState>{StoredState{
                .tree = std::move(*tree),
                .height = meta->height,
                .commit_id = std::move(meta->commit_id),
                .ciphertext_id = std::move(meta->ciphertext_id),
                .history_root = std::move(meta->history_root),
                .head_object_id = std::move(meta->head_object_id),
                .retention_id = std::move(meta->retention_id),
                .retention_sequence = meta->retention_sequence,
                .pending_materializations = std::move(pending),
                .storage_manifest = std::move(manifest),
            }};
        });
}

namespace {

bool valid_accepted_commit_meta(const AcceptedCommitMeta& meta) {
    return history::valid_commit_id(meta.commit_id) &&
           meta.height != std::numeric_limits<std::uint64_t>::max();
}

void write_accepted_commit_meta_in_txn(sqlite3* database,
                                       const AcceptedCommitMeta& meta) {
    require(sqlite::execute(database, "DELETE FROM accepted_commit_meta"));
    auto insert = prepare_stmt(
        database,
        "INSERT INTO accepted_commit_meta "
        "(commit_id, height, created_at, origin_operation, machine_id, "
        "machine_name, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        meta.commit_id,
        meta.height,
        meta.created_at,
        static_cast<std::uint8_t>(meta.origin_operation),
        meta.machine_id_hex,
        meta.machine_name,
        meta.accepted_at);
    require(sqlite::run(insert));
}

bool save_state_impl(const std::filesystem::path& database_path,
                     const StoredState& state,
                     const AcceptedCommitMeta* accepted_meta) {
    if ((accepted_meta != nullptr &&
         !valid_accepted_commit_meta(*accepted_meta)) ||
        !valid_snapshot(state.tree, false) ||
        !history::valid_storage_manifest(state.storage_manifest, state.tree) ||
        !valid_pending_materializations(state.tree,
                                        state.pending_materializations) ||
        !valid_state_metadata(state.height,
                              state.commit_id,
                              state.ciphertext_id,
                              state.history_root,
                              state.head_object_id,
                              state.retention_id,
                              state.retention_sequence)) {
        return false;
    }
    std::vector<std::uint8_t> encoded_manifest;
    if (!history::is_storage_manifest_empty(state.storage_manifest)) {
        auto serialized =
            history::serialize_storage_manifest(state.storage_manifest);
        if (!serialized || serialized->empty()) {
            return false;
        }
        encoded_manifest = std::move(*serialized);
    }
    const auto parse_id = [](std::string_view hex) -> Hash {
        auto parsed = hash_from_hex(hex);
        if (!parsed) {
            throw std::runtime_error(parsed.error());
        }
        return *parsed;
    };
    try {
        auto opened = detail::open_state_database_readwrite(database_path);
        if (!opened) {
            return false;
        }
        auto transaction = sqlite::begin(opened->get());
        if (!transaction || !valid_schema(opened->get())) {
            return false;
        }
        auto previous_tree = load_tree(opened->get());
        if (!previous_tree) {
            return false;
        }
        write_tree_delta(opened->get(), *previous_tree, state.tree);
        write_pending_materializations(opened->get(),
                                       state.pending_materializations);
        require(sqlite::execute(opened->get(),
                                "DELETE FROM metadata WHERE key NOT IN "
                                "('history_root', 'head_object_id', "
                                "'retention_id', 'retention_sequence')"));
        auto upsert_meta = prepare_stmt(
            opened->get(),
            "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)");
        exec_stmt(upsert_meta, "generation", std::to_string(state.height));
        exec_stmt(upsert_meta, "commit_id", parse_id(state.commit_id));
        if (!state.ciphertext_id.empty()) {
            exec_stmt(
                upsert_meta, "ciphertext_id", parse_id(state.ciphertext_id));
        }
        if (!state.history_root.empty()) {
            exec_stmt(
                upsert_meta, "history_root", parse_id(state.history_root));
        }
        if (!state.head_object_id.empty()) {
            exec_stmt(upsert_meta, "head_object_id", state.head_object_id);
        }
        if (!state.retention_id.empty()) {
            exec_stmt(
                upsert_meta, "retention_id", parse_id(state.retention_id));
            exec_stmt(upsert_meta,
                      "retention_sequence",
                      std::to_string(state.retention_sequence));
        }
        if (!encoded_manifest.empty()) {
            exec_stmt(upsert_meta, "storage_manifest", encoded_manifest);
        }
        if (accepted_meta != nullptr) {
            write_accepted_commit_meta_in_txn(opened->get(), *accepted_meta);
        }
        return protect_wal_sidecars(database_path) &&
               sqlite::commit(*transaction).has_value();
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace

bool save_state(const std::filesystem::path& database_path,
                const StoredState& state) {
    return save_state_impl(database_path, state, nullptr);
}

bool save_state(const std::filesystem::path& database_path,
                const StoredState& state,
                const AcceptedCommitMeta& accepted_meta) {
    return save_state_impl(database_path, state, &accepted_meta);
}

std::expected<std::vector<FileCacheRow>, std::string>
load_file_cache(const std::filesystem::path& database_path) {
    try {
        std::error_code error;
        const auto db_status =
            std::filesystem::symlink_status(database_path, error);
        if (detail::missing_file(db_status, error)) {
            return std::vector<FileCacheRow>{};
        }
        auto opened = detail::open_state_database_readonly(database_path);
        if (!opened) {
            return std::unexpected(opened.error());
        }
        if (!valid_schema(opened->get())) {
            return std::vector<FileCacheRow>{};
        }
        return read_cache_rows(opened->get());
    } catch (const std::exception& exception) {
        return std::unexpected(std::string{"could not load file cache: "} +
                               exception.what());
    }
}

bool save_file_cache_delta(const std::filesystem::path& database_path,
                           std::span<const FileCacheRow> rows) {
    try {
        auto opened = detail::open_state_database_readwrite(database_path);
        if (!opened) {
            return false;
        }
        auto transaction = sqlite::begin(opened->get());
        if (!transaction || !valid_schema(opened->get())) {
            return false;
        }
        const auto previous = read_cache_rows(opened->get());
        require(sqlite::execute(
            opened->get(),
            "DELETE FROM file_cache WHERE fingerprint_kind IN (1, 2)"));
        write_cache_delta(opened->get(), previous, rows);
        return protect_wal_sidecars(database_path) &&
               sqlite::commit(*transaction).has_value();
    } catch (const std::exception&) {
        return false;
    }
}

namespace {

bool valid_local_operation_kind(std::uint8_t raw) noexcept {
    return raw >= static_cast<std::uint8_t>(LocalOperationKind::Sync) &&
           raw <= static_cast<std::uint8_t>(LocalOperationKind::RemoveBarrier);
}

bool valid_local_execution_status(std::uint8_t raw) noexcept {
    return raw >= static_cast<std::uint8_t>(LocalExecutionStatus::InProgress) &&
           raw <= static_cast<std::uint8_t>(LocalExecutionStatus::Uncertain);
}

bool upsert_execution_record(const std::filesystem::path& database_path,
                             const LocalExecutionRecord& record,
                             bool prune_old) {
    if (record.execution_id.empty() ||
        !valid_local_operation_kind(
            static_cast<std::uint8_t>(record.operation)) ||
        !valid_local_execution_status(
            static_cast<std::uint8_t>(record.status))) {
        return false;
    }
    try {
        auto opened = detail::open_state_database_readwrite(database_path);
        if (!opened) {
            return false;
        }
        auto transaction = sqlite::begin(opened->get());
        if (!transaction || !valid_schema(opened->get())) {
            return false;
        }
        auto stmt = prepare_stmt(
            opened->get(),
            "INSERT INTO local_executions ("
            "execution_id, operation, machine_id, machine_name, started_at, "
            "finished_at, duration_ms, status, recovered, stage, detail, "
            "commit_id, summary_a, summary_b, summary_c, summary_bytes, flags"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(execution_id) DO UPDATE SET "
            "operation=excluded.operation, machine_id=excluded.machine_id, "
            "machine_name=excluded.machine_name, "
            "started_at=excluded.started_at, "
            "finished_at=excluded.finished_at, "
            "duration_ms=excluded.duration_ms, "
            "status=excluded.status, recovered=excluded.recovered, "
            "stage=excluded.stage, detail=excluded.detail, "
            "commit_id=excluded.commit_id, summary_a=excluded.summary_a, "
            "summary_b=excluded.summary_b, summary_c=excluded.summary_c, "
            "summary_bytes=excluded.summary_bytes, flags=excluded.flags");
        require(sqlite::bind(stmt, 1, sql_arg(record.execution_id)));
        require(sqlite::bind(
            stmt, 2, sql_arg(static_cast<std::uint8_t>(record.operation))));
        require(sqlite::bind(stmt, 3, sql_arg(record.machine_id_hex)));
        require(sqlite::bind(stmt, 4, sql_arg(record.machine_name)));
        require(sqlite::bind(stmt, 5, sql_arg(record.started_at)));
        if (record.finished_at.has_value()) {
            require(sqlite::bind(stmt, 6, sql_arg(*record.finished_at)));
        } else {
            require(sqlite::bind_null(stmt, 6));
        }
        require(sqlite::bind(stmt, 7, sql_arg(record.duration_ms)));
        require(sqlite::bind(
            stmt, 8, sql_arg(static_cast<std::uint8_t>(record.status))));
        require(sqlite::bind(stmt, 9, sql_arg(record.recovered)));
        require(sqlite::bind(stmt, 10, sql_arg(record.stage)));
        require(sqlite::bind(stmt, 11, sql_arg(record.detail)));
        require(sqlite::bind(stmt, 12, sql_arg(record.commit_id)));
        require(sqlite::bind(stmt, 13, sql_arg(record.summary_a)));
        require(sqlite::bind(stmt, 14, sql_arg(record.summary_b)));
        require(sqlite::bind(stmt, 15, sql_arg(record.summary_c)));
        require(sqlite::bind(stmt, 16, sql_arg(record.summary_bytes)));
        require(sqlite::bind(stmt, 17, sql_arg(record.flags)));
        require(sqlite::run(stmt));

        if (prune_old) {
            auto prune = prepare_stmt(
                opened->get(),
                "DELETE FROM local_executions WHERE finished_at IS NOT NULL "
                "AND execution_id NOT IN ("
                "SELECT execution_id FROM local_executions "
                "WHERE finished_at IS NOT NULL "
                "ORDER BY finished_at DESC, started_at DESC, rowid DESC "
                "LIMIT ?)",
                max_local_execution_history);
            require(sqlite::run(prune));
        }
        return protect_wal_sidecars(database_path) &&
               sqlite::commit(*transaction).has_value();
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace

bool record_execution_start(const std::filesystem::path& database_path,
                            const LocalExecutionRecord& record) {
    auto copy = record;
    copy.finished_at = std::nullopt;
    copy.status = LocalExecutionStatus::InProgress;
    return upsert_execution_record(database_path, copy, false);
}

bool record_execution_finish(const std::filesystem::path& database_path,
                             const LocalExecutionRecord& record) {
    return upsert_execution_record(database_path, record, true);
}

bool record_execution_complete(const std::filesystem::path& database_path,
                               const LocalExecutionRecord& record) {
    return upsert_execution_record(database_path, record, true);
}

bool save_accepted_commit_meta(const std::filesystem::path& database_path,
                               const AcceptedCommitMeta& meta) {
    if (!valid_accepted_commit_meta(meta)) {
        return false;
    }
    try {
        auto opened = detail::open_state_database_readwrite(database_path);
        if (!opened) {
            return false;
        }
        auto transaction = sqlite::begin(opened->get());
        if (!transaction || !valid_schema(opened->get())) {
            return false;
        }
        write_accepted_commit_meta_in_txn(opened->get(), meta);
        return protect_wal_sidecars(database_path) &&
               sqlite::commit(*transaction).has_value();
    } catch (const std::exception&) {
        return false;
    }
}

namespace {

LocalActivitySnapshot read_local_activity_in_txn(sqlite3* database) {
    LocalActivitySnapshot snapshot;
    {
        auto query = prepare_stmt(
            database,
            "SELECT execution_id, operation, machine_id, machine_name, "
            "started_at, finished_at, duration_ms, status, recovered, "
            "stage, detail, commit_id, summary_a, summary_b, summary_c, "
            "summary_bytes, flags "
            "FROM local_executions "
            "ORDER BY COALESCE(finished_at, started_at) DESC, "
            "started_at DESC, rowid DESC");
        while (step_stmt(query)) {
            const auto op_raw = sqlite::integer(query, 1);
            const auto dur_raw = sqlite::integer(query, 6);
            const auto status_raw = sqlite::integer(query, 7);
            const auto recovered_raw = sqlite::integer(query, 8);
            const auto sa = sqlite::integer(query, 12);
            const auto sb = sqlite::integer(query, 13);
            const auto sc = sqlite::integer(query, 14);
            const auto sbytes = sqlite::integer(query, 15);
            const auto flags_raw = sqlite::integer(query, 16);
            if (op_raw < 0 || op_raw > 255 ||
                !valid_local_operation_kind(
                    static_cast<std::uint8_t>(op_raw)) ||
                status_raw < 0 || status_raw > 255 ||
                !valid_local_execution_status(
                    static_cast<std::uint8_t>(status_raw)) ||
                dur_raw < 0 || sa < 0 || sb < 0 || sc < 0 || sbytes < 0 ||
                flags_raw < 0 ||
                flags_raw > std::numeric_limits<std::uint32_t>::max()) {
                continue;
            }
            LocalExecutionRecord rec;
            rec.execution_id = sqlite::text(query, 0);
            rec.operation = static_cast<LocalOperationKind>(op_raw);
            rec.machine_id_hex = sqlite::text(query, 2);
            rec.machine_name = sqlite::text(query, 3);
            rec.started_at = sqlite::integer(query, 4);
            if (!sqlite::is_null(query, 5)) {
                rec.finished_at = sqlite::integer(query, 5);
            }
            rec.duration_ms = static_cast<std::uint64_t>(dur_raw);
            rec.status = static_cast<LocalExecutionStatus>(status_raw);
            rec.recovered = recovered_raw != 0;
            rec.stage = sqlite::text(query, 9);
            rec.detail = sqlite::text(query, 10);
            rec.commit_id = sqlite::text(query, 11);
            rec.summary_a = static_cast<std::uint64_t>(sa);
            rec.summary_b = static_cast<std::uint64_t>(sb);
            rec.summary_c = static_cast<std::uint64_t>(sc);
            rec.summary_bytes = static_cast<std::uint64_t>(sbytes);
            rec.flags = static_cast<std::uint32_t>(flags_raw);
            snapshot.executions.push_back(std::move(rec));
        }
    }
    {
        auto query = prepare_stmt(
            database,
            "SELECT commit_id, height, created_at, origin_operation, "
            "machine_id, machine_name, accepted_at "
            "FROM accepted_commit_meta LIMIT 1");
        if (step_stmt(query)) {
            const auto h_raw = sqlite::integer(query, 1);
            const auto op_raw = sqlite::integer(query, 3);
            if (h_raw >= 0 && op_raw >= 0 && op_raw <= 3) {
                snapshot.accepted_commit = AcceptedCommitMeta{
                    .commit_id = sqlite::text(query, 0),
                    .height = static_cast<std::uint64_t>(h_raw),
                    .created_at = sqlite::integer(query, 2),
                    .origin_operation =
                        static_cast<history::CommitOriginOperation>(op_raw),
                    .machine_id_hex = sqlite::text(query, 4),
                    .machine_name = sqlite::text(query, 5),
                    .accepted_at = sqlite::integer(query, 6),
                };
            }
        }
    }
    return snapshot;
}

} // namespace

std::expected<LocalActivitySnapshot, std::string>
load_local_activity(const std::filesystem::path& database_path) {
    return with_readonly_snapshot_txn<LocalActivitySnapshot>(
        database_path,
        "could not load local activity from state.db: ",
        LocalActivitySnapshot{},
        [](sqlite3* database)
            -> std::expected<LocalActivitySnapshot, std::string> {
            return read_local_activity_in_txn(database);
        });
}

std::expected<LocalStateAndActivitySummary, std::string>
load_state_and_activity_summary(const std::filesystem::path& database_path) {
    return with_readonly_snapshot_txn<LocalStateAndActivitySummary>(
        database_path,
        "could not load local summary from state.db: ",
        LocalStateAndActivitySummary{},
        [](sqlite3* database)
            -> std::expected<LocalStateAndActivitySummary, std::string> {
            auto meta = read_state_metadata_in_txn(database);
            if (!meta) {
                return std::unexpected(meta.error());
            }
            bool has_pending = false;
            if (meta->present) {
                auto pending = prepare_stmt(
                    database, "SELECT 1 FROM pending_materializations LIMIT 1");
                has_pending = step_stmt(pending);
            }
            return LocalStateAndActivitySummary{
                .has_state = meta->present,
                .has_pending_materializations = has_pending,
                .activity = read_local_activity_in_txn(database),
            };
        });
}

std::expected<LocalTreeSnapshot, std::string>
load_local_tree_snapshot(const std::filesystem::path& database_path) {
    return with_readonly_snapshot_txn<LocalTreeSnapshot>(
        database_path,
        "could not load local tree from state.db: ",
        LocalTreeSnapshot{},
        [](sqlite3* database) -> std::expected<LocalTreeSnapshot, std::string> {
            auto meta = read_state_metadata_in_txn(database);
            if (!meta) {
                return std::unexpected(meta.error());
            }
            if (!meta->present) {
                return LocalTreeSnapshot{};
            }
            LocalTreeSnapshot result{
                .has_state = true,
                .height = meta->height,
                .commit_id = std::move(meta->commit_id),
            };
            auto query = prepare_stmt(
                database,
                "SELECT n.path, n.hash, n.size, n.mtime, n.is_dir "
                "FROM nodes n "
                "WHERE n.path <> '' "
                "AND NOT EXISTS ("
                "SELECT 1 FROM pending_materializations p WHERE p.path = n.path"
                ")");
            while (step_stmt(query)) {
                auto row = decode_mapped_entry_row(query);
                if (!row) {
                    return std::unexpected(row.error());
                }
                result.entries.push_back(std::move(*row));
            }
            std::ranges::sort(
                result.entries, path_less, &LocalMappedEntry::path);
            result.activity = read_local_activity_in_txn(database);
            return result;
        });
}

std::expected<std::optional<LocalMappedEntry>, std::string>
lookup_mapped_path(const std::filesystem::path& database_path,
                   std::string_view logical_path) {
    if (!valid_logical_path(logical_path)) {
        return std::optional<LocalMappedEntry>{std::nullopt};
    }
    return with_readonly_snapshot_txn<std::optional<LocalMappedEntry>>(
        database_path,
        "could not look up mapped path in state.db: ",
        std::optional<LocalMappedEntry>{std::nullopt},
        [logical_path](sqlite3* database)
            -> std::expected<std::optional<LocalMappedEntry>, std::string> {
            auto meta = read_state_metadata_in_txn(database);
            if (!meta) {
                return std::unexpected(meta.error());
            }
            if (!meta->present) {
                return std::optional<LocalMappedEntry>{std::nullopt};
            }
            auto query = prepare_stmt(
                database,
                "SELECT n.path, n.hash, n.size, n.mtime, n.is_dir "
                "FROM nodes n "
                "WHERE n.path = ? AND n.path <> '' "
                "AND NOT EXISTS ("
                "SELECT 1 FROM pending_materializations p WHERE p.path = n.path"
                ") "
                "LIMIT 1");
            require(sqlite::bind(query, 1, logical_path));
            if (!step_stmt(query)) {
                return std::optional<LocalMappedEntry>{std::nullopt};
            }
            auto row = decode_mapped_entry_row(query);
            if (!row) {
                return std::unexpected(row.error());
            }
            return std::optional<LocalMappedEntry>{std::move(*row)};
        });
}

void release_memory() noexcept {
    static_cast<void>(
        sqlite3_release_memory(std::numeric_limits<int>::max()));
}

} // namespace kasumi::state_storage
