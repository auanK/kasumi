# Local Persistent State

Each machine keeps private, **unsynchronized** profile state under Kasumi's application data root. It is local trust and recovery context, not the remote vault's source of truth. [Application and Runtime](application-and-runtime.md) explains path resolution and locking; [Security](../security.md) owns permissions, key derivation, and at-rest limitations. File names below are local, not remote object identifiers.

## Artifacts and owners

| Artifact | Role, reads/writes, and failure boundary |
|---|---|
| `config.toml` | Profile configuration (paths, retention, and `key_storage`), owned by `config`; read during profile resolution, atomically rewritten for create/edit/key-storage/rename/delete. It is **not** a synchronized Snapshot or accepted history. Missing configuration allows an empty `config` list/create flow but prevents ordinary profile resolution; malformed configuration is an error. It relies on private filesystem permissions, not encryption. |
| `profile-<folded-name>.delete-pending` | Durable local deletion intent. Reserves a retiring name across restarts while configuration, the private directory and credentials are being removed. Retry profile deletion by name to complete cleanup. [Profile lifecycle](profile-management.md) |
| OS Credential Vault (`kasumi/<profile>`) or `profiles/<profile>/key.bin` | Vault credential material when `key_storage` is `vault` (OS credential vault: Windows Credential Manager or Linux Secret Service / KWallet) or `file` (`key.bin`), written at profile creation or `kasumi key <profile>` and read by routine operations unless `key_storage = "memory"` or an explicit key is supplied. In `file` mode, `key.bin` is **reversibly XOR-masked**, not cryptographically encrypted; permissions limit other-user access. In `memory` mode, no key is persisted on disk or in the vault. A missing persisted key in `vault` or `file` mode is an error unless restored via `kasumi key <profile>`, and a supplied `KASUMI_MASTER_KEY` must match any persisted key. It cannot be reconstructed safely from remote ciphertext or SQLite. |
| `machine.id` at the application data root | Persistent 16-byte random installation identifier (`32` lowercase hex characters) generated atomically on demand and reused across renames of the host machine. Together with the runtime OS hostname (`machine_name`), it identifies the declaring installation in `KCOM` v2 commit authorship and local `db.sqlite` history. It is a declared identity associated with the private app-data directory, not cryptographic user/hardware proof. |
| `profiles/<profile>/db.sqlite` | SQLite owner (schema v3) of accepted `StoredState` (including binary `storage_manifest` BLOB metadata and binary 32-byte IDs), the file-hash cache (binary 32-byte hashes and 4x8-byte little-endian `fp0..fp3` BLOBs), accepted commit authorship metadata (`accepted_commit_meta`), and local execution traceability on this device (`local_executions`). Profile creation initializes the current schema before saving profile configuration. Most operations validate the database read-only before resolving credentials or opening transport and reject missing, corrupt, or unsupported databases. Explicit `sync --initial` can initialize state once its local and remote preconditions pass. Manual barrier removal can proceed without a valid local database. WAL sidecars can exist. Database contents are not encrypted/authenticated as a whole; private permissions (and optional disk encryption) are the at-rest boundary. Invalid schema or accepted-state corruption is not silently rebuilt as an empty base for Sync/Preview/Status. |
| `profiles/<profile>/transaction.bin.enc/` | [Authenticated journal directory](transaction-journal.md): immutable encrypted `snapshot.enc`, encrypted deltas in `transaction.log.enc`, authenticated `confirmed.enc` selecting the durable prefix, and `retired.enc` authorizing cleanup of that generation. It governs the unfinished Sync's pinned plan, phase, and progress. Sync, Fsck, `resolve-missing`, `repack` (non-`--dry-run`), and GC (non-`--dry-run`) read it during recovery. Invalid authority or missing confirmed bytes stop recovery and preserve evidence. Session caches are accelerators, not authority; clear requires verified rollback or terminal cleanup. |
| `profiles/<profile>/.transactions/<id>/` | Transaction staging and pre-mutation backups, addressed by journal ID and operation backup slots. These workspace files are not uniformly encrypted; private filesystem access controls matter. Recovery validates paths and required backup hashes. A missing/invalid required backup blocks rollback rather than risking overwrite. Completed work removes the workspace before deleting the journal. |
| `profiles/<profile>/custom-icon.<ext>` | Optional custom profile icon image (`.png`, `.svg`, `.ico`, `.webp`, `.jpg`, `.bmp`, up to 512 KiB) uploaded via the Web UI (`POST /v1/profiles/{name}/icon`) and referenced by `icon = "custom:<hash>"` in `config.toml`. |
| `profile-<name>.lock` at the application data root | OS-backed exclusive **local** profile-operation lock acquired by Sync, Preview, Status, Fsck, Repack, GC, ResolveMissing, RemoveWriter, and RemoveBarrier; it serializes those processes on one machine, not different machines or `remote ...` inspection. It is a control file, not a credential/history record and not a remote writer marker. |

## SQLite's two distinct responsibilities

**Accepted reconciliation base — `StoredState`.** The complete accepted [Snapshot](data-model.md), height, logical Commit ID, physical Ciphertext ID, permanent `history_root`, accepted HEAD object ID, retention checkpoint (`retention_id` / `retention_sequence`), and pending materializations describe what this client last accepted. The Commit ID identifies the logical history state; the Ciphertext ID identifies its accepted encrypted variant/HEAD reference. The `history_root` + retention reference is a local continuity checkpoint, not proof of a newer state the client has never observed. Pending materializations keep accepted logical files that could not yet be installed locally, so they can later be downloaded or repaired rather than silently deleted. Sync writes a new `StoredState` (SQLite v3) **after** verified remote Commit and self-sufficient K2 HEAD (`KHED` + `KRET`), then prunes obsolete ancestral HEADs and finishes transaction cleanup. A local-only Sync validates the pinned head before its SQLite commit. This state is authoritative as this client's reconciliation base, **not** as remote truth: remote history is authenticated and compared on each observation.

**File-hash cache — performance hint.** Cache rows record logical path, BLAKE3 hash, size, nanosecond modification time, and native identity components. Windows and Linux scan metadata on every observation and reuse a hash only when the uniform contract permits it. Missing identity forces content hashing. Loading errors or unusable rows disable reuse; they cannot authorize destructive operations, which receive directed content validation. Preview/Status reuse valid strong fingerprints read-only without saving cache deltas, hashing files only on cache misses or modifications. See [Local Observation](local-observation.md).

### Schema and durability

The current database requires `PRAGMA user_version=3` and the validated `nodes`,
`metadata`, `pending_materializations`, `file_cache`, `local_executions`, and
`accepted_commit_meta` schemas, including their binary `BLOB` / `TEXT` /
`INTEGER` column and primary-key contracts. Any unknown or legacy schema version
(such as v1 or v2) or layout is rejected without migration or automatic
conversion. The version number alone does not establish compatibility. Profile
creation and explicit `sync --initial` initialize a missing database; initial
Sync also requires no SQLite sidecars or transaction evidence. It admits either
bootstrap into an empty remote history namespace or enrollment into an existing
authenticated remote vault. Most application operations require a valid database
before opening transport. Manual barrier removal can proceed without one and
records local activity only if a valid database is available. No old-schema
conversion or automatic accepted-base reset occurs.

`local_executions` (capped at 50 finished local records) and `accepted_commit_meta`
keep local device traceability queryable offline by `kasumi show [--full]`,
`kasumi config`, and the Web UI via temporary consistent SQLite snapshots
without contacting remote storage or mutating live DB sidecars/mtimes. Only
`application::execute` mutates `db.sqlite`; read-only `remote` inspections do
not write into `db.sqlite`.

Initialization selects WAL mode; writable state-storage connections set
`synchronous=NORMAL`, while read-only connections do not execute write PRAGMAs.
SQLite transactions protect database consistency, but NORMAL in WAL mode does
not guarantee that the latest committed transaction survives power loss. This
is separate from the journal's authenticated confirmation protocol, not an
atomic transaction spanning SQLite, user files, and remote storage. See
[SQLite's synchronous contract](https://www.sqlite.org/pragma.html#pragma_synchronous)
and [journal durability limits](transaction-journal.md).

### Binary BLOB and cache encoding

Schema v3 stores fixed 32-byte hashes (`nodes.hash`, `pending_materializations.hash`, `file_cache.hash`) and binary metadata identifiers (`commit_id`, `ciphertext_id`, `history_root`, `retention_id`) as canonical 32-byte `SQLITE_BLOB` values, and stores serialized `StorageManifest` directly as canonical binary `SQLITE_BLOB` in `metadata` (avoiding multi-MB payload reads during lightweight path/tree/activity queries via `typeof(value) = 'blob' AND length(value) > 0`). All state/metadata reads strictly validate SQLite column types and byte lengths and fail closed on any corruption or mismatch.

File-cache rows use `fingerprint_kind=3`: `fp0` through `fp2` encode the native identity (`volume`, `file_low`, `file_high`) and `fp3` encodes the signed nanosecond mtime (`mtime_nanoseconds` cast to `uint64_t`) as 8-byte little-endian `SQLITE_BLOB` values. Any cache row with wrong SQLite type, unknown `fingerprint_kind`, or non-8-byte `fp*` / non-32-byte `hash` is safely skipped (failing closed at the cache layer so affected files are rehashed).

Auxiliary observation-checkpoint and directory-lineage tables, if present, are ignored and preserved. New databases do not create them. Neither canonical-state validation nor cache persistence depends on those tables.

## Missing, stale, or contradictory state

| Condition | Safe interpretation |
|---|---|
| Valid current `db.sqlite` has no accepted rows | There is no local reconciliation base. Kasumi still authenticates whatever current remote history is present; absence of accepted rows does **not** assert an empty remote vault. A pending journal, if present, must be recovered first. |
| `db.sqlite` is missing, corrupt, or has an unsupported schema | Reject the profile before credential resolution or transport access. Do not recreate or reinterpret it; existing files and recovery evidence remain untouched. |
| Accepted base Commit is missing from remote history | Missing remote history with a persisted base is an error. If the base is unreachable and there is **no authenticated newer consensus retention horizon** advancing retention (`retention_advanced` and `local_generation < anchor.height`), report history regression. A valid retention advance can deliberately release the old base and force reconciliation without that base; mismatched `history_root`, sequence regression, or incompatible prefix still fails. |
| Hash-cache rows cannot be used | Rehash from disk; cache failure is not a synchronization result. |

No cache can override the authenticated remote history, the accepted local base, or an active journal. Kasumi does not automatically migrate incompatible persisted formats; unsupported configuration, database, or journal data is rejected and retained for recovery or independent inspection. [Transactions and Recovery](transactions-and-recovery.md) defines when pre-operation versus committed `StoredState` is accepted after interruption.
