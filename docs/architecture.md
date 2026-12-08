# Architecture Map

*Back to [Documentation Index](README.md) · Looking for user guides? Start with [Getting Started](getting-started.md) or [Configuration and Usage](configuration-and-usage.md).*

> [!NOTE]
> This page and the documents under [`docs/architecture/`](architecture/) are **internal design and protocol specifications** for contributors, security auditors, and deep technical reference. Everyday users do not need to read these to install or operate Kasumi.

The [vault protocol](architecture/vault-protocol.md) defines the interoperability and safety contract shared by Sync, recovery, and maintenance.

Kasumi is a C++23 client that synchronizes local directories through a passive shared object store using Protocol K2 (`k2/<ns8>/`). Clients authenticate and reconcile history locally; the provider stores encrypted payloads and protocol objects. Each machine has its own profile and accepted SQLite state. The shared vault is identified by its key and immutable commit `history_root`. Concurrent clients can publish immutable Commit branches without a global sync lock. A later client resolves the branches and may publish a merge Commit.

## Module Layout and Dependencies

Kasumi groups private implementations by module under `src/` and builds them
as CMake static libraries. The browser frontend lives in `web/` and uses the
daemon HTTP API and event stream.

* `include/<module>/` contains **only** the public API contracts consumed across library boundaries. Internal helpers (such as `src/state_storage/sqlite.hpp` and `src/history_storage/detail.hpp`) stay private in `src/`.
* `include/application/` is intentionally locked as a narrow facade (`execute`, `profile`, `inspection/`, `daemon`, `credentials`, `environment`, `request`, `result`). Internal application subsystems stay as children under `src/application/` because they share `kasumi_application`'s build boundary, namespace (`kasumi::application::*`), and execution context.
* `daemon` and `cli` are sibling directories under `src/`. The daemon's scheduler, IPC client, and HTTP API live in `engine/`, `client/`, and `web/` within `src/daemon/`, and compile into one `kasumi_daemon` target. The public daemon declarations stay in `include/application/daemon.hpp`.
* `history_storage` is a top-level sibling alongside `state_storage` and `transport` because it has zero dependency on `application` and compiles independently as `kasumi_history_storage`.

```text
include/  (public library interfaces)          src/  (private implementation)
├── platform/         (kasumi_platform)        ├── platform/         OS, paths, locks, watchers, windows/
├── core/             (kasumi_core)            ├── core/             types, diff, ignore, reconciliation/, transaction/
├── crypto/           (kasumi_crypto)          ├── crypto/           AEAD, KDF, BLAKE3, pack codec, secure memory
├── runtime/          (kasumi_runtime)         ├── runtime/          config.toml, profile paths, OS vault / key.bin
├── transport/        (kasumi_transport)       ├── transport/        local/ and rclone/ passive object-store backends
├── state_storage/    (kasumi_state_storage)   ├── state_storage/    SQLite accepted state (database.cpp, sqlite.hpp)
├── history_storage/  (kasumi_history_storage) ├── history_storage/  vault history, K2 HEAD retention, layout, barriers (detail.hpp)
├── application/      (kasumi_application)     ├── application/      dispatch, shared helpers, and child subsystems:
│   └── inspection/                            │   ├── use_cases/    context/, sync, plan, maintenance, resolve_missing
│                                              │   ├── profile/      connection, file_entry, local_inspection
│                                              │   ├── observation/  local scanner, metadata, remote history observation
│                                              │   ├── sync/         coordinator/, mutation/, journal, reobservation
│                                              │   ├── integrity/    maintenance/ (fsck, GC) and repack/
│                                              │   └── inspection/   remote inventory, content reads, restore
│                                              ├── daemon/           engine/, client/, web/ (HTTP API), IPC server
└── cli/              (kasumi_cli)             ├── cli/              parser, presenter, presentation/, wizard, i18n
                                               └── main.cpp          kasumi executable entry point
```

### Top-level Library DAG

CMake's Graphviz export shows the build dependencies. The [architecture test](../tests/architecture/check_dependency_dag.cmake) also checks source boundaries, including the absence of daemon implementation includes in Application.

```text
Layer 5 (Executable):  kasumi (src/main.cpp)
                         └── kasumi_cli
CLI:                   kasumi_cli
                         └── kasumi_daemon, kasumi_application, kasumi_history_storage,
                             kasumi_crypto, kasumi_platform
Daemon:                kasumi_daemon
                         └── kasumi_application, kasumi_history_storage, kasumi_state_storage,
                             kasumi_runtime, kasumi_transport, kasumi_crypto, kasumi_core, kasumi_platform
Layer 3 (Application): kasumi_application
                         └── kasumi_history_storage, kasumi_state_storage, kasumi_runtime,
                             kasumi_transport, kasumi_crypto, kasumi_core, kasumi_platform
Layer 2 (Protocol):    kasumi_history_storage
                         └── kasumi_transport, kasumi_crypto, kasumi_core, kasumi_platform
Layer 1 (Adapters):    kasumi_transport     -> kasumi_crypto, kasumi_platform
                       kasumi_state_storage -> kasumi_core, kasumi_platform
                       kasumi_runtime       -> kasumi_platform
Layer 0 (Foundations): kasumi_crypto        -> kasumi_core, kasumi_platform
                       kasumi_core          -> (leaf)
                       kasumi_platform      -> (leaf)
```

| CMake Target | `include/` Public Surface | Direct First-Party Dependencies | Responsibility |
|---|---|---|---|
| `kasumi_platform` | `include/platform/` | *(none)* | OS filesystem, UTF-8 paths, locks, watchers, durability, terminal |
| `kasumi_core` | `include/core/` | *(none)* | Pure snapshots, diff, `.kasumiignore`, history types, reconciliation, codecs |
| `kasumi_crypto` | `include/crypto/` | `core`, `platform` | File/pack AEAD, BLAKE3, key derivation, secure memory |
| `kasumi_runtime` | `include/runtime/` | `platform` | `config.toml`, profile path resolution, OS credential vault / `key.bin` |
| `kasumi_state_storage` | `include/state_storage/` | `core`, `platform` | Local SQLite accepted state, file-hash cache, execution/activity tables |
| `kasumi_transport` | `include/transport/` | `crypto`, `platform` | Local and rclone passive object-store backends |
| `kasumi_history_storage` | `include/history_storage/` | `core`, `crypto`, `platform`, `transport` | Authenticated K2 remote history, Commit DAG, HEAD-embedded retention, `k2/` layout, maintenance barriers |
| `kasumi_application` | `include/application/` | `history_storage`, `state_storage`, `runtime`, `transport`, `crypto`, `core`, `platform` | Operation dispatch, profiles, observation, sync, integrity, inspection |
| `kasumi_daemon` | `include/application/daemon.hpp` and profile diagnostics | `application`, `history_storage`, `state_storage`, `runtime`, `transport`, `crypto`, `core`, `platform` | Scheduling, IPC, HTTP, and embedded Web assets |
| `kasumi_cli` | `include/cli/` | `application`, `daemon`, `history_storage`, `crypto`, `platform` | Argument parsing, interactive wizard, terminal/JSON presentation, i18n |
| `kasumi` | *(executable)* | `cli` | Process entry point (`src/main.cpp`) |

Inside `src/application/`, child subsystems layer cleanly on top of shared application primitives (`concurrency`, `progress`, `local_roots`, `remote_access`, `detail`):

* `observation/` → reads local trees and remote history via `history_storage` and `state_storage`.
* `sync/` → uses `observation/` and `history_storage` for staged mutation, journal recovery, and publication.
* `integrity/` → uses `observation/`, `history_storage`, and `sync/` (for recovery and repack).
* `inspection/` → read-only remote inventory, content reads, and restore using `observation/` and `history_storage`.
* `use_cases/` → orchestrates `observation/`, `sync/`, `integrity/`, and `history_storage` for `execute.cpp`.

`src/daemon/` runs the background scheduler and serves IPC and HTTP over
Application operations. The CLI calls Application directly for sync, uses IPC
to control a running daemon, and calls the daemon service directly for
`daemon run --foreground`. The browser frontend at `web/` uses HTTP and SSE.
Its build output can be embedded in the daemon when `web/dist` is available.

[Build definitions](../CMakeLists.txt) · [Dependency checks](../tests/architecture/check_dependency_dag.cmake) · [Execution flow](architecture/application-and-runtime.md#execution-and-activity)

## Synchronization flow

```text
CLI/profile → local observation + authenticated remote history + StoredState
             → remote DAG resolution → reconciliation → SyncPlan
             → verified KCOM v2 Commit and self-sufficient K2 HEAD (KHED + KRET) when publishing
             → genesis retention at bootstrap, or continuity validation on established history
             → SQLite accepted state and cleanup
```

## Follow an Operation

| Question | Owner |
|---|---|
| What do `config` and `profile ...` do to profiles, keys, and private paths? | [Profile Management](architecture/profile-management.md), [Configuration and Usage](configuration-and-usage.md) |
| How does an operation resolve runtime, lock, credentials, and transport? | [Application and Runtime](architecture/application-and-runtime.md) |
| What is a Snapshot, NodeRow, or Merkle hash? | [Data Model](architecture/data-model.md) |
| What do SQLite, StoredState, caches, checkpoints, keys, and locks own? | [Local Persistent State](architecture/local-state.md) |
| How does each tree scan validate metadata and reuse persisted file hashes? | [Local Observation](architecture/local-observation.md) |
| How do local/base/remote form a candidate tree and SyncPlan? | [Reconciliation](architecture/reconciliation.md) |
| What does `sync --dry-run`/Preview or `status` observe and report? | [Preview and Status](architecture/planning-and-status.md) |
| How does `sync` stabilize, execute, and publish? | [Synchronization](architecture/synchronization.md) |
| What do transaction phases mean, and how does interruption recovery decide? | [Transactions and Recovery](architecture/transactions-and-recovery.md) |
| Which journal bytes are confirmed, cached, replayed, or retired? | [Incremental Transaction Journal](architecture/transaction-journal.md) |
| How does `fsck` audit structure and every referenced payload? | [Fsck](architecture/fsck.md) |
| How does `repack` consolidate Micro-Packs without downloading or deleting remote objects? | [Micro-Pack Repack](architecture/repack.md) |
| How does GC authorize direct deletion and preserve partial results? | [Garbage Collection](architecture/garbage-collection.md) |
| How are Commit DAGs, logical heads, merge bases, and HEAD retention resolved? | [History and Concurrency](architecture/history-and-concurrency.md) |
| What is the actual remote namespace and publication order? | [Remote Layout and Publication](architecture/remote-layout.md) |
| What must a backend implement, and how are optional capabilities verified? | [Transport](architecture/transport.md) |
| What does each `remote ...` family inspect? | [Remote Inspection](architecture/remote-inspection.md) → [History/Retention](architecture/remote-history-inspection.md), [Content](architecture/remote-content-inspection.md), [Physical/Maintenance](architecture/remote-maintenance-inspection.md) |
| What can the provider see, and what does `key.bin` protect? | [Security](security.md) |

## Effects at a Glance

| Request | Local effects | Remote effects |
|---|---|---|
| `config` list/create/edit/rename/delete, `profile <create\|edit\|clone\|storage\|rename\|delete>`, `key` | Reads or changes `config.toml`, private profile paths, and persisted keys in the OS vault or `key.bin`; delete preserves the synchronized directory | None (`profile create --verify` checks the candidate connection before publishing the name) |
| `profile test <profile>` | Validates credentials and opens transport read-only without changing local SQLite state | Lists/observes vault readiness (`empty_ready_for_init` or authenticated K2 HEAD/retention probe) read-only |
| `ignore check`, `ignore init` | `ignore check` evaluates `.kasumiignore` rules read-only; `ignore init` writes (or previews with `--dry-run`) `.kasumiignore` in `local_dir` | None |
| `list`, `show`, `diagnostics`, `conflicts [<profile>]`, `web`, `completion` | `list`/`show`/`diagnostics`/`conflicts <profile>` inspect `config.toml`, `.kasumiignore` syntax, local/SQLite traceability, or `.kasumiconflict_*` artifacts read-only without contacting remote storage or exposing secrets; `web` launches/opens the daemon's embedded Web UI (or configures `web-password.json` via `web set-password`); `completion` prints shell completion scripts | None |
| `conflicts resolve` | Under `profile-<name>.lock` (skipped for `--dry-run`): optionally promotes the chosen `.kasumiconflict_*` file atomically over the canonical path, and retains the other artifacts in an excluded local recovery directory | None |
| Preview (`sync --dry-run`), Status | Reads local/SQLite state; profile lock and permission normalization are possible | Observation only; no recovery or publication |
| Sync | May change synchronized files, file-hash cache, transaction journal, and accepted `StoredState` | May upload content and publish/prune history; registers a writer for active work |
| Resolve Missing | `--dry-run`: read-only preview of pending paths. `--confirm` (or confirmed prompt): preceding recovery, logical deletion updates in `StoredState` | `--dry-run`: observation only. Confirmed run: registers writer and publishes a `KCOM` Commit/HEAD marking unresolved paths deleted |
| Fsck | Workspace; preceding recovery can change local state | Audit reads plus best-effort `KACT` v1 activity record publication; preceding transaction recovery may publish Sync changes |
| Repack | `--dry-run`: read-only observation (refuses pending journal). Real run: preceding recovery if applicable, file-hash cache delta, and updated `StoredState` + `StorageManifest`; zero synchronized-file mutations | `--dry-run`: observation only. Real run: registers writer, uploads consolidated `KPAK` v2 packs, publishes tree-preserving Commit/HEAD, prunes superseded HEAD objects; zero remote deletions |
| GC | `--dry-run`: read-only observation (refuses pending journal). Real run: workspace; preceding recovery can change local state | `--dry-run`: observation only. Real run: direct deletion of eligible orphan Content, redundant CommitVariants, expired unreachable Commits behind consensus retention anchors, and pruned `KACT` activities under cooperative multi-barrier controls and a globally validated plan, plus `KACT` activity publication and HEAD-embedded retention advancement when eligible; preceding recovery may publish |
| `remote ...` | Temporary workspace; `remote get` writes its chosen destination and `remote restore` materializes a snapshot/subtree into a verified empty directory | Inspection reads only (including `remote retention`); no normal transaction recovery |
| `recovery` | Writes deduplicated loose, Micro-Pack (`KPAK` v2), and FastCDC Anchor (`KANC` v2) files into an empty directory (or `--dry-run`); requires no profiles or SQLite DB | Read-only scan/decryption of encrypted content objects directly from storage |
| Web API removal of selected unknown objects | Holds the local profile lock and validates the confirmed selection | Revalidates the inventory and removes only selected unknown objects while holding a maintenance barrier |

Read the linked owners for exact invariants. The [README](../README.md) is a short entry point.
