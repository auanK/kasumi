# Application and Runtime

The CLI handles profile management, application operations, and remote
inspection. Application operations include Sync, Preview, Status, Fsck, Garbage
Collection, Repack, Resolve Missing, and manual writer/barrier removal. Preview
and Status share a planner; remote inspection has a separate flow. The CLI selects language from a global `--lang <code>` prefix, recognizes `--full` on bare `kasumi`, `list`, `logs`, `sync`, `status`, `repack`, `show`, `daemon status`, `daemon logs`, `remote summary`, and `remote log`, installs interruption handlers, obtains environment credentials, and presents results and errors. Syntax and environment variables are in [Configuration and Usage](../configuration-and-usage.md).

## Profiles and Resolution

The execution environment supplies an application data root. By default this is `%APPDATA%/kasumi` on Windows or `$XDG_CONFIG_HOME/kasumi` (falling back to `$HOME/.config/kasumi`) on Linux; if unavailable, Kasumi uses `.kasumi_data` under the current directory. `config.toml` contains named profiles with an absolute local directory, a local path or rclone remote destination, positive retention depth and age, and `key_storage` (`vault`, `file`, or `memory`). Profile names are restricted to letters, digits, `_`, and `-`; resolved state paths must remain beneath `profiles/`.

`kasumi config`, `kasumi profile ...`, `kasumi ignore ...`, `kasumi conflicts <profile>`, `kasumi conflicts resolve ...`, `kasumi completion <shell>`, and `kasumi key <profile>` manage local configuration, read-only connectivity verification (`profile test`), `.kasumiignore` validation/template generation, read-only local conflict inspection, local conflict resolution with guarded file promotion (under `profile-<name>.lock` unless `--dry-run`), shell completions, OS credential vault entries, and isolated private profile directories, without changing remote data. Their validation, list/create/clone/edit/key/storage/rename/delete/test ordering, rollback behavior, and key lifecycle are in [Profile Management](profile-management.md); key protection limits are in [Security](../security.md).

`application::execute` and `application::inspect` also accept per-operation `std::stop_token` handles (`ExecutionInput::stop_token` and `InspectionInput::stop_token`, bound via `ScopedStopToken` onto worker threads/tasks and `RcClient`) and raw 32-byte `MasterKeyBytes` credentials (zeroed on move and destruction), allowing long-lived callers to cancel individual operations and pass keys without serializing hex or environment variables.

Validating a request comes before resolving its profile. Once the request is
valid, session preparation resolves the profile, validates retention settings,
acquires the exclusive `profile-<name>.lock`, and resolves the authoritative
profile settings again under the lock. Sync and a non-dry-run Resolve Missing
use writable path resolution. Other operations use read-only path resolution.
The normal Sync guard checks the local directory before writable resolution can
create it. A missing directory with a populated accepted tree and no active
journal produces `Error::empty_local_blocked` unless initial Sync, repair, or an
explicit `Request::allow_empty_local` bypasses that guard. Preview and Status
check for a missing local root after transport setup.
[Request validation](../../src/application/use_cases/context/request.cpp) ·
[Session preparation](../../src/application/use_cases/context/session.cpp) ·
[Local root checks](../../src/application/use_cases/context/local_root.cpp)

An occupied profile lock returns a structured `lock_busy` error. The CLI and
Web job handler add the active operation and retry guidance when presenting
that error. [Lock diagnostics](../../src/daemon/error_classification.cpp)

Most operations validate the existing SQLite schema read-only before resolving
credentials or opening transport. Initial Sync checks local database and
transaction evidence first, then initializes storage and verifies existing remote
history before creating the database. Manual barrier removal can proceed without
a valid local database. [Initial Sync setup](../../src/application/use_cases/context/bootstrap.cpp)

Session preparation resolves the master key according to `key_storage` (`vault`
OS credential vault, `file` `key.bin`, or `memory` runtime prompt /
`KASUMI_PASSWORD` and `KASUMI_PASSWORD2`), `MasterKeyBytes`, or
`KASUMI_MASTER_KEY`. When a profile has a persisted key, any supplied
`KASUMI_MASTER_KEY` or `MasterKeyBytes` must agree with it. Content concurrency
uses `--concurrency` or `Request::transfer_concurrency`, then profile
`transfer_concurrency`, then `KASUMI_CONTENT_CONCURRENCY`, then the default
of `8`. The session opens a local or rclone transport with the resolved settings
such as `bandwidth_limit` and `rclone_config`. The lock serializes operations on
one local profile. Cleanup closes the transport, releases the lock, and wipes
key and credential buffers. [Transport](transport.md)

## Execution and activity

The [architecture map](../architecture.md#module-layout-and-dependencies) shows
the top-level libraries, their CMake targets, and the child subsystems inside
`src/application/`.

The executor dispatches the prepared request and consumes an internal
`ExecutionResult`. For tracked operations, the case-specific code supplies the
status, metrics, accepted Commit ID when available, and any remote activity to
publish. The executor writes the local execution record and handles best-effort
publication and cache updates. Sync can signal the start of mutation so the
executor can record an in-progress run. A post-Sync inventory audit failure keeps
the Sync metrics and accepted Commit ID in the failed attempt. Preview, Status,
and supported dry runs skip execution tracking. Profile activity reports an
`InProgress` row as `Interrupted` when the profile lock is no longer held.
[Executor](../../src/application/execute.cpp) ·
[Execution result](../../src/application/use_cases/execution_result.hpp)

Fsck, GC, manual writer removal, and manual barrier removal return instructions
for publishing encrypted `KACT` v1 activity when applicable. If publication
fails, the local record keeps `remote_publish_state = Pending` and the response
can carry a warning. Successful GC can supply the retained remote records used
to refresh the local cache.
[Maintenance cases](../../src/application/use_cases/maintenance.cpp) ·
[GC activity retention](garbage-collection.md)

## Daemon scheduling and publication

The daemon checks the persisted profile configuration before reusing a warm transport or a fast-poll result. Watcher events arriving during Sync, including overflow, remain input for a later scan. A pause that wins before dispatch ends a waiting CLI request without implying a Sync ran. CLI, IPC and browser requests ultimately use the same profile operation and publication checks. A successful enqueue acknowledges scheduling. The accepted SQLite state records the completed local transition. [Listener and job API](../http-api.md) · [Publication order](remote-layout.md)

## Local Persistent State

The private profile directory contains distinct credential, accepted-state, cache, and recovery artifacts. [Local Persistent State](local-state.md) owns their exact roles, failure/fallback rules, and write ordering; [Security](../security.md) owns filesystem and cryptographic protection limits. In particular, SQLite `StoredState` is the accepted **local reconciliation base**, not remote truth, while the [transaction journal](transactions-and-recovery.md) governs an unfinished Sync.

Routine file-hash cache updates are part of Sync. Sync, Repack, and Resolve
Missing persist accepted state and `accepted_commit_meta` through their own
acceptance paths. The executor's `local_executions` records describe attempts,
and `remote_activity_cache` holds an offline copy of remote maintenance records.
[Local Persistent State](local-state.md)

[Preview and Status](planning-and-status.md) report a plan without execution or
recovery. [Fsck](fsck.md) and [Garbage Collection](garbage-collection.md) first run
transaction recovery, which may have local or remote effects. GC then deletes
only stable authenticated candidates. [Micro-Pack Repack](repack.md) requires a
clean synchronized workspace. Its dry run inspects the journal read-only. A
real run performs preceding recovery, refuses resumable uploads, and updates
SQLite `StoredState` and cache deltas when it publishes consolidated packs,
leaving synchronized files intact. [Remote Inspection](remote-inspection.md)
reads authenticated remote state without modifying accepted history,
`remote_activity_cache`, or the local workspace. `remote get` writes the chosen
destination.

`resolve-missing` also runs recovery, then uses the synchronization coordinator
to publish validated logical deletions and accept their state. It is an explicit
data-loss decision, not a repair. Manual writer and barrier removal use their own
maintenance paths; see the
[command reference](../configuration-and-usage.md#partial-synchronization-and-explicit-data-loss-operations).

During sync, Application reports cumulative applied changes across the active
plan. The denominator becomes available when applying starts and the counters
remain available during publication and finalization. A replan clears the old
counts until Application starts applying the replacement plan. The CLI and Web
use these counts for the vault percentage. Transfer bytes and rates describe
the current activity. Applying every planned change can reach 100% while
publication or finalization is still running.
