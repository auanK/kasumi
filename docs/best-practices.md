# Best Practices

*Back to [Documentation Index](README.md) · Command reference: [Configuration and Usage](configuration-and-usage.md)*

Operational guidance and recommended habits for multi-machine synchronization, maintenance routines, backups, automation, and upgrades.

- [Regular Synchronization](#regular-synchronization) & [Previewing Changes](#previewing-changes)
- [Backups](#backups) & [Multi-Machine Usage](#multi-machine-usage)
- [Garbage Collection](#garbage-collection), [Micro-Pack Consolidation (Repack)](#micro-pack-consolidation-repack) & [Integrity Checks](#integrity-checks)
- [Credentials and Local Machine Security](#credentials-and-local-machine-security) & [Upgrading Kasumi](#upgrading-kasumi)
- [Automation](#automation), [Maintenance Cadence](#maintenance-cadence) & [Things Not To Do](#things-not-to-do)

## Regular Synchronization

Kasumi is a multi-master synchronization system without a central coordination server. Multiple machines synchronize independently and do not need to be online simultaneously.

* **Synchronize Frequently**: Routine, frequent synchronization keeps local and remote histories closely aligned. Small, frequent syncs minimize merge complexity and reduce the likelihood of overlapping modifications.
* **Machines Offline for Extended Periods**: A machine can remain offline indefinitely while continuing to modify files locally. When reconnecting:
  * Run `kasumi status <profile>` or `kasumi sync <profile> --dry-run` to inspect incoming changes before modifying files.
  * Run `kasumi sync <profile>` to pull remote changes, reconcile branches, and publish your local updates.
  * If the offline machine's accepted base commit has aged past the remote vault's active HEAD-embedded retention horizon, Kasumi automatically rebases observation on current authenticated history.
* **Inspect Before Large Operations**: Before performing major directory reorganizations, mass file deletions, or large imports, run `kasumi status <profile>` to ensure your local view is current with remote storage.
* **Concurrent Operation**: Kasumi does not require clients to acquire an exclusive global synchronization lock during ordinary file synchronization. Multiple clients can publish independent commits concurrently, which are reconciled during subsequent synchronizations.

## Previewing Changes

Kasumi provides non-mutating preview commands to inspect synchronization plans before applying filesystem or remote changes:

| Command | Mutates Local Files | Mutates Remote Vault | Recovers Transactions | Advances Accepted State |
|---|---|---|---|---|
| `kasumi status <profile>` | No | No | No | No |
| `kasumi sync <profile> --dry-run` | No | No | No | No |
| `kasumi sync <profile>` | Yes | Yes | Yes | Yes |

* **`kasumi status <profile>`**: Compares the local filesystem snapshot, the accepted local base state, and the authenticated remote tree, then displays the resulting synchronization plan. Use this for quick, routine inspection.
* **`kasumi sync <profile> --dry-run`**: Dispatches through the same planner as `status`, verifying prerequisites without applying changes. Use this before running automated workflows or after significant local edits.
* **Complete Plan**: Pass `--full` to display all items; the [command reference](configuration-and-usage.md#core-commands) describes truncation:
  ```bash
  kasumi status my-profile --full
  kasumi sync my-profile --dry-run --full
  ```
* **Staleness Notice**: Output from `status` or `sync --dry-run` reflects the observed state at that specific moment. If local files or remote storage change before a subsequent `kasumi sync`, the actual execution will re-observe and re-plan against current state.

For internal planning details, see [Preview and Status](architecture/planning-and-status.md).

Both previews enumerate the managed tree and read metadata, reusing persisted
BLAKE3 hashes only when the complete native fingerprint matches. Cache misses,
changed files, or insufficient identity require content hashing. An effective
ignore projection that differs from local rules uses full hashing. Preview and
Status never save cache deltas; Sync saves them on successful finalization and
independently verifies destructive local targets by content. These checks do not
provide an atomic filesystem snapshot.

## Backups

Synchronization propagates changes and deletions. Immutable history is subject
to retention and garbage collection; it does not replace an independent backup.
Keep versioned copies outside the synchronized folder and encrypted vault.

Back up synchronized files and the complete Kasumi data directory, including
`config.toml`, any profile `key.bin` (for `file`-mode profiles), accepted SQLite state, and any recovery workspace.
Take the private-state backup with Kasumi stopped so database files and WAL
sidecars are copied consistently. Preserve both Password and Password Salt
securely (especially when using `vault` or `memory` key storage, where `key.bin` is not present in the profile folder), and test restoration to a separate location. Do not delete accepted
state or transaction evidence merely to make a failing synchronization proceed.

## Garbage Collection

`kasumi gc <profile>` reclaims storage by directly deleting eligible orphan
Content (loose `KLOS` v2 objects, `KPAK` v2 Micro-Packs with no reachable members, `KANC` v2 FastCDC Anchors, and
unreferenced FastCDC chunks), redundant CommitVariants, expired unreachable
Commits behind consensus retention anchors, and pruned `KACT` activity records while preserving
required history and active HEADs. Deletions are permanent; keep independent backups.

* **Scheduled vs. Manual Maintenance**: Routine unattended `kasumi gc <profile>`
  safely advances the authenticated HEAD-embedded retention frontier when superseded commits exceed both
  `min_history_depth` (default `5` commits) and `min_history_age_hours` (default `6` hours
  from supersession), using the remote-clock-clamped physical grace period (`--min-age`,
  default `6h`), read-only `remote_busy` backoff, multi-barrier settle checks, and
  periodic mid-`Apply` revalidation (see [Automation](#automation)). For immediate
  `--min-age 0` cleanups, reserve a maintenance window with Sync stopped on every
  client and serialize destructive maintenance across the vault; running GC after
  every Sync is unnecessary.
* **Example — Three versions of a photo under weekly GC**: Suppose you edit
  `vacation.jpg` three times (`v1` -> `v2` -> `v3`) and run `kasumi gc` weekly. With
  the default retention depth of **5** commits and age of **6** hours, weekly GC keeps
  all 3 versions (`v1`, `v2`, and `v3`) intact because depth is below 5 even if weeks
  have passed (`both` depth and age protect versions). Only after at least **5 newer
  versions** follow `v1` (say `v1..v6` synced over time) **and** more than 6 hours have
  elapsed since `v2` replaced `v1` can weekly GC advance the retention frontier and delete `v1`. If
  `v1` is a large photo (`> 8 MiB`) and only part of the image or metadata changed, any
  FastCDC chunks (or intact files like an unchanged 10-year-old photo still in `v6`)
  shared with any surviving commit remain protected in storage; only chunks exclusive
  to expired `v1` are removed.
* **Preview and Inspect Results**: Use `kasumi gc <profile> --dry-run` to simulate retention
  advancement and preview reclaimable counts and bytes read-only, check acknowledged
  removals after a real run, and investigate partial or uncertain results before retrying. A later run
  builds a new plan.
* **Respect Protocol Objects**: Use Kasumi's maintenance commands rather than
  treating a provider listing as a deletion list.

See [Garbage Collection Architecture](architecture/garbage-collection.md#operational-contract)
for the protocol, backend assumptions, and maintenance procedure. Use the
integrity tools below to audit payloads.

## Micro-Pack Consolidation (Repack)

Over time, deleting or editing packed small files leaves dead bytes inside
immutable `KPAK` v2 Micro-Packs, and incremental small syncs can leave loose
small blobs or underfilled packs. `kasumi repack <profile>` consolidates them
from verified local files **without downloading payloads or deleting remote objects**:

* **Require a Clean Synchronized State**: Run `kasumi sync <profile>` first if
  local or remote changes are pending, stop Sync on every client, and serialize
  maintenance across the vault.
* **Preview First**: Run `kasumi repack <profile> --dry-run --full` to inspect
  how many loose blobs and underfilled/dirty packs would be packed and how much
  plaintext would be uploaded.
* **Reclaiming Large Dirty Packs**: Large fragmented packs (`>= 2 MiB` live
  bytes with dead blobs) are skipped by default to avoid upload amplification.
  Pass `--reclaim-dirty` when dead space justifies rewriting them.
* **Space after repack.** A retained commit protects its old pack even after the current snapshot uses a smaller pack. Ordinary Sync preserves existing retention continuity, so waiting alone does not delete old packs; run `kasumi gc <profile> --dry-run` to see which replaced commits have satisfied both retention depth and age (`min_history_depth` and `min_history_age_hours`) so GC can advance retention and reclaim those bytes.

See [Micro-Pack Repack Architecture](architecture/repack.md) for planning
thresholds, publication invariants, and cooperative writer controls.

## Integrity Checks

Kasumi provides distinct tools for auditing vault integrity and remote storage health:

* **`kasumi fsck <profile>`**: Audits the observed vault structure and downloads every content payload referenced by the effective remote tree. For each referenced payload, Fsck decrypts AEAD ciphertext, verifies plaintext BLAKE3 logical hash and size against committed metadata, and verifies keyed Content ID binding. Fsck recovers interrupted sync transactions before auditing.
* **`kasumi remote health <profile>`**: A non-destructive operational diagnostic covering physical listing, authenticated history and retention continuity, content availability, writer controls, and orphan/unknown counts. It does not perform Fsck's payload audit.
* **`kasumi remote contents <profile> --audit`**: Audits and validates all **physically present** content objects in remote storage (including orphans), without preceding transaction recovery.

| Tool | Audits Referenced Payloads | Audits Orphan Payloads | Runs Transaction Recovery | Modifies Remote Vault |
|---|---|---|---|---|
| `kasumi fsck` | Yes (full download & verify) | No | Yes | Publishes best-effort `KACT` v1 operational record (`FilePurpose::Activity`); preceding recovery may publish Sync changes |
| `kasumi remote health` | No payload audit | No | No | No |
| `kasumi remote contents <profile> --audit` | Yes (full download & verify) | Yes | No | No |
| `kasumi repack` | No payload audit; verifies local sources before staging | No | Yes (`--dry-run` inspects read-only) | `--dry-run`: No. Real run: uploads consolidated packs and publishes Commit/HEAD; zero deletions |
| `kasumi gc` | No Fsck-style payload audit | No | Yes (`--dry-run` inspects read-only) | `--dry-run`: No. Real run: authorized direct deletions, control cleanup, and `KACT` v1 activity publication; preceding recovery may publish |

Fsck and GC run pending Sync transaction recovery first. Recovery may change local files or complete remote publication; Fsck's audit does not publish or delete file contents or commits, though maintenance operations (`fsck`, `gc`, `gc remove-writer`, and `gc remove-barrier`) publish best-effort encrypted `KACT` v1 activity records inspectable from any client via `kasumi remote summary [--full]`.

Run `kasumi fsck` when you need a full integrity audit of referenced content. It downloads and verifies every payload in the effective remote tree.

For details, see [Fsck Architecture](architecture/fsck.md) and [Remote Maintenance Inspection](architecture/remote-maintenance-inspection.md).

## Multi-Machine Usage

Each machine publishes independently through the shared vault. Sync reconciles
concurrent branches and preserves incompatible file changes as conflict files.
Run `kasumi conflicts <profile>` (or `--json`) to list preserved conflict files
grouped by canonical path, review those files, resolve the conflict cleanly with
`kasumi conflicts resolve <profile> <path> --keep-canonical` or
`--keep <artifact>` (optionally previewing with `--dry-run`), and run
`kasumi sync <profile>` to publish the result. To find which retained commit last
modified or deleted a file and restore older versions, run
`kasumi remote log <profile> <path>`, then restore a single file with
`kasumi remote get <profile> <path> <dst> --commit <id>` or an entire snapshot/folder
into an empty directory with
`kasumi remote restore <profile> [<prefix>] <dst> [--commit <id>]`.

For merge rules and conflict naming, see [History and Concurrency](architecture/history-and-concurrency.md#conflict-handling).

## Credentials and Local Machine Security

Keep Password and Password Salt in a secure record; the wizard needs the exact
same pair to enroll another machine. The local `key.bin` uses reversible masking,
not password encryption at rest. Anyone who can read it can recover the vault key.
Use BitLocker on Windows or LUKS on Linux for sensitive devices, and protect the
local account: same-user processes can access its private state. See
[Security](security.md) for key derivation, filesystem permissions, and threat models.

## Upgrading Kasumi

Kasumi does not guarantee compatibility across releases or automatically migrate
SQLite state, journals, configuration, keys, or remote formats. Use the same
release on all clients; downgrade is not a supported recovery procedure.

Before replacing binaries:

1. Read the [release notes](../RELEASE_NOTES.md) and [changelog](../CHANGELOG.md)
   for compatibility and recovery instructions before reusing existing state.
2. Complete pending Sync/recovery with the compatible executable, then stop Sync
   and maintenance on every client using the vault.
3. Independently back up synchronized files, complete profiles/local state, and
   credentials securely; preserve access to remote data and retain the old binary.
4. Preserve journals and diagnostics for partial or uncertain operations. Never
   delete SQLite, accepted state, or recovery evidence to force initialization.

Follow [Updating Kasumi](configuration-and-usage.md#updating-kasumi) to verify and
replace the binary manually.

## Automation

When running Kasumi in automated scripts, cron jobs, or task schedulers:

* **Structured Automation (`--json` and `--quiet`)**: Prefer `kasumi <command> <profile> --json` in unattended scripts to inspect `ok`, `exit_code`, and stable `error.code` (`lock_busy`, `remote_busy`, `partial_pending`, `confirmation_required`, etc.) without parsing localized text; use `--quiet` for cron/Task Scheduler jobs that want silent success and errors only.
* **Scheduled Automatic Garbage Collection**: Unattended `kasumi gc <profile>` is safe to schedule periodically (such as daily or weekly cron / Task Scheduler runs). GC checks for active remote writers or barriers read-only before mutating any control object (`error.code = "remote_busy"` and `[BUSY]` in `--log-file` when contention occurs), coordinates concurrent runs via unique barriers and a post-publish settle window, revalidates exclusivity periodically during `Apply`, and enforces a fail-safe default 6-hour grace period (`min_history_age_hours`, overridable with `--min-age <hours>`) clamped to remote `ModTime` (failing closed if remote clock time is unavailable) plus `Commit.created_at` so in-flight objects and recent unreachable commits are deferred intact even under local clock skew. Reserve `--min-age 0` for manual offline maintenance when all clients are stopped.
* **Process Exit Codes**: Handle every [documented exit code](configuration-and-usage.md#exit-codes). Code `2` means partial synchronization with pending materializations, not full success; retry once the missing content is restored. Never automatically run `resolve-missing --confirm` on pending paths without human review.
* **Single-Process Profile Lock**: `status`, `sync --dry-run`, `sync`, `fsck`, `repack`, and `gc` use an OS file lock (`profile-<name>.lock`). If an automated script attempts one of these operations while another holds that profile lock, it exits with code `1`. Remote inspection uses a separate path without this lock. Ensure scheduled jobs do not overlap.
* **Daemon or External Scheduling**: Use the built-in multi-profile `kasumi start [--autostart]` / `kasumi daemon run [--background]` (and `kasumi web` to manage profiles and run manual maintenance in the browser) for low-latency native directory watching, warm `rclone` transport sessions, and zero-walk remote polling — or use external system schedulers for standalone one-shot CLI runs (including periodic `kasumi gc`):
  * **Linux**: `cron` or user `systemd` timers (`kasumi daemon autostart install` manages a user service unit when available).
  * **Windows**: Task Scheduler (`kasumi daemon autostart install` registers a user Run key entry).
  Note that `--allow-empty-local` and manual `resolve-missing` remain explicit manual CLI actions; the daemon pauses sync with `needs_attention` if a populated profile loses its local folder or hits permanent errors.
* **Concurrency & Bandwidth Configuration**: Configure per-profile `transfer_concurrency` (`1..16`), `bandwidth_limit` (`RCLONE_BWLIMIT`), or `rclone_config` in `config.toml` / `kasumi profile edit`, or override per run with `--concurrency <1..16>` and `--bwlimit <rate>`. Without CLI or profile overrides, Kasumi uses `KASUMI_CONTENT_CONCURRENCY` (default: `8`, max: `16`).
* **Empty-Local Safety & Pre-Sync Checks**: Keep Kasumi's default protection against unmounted or accidentally wiped local folders (`empty_local_blocked`); validate ignore rules with `kasumi ignore check <profile> ...` and remote reachability/credentials with `kasumi profile test <profile>` before automating unattended jobs.

## Maintenance Cadence

Choose synchronization and audit intervals from the vault's change rate, storage
cost, and integrity requirements. Frequent synchronization reduces the time
branches can diverge but does not prevent conflicts. Fsck downloads every
referenced payload; scheduled `kasumi gc <profile>` safely reclaims aged orphans,
expired unreachable commits behind consensus retention anchors, redundant CommitVariants, and pruned
activities using its default 6-hour grace period and read-only `remote_busy`
backoff, while manual `--min-age 0` cleanups require all Sync clients to be stopped
first.

## Things Not To Do

Avoid these operational anti-patterns:

* **Do NOT manually delete raw remote objects**: Never delete files directly in the remote storage directory using cloud consoles, SFTP clients, or `rclone delete`. Kasumi manages object reachability, retention anchors, and continuity internally; deleting files manually can cause missing-content errors and break history continuity. (If commits/HEADs are ever lost, `kasumi recovery` can still recover intact self-describing K2 content objects offline.)
* **Do NOT replace binaries during an unfinished transaction**: Complete recovery before replacing the application binary. Never delete the journal to bypass recovery.
* **Do NOT rely on `key.bin` for offline protection without Full-Disk Encryption**: `key.bin` uses a reversible XOR mask and OS file permissions; always enable BitLocker or LUKS on devices containing sensitive profile keys.
* **Do NOT run concurrent normal application operations on the same profile**: `status`, `sync --dry-run`, `sync`, `fsck`, `repack`, `resolve-missing`, and `gc` use the local exclusive `profile-<name>.lock`. `remote ...` inspection does not acquire it and reports a point-in-time view.

