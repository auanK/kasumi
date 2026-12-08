# Configuration and Usage

*Back to [Documentation Index](README.md) · First-time setup: [Getting Started](getting-started.md)*

This page is the complete CLI and configuration reference.

- [Profile Setup](#profile-setup) & [Configuration File](#configuration-file)
- [Core Commands](#core-commands) (`--full`, Sync modes, [Background Daemon](#background-daemon), [Embedded Web UI](#embedded-web-ui), [Maintenance Commands](#maintenance-commands), [Updating Kasumi](#updating-kasumi))
- [Remote Inspection](#remote-inspection)
- [General Options](#general-options), [Operation Output](#operation-output) & [Language Selection](#language-selection-i18n)
- [Environment Variables](#automation--environment-variables) & [Exit Codes](#exit-codes) (`--quiet`, `--json`, `--log-file`)
- [`.kasumiignore`](#kasumiignore) & [Synchronized Path Rules](#synchronized-path-rules)
- [Progress and Transfer Metrics](#progress-and-transfer-metrics) & [Upload Verification](#upload-verification)

## Profile Setup

Launch the interactive configuration wizard:

```sh
kasumi config
```

For non-interactive scripting and automation, use `kasumi profile <create|edit|clone|storage|rename|delete|test>` with `KASUMI_PASSWORD` + `KASUMI_PASSWORD2` or `KASUMI_MASTER_KEY`.

**Wizard behavior & profile lifecycle:**

- **Navigation & exit codes:** With an empty profile list, the wizard offers New and Quit. Type `:back` at a profile, path, or key-storage prompt to return to the menu. Configuration read failures return `1`; cancellation or EOF returns `130` before mutating the profile.
- **Discovery:** When `rclone >= v1.60.0` is installed, the wizard lists configured remotes from `rclone listremotes` before prompting for a destination and warns if an rclone remote prefix is missing.
- **Local states:** Each profile reports `Initialized`, `Ready`, `Pending`, `Running` (including active operation like `Running (gc)`), or `Problem`, plus the last local sync timestamp and outcome.
- **Actions:** Create, clone, edit paths, change key storage (`[s] Storage`), re-enter keys (`[k] Key`), rename, or delete.
  - *Names & paths:* Profile names allow letters, digits, `_`, or `-`; `local_dir` must be absolute.
  - *Clone:* Reuses settings and master key with fresh SQLite state (no copied history or remote data).
  - *Edit:* Updates configured paths/options without changing the master key.
  - *Rename:* Moves private profile state and OS vault entries.
  - *Delete:* Removes local config, key, and state while leaving both the synchronized folder and remote objects intact.
- **Key storage modes (`vault`, `file`, `memory`):** New profiles default to `vault` (Windows Credential Manager; Linux Freedesktop Secret Service / GNOME Keyring or KDE KWallet). Switching modes removes the key from the previous backend and requires `kasumi key <profile>` (or `[k] Key`) when entering `vault` or `file`.

See [Profile Management](architecture/profile-management.md) for state meanings and rollback boundaries, [Best Practices](best-practices.md) for daily operations, and [Troubleshooting](troubleshooting.md) for recovery.

**Credentials (Argon2id derivation):**

- **Password:** Minimum 12 characters.
- **Password Salt:** Minimum 16 characters — a reproducible, user-provided passphrase used as the Argon2id salt (not randomly generated or stored remotely). Use the exact same pair on every machine sharing a vault. See [Security Specification](security.md).

**Supported remote destinations:**

```text
D:/backup/kasumi                # Local path or mounted share (must be absolute)
/mnt/backup/kasumi
drive:kasumi/my-profile         # Configured rclone remote (<name>:<relative-root>)
s3:my-bucket/kasumi-vault
```

`drive:` and `s3:` refer to remotes configured in your external `rclone` configuration. The path after `:` must be a nonempty relative root with no `..` components and no trailing slash.

## Configuration File

Profiles are stored in `config.toml` inside Kasumi's application data directory (private profile state lives under `profiles/<name>/`):

- **Windows:** `%APPDATA%/kasumi`
- **Linux:** `$XDG_CONFIG_HOME/kasumi` or `$HOME/.config/kasumi`
- **Fallback** (if environment paths are unavailable): `.kasumi_data` in the current working directory

On Windows, prefer short synchronized and profile paths when the host's `LongPathsEnabled` policy is disabled, since internal staging paths are longer than source paths; see [path diagnostics](troubleshooting.md#windows-path-exceeds-the-supported-limit).

```toml
version = 1

[profiles.my-profile]
local_dir = "D:/Documents"
remote_dir = "drive:kasumi/my-profile"
min_history_depth = 5
min_history_age_hours = 6
key_storage = "vault"

# Optional transport, daemon, and UI controls:
# bandwidth_limit = "10M:5M"
# transfer_concurrency = 4
# rclone_config = "/path/to/custom-rclone.conf"
# watch_enabled = true
# sync_interval_seconds = 300
# paused = false
# icon = "preset:folder-blue"
```

Kasumi requires `version = 1` at the top of `config.toml` and rejects unknown fields, unsupported versions, or missing required keys rather than silently migrating them.

| Key | Required | Default / Valid Values | Purpose |
|---|---|---|---|
| `local_dir` | Yes | Absolute path | Local synchronized directory |
| `remote_dir` | Yes | Absolute local path or `<remote>:<root>` | Shared encrypted vault destination |
| `min_history_depth` | Yes | `5` (`0..4096`) | Minimum newer generations before a superseded commit can expire |
| `min_history_age_hours` | Yes | `6` | Minimum hours since supersession before a commit can expire (also default GC `--min-age`) |
| `key_storage` | Yes | `"vault"` (`vault` \| `file` \| `memory`) | Where the derived 32-byte master key is kept |
| `bandwidth_limit` | No | unset (`"10M"`, `"5M:2M"`, `"off"`) | Passed to `rclone` via `RCLONE_BWLIMIT` |
| `transfer_concurrency` | No | `8` (`1..16`) | Per-profile transfer concurrency (overrides `KASUMI_CONTENT_CONCURRENCY`) |
| `rclone_config` | No | unset (absolute file path) | Custom `rclone.conf` passed via `RCLONE_CONFIG` |
| `watch_enabled` | No | `true` | Enable native filesystem watching in the daemon |
| `sync_interval_seconds` | No | `300` (`0` to disable, or `10..86400`) | Periodic remote polling interval in the daemon |
| `paused` | No | `false` | Pause automatic daemon syncing for this profile |
| `icon` | No | `""` (OS auto), `preset:<slug>`, `custom:<hash>` | Vault icon in the Web UI |

Both `min_history_depth` and `min_history_age_hours` protect history: a superseded commit only expires once **both** thresholds are met and [`kasumi gc`](architecture/garbage-collection.md) advances the HEAD-embedded retention horizon (`KRET`) under the cooperative barrier. Ordinary `sync` never races to advance pruning retention (`DeferMultiWriter`).

## Core Commands

Use `kasumi --help` (`kasumi help`), `kasumi --help --all` (`kasumi help --all`), `kasumi version`, or `kasumi <command> --help` for the complete arguments, options and examples.

| Purpose | Command |
|---|---|
| Show local daemon and profile overview (or quickstart if empty) | `kasumi [--full]` |
| Start / stop background daemon | `kasumi start [--autostart]` / `kasumi stop` |
| View or follow live daemon logs | `kasumi logs [<profile>] [-f \| --follow] [--lines <1..1000>] [--full]` |
| Pause / resume automatic sync | `kasumi pause <profile \| --all>` / `kasumi resume <profile \| --all>` |
| Manage local profiles and automation interactively | `kasumi config` |
| Manage local profiles non-interactively | `kasumi profile <create\|edit\|clone\|storage\|rename\|delete\|test> ...` |
| Advanced background daemon controls | `kasumi daemon <run\|stop\|status\|sync\|pause\|resume\|unlock\|lock\|reload\|logs\|autostart> ...` |
| Open embedded Web UI or configure login/listener | `kasumi web [--no-open]` / `kasumi web set-password [--username <name>]` / `kasumi web listen <addr[:port]> [...]` |
| Re-enter or replace profile key | `kasumi key <profile> [--replace] [--json] [--quiet]` |
| Inspect or initialize `.kasumiignore` rules | `kasumi ignore <check\|init> <profile> ...` |
| List profile names and paths | `kasumi list [--full]` |
| Show profile settings and local traceability | `kasumi show <profile> [--full]` |
| Inspect local environment, `rclone`, and profile health | `kasumi diagnostics [<profile>]` |
| Preview the current sync plan for a profile | `kasumi status <profile>` or `kasumi sync <profile> --dry-run` |
| List preserved local conflict artifacts | `kasumi conflicts <profile>` |
| Resolve a preserved local conflict group | `kasumi conflicts resolve <profile> <path> (--keep-canonical \| --keep <artifact>) [--dry-run]` |
| Synchronize (or fast-repair missing remote objects) | `kasumi sync <profile> [--repair] [--allow-empty-local]` |
| Audit referenced payloads | `kasumi fsck <profile>` |
| Consolidate fragmented Micro-Packs | `kasumi repack <profile> [--dry-run] [--reclaim-dirty] [--full]` |
| Reclaim eligible remote storage | `kasumi gc <profile> [--dry-run] [--min-age <hours>]` |
| Resolve permanently missing content as logical deletion | `kasumi resolve-missing <profile> [--dry-run \| --confirm]` |
| Independently recover encrypted K2 vault contents without profiles/DB/history | `kasumi recovery <source> <destination> [--dry-run] [--master-key] [--full]` |
| Output shell completion script | `kasumi completion <bash\|zsh\|fish\|powershell>` |

### Verbose Output (`--full`)

`--full` expands compact summaries on supported commands:

- **Bare `kasumi` / `daemon status`**: daemon PID, loopback IPC port, pinned-RAM status, full paths, queued dirty counts, and per-profile counters.
- **`list`**: full local/remote paths and last sync timestamps.
- **`logs` / `daemon logs`**: includes background `fast_noop` / `warm_transport_*` events hidden by default.
- **`sync` / `status <profile>`**: prints every plan and pending-path item (default truncates lists over 10 items to first/last 5) and keeps per-activity progress lines.
- **`show`**: technical paths, full Commit/machine IDs, full local execution history, and raw daemon/maintenance logs (compact mode shows the last 5 non-noisy events).
- **`repack`**: full pack inventory breakdown and published Commit/height details.
- **`remote summary` / `remote log`**: full machine IDs, logical hashes, and complete activity timeline.

Preview (`sync --dry-run`) and `status` never apply changes, recover transactions, or write file-hash cache deltas ([Preview and Status](architecture/planning-and-status.md)).

### Sync Modes & Safety Preflights

- **`sync --initial`**: Requires no SQLite sidecars or unfinished transaction evidence; bootstraps empty remote history or enrolls into an authenticated vault ([Initial Sync](architecture/synchronization.md#initial-sync)).
- **`sync --audit-inventory`**: Runs Sync followed by a structural inventory audit (cannot combine with `--dry-run` or `--initial`; audit failure does not undo Sync's publication; see [Inventory Audit](architecture/synchronization.md#optional-remote-inventory-audit)).
- **`sync --repair`**: Finds missing remote objects across the effective `StorageManifest` in a single remote listing and re-uploads them from verified local copies without downloading payloads or creating a new Commit when no local changes exist (cannot combine with `--dry-run` or `--initial`; reports `data.repaired` in `--json`).
- **Preflights**: Checks free local disk space before downloads (`insufficient_disk_space`), enforces `rclone >= v1.60.0`, and blocks unexpected mass deletions when a populated profile's local directory is missing or empty unless `--allow-empty-local` is passed (`empty_local_blocked`; empty devices can still enroll by downloading).
- **Non-interactive profile management**: `kasumi profile create <name> ... [--bwlimit <rate>] [--concurrency <1..16>] [--rclone-config <path>] [--watch on|off] [--sync-interval <sec>] [--paused on|off] [--verify]` validates connectivity and credentials before publishing the profile. `kasumi profile edit <name>` supports updating or clearing those optional fields (`--clear-*`) and requires `--allow-empty-local` when relocating a populated profile to a missing/empty folder. `kasumi profile test <name>` checks connectivity and vault auth read-only.

### Background Daemon

Start the single-instance multi-profile daemon with `kasumi start [--autostart]` (or `kasumi daemon run [--foreground | --background]`), stop with `kasumi stop`, pause/resume with `kasumi pause|resume <profile | --all>`, check status with `kasumi`, and stream logs with `kasumi logs [<profile>] [-f] [--lines <1..1000>] [--full]`.

- **Directory watching & polling**: Native watchers (`ReadDirectoryChangesW` on Windows, `inotify` on Linux) with quiet-window debouncing (`3 s` debounce, `30 s` max wait), self-mutation suppression, full verification scans every `30 min`, warm `rclone rcd` sessions (evicted after `15 min` idle), zero-walk remote fast polls when local state is unchanged, and automatic `config.toml` hot-reload (`2 s`).
- **Control & security**: Holds `daemon.lock`, exposes authenticated loopback HTTP IPC via `daemon.control.json`, and writes rotating `daemon.log`. Profiles in `memory` key mode start locked and can be unlocked into OS-pinned non-swappable RAM with `kasumi daemon unlock <profile>` (cleared via `kasumi daemon lock <profile>`).
- **Autostart**: Managed via `kasumi start --autostart` or `kasumi daemon autostart <install|uninstall|status>` (override Linux target directory with `KASUMI_AUTOSTART_DIR`).
- **Lock coordination**: If a local CLI command holds `profile-<name>.lock`, automatic daemon sync waits and retries without triggering transport backoff. If the daemon holds the lock when you want to run `gc --dry-run` or `repack --dry-run`, pause the profile, run the command, and resume afterward.
- **Relative `rclone` paths**: Kasumi stores `rclone_working_dir` for `rclone` destinations so the daemon resolves backend paths consistently regardless of startup directory.

### Embedded Web UI

The daemon serves the embedded Vue 3 Web UI and browser HTTP API on `http://127.0.0.1:3137/` by default:

- **Launch & configure**: `kasumi web` starts the daemon if needed and opens the browser (`--no-open` prints the URL only). Use `kasumi web set-password [--username <name>]` to set or rotate credentials (`KASUMI_WEB_PASSWORD` for automation), and `kasumi web listen <addr[:port]> [--allow-host <host>] [--skip-host-check | --no-skip-host-check]` (or **System -> Service** in the UI) to expose it over Tailscale/LAN.
- **Sessions**: First launch without a password creates an owner-only `web-bootstrap.token` beside `config.toml`. Browser sessions persist across restarts in `web-sessions.json` (`0600`) for up to 7 days idle / 30 days total. See the [HTTP API reference](http-api.md) for `web.json` and routes.
- **Workspace views**:
  - **Profiles**: State, last sync, folders, schedule, and expandable **Technical details** (commit/device IDs and recent operations).
  - **This device**: Service status, uptime, autostart, and live logs.
  - **Profile workspace**: **Preview changes**, **Edit profile**, **Files** (Local & Vault explorers with image/video thumbnails), **History** (diffs & restore), **Conflicts**, and **Maintenance**.
- **Thumbnails**: Grid, List, and Details views share cached image/video thumbnails. On Linux, generation uses FFmpeg at `/usr/bin/ffmpeg` (with seekable `fd` protocol support, works headless); on Windows, native image and shell codecs are used.

### Maintenance Commands

- **`kasumi diagnostics [<profile>]`**: Checks `rclone >= v1.60.0`, OS, free disk space, `.kasumiignore` syntax, local profile state, active locks, journals, and key availability read-only without remote access or exposing secrets.
- **`kasumi gc <profile> [--dry-run] [--min-age <hours>]`**: Explicitly advances the HEAD-embedded retention horizon (`KRET`) when history qualifies and permanently deletes eligible orphan content, redundant commit variants, expired commits behind consensus retention anchors, and pruned activities.
  - Checks active writers/barriers read-only first (`remote_busy` backoff on contention), coordinates runs with unique per-run barriers + settle window + periodic `Apply` revalidation, and enforces a fail-safe grace period (`--min-age 0..8760`, defaulting to `min_history_age_hours`) clamped to remote barrier `ModTime` (failing closed if remote clock time is unavailable while `--min-age > 0`). Reserve `--min-age 0` for manual offline maintenance with all clients stopped.
  - `--dry-run` simulates retention advancement in memory and previews reclaimable counts/bytes read-only without writing HEADs, barriers, or activity records.
  - Inspect active controls with `kasumi remote writers <profile>`; clean up verified-dead markers with `kasumi gc remove-writer <profile> <writer-id>` or `kasumi gc remove-barrier <profile> [<barrier-id>] --confirm-abandoned` (marker age alone does not prove abandonment). See [GC operational contract](architecture/garbage-collection.md#operational-contract).
- **`kasumi repack <profile> [--dry-run] [--reclaim-dirty] [--full]`**: Consolidates loose small files and fragmented `KPAK` v2 Micro-Packs from live local files **without downloading payloads or deleting remote objects**. Stop Sync on every client and start from a clean synced workspace; pass `--reclaim-dirty` to also rewrite large (`>= 2 MiB`) fragmented packs. Old packs are reclaimed later once `kasumi gc` advances retention minimums ([Micro-Pack Repack](architecture/repack.md)).
- **`kasumi fsck <profile>`**: Downloads and cryptographically audits every payload referenced by the effective tree (runs pending transaction recovery first). Ordinary `sync` only probes content needed for its current work ([Synchronization](architecture/synchronization.md#required-content-availability)).
- **`kasumi recovery <source> <destination> [--dry-run] [--master-key] [--rclone-config <path>] [--bwlimit <rate>] [--full] [--quiet] [--json] [--log-file <path>]`**: Independently scans a Protocol K2 vault (`<source>` local path or `rclone` remote) and decrypts/verifies every self-describing content object (`KLOS` v2 loose files, `KPAK` v2 Micro-Packs, and `KANC` v2 FastCDC Anchors + chunks) into `<destination>` (a new or empty non-overlapping directory) using only your vault credentials (`KASUMI_PASSWORD` + `KASUMI_PASSWORD2`, `KASUMI_MASTER_KEY`, or `--master-key` prompt). Works with **0 configured profiles**, no SQLite database, and even when remote `commits/` and `heads/` are absent or corrupt (also available from the Hub in the Web UI).

### Updating Kasumi

Download the new installer or portable archive and its SHA-256 checksum from
[GitHub Releases](https://github.com/auanK/kasumi/releases), then
[verify the checksum and provenance attestation](getting-started.md#verify-downloads).
Read [Upgrading Kasumi](best-practices.md#upgrading-kasumi) for compatibility and
backup precautions before upgrading:

- **Native installers (in-place upgrade):** Stop active sync operations and run the verified package (`kasumi-v<version>-windows-x86_64.msi` on Windows, `sudo pacman -U kasumi-v<version>-linux-x86_64.pkg.tar.zst` on Arch Linux, `sudo apt install ./kasumi-v<version>-linux-x86_64.deb` on Debian/Ubuntu, or `sudo dnf install --nogpgcheck ./kasumi-v<version>-linux-x86_64.rpm` on Fedora/RHEL). Installers detect existing installations, report the version transition, and preserve existing profiles, local databases, and configuration. On Windows, the `.msi` attempts a graceful `kasumi stop` before replacing files and offers restarting/opening the Web UI at the end; on Linux, restart a running user daemon afterward with `kasumi stop && kasumi start`.
- **Portable archives (`.zip` / `.tar.gz`):** Stop Kasumi and replace the
  executable manually from the verified archive.

### Partial Synchronization and Explicit Data-Loss Operations

When `kasumi sync <profile>` has unresolved missing payloads required by its current work, it records pending materializations and exits with status `2`. Treat this as **partial**, not full, synchronization. If a required Content object is absent, Sync can upload it when a compatible local source matches the expected hash and size; otherwise it preserves logical state and pending evidence. A no-op does not check for or repair unrelated missing objects, even if another local copy exists; run `kasumi sync <profile> --repair` on a machine with intact local copies to discover and repair missing remote objects across the effective tree in a single listing without downloading payloads. Alternatively, restore intact bytes from a client or independent backup so they are available when a later Sync or `--repair` run needs them. Use `sync --audit-inventory` to identify broader structural absences and Fsck for payload integrity checks. Do not automatically convert status `2` into a deletion. Transport failures and LIST/PRESENCE disagreements fail the run rather than being classified as missing.

`kasumi resolve-missing <profile>` is an explicit, potentially destructive resolution path: by default it previews eligible unresolved paths with no local source and asks for interactive confirmation (`[y/N]` / `[s/N]`) before publishing logical deletions (returning exit `1` if declined or `130` on EOF/signal). Use `resolve-missing <profile> --dry-run` to inspect eligible paths read-only without mutating state, or `--confirm` for non-interactive automation after verifying pending paths. It is not a download/repair command; use it only when losing those files is an informed decision.

### Interruption and Recovery

Synchronization records phase and progress in the private `transaction.bin.enc/`
journal directory: `snapshot.enc`, `transaction.log.enc`, `confirmed.enc`, and,
during retirement, `retired.enc`. `.transactions/<id>/` separately holds staging
and backups; these workspace files are not uniformly encrypted. Preserve both
directories when recovery fails. See the [journal format](architecture/transaction-journal.md).

If synchronization is interrupted:
* Sync, Fsck, `resolve-missing` (non-`--dry-run`), `repack` (non-`--dry-run`), and GC (non-`--dry-run`) inspect the existing local transaction journal before their own work; both GC and `repack` refuse an interrupted upload (`ResumableTransaction`) so Sync finishes it first. Preview, Status, `--dry-run` modes (`repack --dry-run`, `gc --dry-run`, `resolve-missing --dry-run`), remote inspection, and manual writer/barrier maintenance do not execute journal recovery (and maintenance `--dry-run` modes inspect the journal read-only and refuse pending/invalid journals).
* Depending on the persisted phase and observed state, recovery may resume, rollback, or roll forward the transaction.
* Conflicting or indeterminate publication states are reported as recovery errors rather than assumed successful.
* Already present content objects may be reused when their identifiers and verification checks match the required content.
* A repair-only Sync uses the existing local-only transaction path: an interrupted repair may be resumed or rolled back without creating a new Commit or HEAD, and missing-source paths remain pending rather than being treated as deleted.

For the recovery state transitions, see [Transactions and Recovery](architecture/transactions-and-recovery.md).

### Concurrency & Multiple Profiles

* **Different Profiles Simultaneously**: Different profiles use separate local profile state, separate SQLite databases, and separate profile locks, and can be executed concurrently.
* **Same Profile Guard**: Running the same profile concurrently across multiple processes is prevented by an exclusive operating system file lock (`profile-<name>.lock` in Kasumi's data directory). A second process attempting to execute the same profile while the lock is held exits with an error indicating that the profile is in use. This local lock coordinates processes on a single machine and is distinct from remote multi-master writer coordination between different machines.

## Remote Inspection

These commands do not publish synchronization changes or run garbage collection. `remote get` requires a new destination file and `remote restore` reconstructs a verified snapshot or subtree into an empty non-overlapping directory. See [Remote Inspection](architecture/remote-inspection.md) for each family's data flow and failure behavior.

Use `kasumi remote --help` to choose a view, and
`kasumi remote <subcommand> --help` for its required arguments. For example:

```sh
kasumi remote summary Programming [--full]
kasumi remote tree Programming --head <commit>
kasumi remote log Programming docs/report.md [--full]
kasumi remote restore Programming docs /tmp/restored-docs [--commit <commit>] [--dry-run]
kasumi remote contents Programming --audit
```

`contents` is a structural inventory; `contents <profile> --audit` downloads and
authenticates every physically present Content object, including orphans.
Fsck instead audits referenced content and has its own checkpoint/recovery flow.
See [Content Inspection](architecture/remote-content-inspection.md).

Commit and Content selectors require 64 lowercase hex characters. `tree --head`
selects a current logical head and is required for multiple heads. `stat`, `get`,
and `restore` use the resolved effective tree by default, or an earlier retained
snapshot when `--commit <id>` is specified; `get` authenticates the requested
file and writes its explicit destination (whose parent must exist), while `restore`
reconstructs root `/` (when `<prefix>` is omitted) or a subtree into a safe, empty
directory without overwriting `local_dir`. `log` walks complete reachable history
(ignoring `cached_anchor`) to list every commit that added, modified, deleted, or
observed `<path>`. Health diagnostics are observations rather than a substitute
for a payload audit.

## General Options

```text
kasumi [--lang <code>] <command> [subcommand] [arguments] [options]
```

`--lang <code>` is the optional global prefix, before the command. Command
options follow required arguments; `--full` is available to bare `kasumi`, `list`, `logs`, `sync`, `status`, `repack`, `show`, `daemon status`, `daemon logs`, `remote summary`, and `remote log`. Network commands (`sync`, `status`, `fsck`, `gc`, `repack`, and `remote ...`) also accept per-invocation overrides `--bwlimit <rate>` and `--concurrency <1..16>` (overriding profile `transfer_concurrency` and `KASUMI_CONTENT_CONCURRENCY`). `config` and `list` take no profile.

`kasumi --help` (`-h`) shows global Help. Add `--help` or `-h` after a command,
subcommand or otherwise valid invocation for contextual Help. Help returns 0
without credentials, transport, database access or locks. `--version` (`-v`)
prints the version. Calling `kasumi` without arguments shows the local daemon
and profile overview (or a quick-start summary if no profiles are configured)
and returns 0.

Unknown or duplicate options, missing values and incompatible combinations fail
before execution with a localized diagnostic and the relevant Help command on
stderr. Quote arguments containing spaces; pass `--` before an option-looking
path (such as `--notes.txt` or `-draft.txt`) to treat following arguments as
literal operands. Unicode spelling is preserved. On Windows, native command-line arguments are
converted to UTF-8 independently of the system ANSI code page; this does not
change the domain rules for profile names or synchronized paths.

## Operation Output

Executed operations, except `config`, `list`, and `show`, print one final elapsed-time line on stdout:
`Duration: 12.614 s` (English) or `Duração: 12.614 s` (Portuguese). A monotonic
clock measures real elapsed time in seconds with three decimal places, including
success, failure, pending results and cancellation. Sync has one duration line;
internal operational metrics are separate. Help, version and invalid invocations
have no operation duration.

`list` prints only names, and `show` prints profile details; neither command nor
`config` prints elapsed-time lines. `list` and `show` errors go to stderr with a
nonzero exit code, leaving stdout empty.
Other operation messages and errors use stdout; invocation diagnostics use stderr. Interpret the [exit code](#exit-codes) with the
output; partial results are not full success.

## Language Selection (i18n)

Kasumi defaults to **English**.

To switch to **Portuguese**:
* Command line: `kasumi --lang pt-BR <command> <profile>` (or `--lang pt`)
* Environment variable: set `KASUMI_LANG=pt-BR` (or `pt`)

## Automation & Environment Variables

| Variable | Description |
|---|---|
| `KASUMI_LANG` | Sets CLI language (`en`, `pt-BR`, `pt`) |
| `KASUMI_MASTER_KEY` | Provides a 64-hex-digit master key to application/inspection operations. It does not replace the wizard's Password/Password Salt creation prompts. When the profile has a persisted key (`vault` or `file` mode), the supplied key must match the persisted key |
| `KASUMI_PASSWORD` | Provides the Password to the profile creation, `kasumi key`, or `memory`-mode credential flow (minimum 12 characters) |
| `KASUMI_PASSWORD2` | Provides the Password Salt to the profile creation, `kasumi key`, or `memory`-mode credential flow (minimum 16 characters) |
| `KASUMI_CONTENT_CONCURRENCY` | Fallback content-transfer concurrency (`1..16`, default `8`) when neither CLI `--concurrency` nor profile `transfer_concurrency` is set |
| `KASUMI_UPLOAD_VERIFICATION` | Set to `transport` to allow transport-grade remote checksums (`SHA-1`, `MD5`, `QuickXorHash`) on allowlisted `rclone` remotes; any other or unset value uses the default strong policy |
| `KASUMI_WEB_PASSWORD` | Supplies the Web UI password non-interactively for `kasumi web set-password` |
| `KASUMI_AUTOSTART_DIR` | Overrides the user autostart directory targeted by `kasumi daemon autostart` (on Linux; defaults to `$XDG_CONFIG_HOME/autostart` or `~/.config/autostart`) |

> [!NOTE]
> Master-key persistence depends on the profile's required `key_storage` setting in `config.toml` (`vault`, `file`, or `memory`; new profiles default to `vault`). In `vault` mode, the derived 32-byte master key is stored in the OS credential vault (`kasumi/<profile>`); in `file` mode, it is persisted in `profiles/<profile>/key.bin` using a reversible XOR mask and OS filesystem permissions; in `memory` mode, the key is never persisted and must be supplied via prompt, `KASUMI_PASSWORD` + `KASUMI_PASSWORD2`, or `KASUMI_MASTER_KEY` on every operation. For `vault` and `file` profiles, routine operations load the persisted key without re-verifying `KASUMI_PASSWORD` and `KASUMI_PASSWORD2`. For details on security boundaries and key storage, see [Security Specification](security.md).

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Successful operation |
| `1` | Invalid invocation or hard failure, including transport, permissions, authentication, or profile-lock errors |
| `2` | Partial synchronization: accepted metadata still has pending file materializations |
| `130` | User cancellation handled by Kasumi (SIGINT/SIGTERM) |

Treat code `2` as incomplete synchronization. Preserve pending paths, restore unavailable
content, and retry; do not turn it automatically into deletions. See
[Pending Materializations](troubleshooting.md#exit-code-2--pending-materializations).

### Quiet Mode (`--quiet`)

Pass `--quiet` after the profile (or after bare `kasumi` / `status`, `list`, `logs`, `start`, `stop`, `pause`, `resume`, `diagnostics [<profile>]`, `daemon <subcommand>`, `profile <subcommand> <profile>`, `conflicts resolve <profile>`, or `remote <subcommand> <profile>`) to suppress banners, live progress, `Duration:` lines, and non-error operational stdout on `start`, `stop`, `pause`, `resume`, `sync`, `status <profile>`, `daemon`, `conflicts`, `conflicts resolve`, `profile ...`, `fsck`, `gc`, `repack`, `resolve-missing`, and healthy `diagnostics` runs. Query commands (bare `kasumi`/`status`, `list`, `show`, `logs`, `daemon status`, `daemon logs`, `remote ...`) retain their query output without progress or duration lines (except `--quiet` on `logs`, `daemon status`, and `daemon logs` suppresses stdout cleanly with exit `0`), and errors, partial-pending lists (exit `2`), unhealthy `diagnostics` summaries, and `stderr` warnings remain visible.

### Machine-Readable Output (`--json`)

Pass `--json` on supported commands (bare `kasumi`/`status`, `list`, `show`, `logs`, `start`, `stop`, `pause`, `resume`, `diagnostics`, `key`, `daemon`, `ignore check|init`, `profile ...`, `conflicts`, `conflicts resolve`, `status <profile>`, `sync`, `fsck`, `gc <profile>`, `gc remove-barrier`, `repack`, `resolve-missing`, `remote summary`, `remote writers`, `remote stat`, `remote get`, `remote log`, and `remote restore`) to emit a single language-independent JSON object (`"schema_version": 1`) to `stdout` (with NDJSON streaming on `logs -f --json`) and empty `stderr`, suppressing banners, progress output, and localized text differences regardless of `--lang`:

- Every response includes `schema_version`, `command`, `ok`, `exit_code`, and `timestamp` (UTC ISO-8601 ending in `Z`), plus `profile`, `duration_ms`, `data`, `warning`, or `error` as applicable.
- Command `data` objects retain all raw numeric/boolean/array fields alongside a concise language-independent `summary` string (such as `"Everything in sync"` or `"3 changes | ↑ 2 (2 KB) | ↓ 1 (512 bytes)"`). On `gc`, `data` also exposes `candidate_expired_commits`, `deferred_recent_objects`, `candidate_bytes`, `removed_bytes`, `min_age_hours`, `retention_advanced`, `retention_advancement_planned`, `target_retention_sequence`, `target_retention_id`, and `planned_pruned_commits`. On `diagnostics`, `data.daemon` exposes live daemon/IPC/pinned-RAM/autostart status, and each profile exposes `ignore_file_present`, `ignore_file_valid`, `ignore_error_line`, `ignore_error_detail`, `daemon_state`, `daemon_active_stage`, `daemon_watcher_active`, and `daemon_error`. On `key`, `--json` never blocks for interactive confirmation when overwriting a different key (`error.code = "already_exists"` unless `--replace` is supplied). On `recovery`, `data` exposes `loose_files_recovered`, `pack_members_recovered`, `chunked_files_recovered`, `total_recovered_bytes`, `recovered_files`, and `issues`.
- `resolve-missing <profile> --json` without `--confirm` or `--dry-run` runs read-only and fails safely with `error.code = "confirmation_required"` and `data.resolved_paths` whenever unresolved paths exist (never blocking on `stdin`).
- Stable `error.code` values: `invalid_arguments`, `invalid_path`, `profile_not_found`, `already_exists`, `empty_local_blocked`, `lock_busy`, `remote_busy`, `credentials_required`, `credentials_invalid`, `auth_failed`, `confirmation_required`, `insufficient_disk_space`, `io_error`, `cancelled`, `partial_pending`, `audit_findings`, `transport_error`, `plan_failed`, `sync_failed`, `recovery_failed`, `fsck_failed`, `gc_failed`, `repack_failed`, `writer_removal_failed`, `barrier_removal_failed`, `inventory_audit_failed`, `remote_observation_failed`, `config_error`, `config_failure`, `storage_failure`, `ipc_failure`, `daemon_already_running`, `daemon_not_running`, `daemon_error`, `timeout`, `unsupported`, and `runtime_error`.

### Persistent Log File (`--log-file <path>`)

Pass `--log-file <path>` (or `--log-file=<path>`) on supported non-interactive commands (bare `kasumi`/`status`, `list`, `show`, `logs`, `start`, `stop`, `pause`, `resume`, `diagnostics`, `key`, `daemon`, `ignore check|init`, `profile ...`, `conflicts`, `conflicts resolve`, `sync`, `fsck`, `gc`, `repack`, `resolve-missing`, and `remote ...`) to append durable logs without interrupting terminal output:

- **With `--json`**: Appends the exact serialized JSON envelope (`timestamp`, `data.summary`, raw counts, and error codes) as one NDJSON line per invocation.
- **Without `--json`**: Appends UTF-8 plain-text entries in one atomic write per command using local timestamps with UTC offset, status tags (`[OK]`, `[WARN]`, `[PARTIAL]`, `[LOCKED]`, `[BUSY]`, `[CANCELLED]`, `[ERROR]`), command/profile target, ANSI-free compact summary (with human-readable sizes), duration (`(<seconds> s)`), and indented detail lines for pending paths, warnings, or unhealthy diagnostic items.
- The log path is validated before execution (creating missing parent directories; rejecting directories, symlinks, and unwritable targets with exit code `1` or `error.code = "io_error"` under `--json`). Passing `--help` / `-h` never creates or modifies the log file, and cryptographic keys or passwords are never logged.

## `.kasumiignore`

Create a `.kasumiignore` file in the root of the synchronized folder, or generate one with `kasumi ignore init <profile> [--preset default|dev|office|minimal] [--force] [--dry-run]`. To verify which rule matches specific files or directories (including Kasumi's reserved internal exclusions), run `kasumi ignore check <profile> [--] <path...> [--json]`. Sync skips symbolic links, Windows reparse points, and the subtrees they reference. The check reports these paths as `unsupported_link`. Rule syntax errors are also surfaced locally by `kasumi diagnostics [<profile>]`. The last matching rule takes precedence.

```text
*.tmp
!documents/important.tmp
cache/
**/draft?.txt
```

* `*` matches characters within a single path segment.
* `**` matches across directory boundaries.
* `?` matches a single character.
* Leading `/` anchors the pattern to the synchronization root.
* Trailing `/` restricts matching to directories.
* `!` negates the pattern (re-includes a path).
* `(?d)` before a pattern marks matching regular files as disposable ignored
  content, for example `(?d)*.bak`. It does not make directories disposable;
  modifier combinations and negated disposable rules are rejected.
* Lines starting with `#` are comments.

Symlinks inside the synchronization root are not traversed.
Reserved private files at the synchronization root and generated transaction artifacts are excluded from synchronization. Generated artifacts use their exact current naming pattern. The `.kasumiignore` file itself can be synchronized; changes to its local or authenticated remote version can change the effective projection used for a run. See [Local Observation](architecture/local-observation.md).

Ignored entries remain local by default. A `(?d)` file is discarded only when
reconciliation authorizes removal of its previously managed containing
directory. New local-only directories, old ignored residue, protected entries,
links, and unexpected entries are preserved. A subtree containing protected and
disposable ignored files is preserved as a whole; Kasumi does not partially
discard it. Changing a rule to `(?d)` does not trigger cleanup by itself.

The root `.kasumiignore` remains synchronized even when a broad disposable rule
matches it. Status and Preview show planned disposable-file removals without
applying them. Sync backs up each file before removal and uses its transaction
recovery path if an operation is interrupted. These safeguards detect changes
observed before final validation; they do not isolate a mutation from arbitrary
same-user filesystem writers. See [Transactions and Recovery](architecture/transactions-and-recovery.md).

## Synchronized Path Rules

Kasumi defines portable logical path rules for all entries admitted to the synchronized namespace. Entries excluded by `.kasumiignore` are not part of the synchronized namespace.

### Logical Paths and Components

* **Relative Hierarchy**: Logical paths are relative to the synchronization root and use `/` as their logical hierarchy separator.
* **Preserved Spelling**: Files and directories preserve their original UTF-8 spelling.
* **Valid UTF-8**: Each path component must contain structurally valid UTF-8.
* **Component Length**: Each path component is limited to a maximum of 255 UTF-8 bytes.
* **Disallowed Component Names**: A path component cannot be empty, `.`, or `..`.

### Prohibited Characters

A synchronized path component cannot contain:
* The ASCII characters `<`, `>`, `:`, `"`, `/`, `\`, `|`, `?`, or `*`;
* ASCII control characters `U+0000` through `U+001F`;
* The ASCII DEL character `U+007F`.

Additionally, a path component cannot end in an ASCII space (` `) or an ASCII period (`.`).

### Reserved Device Names

Device-name forms incompatible with the portable domain are rejected regardless of platform:
* `CON`, `PRN`, `AUX`, `NUL`
* `COM1` through `COM9`, as well as `COM¹`, `COM²`, and `COM³`
* `LPT1` through `LPT9`, as well as `LPT¹`, `LPT²`, and `LPT³`

This restriction applies both when the reserved device name constitutes the full component name and when it appears before an extension. For example, `CON`, `CON.txt`, `NUL.log`, `COM1.txt`, and `LPT².dat` are rejected.

### Portable Unicode Case Equivalence

Logical path spelling is preserved. However, two logical paths whose portable Unicode case keys are equal cannot coexist in the same synchronized snapshot.

The collision equivalence policy is:
* Platform-independent and locale-independent;
* Based on Unicode canonical composition and case folding (`UTF8PROC_STABLE | UTF8PROC_COMPOSE | UTF8PROC_CASEFOLD`);
* Backed by utf8proc 2.11.3;
* Defined using Unicode 17.0.0.

For example:
* `FILE.txt` and `file.txt` cannot coexist in the same snapshot;
* `Ä.txt` and `ä.txt` cannot coexist;
* `Ω.txt` and `ω.txt` cannot coexist.

Distinct names that do not collide under case folding, such as `日本.txt` and `日本2.txt`, are valid distinct paths.

Kasumi does not normalize Unicode filename spelling.

## Progress and transfer metrics

Sync, Status, and dry-run report the current planning activity, such as comparing snapshots, checking remote content, and preparing changes. Interactive output shows elapsed time when an ETA is unavailable. Known totals, such as objects checked and operations prepared, are shown as counts. While applying changes, Sync and Resolve Missing show confirmed operations out of the plan. A second line shows file or batch transfer progress and an ETA when the transfer total is known. A single checkpoint can advance the plan by several operations. FSCK, garbage collection, and remote content audits show progress against their known object totals. Redirected output uses plain stage lines and spaced progress milestones. With `--full`, Sync and Status retain more per-activity detail in the output.

Sync keeps its logical plan summary and reports the actual encoded payload bytes, physical object counts, and local reuse (verified FastCDC slices and deduplicated uploads) separately. Transfer progress and speeds appear under Applying changes. FSCK reports the logical audit totals alongside wire download bytes, physical objects downloaded, and files reassembled. Garbage collection reports live sub-stages (`CheckingControls`, `ListingRemote`, `AuthenticatingHistory` commit counts, `AnalyzingReachability`, `LoadingActivities`, `ProbingConsistency`, `RemovingObjects` with byte totals/rate/ETA, and `ReleasingBarrier`), listed remote objects, candidate breakdown (including expired commits and reclaimable bytes), deferred recent objects, and confirmed removals/reclaimed bytes. These payload measurements exclude HTTP headers and protocol control objects.


### Upload verification

Kasumi verifies every newly uploaded ciphertext object before publishing metadata or committing local state:

* **Local paths (`local` backend, including external drives and SMB/NFS mounts)**: Kasumi computes SHA-256 directly on the final destination object in a single sequential read without copying into a temporary file or decrypting. Because a mounted network share still traverses the share to read those bytes, these checks are reported under `upload_verified_filesystem` together with `upload_verification_readback_bytes`.
* **Rclone remotes (default strong policy)**: Kasumi queries the remote's capabilities lazily for allowlisted backends (`local`, `sftp`, `drive`, `dropbox`, `gcs` / `google cloud storage`, `onedrive`) and prefers **SHA-256**, **BLAKE3**, or **DropboxHash** (for loose files, `KPAK\x01` Micro-Packs, and FastCDC chunks). When a non-SHA-256 algorithm is selected, Kasumi re-verifies the staged ciphertext against the SHA-256 computed during encryption before computing the alternate hash locally. If the remote is not yet allowlisted for remote checksum verification (for example `b2`, `box`, `azureblob`, `s3`, or a cloud `alias` wrapper) or does not supply an accepted checksum for a specific object, Sync falls back to a streamlined ciphertext readback that streams SHA-256 on the downloaded encrypted bytes once without decrypting.
* **Opt-in transport-grade policy (`KASUMI_UPLOAD_VERIFICATION=transport`)**: Set `KASUMI_UPLOAD_VERIFICATION=transport` in the environment of the CLI or daemon to also accept **SHA-1**, **MD5**, and **QuickXorHash** when confirming new content uploads on allowlisted backends (useful for remotes such as **OneDrive** via `QuickXorHash`, **Google Cloud Storage** via `MD5`, or **Google Drive** / **SFTP** when `SHA-256` is unavailable). These checksums detect accidental transfer corruption and provide weaker guarantees against deliberate tampering than SHA-256. Any other or unset value uses the default strong policy. Restart the daemon after changing its environment; the setting applies process-wide across all served profiles.

History publication, preexisting/deduplicated content reuse, downloads, recovery, and `fsck` retain full AEAD authentication regardless of `KASUMI_UPLOAD_VERIFICATION`.

#### Upload verification metrics

Completed syncs expose four counters in `kasumi sync --json`, daemon job results (`/v1/jobs/{id}`), and detailed CLI summaries (`--full`):

* `upload_verified_remote_checksum`: uploaded content objects confirmed via a remote provider checksum.
* `upload_verified_filesystem`: uploaded content objects confirmed via direct sequential filesystem SHA-256 read on local/mounted paths.
* `upload_verified_readback`: uploaded content objects confirmed via ciphertext download readback (or fallback readback).
* `upload_verification_readback_bytes`: encoded bytes read back during local filesystem SHA-256 reads or download readback verification.

See [Transport and Provider Capabilities](architecture/transport.md#upload-verification-and-provider-guarantees) and [Security](security.md#upload-verification-trust-boundaries) for provider caveats and trust boundaries.
