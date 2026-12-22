# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4] - 2026-12-21

### Fixed

- Share a single `rclone rcd` process across profiles with compatible configuration and shut down idle `rclone` processes after 60 seconds instead of keeping one persistent process per profile.
- Share bounded commit and remote thumbnail caches across profiles in the daemon, evict idle in-memory caches and warm observation buffers without breaking fast no-op polls, and avoid allocating an in-memory commit cache for one-shot sync runs.
- Reuse a fixed daemon worker pool, bound IPC/Web HTTP thread pools, trim SQLite cache/mmap sizing, and tune Linux glibc arenas with periodic idle memory trimming to prevent steady RSS growth.

## [0.1.3] - 2026-12-17

### Fixed

- Register the Linux tray icon when the KDE Plasma or GNOME AppIndicator watcher becomes available after the daemon starts, and restore the icon when the watcher restarts.
- Report whether the desktop has accepted the tray icon registration in the CLI and Web UI.

## [0.1.2] - 2026-12-10

### Security

- Require the original session token for Web UI authentication.
- Confirm sign-out after the daemon persists session revocation and let users retry if persistence fails.
- Reject excessively nested JSON in the Web API.
- Enforce byte limits during downloads of remote HEADs and commits, including batches.

## [0.1.1] - 2026-12-09

### Fixed

- Web UI Offline Recovery modal now fetches the full job result (`GET /v1/jobs/:id`) when the SSE status stream delivers a compact terminal summary without `result`, fixing the display of `0` recovered files / empty-result message and surfacing real SSE failure errors (with fallback to `summary`).
- Daemon SSE compact job summaries now include `duplicate_contents_deduplicated` for offline recovery jobs.
- Offline recovery now reports corrupted-header 64-hex objects as `corrupted_object` issues when scanning a flat `objects/` directory directly.
- Release smoke tests now write the ephemeral Web UI listener config to `web/web.json`.

## [0.1.0] - 2026-12-08

### Added

- Lock-free, multi-master bidirectional file synchronization across Linux and Windows over local directories, external drives, SMB/NFS shares, and `rclone` cloud remotes (`rclone >= v1.60.0`) without a dedicated server.
- Protocol v1 (`KASUMI\x01\x00`) client-side authenticated encryption (`XChaCha20-Poly1305`) with `Argon2id` key derivation or `KASUMI_MASTER_KEY` provisioning, BLAKE3 domain-separated hashing and key/identifier derivations, self-describing encrypted envelopes with authenticated auxiliary filename hints, adaptive Zstandard compression, `KPAK` v1 Micro-Packs, and `KANC` v1 deterministic FastCDC Anchors.
- Self-sufficient authenticated `KHED` v1 HEAD objects with embedded `KRET` retention continuity and permanent `history_root` commitments inside `KCOM` v1 commits.
- Independent offline vault recovery (`kasumi recovery`, daemon `/v1/recovery`, and Web UI Offline Recovery) capable of recovering `KLOS` v1 loose files, `KPAK` v1 Micro-Packs, and `KANC` v1 FastCDC Anchors directly from encrypted remote objects without profiles, SQLite databases, commits, or HEADs.
- Binary SQLite local state storage (compact `BLOB` hashes, canonical fingerprints, metadata identifiers, and `StorageManifest` payloads) with per-device local execution traceability (`local_executions`) and crash-safe encrypted recovery journals.
- Three key storage modes: OS credential vault (`vault`: Windows Credential Manager, Linux Secret Service and KWallet), local key file (`file`), and RAM-only session keys (`memory`).
- Local rename, move, and copy detection to avoid unnecessary re-uploads, alongside parallel content staging, Micro-Pack extraction, and FastCDC delta sync/restore.
- Conflict preservation for concurrent edits, edit-vs-delete, and file-vs-directory conflicts, with CLI and Web UI resolution (`kasumi conflicts`, `kasumi conflicts resolve`).
- `.kasumiignore` rule filtering with `kasumi ignore check` and `kasumi ignore init` (`default`, `dev`, `office`, and `minimal` presets).
- Upload integrity verification using native remote checksums when supported, direct filesystem reads, or streamlined ciphertext readback fallback, plus fast missing-object repair (`kasumi sync --repair`).
- Safety preflights for accidental mass deletions (`--allow-empty-local`), overlapping or unrelated profile directories, low local disk space, minimum `rclone` version, and explicit reporting of skipped symlink/reparse-point and special file paths.
- Per-profile and per-command transport controls (`--bwlimit`, `--concurrency`, `--rclone-config`).
- Background continuous sync daemon (`kasumi start`, `stop`, `pause`, `resume`, `logs`, and `kasumi daemon`) with native folder watching, remote polling, rate-limit backoff, config and Web UI credential hot-reload, memory-mode key lock/unlock, login autostart (`--autostart`), and native cross-platform system tray icon (`Shell_NotifyIconW` on Windows with Light/Dark menu support and `StatusNotifierItem` / `com.canonical.dbusmenu` via `libdbus-1.so.3` on Linux, controllable via `kasumi daemon tray` and the Web UI).
- Embedded single-binary Vue 3 Web UI (`kasumi web`, default `http://127.0.0.1:3137/`) with password login, persistent sessions, authentication event logging, neutral dark/light and folder color themes, and English / Portuguese (`pt-BR`) localization.
- Web UI Profile Hub with live sync and maintenance progress, interactive Profile Creation Wizard with `rclone` remote discovery, custom folder icon picker, and System console Offline Recovery workflow.
- Web UI local and remote file explorers with address bar, folder tree, cached snapshot browsing, image thumbnails, image/text/video previews, and single-file or snapshot restore.
- Web UI commit history with side-by-side diffs, conflict resolution, maintenance console (including `.kasumiignore` rule tester and abandoned writer/barrier cleanup), and system console (daemon state, live logs, diagnostics, autostart, tray toggle, and listener settings).
- Web UI inspection, download, and confirmed removal of unknown remote objects, plus browsing, download, restore, and deletion of saved conflict copies.
- Configurable Web UI network listener (`kasumi web listen`, `kasumi web set-password`) and documented `/v1/*` HTTP API with real-time SSE streaming and OpenAPI 3.1 specification.
- Read-only remote inspection commands: `kasumi remote summary`, `health`, `heads`, `tree`, `commits`, `commit`, `log`, `stat`, `markers`, `objects`, `orphans`, `writers`, `retention`, and `contents`.
- Non-destructive historical file and directory restore (`kasumi remote get`, `kasumi remote restore`).
- Vault maintenance tools: cryptographic verification (`kasumi fsck`), local-first pack consolidation (`kasumi repack`), missing-content cleanup (`kasumi resolve-missing`), and cooperative garbage collection (`kasumi gc` with `--dry-run`, `--min-age`, and manual `remove-writer` / `remove-barrier` recovery).
- Interactive `kasumi config` menu, profile overview (`kasumi`, `kasumi --full`), scriptable `kasumi profile` (`create`, `edit`, `clone`, `storage`, `rename`, `delete`, `test`) and `kasumi key` commands.
- Automation and diagnostics tooling: live terminal progress (speeds, ETA, stages), `--quiet`, `--lang en|pt-BR`, `--json`, timestamped `--log-file` (plain text and NDJSON), `kasumi diagnostics`, and shell completions (`bash`, `zsh`, `fish`, `powershell`).
- Native Windows x86_64 (`.msi`, `.zip`) and Linux x86_64 (`.deb`, `.rpm`, `.pkg.tar.zst`, `.tar.gz`) packages with `SHA256SUMS.txt` and GitHub build provenance attestations (`GPL-3.0-only`).

[0.1.4]: https://github.com/auanK/kasumi/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/auanK/kasumi/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/auanK/kasumi/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/auanK/kasumi/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/auanK/kasumi/releases/tag/v0.1.0
