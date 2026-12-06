# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-06

### Changed

- Remote restores download and authenticate independent objects in parallel and stage only the requested members of each Micro-Pack.
- Synchronization installs members of a single Micro-Pack in parallel, calculates FastCDC boundaries faster, and validates snapshot paths in canonical order.
- The daemon reuses the validated local frontier across idle polls while the database and its sidecars are unchanged. Metadata-only SQLite queries skip the storage manifest payload.
- Cold rclone sessions use shorter connection attempts while the RC listener starts.
- Single-object remote inspection builds only the requested report. The Web UI reuses its file-sort collator and skips shared lines in text diffs when their alignment can be preserved.

## [0.2.0] - 2026-12-06

### Added
- Native cross-platform system tray icon while the daemon runs: Windows notification area (`Shell_NotifyIconW`) with automatic Light/Dark menu theme support, and Linux `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` via `libdbus-1.so.3` (uses the default executable icon on Windows and the standard executable icon on Linux for now).
- Double-clicking the tray icon opens the embedded Web UI (`http://127.0.0.1:3137/` or the configured port, auto-starting the daemon if currently stopped from the tray).
- Right-click context menu with `Autostart` toggle, `Start Kasumi` / `Stop Kasumi`, `Open Kasumi`, `Open Config Folder`, `Show Logs`, and `Exit`.
- Persistent system tray enable/disable setting (`tray_enabled` in `daemon.json`, enabled by default) controllable from both the CLI (`kasumi daemon tray enable|disable|status`, `--no-tray` on `kasumi start` / `kasumi daemon run`) and the Web UI System Console (`POST /v1/tray`, `GET /v1/status`).

## [0.1.0] - 2026-12-05

### Added
- Lock-free, multi-master bidirectional file synchronization across Linux and Windows over local directories, external drives, SMB/NFS shares, and `rclone` cloud remotes (`rclone >= v1.60.0`) without a dedicated server.
- Client-side authenticated encryption (XChaCha20-Poly1305) with Argon2id key derivation or `KASUMI_MASTER_KEY` provisioning.
- Adaptive Zstandard compression, small-file packing (Micro-Packs), and FastCDC content-defined chunking for large-file deduplication and delta sync.
- Three key storage modes: OS credential vault (`vault`: Windows Credential Manager, Linux Secret Service and KWallet), local key file (`file`), and RAM-only session keys (`memory`).
- Local rename, move, and copy detection to avoid unnecessary re-uploads.
- Conflict preservation for concurrent edits, edit-vs-delete, and file-vs-directory conflicts, with CLI and Web UI resolution (`kasumi conflicts`, `kasumi conflicts resolve`).
- `.kasumiignore` rule filtering with `kasumi ignore check` and `kasumi ignore init` (`default`, `dev`, `office`, and `minimal` presets).
- Upload integrity verification using native remote checksums when supported, with automatic fallback.
- Crash-safe transactional recovery for interrupted syncs and resumable transfers.
- Safety preflights for accidental mass deletions (`--allow-empty-local`), overlapping or unrelated profile directories, low local disk space, minimum `rclone` version, and explicit reporting of skipped symlink/reparse-point and special file paths.
- Per-profile and per-command transport controls (`--bwlimit`, `--concurrency`, `--rclone-config`).
- Fast missing-object repair from verified local files (`kasumi sync --repair`).
- Background continuous sync daemon (`kasumi start`, `stop`, `pause`, `resume`, `logs`, and `kasumi daemon`) with native folder watching, remote polling, rate-limit backoff, config and Web UI credential hot-reload, memory-mode key lock/unlock, and login autostart (`--autostart`).
- Embedded single-binary Vue 3 Web UI (`kasumi web`, default `http://127.0.0.1:3137/`) with password login, persistent sessions, authentication event logging, neutral dark/light and folder color themes, and English / Portuguese (`pt-BR`) localization.
- Web UI Profile Hub with live sync and maintenance progress, interactive Profile Creation Wizard with `rclone` remote discovery, and custom folder icon picker.
- Web UI local and remote file explorers with address bar, folder tree, cached snapshot browsing, image thumbnails, image/text/video previews, and single-file or snapshot restore.
- Web UI commit history with side-by-side diffs, conflict resolution, maintenance console (including `.kasumiignore` rule tester and abandoned writer/barrier cleanup), and system console (daemon state, live logs, diagnostics, autostart, listener settings).
- Web UI inspection, download, and confirmed removal of unknown remote objects, plus browsing, download, restore, and deletion of saved conflict copies.
- Configurable Web UI network listener (`kasumi web listen`, `kasumi web set-password`) and documented `/v1/*` HTTP API with real-time SSE streaming and OpenAPI 3.1 specification.
- Read-only remote inspection commands: `kasumi remote summary`, `health`, `heads`, `tree`, `commits`, `commit`, `log`, `stat`, `markers`, `objects`, `orphans`, `writers`, `epochs`, and `contents`.
- Non-destructive historical file and directory restore (`kasumi remote get`, `kasumi remote restore`).
- Vault maintenance tools: cryptographic verification (`kasumi fsck`), pack consolidation (`kasumi repack`), missing-content cleanup (`kasumi resolve-missing`), and cooperative garbage collection (`kasumi gc` with `--dry-run`, `--min-age`, and manual `remove-writer` / `remove-barrier` recovery).
- Interactive `kasumi config` menu, profile overview (`kasumi`, `kasumi --full`), scriptable `kasumi profile` (`create`, `edit`, `clone`, `storage`, `rename`, `delete`, `test`) and `kasumi key` commands.
- Automation and diagnostics tooling: live terminal progress (speeds, ETA, stages), `--quiet`, `--lang en|pt-BR`, `--json`, timestamped `--log-file` (plain text and NDJSON), `kasumi diagnostics`, and shell completions (`bash`, `zsh`, `fish`, `powershell`).
- Native Windows x86_64 (`.msi`, `.zip`) and Linux x86_64 (`.deb`, `.rpm`, `.pkg.tar.zst`, `.tar.gz`) packages with `SHA256SUMS.txt` and GitHub build provenance attestations (`GPL-3.0-only`).

[0.2.1]: https://github.com/auanK/kasumi/releases/tag/v0.2.1
[0.2.0]: https://github.com/auanK/kasumi/releases/tag/v0.2.0
[0.1.0]: https://github.com/auanK/kasumi/releases/tag/v0.1.0
