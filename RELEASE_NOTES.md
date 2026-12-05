# Kasumi v0.1.0

First public release of Kasumi — client-side encrypted, multi-master bidirectional file synchronization over local paths, network shares, and `rclone` remotes (`rclone >= v1.60.0`), with no dedicated server.

## Highlights

- Lock-free multi-master bidirectional sync across Linux and Windows over local folders, SMB/NFS shares, and `rclone` cloud backends, with rename/move/copy detection, `--bwlimit`/`--concurrency` controls, and upload checksum verification.
- Client-side encryption (XChaCha20-Poly1305 + Argon2id or `KASUMI_MASTER_KEY`), adaptive Zstandard compression, small-file packing (Micro-Packs), and FastCDC large-file deduplication.
- Flexible key storage via OS credential vault (Windows Credential Manager, Linux Secret Service / KWallet), local key file (`file`), or RAM-only session keys (`memory`).
- Crash-safe transactional recovery, `.kasumiignore` rules (`kasumi ignore check/init`), mass-deletion and profile-path safety guards (`--allow-empty-local`), explicit skipped-path reporting for symlinks/special files, and conflict preservation with in-place resolution (`kasumi conflicts`).
- Continuous background daemon (`kasumi start`, `stop`, `pause`, `resume`, `logs`, `daemon`) with native folder watching, remote polling, config and Web UI credential hot-reload, memory-mode key lock/unlock, and optional login autostart (`--autostart`).
- Embedded single-binary Web UI (`kasumi web`) with password login, neutral dark/light themes, `en`/`pt-BR` localization, profile setup wizard, live progress, local/remote file & snapshot explorers, thumbnails, image/text/video previews, side-by-side diffs, conflict resolution and saved conflict copies, maintenance console with inspection and recovery of unknown remote objects, configurable listener (`kasumi web listen`), and `/v1/*` HTTP API with SSE streaming.
- Read-only remote inspection (`kasumi remote summary`, `health`, `tree`, `commits`, `log`, `stat`, `objects`, `orphans`, `epochs`, `contents`) and non-destructive historical restore (`kasumi remote get`, `restore`).
- Cooperative vault maintenance: cryptographic integrity check (`kasumi fsck`), pack consolidation (`kasumi repack`), missing-object repair (`kasumi sync --repair`), missing-content cleanup (`kasumi resolve-missing`), and garbage collection (`kasumi gc` with `--dry-run` and `--min-age`).
- Interactive `kasumi config` and scriptable `kasumi profile` / `key` / `diagnostics` commands, live terminal progress, `--json`, `--log-file`, shell completions (`bash`, `zsh`, `fish`, `powershell`), and native Linux/Windows installers (`.deb`, `.rpm`, `.pkg.tar.zst`, `.tar.gz`, `.msi`, `.zip`) with `SHA256SUMS.txt` and build attestations.

**Full Changelog:** https://github.com/auanK/kasumi/blob/v0.1.0/CHANGELOG.md
