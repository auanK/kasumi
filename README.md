# Kasumi

[![GitHub Release](https://img.shields.io/github/v/release/auanK/kasumi)](https://github.com/auanK/kasumi/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![CI Ubuntu](https://github.com/auanK/kasumi/actions/workflows/ci-ubuntu.yml/badge.svg)](https://github.com/auanK/kasumi/actions/workflows/ci-ubuntu.yml)
[![CI Windows](https://github.com/auanK/kasumi/actions/workflows/ci-windows.yml/badge.svg)](https://github.com/auanK/kasumi/actions/workflows/ci-windows.yml)

**Client-side encrypted, multi-device file synchronization over local drives, network shares, or cloud storage — with no server required.**

Kasumi is a single native binary for **Linux and Windows** (CLI, background daemon, and embedded Web UI). Devices sync through any passive shared storage — even when they are never online at the same time.

```text
Laptop ────┐
           │   Encrypted vault (no server, no global lock)
Desktop ───┼──────────────────────────────────────────────▶ Shared Storage
           │   Local path, SMB/NFS share, or rclone cloud
Work PC ───┘
```

> [!NOTE]
> **Pre-1.0 (`0.x`):** Use the same Kasumi release on all devices, protect your credentials, and keep independent backups (synchronization propagates deletions).

## Web UI

Run `kasumi web` to open the embedded interface at `http://127.0.0.1:3137/` (dark & light themes, live progress, file explorers with thumbnails, history diffs, and maintenance).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/webui-hub-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/webui-hub-light.webp">
    <img alt="Kasumi Web UI — Profile Hub" src="docs/assets/webui-hub-dark.webp" width="82%">
  </picture>
  <br>
  <img alt="Kasumi Web UI — File Explorer and Image Preview" src="docs/assets/webui-files-preview.webp" width="40.5%">
  <img alt="Kasumi Web UI — Commit History and File Diff" src="docs/assets/webui-history-diff.webp" width="40.5%">
</p>

## Features

- **End-to-end encrypted & deduplicated (Protocol v1)** — Client-side XChaCha20-Poly1305 encryption (`KASUMI\x01\x00`), Argon2id key derivation, BLAKE3 domain-separated keys/identifiers, Zstandard compression, `KPAK` v1 Micro-Packs, and `KANC` v1 FastCDC Anchors ([Security](docs/security.md)).
- **Independent offline vault recovery** — Recover loose files, Micro-Packs, and FastCDC Anchors directly from encrypted vault objects using only your storage location and credentials (`kasumi recovery` or Web UI Offline Recovery), even if commits, HEADs, profiles, and local databases are gone.
- **Bring your own storage** — Sync over local folders, external drives, SMB/NFS mounts, or 40+ cloud providers via [rclone](https://rclone.org/) (`v1.60.0+`).
- **Multi-device sync & version history** — Reconciles concurrent edits across any number of machines, preserves conflicts safely (`kasumi conflicts`), and restores older file or folder revisions (`kasumi remote restore`).
- **CLI, background daemon & Web UI** — Run on demand from the terminal or continuously with native directory watching, login autostart, and a built-in Vue 3 interface (`kasumi web`).
- **Crash-safe & auditable** — Encrypted local recovery journals resume interrupted runs safely; built-in `diagnostics`, `fsck`, `repack`, and `gc` keep vaults healthy.

Curious how Kasumi differs from Syncthing, `rclone bisync`, or `restic`/`borg`? See **[How It Compares](docs/comparison.md)**.

## Installation

Download native x86_64 packages or portable archives from **[GitHub Releases](https://github.com/auanK/kasumi/releases)**:

- **Windows:** `.msi` installer (adds `kasumi` to `PATH` and Start Menu) or portable `.zip`
- **Linux:** `.deb` (Debian/Ubuntu), `.rpm` (Fedora/RHEL), `.pkg.tar.zst` (Arch Linux), or portable `.tar.gz`

Every release includes `SHA256SUMS.txt` and GitHub build provenance attestations. See **[Getting Started](docs/getting-started.md#1-obtain-kasumi)** for package commands and checksum verification, or **[Build and Test](docs/build-and-test.md)** to compile from source.

## Quick Start

```bash
# 1. (Cloud storage only) Configure an rclone remote — skip for local/NAS paths
rclone config

# 2. Create a profile linking a local folder to your shared storage
kasumi config

# 3. Run the initial sync (let the first machine finish before adding others)
kasumi sync work

# 4. (Optional) Enable background sync at login and open the Web UI
kasumi start --autostart
kasumi web
```

To connect another machine, run `kasumi config` pointing to the same shared storage with the **exact same Password and Password Salt**, then run `kasumi sync work`. Follow the complete two-machine walkthrough in **[Getting Started](docs/getting-started.md)**.

## Documentation

Browse the **[Documentation Index](docs/README.md)** or jump directly to a topic:

| Audience | Guides |
|---|---|
| **New & everyday users** | [Getting Started](docs/getting-started.md) · [Configuration & Usage](docs/configuration-and-usage.md) · [Best Practices](docs/best-practices.md) · [Troubleshooting](docs/troubleshooting.md) |
| **Evaluators & security** | [How It Compares](docs/comparison.md) · [Security Specification](docs/security.md) · [Changelog](CHANGELOG.md) |
| **Integrators & contributors** | [HTTP API & OpenAPI](docs/http-api.md) · [Architecture](docs/architecture.md) · [Build and Test](docs/build-and-test.md) |

## Contributing & Security

Bug reports and pull requests are welcome on [GitHub Issues](https://github.com/auanK/kasumi/issues) — see [Build and Test](docs/build-and-test.md) for local setup and formatting checks. To report a security vulnerability privately, follow [SECURITY.md](SECURITY.md).

## License

Released under the [GNU General Public License v3.0](LICENSE). Third-party notices are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
