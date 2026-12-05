# How Kasumi Compares

*Back to [Documentation Index](README.md) · [Project Overview](../README.md)*

Kasumi is designed for **client-side encrypted, multi-device bidirectional synchronization over passive shared storage** — without running a dedicated server or requiring devices to be online at the same time.

## Feature Matrix

| Capability | **Kasumi** | **Syncthing** | **`rclone bisync`** | **`restic` / `borg`** |
|---|---|---|---|---|
| **Primary model** | Multi-master bidirectional sync | Multi-master P2P sync | 2-path bidirectional sync | Snapshot backup & restore |
| **Syncs when devices are offline at different times** | Yes (passive shared storage) | No (requires an online peer or always-on node) | Yes (`rclone` remotes) | Yes (passive storage) |
| **Multi-device (`3+` clients) reconciliation** | Yes (immutable Commit DAG) | Yes (P2P sync protocol) | Not designed for it (pairwise state) | N/A (backup snapshots) |
| **Built-in client-side AEAD encryption** | Yes (XChaCha20-Poly1305) | TLS in transit; optional untrusted device | Optional via separate `crypt` remote | Yes |
| **Content-defined chunking & deduplication** | Yes (FastCDC + Micro-Packs) | Block-level delta transfer | No | Yes |
| **Crash-safe transaction recovery** | Yes (encrypted local journal) | Continuous daemon reconciliation | No (`--resync` after interrupted state) | Append-only repo transactions |
| **Execution mode** | Optional (real-time daemon or on-demand CLI) | Required (continuous daemon) | On-demand / external scheduler | On-demand / external scheduler |

## When Kasumi Is a Good Fit

- You want **two or more devices** to stay in sync through cloud storage (Google Drive, OneDrive, S3, Dropbox, SFTP, etc.) or a NAS/SMB share **without trusting the storage provider** with plaintext files or filenames.
- Your devices are **often offline at different times** (for example, a laptop and a desktop that are rarely powered on simultaneously), so pure P2P sync would need an always-on intermediary node.
- You want the choice between **on-demand CLI runs** (`kasumi sync`) and an **optional background daemon with a local Web UI** (`kasumi start` / `kasumi web`).

## When Another Tool May Fit Better

- **Syncthing:** Best when your devices are online at the same time on LAN/WAN and you want direct peer-to-peer transfers with zero cloud storage costs.
- **`rclone bisync`:** Best when you want plaintext files directly browsable in your cloud provider's web UI or mobile apps (Kasumi stores encrypted opaque objects, not browsable plaintext files).
- **`restic` / `borg`:** Best when your primary goal is **long-term immutable backups**. Synchronization propagates deletions; Kasumi's retained history does not replace independent backups ([Best Practices](best-practices.md#backups)).
