# Getting Started

*Back to [Documentation Index](README.md) · Full reference: [Configuration and Usage](configuration-and-usage.md)*

This guide walks you through installing Kasumi, creating your first encrypted vault, connecting a second machine, and optionally turning on background sync and the Web UI.

Each machine keeps its own local folder and profile; the shared destination stores **encrypted objects**, not a browsable plaintext copy of your files.

> [!NOTE]
> Use the same Kasumi release on every device. Kasumi is pre-1.0 (`0.x`) and does not guarantee automatic migration across releases; see [Upgrading Kasumi](best-practices.md#upgrading-kasumi) before updating an existing setup.

---

## 1. Obtain Kasumi

Download the package or archive for your platform from **[GitHub Releases](https://github.com/auanK/kasumi/releases)** (internal executables are named `kasumi` / `kasumi.exe`):

| Platform | Package / Archive | Install command / notes |
|---|---|---|
| **Windows (Installer)** | `kasumi-v<version>-windows-x86_64.msi` | Run installer (adds to `PATH`, Start Menu shortcut, in-place upgrades; unattended `/qn` skips launching background processes) |
| **Windows (Portable)** | `kasumi-v<version>-windows-x86_64.zip` | Extract into a folder on `PATH` |
| **Debian / Ubuntu** | `kasumi-v<version>-linux-x86_64.deb` | `sudo apt install ./kasumi-v<version>-linux-x86_64.deb` |
| **Fedora / RHEL** | `kasumi-v<version>-linux-x86_64.rpm` | `sudo dnf install --nogpgcheck ./kasumi-v<version>-linux-x86_64.rpm` *(verify checksum/attestation first)* |
| **Arch Linux** | `kasumi-v<version>-linux-x86_64.pkg.tar.zst` | `sudo pacman -U kasumi-v<version>-linux-x86_64.pkg.tar.zst` (or build from [PKGBUILD](../packaging/arch/PKGBUILD)) |
| **Linux (Portable)** | `kasumi-v<version>-linux-x86_64.tar.gz` | Extract and place `kasumi` on `PATH` (dynamically linked against host `glibc`) |

Linux packages install `/usr/bin/kasumi` and `/usr/share/applications/kasumi.desktop` without starting user daemons as `root`; run `kasumi web` or `kasumi start --autostart` as your regular user.

**Cloud storage prerequisite:** Local paths and mounted shares need no extra tools. For cloud storage (`rclone` remotes), install [`rclone`](https://rclone.org/) (`v1.60.0+`) on `PATH` outside your synced folder and configure your remote with `rclone config` on each machine.

See [Updating Kasumi](configuration-and-usage.md#updating-kasumi) when upgrading an existing installation, or [Build and Test](build-and-test.md) to compile from source.

### Verify Downloads

Every official release ships with per-file `.sha256` sidecars, a consolidated `SHA256SUMS.txt`, and GitHub build provenance attestations (artifacts are not currently Authenticode/GPG signed).

<details>
<summary>Show SHA-256 checksum &amp; GitHub provenance verification commands</summary>

**Linux (`.pkg.tar.zst`, `.deb`, `.rpm`, or `.tar.gz`):**

```sh
sha256sum -c kasumi-v<version>-linux-x86_64.deb.sha256
# Or verify against the consolidated file:
sha256sum -c --ignore-missing SHA256SUMS.txt
```

**Windows PowerShell (`.msi` or `.zip`):**

```powershell
$pkg = 'kasumi-v<version>-windows-x86_64.msi' # or .zip
$expected = ((Get-Content ".\$pkg.sha256" -Raw) -split '\s+')[0].ToLowerInvariant()
$actual = (Get-FileHash ".\$pkg" -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'SHA-256 mismatch; do not install or extract.' }
```

**Build provenance via [GitHub CLI](https://cli.github.com/) (`gh`):**

```sh
gh attestation verify kasumi-v<version>-linux-x86_64.deb --repo auanK/kasumi
gh attestation verify kasumi-v<version>-windows-x86_64.msi --repo auanK/kasumi
```

</details>

<details>
<summary>Optional: Shell completions &amp; Windows long-path note</summary>

- **Shell tab-completions:**
  ```sh
  source <(kasumi completion bash)   # also supports zsh, fish, powershell
  ```
- **Windows path lengths:** Kasumi embeds a `longPathAware` manifest, but long Win32 paths also require Windows `LongPathsEnabled`. If that policy is disabled, keep synchronized and profile paths short because internal staging adds subdirectories. See [Windows path diagnostics](troubleshooting.md#windows-path-exceeds-the-supported-limit).

</details>

---

## 2. Choose Shared Storage

Pick a dedicated destination accessible from every machine you want to sync:

- **Local drive or mounted share:** an absolute path such as `/mnt/share/kasumi/vault` or `D:/backup/vault`.
- **Configured `rclone` remote:** `<remote>:<relative-path>`, such as `drive:kasumi/vault` or `s3:my-bucket/vault` (nonempty relative root, no `..`, no trailing slash).

Both machines must point to the same underlying storage (mount paths or local `rclone` remote names can differ). Keep plaintext files and independent backups outside this destination, and never edit Kasumi's remote objects manually.

---

## 3. Create the First Profile (Machine A)

Create (or choose) the local folder you want to sync on Machine A, then run the interactive wizard (for scripted setup, use `kasumi profile create ... --verify`):

```sh
kasumi config
```

Select **New (`n`)** and enter:

1. **Profile name:** e.g. `work` (letters, digits, `_`, or `-`).
2. **Local directory:** absolute path, e.g. `/home/user/documents` or `D:/Documents`.
3. **Remote directory:** the shared destination from Step 2 (configured `rclone` remotes are listed automatically when detected).
4. **Key storage mode:** press Enter for `vault` (OS credential manager — recommended), or choose `file` (`profiles/<profile>/key.bin`) or `memory` (prompted on every command).
5. **Password:** at least 12 characters.
6. **Password Salt:** a separate passphrase of at least 16 characters.

> [!IMPORTANT]
> **Save your Password and Password Salt securely.** Kasumi derives the 32-byte master key reproducibly via Argon2id and never stores the salt on the remote. You need the **exact same pair** to enroll another machine; if all copies of the key and credentials are lost, the vault cannot be recovered. See [Security](security.md) and [Backups](best-practices.md#backups).

---

## 4. Preview and Run the Initial Sync (Machine A)

Optionally test connectivity with `kasumi profile test work`, then preview planned changes read-only:

```sh
kasumi status work
```

`status` (and `sync --dry-run`) never modifies local files, remote storage, or pending transactions. Pass `--full` to list every item. When the plan looks right:

```sh
kasumi sync work
```

> [!TIP]
> **Bootstrap from one machine first.** Let Machine A finish initializing an empty destination and accepting the initial history before running Sync on Machine B. If interrupted, simply rerun `kasumi sync work` on Machine A.

Check the exit code: `0` means complete success; `2` means **partial synchronization** with pending materializations (see [Exit Code 2](troubleshooting.md#exit-code-2--pending-materializations)).

---

## 5. Connect a Second Machine (Machine B)

1. Create a local folder on Machine B (start with an empty folder if you only want to pull Machine A's files).
2. Run `kasumi config`, choose **New (`n`)**, and point to Machine B's local path and the same shared storage.
3. Enter the **exact same Password and Password Salt** used on Machine A. No SQLite files need to be copied.
4. Preview and sync:

```sh
kasumi status work
kasumi sync work
```

Kasumi authenticates the remote history and decrypts your files locally. If Machine B's folder already contains files, they merge bidirectionally — inspect `kasumi status work` first.

---

## 6. Turn On Continuous Sync & Web UI (Optional)

You can keep running `kasumi sync work` on demand, or start the background daemon with login autostart and open the embedded Web UI (`http://127.0.0.1:3137/`):

```sh
kasumi start --autostart
kasumi web
```

On first launch without a browser password configured, the daemon generates a single-use `web/bootstrap.token` in your Kasumi configuration directory (or set a password directly from the terminal with `kasumi web set-password`).

### Next Steps

- Exclude build artifacts, caches, or temporary files with [`.kasumiignore`](configuration-and-usage.md#kasumiignore) (`kasumi ignore init work`).
- Review conflict resolution, backups, and maintenance (`fsck`, `repack`, `gc`) in [Best Practices](best-practices.md#multi-machine-usage).
- Look up any flag, `config.toml` option, or JSON output format in [Configuration and Usage](configuration-and-usage.md).
