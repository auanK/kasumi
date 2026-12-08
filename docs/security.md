# Security Specification

*Back to [Documentation Index](README.md) · Vulnerability disclosure: [SECURITY.md](../SECURITY.md)*

## Threat & Trust Model

Authenticated data establishes the integrity of the objects a client accepts. Protecting every live branch during garbage collection additionally requires a complete inventory visible across devices. A malicious provider can hide an entire branch, and a new device has no trusted checkpoint from which to detect a uniformly old view. The [vault protocol](architecture/vault-protocol.md) specifies which properties depend on the provider and on cooperative writers.

Kasumi uses symmetric authenticated cryptography to protect synchronized files and history. Clients participating in the same vault share the same 32-byte master key. Any client possessing this key holds full authority to read, decrypt, publish, and reconcile data within that vault.

The threat model distinguishes three threat scenarios:

### Threat A: Untrusted Remote Storage & Network Eavesdropping
* **Threat Profile**: The remote storage provider (cloud bucket, SFTP host, NAS share), an untrusted third party, or a network eavesdropper inspects or tampers with stored objects.
* **Mitigations & Observable Data**:
  * File content payloads (loose `KLOS` v2 objects, FastCDC `Chunk`s, `KANC` v2 FastCDC Anchors, and `KPAK` v2 Micro-Packs), commit payloads (`KCOM` v2), self-sufficient K2 HEAD objects (`KHED` + `KRET`), and `KACT` maintenance activity records are compressed in memory (where applicable) and encrypted and authenticated client-side using **XChaCha20-Poly1305** (`KASUMI\x02\x00`) before remote storage.
  * The local transaction journal is also encrypted and authenticated, but resides exclusively on local client storage and is not uploaded to remote storage.
  * Domain-separated keyed **BLAKE3** derivations (`kasumi/k2/id/*`) generate Content, Anchor, Pack, Commit, Head, RetentionAnchor, RetentionState, and Namespace identifiers. Canonical file paths, directory structure, file modification timestamps, and `StorageManifest` pack/chunk mappings reside inside encrypted Commit payloads (plus authenticated auxiliary filename hints inside loose/pack/anchor payloads for offline recovery) and are never used in plaintext as remote object names.
  * Protected payloads that fail AEAD authentication, `FilePurpose` header binding, or identifier/structural validation are rejected.
  * History continuity checks compare the observed consensus retention state inside K2 HEADs (`history_root` + `KRET`) against locally persisted state in `db.sqlite` when such state exists.
  * **Observable Metadata**: Remote storage providers cannot read authenticated plaintext file contents or the encrypted Commit/HEAD payloads without the key. They can observe the `k2/<ns8>/` namespace hierarchy, opaque 64-hex identifiers, `<commit-id>_<ciphertext-id>` and `<head-id>-<ct16>` object names, physical HEAD object presence, writer/barrier/probe objects, compressed/packed/chunked/anchor object count and size distributions, deduplication within a vault, and access/operation timing. Because Protocol K2 compresses frames with Zstandard before encryption when compression saves more than 32 bytes, encrypted object sizes reflect compressed lengths rather than raw plaintext lengths. See [Remote Layout](architecture/remote-layout.md).

### Threat B: Stolen or Offline Physical Disk
* **Threat Profile**: A physical device is lost or stolen, and an adversary gains offline read access to the local storage drive.
* **Mitigations & Limitations**:
  * Local master-key persistence depends on the profile's configured `key_storage` mode (`vault`, `file`, or `memory`):
    * In `file` mode, the local master key is persisted in `profiles/<profile>/key.bin` using a **reversible XOR mask**, not cryptographic encryption. An attacker with offline read access to the filesystem can extract `key.bin` and invert the mask with the compiled constant, obtaining the master key without needing to guess or break the Argon2id password.
    * In `vault` mode (the default for new profiles), the master key is stored in the operating system credential vault (Windows Credential Manager on Windows; Freedesktop Secret Service / GNOME Keyring or KDE KWallet on Linux) rather than `key.bin`, and its offline protection depends on the OS keyring/DPAPI encryption and login password.
    * In `memory` mode, the master key is never persisted to disk or to an OS vault and is derived in RAM on every command.
  * Even when `vault` or `memory` mode is used for the master key, synchronized working-tree files and `db.sqlite` metadata reside on the local disk in plaintext.
  * **Recommendation**: For protection of local profile data and working files against offline disk access, use OS-level Full-Disk Encryption (FDE):
    * **Windows**: BitLocker
    * **Linux**: LUKS (`dm-crypt`)
  * Kasumi does not configure or manage OS full-disk encryption.

### Threat C: Compromised Local OS Account / Malware
* **Threat Profile**: Malware or an unauthorized process executes within the security context of the authenticated local user account.
* **Mitigations & Limitations**:
  * Operating system filesystem permissions (explicit DACLs on Windows, mode `0600`/`0700` on POSIX) restrict access to the owner user account (and `SYSTEM` on Windows), preventing access from other unprivileged user accounts on the same system.
  * Filesystem permissions and unlocked OS user vaults are access control mechanisms, **not** isolation against the same OS user account. If the local user account itself is compromised, processes running as that user inherit access to unlocked OS credential vault entries, `key.bin`, and local profile state.
  * The authenticated local OS user account, the operating system, the Kasumi binary, and cryptographic libraries constitute the Trusted Computing Base (TCB). Kasumi does not defend against execution within an untrusted or compromised local host.

## Key Derivation & Local Persistence

> [!WARNING]
> In `file` mode, the persisted file `key.bin` uses a reversible XOR mask and OS filesystem permissions; it is **not** password-encrypted at rest.
> An attacker who can read `key.bin` can recover the master key directly without breaking Argon2id.
> Use `key_storage = "vault"` (the default for new profiles) to store the key in the OS credential vault, or `key_storage = "memory"` to require Password and Password Salt on every command without persisting the key.

The profile creation wizard (`kasumi config`), local key entry/replacement (`kasumi key <profile>`), and `memory`-mode runtime operations derive a 32-byte symmetric master key:

```text
Password + Password Salt
        ↓
     Argon2id
        ↓
     Master Key
```

`kasumi key <profile>` only updates the locally stored key (and asks for confirmation before overwriting a different existing key); it does **not** re-encrypt remote vault data. Rotating a compromised key requires creating a new vault (see [Compromise Recovery](#compromise-recovery)).

* **Password**: Minimum 12 characters.
* **Password Salt**: Minimum 16 characters. A reproducible, user-provided passphrase that serves as the cryptographic salt for Argon2id key derivation (not an automatically generated or stored random salt). Machines that derive the same vault master key from Password and Password Salt must use the same two inputs. A machine may instead be provisioned with the same 32-byte master key directly (`KASUMI_MASTER_KEY`).
* **Argon2id Parameters**: 64 MiB memory (65,536 1-KiB blocks), 3 passes, 1 lane. The Argon2 work area is wiped before release; ephemeral password, salt, and master-key temporary buffers in memory are wiped at defined cleanup points using `crypto_wipe`.
* **Derivation Scope**: In `vault` and `file` modes, Argon2id derives the 32-byte master key when creating a profile or running `kasumi key <profile>`, and routine operations (`kasumi sync`, `kasumi status`, etc.) load the persisted 32-byte key from the OS vault or `key.bin`. In `memory` mode, no key is persisted and every operation that requires the profile key derives it in memory from interactive prompts or `KASUMI_PASSWORD` + `KASUMI_PASSWORD2` (or loads `KASUMI_MASTER_KEY`).

### Local Key Storage Modes (`vault`, `file`, `memory`)

Each profile in `config.toml` requires `key_storage = "vault" | "file" | "memory"` (newly created profiles default to `"vault"` in the wizard):

* **`vault` (Default for new profiles)**: Persists the 32-byte master key in the OS credential vault under target `kasumi/<profile>`:
  * **Windows**: Windows Credential Manager (`CredWriteW` / `CredReadW` / `CredDeleteW` with `CRED_TYPE_GENERIC` and `CRED_PERSIST_LOCAL_MACHINE`).
  * **Linux**: Dynamically loads system shared libraries on demand via `dlopen` (verifying root ownership and non-writable permissions before loading) to communicate with the active desktop vault over D-Bus without hard binary dependencies on headless servers—using `libsecret-1.so.0` (Freedesktop Secret Service / GNOME Keyring) or `libdbus-1.so.3` (KDE KWallet `org.kde.kwalletd6` / `org.kde.kwalletd5`).
* **`file`**: Persists the 32-byte master key in `profiles/<profile>/key.bin`, obscured using a fixed, reversible byte-wise XOR mask with the `KASUMI_EDGE_SYNC_V1_MASK` constant. Applying the same operation reverses the representation; this is **not cryptographic encryption**.
* **`memory`**: Never writes the master key to `key.bin` or the OS vault. Every command requiring the key prompts on `/dev/tty` or `CONIN$` (or reads `KASUMI_PASSWORD` and `KASUMI_PASSWORD2`, or `KASUMI_MASTER_KEY`). Switching a profile's `key_storage` mode automatically deletes the key from the previously configured storage backend.
* **Access Control at Rest**: Operating system file permissions restrict read and write access to local profile directories and files:
  * **Windows**: Explicit, protected DACLs (`D:P(A;FA;;;SY)(A;FA;;;<user-sid>)`) disable inheritance and restrict access to the owner user and `SYSTEM`. Symlinks and reparse points are rejected.
  * **POSIX**: Mode `0600` for files and `0700` for private directories (`O_NOFOLLOW` and `lstat` checks reject symlinks).
* **Sensitive File Writes**: Private-file writes such as `key.bin`, `daemon.control.json`, temporary reassembled plaintext files, and the transaction journal use private handles, filesystem flushing (`FlushFileBuffers` / `fsync`), and atomic replacement/rename (`MoveFileExW` on Windows, POSIX rename). SQLite `StoredState` instead uses database transactions; see [Local Persistent State](architecture/local-state.md).
* **Daemon Session Key Arena & Loopback IPC**: When `kasumi daemon` holds active or unlocked `memory`-mode profile keys in memory, keys are stored inside dedicated OS memory pages allocated via `VirtualAlloc` + `VirtualLock` on Windows or `mmap` + `mlock` + `madvise(MADV_DONTDUMP | MADV_WIPEONFORK)` on Linux and scrubbed with `crypto_wipe` on lock, unload, or shutdown. Daemon control IPC binds exclusively to `127.0.0.1` on an ephemeral TCP port, writes connection metadata (`port`, 32-byte `X-Kasumi-Daemon-Token`, and 32-byte sealing key) to private `daemon.control.json`, validates requests with single-header `X-Kasumi-Daemon-Token` constant-time `crypto_verify32` and strict browser-CSRF header rejection (`Origin`, `Referer`, `Sec-Fetch-*`, and single loopback `Host` checks), and encrypts `/v1/unlock` master-key payloads using authenticated XChaCha20-Poly1305 bound to the target profile name.
* **Embedded Web UI & Browser Session Security**: The single-binary daemon optionally embeds compiled static Web UI assets (`KASUMI_ENABLE_WEBUI=ON`) served from loopback port `3137` by default (`web.json` `bind`/`port`/`allowed_hosts`/`skip_host_check`). Non-`/v1/*` GET/HEAD routes reject traversal/double-slash/control characters, serve the SPA strictly under `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'` with single-`Host` DNS-rebinding checks, and keep `/v1/*` API mutations guarded by single-user Argon2id authentication (`web-password.json` or single-use owner-only `web-bootstrap.token`, set via browser setup or `kasumi web set-password`), `HttpOnly; SameSite=Strict` session cookies (7-day idle / 30-day absolute timeout, persisted hashed in owner-only `web-sessions.json`), same-origin checks, `X-CSRF-Token`, and `Content-Type: application/json`. File downloads, generated thumbnails, and profile icons add `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox; default-src 'none'` (or non-framed PDF CSP for inline PDF previews); uploaded custom SVG icons are validated to reject scripts, event handlers, and active content. Non-loopback bindings in `web.json` refuse to start unless `web-password.json` is configured.

### Domain-Separated Subkeys

Keyed **BLAKE3** (`blake3_hasher_init_derive_key`) derives distinct 32-byte subkeys across isolated Protocol K2 domains:

* `LooseFile` (`kasumi/k2/key/loose`): `KLOS` v2 loose file encryption
* `Chunk` (`kasumi/k2/key/chunk`): FastCDC chunk payload encryption
* `Anchor` (`kasumi/k2/key/anchor`): `KANC` v2 FastCDC Anchor encryption
* `Pack` (`kasumi/k2/key/pack`): `KPAK` v2 Micro-Pack container payload encryption
* `History` (`kasumi/k2/key/history`): `KCOM` v2 commit DAG encryption
* `Head` (`kasumi/k2/key/head`): self-sufficient K2 `HEAD` (`KHED` + `KRET`) encryption
* `Journal` (`kasumi/k2/key/journal`): local transaction journal encryption
* `RemoteIdentifier` (`kasumi/k2/key/remote-id`): keyed identifier derivation (`Content`, `Anchor`, `Pack`, `Commit`, `Head`, `RetentionAnchor`, `RetentionState`, `Namespace`)
* `Activity` (`kasumi/k2/key/activity`): immutable `KACT` operational maintenance record encryption

Content, Anchor, Pack, Commit, Head, Retention, and Namespace identifiers also use disjoint BLAKE3 derive-key domains (`kasumi/k2/id/*`). Derived namespace components are truncated to eight hex characters (the version component to four), so namespace derivation is not a confidentiality guarantee for protocol structure. Ephemeral subkey buffers in memory are wiped at defined cleanup points using `crypto_wipe`; Kasumi does not claim to prevent all copies or swap exposure of secrets.

## Encryption Standards

File contents (`LooseFile`, `Chunk`, `Anchor`), `KPAK` v2 Micro-Packs, `KCOM` v2 commits, `K2 HEAD` objects, and `KACT` activity records use **Protocol K2 (`KASUMI\x02\x00`, `FILE_HEADER_SIZE = 57`)** with **XChaCha20-Poly1305** authenticated encryption (AEAD) via Monocypher and per-chunk **Zstandard (`zstd` level 1)** compression:

* **Authenticated Header (`57 bytes`)**: Contains the 8-byte magic `KASUMI\x02\x00`, a 1-byte `FilePurpose` tag (`LooseFile = 0`, `Chunk = 1`, `Anchor = 2`, `Pack = 3`, `History = 4`, `Head = 5`, `Activity = 6`), a random 24-byte file nonce, the 8-byte little-endian envelope plaintext size, and a 16-byte Poly1305 header authentication tag. Binding `FilePurpose` into the header's associated data makes every K2 object self-describing while preventing cross-domain substitution even if an attacker renames objects in remote storage.
* **In-Memory Chunk Compression & AEAD (`CHUNK_SIZE = 1 MiB`)**: Plaintext streams are processed in chunks of up to `1 MiB` (`1,048,576` bytes). The writer tries Zstandard level 1 in memory and can skip compression attempts on a run of incompressible frames. If compression reduces the chunk size by more than 32 bytes, the compressed payload is used (`flags = 1`); otherwise the raw uncompressed bytes are used (`flags = 0`). Each encrypted chunk prepends a 5-byte cleartext prefix (`CHUNK_PREFIX_SIZE = 5`: 1-byte `flags` + 4-byte little-endian `wire_len`), followed by the 16-byte authentication tag and then `wire_len` bytes of ciphertext. The associated data binds the header fields preceding the header MAC, the chunk index, expected plaintext length, and the five prefix bytes. Decompressed chunk lengths are verified against the expected plaintext slice size before release.
* **Loose & Anchor Auxiliary Recovery Envelopes (`KLOS` v2 & `KANC` v2)**: `LooseFile` plaintexts begin with a `KLOS` v2 header carrying an auxiliary filename hint (`<= 255` UTF-8 bytes); `Anchor` plaintexts (`KANC` v2) embed one deterministically chosen FastCDC chunk plus the full ordered `(chunk_hash, size)` reconstruction recipe and `aux_filename`, enabling offline recovery via `kasumi recovery` / `POST /v1/recovery` without commits or HEADs.
* **Micro-Pack Container Format (`KPAK` v2)**: The plaintext inside a `FilePurpose::Pack` stream starts with `KPAK` v2, entry count (`1..65,536`), a directory table of `(32-byte logical_hash, 4-byte offset, 4-byte size, aux_filename)` entries sorted canonically by `logical_hash`, and contiguous concatenated file payloads. During extraction, every requested member's bounds are checked against the pack buffer and its extracted bytes are re-hashed with BLAKE3 and verified against `logical_hash`.

Self-sufficient K2 `HEAD` objects use `KASUMI\x02\x00` under `FilePurpose::Head` with payload magic `KHED` + `KRET`. There are **no separate Epoch objects**.

The local transaction journal uses the same AEAD scheme with the Journal subkey, a random nonce, and verified format headers. The transaction journal is local and is not stored on remote storage.

The byte layout and member verification are implemented in the [file codec](../src/crypto/file_crypto.cpp) and [pack codec](../src/crypto/pack.cpp).

An authentication failure, `FilePurpose` mismatch, decompression failure, or post-decryption BLAKE3 hash mismatch causes the protected object or journal record to be rejected, and it is not accepted as synchronization state.

## Cryptographic Identifiers

| Identifier | Derivation | Purpose |
|---|---|---|
| Logical Hash | Plaintext BLAKE3 | `NodeRow` identity, FastCDC chunk logical identity, change detection, deduplication |
| Content ID | Keyed BLAKE3 (`IdentifierPurpose::Content`, `kasumi/k2/id/content`) | Opaque remote object name under `k2/<ns8>/` for loose files and non-anchor chunks |
| Anchor ID | Keyed BLAKE3 (`IdentifierPurpose::Anchor`, `kasumi/k2/id/anchor`) | Opaque remote object name under `k2/<ns8>/` for `KANC` v2 FastCDC Anchors |
| Pack Hash | Plaintext BLAKE3 over the canonical pack descriptor | Deterministic content-addressed identity of a `KPAK` v2 Micro-Pack |
| Pack ID | Keyed BLAKE3 (`IdentifierPurpose::Pack`, `kasumi/k2/id/pack`) | Opaque remote object name under `k2/<ns8>/` for a `KPAK` v2 Micro-Pack |
| Commit ID | Keyed BLAKE3 (`IdentifierPurpose::Commit`, `kasumi/k2/id/commit`) | `KCOM` v2 logical identity, parent links, and `<commit-id>_<ciphertext-id>` path |
| Head ID & Retention IDs | Keyed BLAKE3 (`Head`, `RetentionAnchor`, `RetentionState`) | Self-sufficient K2 HEAD (`heads/<head-id>-<ct16>`) and `KRET` continuity chain |
| Ciphertext ID | BLAKE3 of encrypted Commit payload | Physical Commit variant tracking |
| Physical Hash | Transport SHA-256 / BLAKE3 / DropboxHash | Post-PUT upload verification over stored ciphertext bytes |
| Namespace component | Truncated keyed BLAKE3 (`IdentifierPurpose::Namespace`) | `k2/<vault-ns>/...` remote protocol hierarchy |

Under different master keys, keyed BLAKE3 identifier derivations produce distinct namespaces and object names for the same logical input. Plaintext BLAKE3 logical hashes and Pack Hashes are never used directly as remote object names.

## History DAG Integrity

A canonical commit (`KCOM` v2) binds the vault's immutable `history_root`, Snapshot tree, parent commit IDs, tree height, creation timestamp, commit authorship (`origin`, `machine_id`, `machine_name`), and canonical `StorageManifest`. The commit ID authenticates this entire canonical serialized representation under the vault key, and the commit payload is encrypted and authenticated under `FilePurpose::History`.

Declared `machine_id` and `machine_name` provenance (also carried in encrypted `KACT` `FilePurpose::Activity` records) represents an installation-declared identifier from a client holding the vault master key, **not** individual user authentication or hardware attestation; copying the private app-data directory (`machine.id`) copies that identity. Historical records retain the machine name captured when created and never log passwords, salts, keys, or secrets.

Before accepting any commit into the local history DAG, Kasumi verifies:
* AEAD authentication tag validity and `FilePurpose::History` binding;
* Keyed Commit ID integrity and constant vault `history_root`;
* Snapshot canonical structure, ordering, hierarchy, and path constraints;
* `StorageManifest` canonical ordering, uniqueness, size bounds (`packed_blobs` entries `<= 16 MiB`; `chunked_files` slices `<= 32 MiB` each and summing exactly to `file_size`), disjointness between packed and chunked logical hashes, and consistency with the commit's live Snapshot file rows;
* Parent existence, height consistency (`height = max(parent height) + 1`), and absence of cycles;
* Timestamp non-regression along parent edges.

```text
Encrypted Commit + K2 HEAD → AEAD Auth (KCOM v2 + KHED/KRET) → Topological & Consensus Retention Validation → Local SQLite v2 State
```

The commit object is published and verified before its self-sufficient K2 HEAD (`KHED` + `KRET`) is published and verified. Authenticated K2 HEADs carry consensus retention horizons (`KRET`) and boundary anchors directly without separate Epoch objects. The cooperative writer and multi-barrier protocol checks for active synchronization writers and competing barriers (with a post-publish settle delay and periodic `Apply` revalidation) during garbage collection; it remains cooperative on passive storage and does not provide atomic distributed CAS or fencing.

## Local Filesystem Isolation

* **Windows**: Private application directories and state databases are created with explicit DACLs granting access exclusively to the current user and `SYSTEM`.
* **POSIX**: Private directories use mode `0700` and sensitive files use mode `0600`.

Internal routines reject symlinks and Windows reparse points inside private state directories. Writing configuration, master key, and journal files employs temporary files, filesystem flush (`fsync` / `FlushFileBuffers`), and atomic rename replacement.

`db.sqlite` (schema v2) persists accepted history trees, Commit, `history_root`, `head_object_id`, and retention checkpoints (`retention_id`, `retention_sequence`), pending materializations, and the file-hash cache (logical paths, hashes, sizes, timestamps, and native identities). It is not encrypted or authenticated as a whole. These local files rely on filesystem permissions and disk encryption for at-rest privacy. The `transaction.bin.enc/` directory contains encrypted journal snapshot/deltas and authenticated confirmation/retirement records used by [interruption recovery](architecture/transactions-and-recovery.md). Staging and plaintext backups under `.transactions/<id>/` are not uniformly encrypted. [Local Persistent State](architecture/local-state.md) distinguishes these authorities from caches and checkpoints.

Hash-cache fingerprint equality is a metadata optimization, not a proof of
unchanged bytes. Sync independently hashes destructive targets, but its final
validation and filesystem syscall are separate: an external same-user writer
can still race that interval, including during rollback. Kasumi supplies no
atomic filesystem snapshot or universal external-write protection. Local journal
durability depends on OS/filesystem/hardware persistence behavior and cannot
detect restoration of a complete older valid authority bundle. Preserve
independent backups; retention and GC can permanently remove the last vault copy.

## Remote Metadata Privacy

Remote storage providers observe `k2/<vault-ns>/` hierarchy and key-derived namespace components, opaque 64-hex object identifiers, `<commit-id>_<ciphertext-id>` and `<head-id>-<ct16>` names, maintenance control-object presence, object counts and sizes, deduplication/reuse patterns within a vault, and operation timing. Canonical file paths, directory hierarchy, file modification timestamps, `history_root`, retention sequences, Commit parent IDs, auxiliary recovery filenames, and Snapshot rows remain inside encrypted AEAD payloads. Provider-specific metadata may reveal further operational information outside Kasumi's payload encryption boundary.

Directory listings are treated as untrusted observations. Where publication or maintenance requires byte confirmation, Kasumi compares a remote physical SHA-256 when supported or uses a verified readback fallback; downloaded protected payloads still require cryptographic authentication. A provider-reported hash alone is not a substitute for fsck's payload audit. See [Transport](architecture/transport.md).

### Upload Verification Trust Boundaries

For newly staged ciphertext uploads, Kasumi separates two verification tiers:

* **Default strong policy**: Accepts only **SHA-256**, **BLAKE3**, or **DropboxHash** (in addition to local sequential SHA-256 verification on filesystem backends).
* **Opt-in transport policy (`KASUMI_UPLOAD_VERIFICATION=transport`)**: Also accepts **SHA-1**, **MD5**, and **QuickXorHash** on compatible `rclone` remotes to detect accidental transfer corruption and avoid redundant download traffic. These algorithms do not offer collision resistance against deliberate adversary-crafted payloads.

Provider-supplied checksums are valid confirmation only when computed over stored bytes by the provider or storage server; metadata echoed directly from client upload headers does not attest remote byte integrity. Across all policies:
1. An absent or unsupported checksum triggers verified ciphertext readback rather than failing or skipping verification.
2. A size mismatch, malformed digest, or divergent checksum always fails closed as an integrity error.
3. Newly verified uploads only optimize post-PUT upload confirmation; downloads, preexisting deduplicated objects, commits, recovery, repack, and `fsck` always enforce full XChaCha20-Poly1305 AEAD and BLAKE3 verification.

## Rollback Protection & History Continuity

Each client validates history continuity against its own local accepted state:
* The base commit in `db.sqlite` must remain reachable in the remote DAG unless an authenticated, consensus retention advancement explicitly moves the retention horizon forward (`retention_advanced` and `local_generation < anchor.height`, in which case unchanged files fast-forward from `expired_base_tree` while local edits are preserved cleanly and zero deletions are inferred from the expired base alone). Missing base commit without a qualifying retention advance fails closed with `StorageHistoryRegression`.
* The locally persisted `(history_root, retention_sequence, retention_id)` checkpoint must appear as a valid prefix of the remote consensus `KRET` chain carried by K2 HEADs (`matches_checkpoint`): `history_root` mismatch, sequence regression, same-sequence ID divergence, or incompatible prefix are rejected.
* **Newly Enrolled Clients**: A newly enrolled client without an existing local checkpoint authenticates the HEADs and `KRET` chains presented by remote storage, but cannot independently infer whether the remote storage has withheld a newer valid state it has never observed.
* **Independent Offline Recovery**: When remote history (`commits/`, `heads/`), profiles, and local databases are lost or damaged, a user possessing the storage location and credentials (`KASUMI_PASSWORD` + `KASUMI_PASSWORD2` or `KASUMI_MASTER_KEY`) can decrypt and verify self-describing K2 content objects directly via `kasumi recovery` / `POST /v1/recovery` without trusting remote history pointers.

## Compromise Recovery

Because the master key grants full authority over a vault, if a machine's key is compromised:

1. Terminate all active sync clients;
2. Revoke remote storage credentials exposed to the compromised machine;
3. Select an authenticated, trusted local copy or backup snapshot;
4. Create a new profile with a new master key and a distinct remote storage namespace;
5. Publish the verified snapshot to the new vault;
6. Re-enroll only intended client machines.
