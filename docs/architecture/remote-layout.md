# Remote Layout and Publication (Protocol K2)

The Protocol K2 remote layout is rooted under `k2/` using 32-byte vault master key derivations with domain-separated BLAKE3 (`IdentifierPurpose::Namespace`, `kasumi/k2/id/namespace`). Lowercase hexadecimal components identify the vault namespace (`<vault-ns>`, 8 hex chars) and sub-protocol version namespace (`<v2-ns>`, 4 hex chars). Content objects (loose files, individual FastCDC chunks, `KANC` v2 FastCDC Anchors, and `KPAK` v2 Micro-Packs) live directly under `k2/<vault-ns>/` with 64-hex-character keyed identifiers.

```text
<remote root>/
  k2/<vault-ns>/
    <content-or-pack-or-anchor-id>
    commits/<commit-id>_<ciphertext-id>
    heads/<head-id>-<ciphertext-tag>
    gc/<v2-ns>/barriers/<token>
    gc/<v2-ns>/writers/<token>
    gc/<v2-ns>/probes/<token>
    activity/<v2-ns>/<20-digit-finished-at>-<event-id>
```

Commits, encrypted self-sufficient HEAD objects (`KHED` + `KRET`), writer/barrier/probe control records, activity records, Pack IDs, Anchor IDs, and Content IDs are extensionless. Commits are published at `k2/<vault-ns>/commits/<commit-id>_<ciphertext-id>`, and self-sufficient K2 HEAD objects are published at `k2/<vault-ns>/heads/<head-id>-<ciphertext-tag>` where `<ciphertext-tag>` is the first 16 hex characters of the encrypted HEAD payload digest. Because retention continuity (`KRET`) is embedded inside each authenticated HEAD object, Protocol K2 has **no separate `epochs/` namespace or independent Epoch objects**. Immutable operational activity records (`KACT`, encrypted with Protocol K2 under `FilePurpose::Activity`) live in `k2/<vault-ns>/activity/<v2-ns>/` bounded at `maximum_activity_object_count = 1024`. Normal `sync` adds zero extra remote activity objects: commit authorship rides inside `KCOM` v2, and download-only or no-op syncs are recorded locally in SQLite v2 `db.sqlite`. Unrecognized objects outside `k2/<vault-ns>/` are left untouched (`unknown-objects`). See [Best Practices](../best-practices.md).

## Physical Storage Layout: Loose Objects (`KLOS` v2), Micro-Packs (`KPAK` v2), and FastCDC Anchors (`KANC` v2)

Logical file rows in a `Snapshot` are always identified by their whole-file plaintext BLAKE3 `logical_hash` and `size`. Every uploaded content payload uses a self-describing encrypted Protocol K2 file envelope (`KASUMI\x02\x00`) whose authenticated `FilePurpose` byte makes loose files, chunks, anchors, and Micro-Packs independently recognizable without needing commits, HEADs, or `db.sqlite`:

1. **Loose Content Objects (`KLOS` v2, `FilePurpose::LooseFile`)**:
   * Medium files (`256 KiB < size <= 8 MiB`), `.kasumiignore`, and small singletons that do not meet packing thresholds are stored at `k2/<vault-ns>/<content-id>` where `<content-id>` derives from `logical_hash` (`IdentifierPurpose::Content`, `kasumi/k2/id/content`).
   * Inside `FilePurpose::LooseFile`, the plaintext carries an authenticated `KLOS` v2 prefix containing an auxiliary recovery filename hint (`aux_filename`), letting offline recovery (`kasumi recovery`) reconstruct original filenames without remote commits while preserving logical-hash content identity and deduplication.
2. **Micro-Packed Small Files (`<= 256 KiB`, `KPAK` v2, `FilePurpose::Pack`)**:
   * Sync considers files up to 256 KiB, excluding `.kasumiignore`. It sorts candidates by hash and targets 4 MiB of member data per pack (minimum 2 candidates when batch physical hashing is supported, or 16 otherwise).
   * Each pack has a canonical **Pack Hash** and is stored at `k2/<vault-ns>/<pack-id>` (`crypto::pack_identifier`, `IdentifierPurpose::Pack`), compressed and encrypted with `KASUMI\x02\x00` under `KeyPurpose::Pack` (`FilePurpose::Pack`).
   * The `KPAK` v2 member table records each member's 32-byte `logical_hash`, offset, size, and authenticated auxiliary filename hint (`aux_filename`). `StorageManifest.packed_blobs` binds the blob hash, size, and `pack_hash` inside `KCOM` v2 commits. The pack codec supports up to 65,536 members and bounds aggregate member data at 16 MiB. [Manifest types](../../include/core/history.hpp) · [Pack codec](../../src/crypto/pack.cpp)
3. **FastCDC Anchors and Chunks (`> 8 MiB`, `KANC` v2, `FilePurpose::Anchor` + `FilePurpose::Chunk`)**:
   * Uploaded files larger than `8 MiB` (`FASTCDC_FILE_THRESHOLD`) are split using deterministic Gear FastCDC with seed `KASUMI_FASTCDC_GEAR_V1` and size-tiered bounds (`256 KiB`–`4 MiB` up to `64 MiB`, `1 MiB`–`16 MiB` up to `512 MiB`, and `4 MiB`–`32 MiB` above `512 MiB`).
   * One chunk per file is deterministically chosen (`select_anchor_chunk_index`, minimum chunk digest) and embedded together with the full ordered reconstruction recipe (`aux_filename`, `file_hash`, `file_size`, `anchor_index`, `(chunk_hash, size)[]`) inside a self-describing `KANC` v2 Anchor object at `k2/<vault-ns>/<anchor-id>` (`crypto::anchor_identifier`, `FilePurpose::Anchor`).
   * All remaining distinct chunks are stored at `k2/<vault-ns>/<chunk-content-id>` (`crypto::content_identifier`, `FilePurpose::Chunk`), deduplicated across files. During offline recovery (`kasumi recovery`), `KANC` v2 objects reassemble large chunked files directly from vault storage without commits or local databases.

## Identities and Visibility

A **Commit ID** is a keyed BLAKE3 identifier of canonical Commit bytes (`KCOM` v2): the vault's immutable `history_root`, complete Snapshot, sorted parents, height, timestamp, commit authorship (`origin`, `machine_id`, `machine_name`), and canonical `StorageManifest`. A **Ciphertext ID** is BLAKE3 of one encrypted Commit payload. Random encryption nonces permit several physical ciphertext variants for one logical Commit ID. A physical K2 **HEAD** object (`KHED` + `KRET`, encrypted under `FilePurpose::Head` with `IdentifierPurpose::Head`) atomically binds `commit_id`, `ciphertext_id`, `history_root`, retention policy, `previous_steps[]`, and frontier `anchors[]`; a **logical head** is a marked Commit that is not an ancestor of another marked Commit. Old ancestral HEADs can coexist until pruned after publication.

Remote storage still sees object count, byte sizes, access timing, deduplication, opaque IDs, `<commit-id>_<ciphertext-id>` and `<head-id>-<ciphertext-tag>` object names, writer/barrier/probe objects, and the `k2/<vault-ns>/...` hierarchy. Canonical paths, directory trees, file timestamps, `history_root`, retention sequences, and auxiliary filenames stay encrypted inside AEAD payloads.

## Publication Order

The client confirms required encrypted content first (`LooseFile`, `KPAK` v2 packs, `KANC` v2 anchors + `Chunk`s). It prepares a canonical `KCOM` v2 Commit for the validated tree, observed logical heads, and immutable `history_root`, uploads or reuses an authenticated ciphertext variant, and checks its remote physical representation (`verify_commit_object` using physical hash or verified readback fallback). Only after Commit verification does it compute and seal the self-sufficient K2 HEAD (`KHED` + `KRET`) via `publish_commit` / `publish_head_scoped` and verify the HEAD object on storage.

At bootstrap, ordinary Sync creates the genesis Commit (`history_root` initialized from bootstrap inputs) and genesis HEAD (`sequence = 0`). On established vaults, Sync preserves existing retention prefixes (`DeferMultiWriter`) and adopts valid retention advancement published by `kasumi gc`. SQLite `StoredState` advances (`commit_id`, `ciphertext_id`, `history_root`, `head_object_id`, `retention_id`, `retention_sequence`) only after remote publication checks pass, then obsolete ancestral HEADs are pruned and the transaction journal is cleared. Ambiguous visibility or failed verification stops or enters [recovery](transactions-and-recovery.md).

Content, Commit, and HEAD publication reuse verified objects and scoped inventories when permitted without skipping cryptographic validation on download. Once `kasumi gc` advances retention inside newly published HEADs, older superseded Commit variants strictly behind the frontier anchors qualify for physical deletion after dual-clock (`Commit.created_at` and remote `ModTime`) grace checks. The [Transport](transport.md) page documents backend capabilities and fallbacks.
