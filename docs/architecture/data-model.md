# Data Model and Merkle Trees

Kasumi maps physical filesystem structures into a deterministic, canonical data representation used for snapshot comparison, local accepted-state persistence, and Merkle verification.

```text
Local Filesystem
       ↓
Flat Canonical Snapshot
       ├── Merkle Hash Hierarchy ──> Root Merkle Hash
       └── Full Snapshot Record ───> Encrypted Commit
```

## The Snapshot

A `Snapshot` represents an entire synchronized directory hierarchy as a flat sequence of sorted `NodeRow` values.

Consider this filesystem directory:

```text
Documents/
├── a.txt
└── Projects/
    └── b.txt
```

Its canonical representation follows this structure:

```text
Snapshot.rows
├── ""
├── "Documents"
├── "Documents/Projects"
├── "Documents/Projects/b.txt"
└── "Documents/a.txt"
```

`Snapshot.rows` is stored in memory as a flat, contiguous, path-based, and canonically ordered array (`std::vector<NodeRow>`). Hierarchical relationships are derived purely from relative paths; operations traverse the tree without allocating pointer-linked node graphs in memory.

## NodeRow

Each `NodeRow` describes an individual file or directory:

| Field | Description |
|---|---|
| `path` | Normalized relative path within the synchronization root |
| `hash` | Content hash for files; Merkle composite hash for directories |
| `size` | File size in bytes; cumulative descendant file-content size for directories |
| `mtime` | Last observed filesystem modification time; serialized using a nanosecond-based timestamp representation |
| `is_directory` | Distinguishes directories from regular files |

* The synchronization root uses the empty path `""` and is always the first row.
* Snapshot paths are relative to the synchronization root and use `/` as the canonical hierarchy separator.
* Canonical ordering ensures directories precede their children, and siblings are sorted lexicographically.
* Empty directories have their own dedicated `NodeRow`.

Before reconciliation or publication, snapshot validation verifies:
1. Canonical root row presence, empty path `""`, and directory flag;
2. Strict component-wise lexicographical ordering and exact path uniqueness;
3. Explicit parent directory row existence for every file and subdirectory;
4. Portable logical path component validation (see [Synchronized Path Rules](../configuration-and-usage.md#synchronized-path-rules));
5. Portable Unicode case-key uniqueness preventing case-equivalent path collisions within the snapshot.

## Merkle Tree Construction

Overlaid on the logical directory tree is a cryptographic **Merkle tree**. Every leaf file possesses a content hash, and each directory node hashes the sorted composition of its immediate children:

```text
                 Root Hash
                    │
             Hash Documents
              /            \
        Hash a.txt      Hash Projects
                            │
                        Hash b.txt
```

The Merkle tree is the logical verification structure over hashes. It does not alter the fact that the underlying `Snapshot` is stored contiguously in memory as an array of `NodeRow` structs.

## File Hashes

The logical hash of a file is computed using plain BLAKE3:

```text
BLAKE3(plaintext bytes)
```

File size and `mtime` are tracked alongside the hash in `NodeRow`; neither is fed into the directory-composition hash. Encryption nonces and keyed remote identifiers are separate layers, detailed in [Security](../security.md) and [Remote Layout](remote-layout.md).

## Directory Hashes

A directory's composite Merkle hash is computed from the canonical sequence of its immediate children. For each child, its base name and lower-case hexadecimal hash are fed into BLAKE3:

```text
H(dir) = BLAKE3(
    name(child_1) || hex(hash(child_1)) ||
    name(child_2) || hex(hash(child_2)) ||
    ...
)
```

Because a subdirectory's hash already incorporates all its descendant files, changes propagate hierarchically up to the root.

## Root Merkle Hash

A change to a file content hash or to the hashed child composition propagates through ancestor directory hashes up to the root:

```text
hash(Documents/Projects/b.txt)
             ↓
hash(Documents/Projects)
             ↓
      hash(Documents)
             ↓
         Root Hash
```

The Root Hash resides in the first row of the `Snapshot`. It is derived from the canonical hierarchy of child names and content/composite hashes. Comparing two already-computed root hashes requires comparing fixed-size BLAKE3 digests in $O(1)$ time. Changes to file content hashes or to the hashed child composition propagate through ancestor directory hashes to the root.

### Merkle Trees vs. Commit DAGs

A Merkle tree represents the composition of a single point-in-time filesystem snapshot. The commit DAG records how snapshots evolve over time and under concurrency:

```text
Snapshot (Merkle Tree)
          ↓
     Commit Node
          ↓
 History Commit DAG
```

A `KCOM` v1 Commit contains a canonical Snapshot together with its parent commit IDs, `history_root`, height, authenticated timestamp metadata, canonical commit authorship (`origin` operation, persistent `machine_id`, and `machine_name` captured at creation), and a canonical `StorageManifest` (`packed_blobs` and `chunked_files`). Each file `NodeRow` records the whole-file BLAKE3 hash and size, so the logical tree can be compared across representations. The `StorageManifest` maps packed small files (`<= 256 KiB`) to a logical pack hash and member size. The reader derives the remote Pack ID and obtains the offset and auxiliary filename hint from the authenticated `KPAK` v1 member table. The manifest maps FastCDC-chunked large files (`> 8 MiB`) to their ordered sequence of `ChunkSlice` hashes and sizes, with the anchor slice stored in a self-describing `KANC` v1 anchor object (`FilePurpose::Anchor`) and non-anchor chunks stored under `FilePurpose::Chunk`. Files not listed in `StorageManifest` are stored as self-describing `KLOS` v1 loose objects (`FilePurpose::LooseFile`). Parent commit IDs connect the commit into the history DAG. Multi-parent merge resolution is detailed in [History DAG, Concurrency & Retention](history-and-concurrency.md).

## Accepted State and Observation

SQLite `StoredState` persists an accepted Snapshot, its `StorageManifest`, and its history reference, making it the [reconciliation base](local-state.md#sqlites-two-distinct-responsibilities) for the next run. The [Local Observation](local-observation.md) page owns uniform metadata scanning, persistent file-hash reuse, and full hashing.
