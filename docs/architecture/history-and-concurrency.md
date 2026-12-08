# History DAG, Concurrency, and Retention

Remote history records publications as immutable commits. Each commit records canonical parent commit IDs, allowing clients to reconstruct ancestry and identify concurrent branches. Commits loaded from remote storage are cryptographically authenticated before resolution.

## Commit Anatomy

A `Commit` contains:

* `history_root`: Permanent immutable vault history identifier bound into `KCOM` v2 and checked across every commit and K2 HEAD in the vault.
* `tree`: Canonical Merkle Snapshot of the entire synchronized directory.
* `parents`: Sorted, unique canonical commit IDs.
* `height`: Maximum height of parents + 1.
* `created_at`: Unix creation timestamp included in the authenticated commit payload.
* `authorship`: Authenticated commit provenance recording origin (`sync`, `repack`, `resolve-missing`, or `unknown`), persistent `machine_id` (16 bytes), and `machine_name` captured at commit creation, serialized as part of `KCOM` v2.
* `storage_manifest`: Canonical `StorageManifest` mapping packed logical file hashes to logical pack hashes and member sizes (`packed_blobs`) and FastCDC-chunked logical file hashes to ordered chunk lists (`chunked_files`), serialized as part of `KCOM` v2. Every manifest entry is validated against the commit's live Snapshot file rows (`size` consistency, canonical sorting, disjointness between packed and chunked entries, and slice bounds). When resolving multiple concurrent heads, `resolve` deterministically merges and filters the heads' `StorageManifest` entries against the resolved Snapshot (`filter_and_merge_storage_manifests`).

The genesis commit, `C0`, has zero parents and height 0. Subsequent commits reference their ancestor publication(s) and must preserve the same `history_root`.

## Physical K2 HEAD Objects vs. Logical Heads

* A **Physical K2 HEAD object** (`k2/<vault-ns>/heads/<head-id>-<ct16>`) is an authenticated `FilePurpose::Head` object containing `KHED` + `KRET`. It atomically binds a `Commit ID` + `Ciphertext ID`, `history_root`, and the authenticated retention continuity state.
* A **Logical head** is a marked Commit in the DAG that is not an ancestor of any other marked Commit.

Ancestral physical HEAD objects may temporarily linger during pruning windows. For example, HEADs for `C0`, `CA`, and `CB` might coexist physically even though `C0` is already an ancestor of the other two. In this scenario, `C0` is an ancestral HEAD, while the active logical heads are `{CA, CB}`.

## Linear vs. Concurrent History

Successive serial publications form a simple chain:

```text
C0 ──> C1 ──> C2
```

When Machine A and Machine B synchronize concurrently from `C0`:
* Machine A publishes `CA`;
* Machine B publishes `CB` before observing `CA`:

```text
       CA
      /
C0 ──┤
      \
       CB
```

Each publication is immutable and establishes its own HEAD marker. Neither publisher overwrites the other. Both publications remain represented by their HEAD markers and can appear as separate logical heads until a later publication makes them ancestors.

Commit publication does not require an exclusive global synchronization lock that serializes all clients. Multiple writers can publish distinct immutable commits and HEAD markers. Normal publication also does not depend on a remote Compare-And-Swap primitive. Writer markers and the GC barrier are separate maintenance coordination mechanisms and do not serialize ordinary synchronization writers.

## Merge Base & Three-Way Reconciler

### Cached anchors and scoped observation

The client's accepted Commit can supply a `cached_anchor`: its already accepted
Snapshot and height bound history loading without rereading that tree's entire
ancestry. Scoped observation limits remote discovery to the HEADs and ancestry
needed for the current view; it still authenticates newly loaded history.
On backends with native batch GET support, scoped HEAD discovery reads and authenticates physical K2 HEAD objects (`KHED` + `KRET`) concurrently. All reads finish before using their results, including on failure or cancellation; other backends remain sequential. An unchanged consensus retention prefix permits considering the `cached_anchor` shortcut; an advanced retention frontier uses the consensus authenticated anchors instead.

The cached anchor is usable only when the loaded graph proves linkage back to
that anchor for every loaded branch. Seeing the anchor's own physical HEAD is
insufficient. If A and B publish sibling commits from P, A's cached commit is not
an ancestor of B's commit. Truncating at A would hide the common ancestry needed
to resolve the siblings. When linkage cannot be established, loading retries
without the cached anchor, obtaining the complete ancestry needed by the retained
history view. This fallback applies to scoped observation as well as full
inventory loading; it does not treat the siblings as corruption or serialize
their publishers.

The authenticated branches are then resolved by the merge-base rules below.
This history frontier is distinct from the file-hash cache and cannot bypass
ancestry validation. Within a command, stabilization reobservation can reuse the
previously authenticated `Commit ID -> Ciphertext ID` variant addresses when the
observed HEAD object set and consensus retention are unchanged, rereading and re-authenticating
the physical objects in bounded batches without per-ancestor prefix listings.

### Selecting the merge base

When a client observes multiple concurrent heads (`CA` and `CB`), it traverses ancestry to determine their merge base:

1. Compute common ancestors of all active logical heads;
2. Remove any common ancestor that is an ancestor of another common ancestor (dominated ancestors);
3. The remaining commits are the best common ancestors (the maximal elements under the ancestry partial order);
4. If exactly one best common ancestor exists, Kasumi selects it as the **merge base**;
5. If several incomparable best common ancestors exist, reconcile all of them into an in-memory **virtual merge base**. Find their own best common ancestors until a unique base is reached, then apply the existing snapshot/conflict merge rules to each layer from oldest to newest. No virtual commit or identifier is published.

Conflict variants retain the real source commit IDs used by the existing naming rules. Later deletions are compared against the reconstructed base, including earlier conflict artifacts; a file absent from every current head cannot be resurrected from that base. Only conflicts introduced while reconciling the current heads set `has_conflicts`.

The virtual base also retains uncertain original conflict paths (and descendants of structural conflicts). Equality with its arbitrary principal variant does not prove a head left that path unchanged: when heads disagree there, every head contributes its choice to the conflict rules. Agreement clears that uncertainty. Generated conflict artifact names are not themselves marked uncertain, so deleting an otherwise unchanged artifact still applies normally.

Virtual reconciliation uses at most 32 bases per layer and 262144 ancestor visits. It is iterative and returns `LimitExceeded` when those bounds are exceeded. If the authenticated loaded frontier omits the common ancestry needed to reconcile its bases, resolution still stops with `AmbiguousMergeBase`. Missing history is never invented.

Commit height is structural metadata and is not sufficient to order incomparable commits causally.

```text
C0 → CA: Mutations on branch A
C0 → CB: Mutations on branch B
```

When the observed heads have a unique or safely reconstructed virtual merge base and the resulting snapshot is structurally valid, a client can reconcile the observed branches and publish the resulting state. Changes on independent paths (such as Machine A modifying `docs/` while Machine B modifies `src/`) are combined in the merged snapshot without generating conflict artifacts.

## Multi-Parent Merge Commits

When publishing the resolution, the client generates a merge commit `CM`:

```text
       CA
      /  \
C0 ──┤    ├──> CM
      \  /
       CB
```

`CM.parents = {CA, CB}` in canonical order. Relative to the heads observed when `CM` was prepared, publishing `CM` makes `CA` and `CB` ancestors of the merge commit. If no additional concurrent publication introduces another branch, `CM` becomes the sole logical head.

## Conflict Handling

A multi-head condition is not itself a file conflict. Conflict preservation is required when active branches contribute incompatible states for the same canonical path or path structure.

### Remote Branch Conflicts

When resolving competing remote heads, the remote reconciler deduplicates identical variants, orders distinct variants deterministically, keeps one applicable variant at the canonical path, and preserves additional non-absent variants under deterministic conflict paths:

```text
<path>.kasumiconflict_<first 12 chars of source head commit ID>
```

If that candidate conflict path is already in use by another row, Kasumi appends `.1`, `.2`, and so forth until an unused path is found.

### Local/Remote Conflicts

When a file has been modified both locally and remotely relative to the reconciliation base, observed filesystem modification timestamps (`mtime`) provide a deterministic resolution rule:
* The local file keeps the canonical path only when its observed `mtime` is strictly greater than the remote `mtime`; the remote variant is materialized as `<path>.kasumiconflict_remote`.
* Otherwise (including equal timestamps), the remote file keeps the canonical path, and the local file is renamed to `<path>.kasumiconflict_local` and uploaded.

When one branch deletes a file while another modifies it, the non-absent modified content is retained.

## HEAD-Embedded Retention Horizons (`KRET`)

As history accumulates, authenticated **retention continuity (`KRET`)** carried inside every K2 HEAD establishes a pruning horizon without separate Epoch objects:

| Field | Description |
|---|---|
| `history_root` | Immutable permanent identity of the shared vault history |
| `policy` | Minimum retention depth and minimum retention age parameters |
| `previous_steps` | Ordered continuity chain of `(policy, anchor_commitment)` commitments verified via keyed BLAKE3 (`IdentifierPurpose::RetentionState`) |
| `current_frontier` | Set of retained boundary anchor commits (`commit_id`, `height`) committed via `IdentifierPurpose::RetentionAnchor` |

### Default Retention Policy
```text
min_history_depth = 5 commits
min_history_age_hours = 6 hours
```

A Commit reaches the pruning boundary only when **both** minimum retained depth and minimum superseded age are satisfied under protected DAG rules:

* **Depth in a multi-head DAG**: `shortest_depth` is computed via breadth-first search (in parent edges) starting at distance `0` from all current logical heads and all validly marked commits. Only commits with `shortest_depth >= min_history_depth` qualify.
* **Age since supersession (not file `mtime`)**: A commit's age runs from when it was superseded (`superseded_at = max(child.created_at)` across its direct children in the observed DAG), compared against the trusted reference clock `min(local_now, barrier_remote_now)` (or `min(local_now, newest_reachable_head_created_at)` during `--min-age 0` runs without backend metadata). Filesystem `mtime` inside `Snapshot` never triggers commit expiration, so an unchanged file created years ago that remains present in the live snapshot stays protected forever; conversely, an old commit replaced minutes ago remains protected for `min_history_age_hours` from the replacement commit's timestamp.
* **Merge-base and branch protection**: When multiple unreconciled logical heads exist, the planner computes their common merge-base closure (`merge_closure`) and protects every commit needed to reconcile those branches, along with marked commits and the collector's locally accepted base commit (`protected_commit_ids`). Every surviving unmerged branch tip stays at depth `0` with all objects needed to reconstruct its snapshot intact.
* **Distinct from GC physical grace**: Version retention age (`min_history_age_hours` in the `KRET` policy) governs when superseded commits lose retention protection; GC's physical deletion grace (`--min-age`, defaulting to `min_history_age_hours`) separately defers physical removal of orphaned objects, redundant variants, and expired commits from storage.

When loading remote HEADs (`select_retention_consensus`), clients verify that every HEAD shares the vault's `history_root` and that shorter `KRET` chains are exact prefixes (`is_compatible_prefix`) of longer chains, selecting the unique longest chain. If two heads carry divergent steps at the same index or differing `history_root`s, observation fails closed with `Conflict`.

The local SQLite checkpoint `(history_root, head_object_id, retention_id, retention_sequence)` prevents silent rollback or vault cross-contamination (`matches_checkpoint`). Older unreachable Commits strictly behind the consensus retention frontier (and orphaned Commits) can qualify for physical deletion by [GC](garbage-collection.md) after passing **both** `Commit.created_at` and remote object `ModTime` grace checks. When an offline device returns with an accepted local base commit strictly behind an advanced consensus retention frontier (`retention_advanced` and `local_generation < anchor.height`), Sync preserves its `expired_base_tree` read-only to fast-forward untouched files (`Download`), preserves local edits via explicit conflict handling, and never emits `DeleteLocal` or `DeleteRemote` from the expired base alone; missing bases not preceded by a qualifying retention advancement fail closed with `StorageHistoryRegression`. [Remote Layout](remote-layout.md) owns physical paths and [Security](../security.md) owns the trust boundary.

### Multi-Writer Retention & Cooperative Maintenance Advancement

If two independent writers concurrently attempted to advance the retention frontier sequence inside their newly published HEADs with different anchors, `select_retention_consensus` would detect divergent prefixes at the new step and fail closed with `Conflict`.

To preserve concurrent multi-writer synchronization without losing history expiration:
* **Ordinary Sync keeps `RetentionAdvancementPolicy::DeferMultiWriter`**: Multi-writer `sync` initializes genesis HEAD retention (`sequence = 0`) at bootstrap and validates/adopts consensus `KRET` state observed on remote HEADs, but never advances retention depth during normal synchronization. Concurrent writers can safely publish independent branches and merge commits without competing on retention steps.
* **Maintenance `kasumi gc` advances retention**: Concentrating retention frontier advancement inside [`kasumi gc`](garbage-collection.md) runs advancement computation under the cooperative maintenance barrier, provider-visibility probe, and pre-publish `heads/` revalidation before publishing a K2 HEAD carrying the next `KRET` step (`sequence + 1`) and executing a second full observation before any deletion. Regular `kasumi gc` runs keep the reachable DAG compact well within the 4,096-commit traversal limit.
