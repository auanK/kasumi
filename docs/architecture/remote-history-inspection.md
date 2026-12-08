# History and Retention Inspection

These commands start with the [common inspection path](remote-inspection.md). They authenticate the history objects needed for their view but do **not** download/decrypt file-content payloads or publish history; see [Remote Inspection](remote-inspection.md). The [History and Concurrency](history-and-concurrency.md) page owns logical heads, DAG resolution, and HEAD-embedded retention anchors.

## Logical history and trees

| Command | View built and result | Boundary |
|---|---|---|
| `remote heads` | Authenticated current **logical heads**, with heights, readable local timestamps, commit authorship (`origin` and `machine`, disambiguating colliding names), `history_root`, parent/root/size metadata plus counts of physical and ancestral HEAD objects. Bypasses `cached_anchor` so full head provenance is always authentic. | No file-content download; physical HEAD object counts can exceed logical-head count. Invalid history fails observation. |
| `remote tree [--head <id>]` | One current logical head's committed **Snapshot**, not the resolved effective tree. With one head, it can select implicitly; with multiple heads, `--head` is required and must name a current logical head. | Authentication covers the selected Commit/Snapshot, not file payload bytes. Absent, non-head, or ambiguous selection is an error rather than an arbitrary choice. |
| `remote commits` | Complete authenticated reachable Commit DAG, including parent/height/head/marker relationships, readable local timestamps, and commit authorship. | No file-content download. |
| `remote log <path> [--full]` | Complete authenticated reachable Commit DAG without `cached_anchor`; walks reachable commits, compares each commit's `<path>` NodeRow against its reachable parents, and reports newest-first `added`, `modified`, `deleted`, or `observed` entries with full commit IDs and optional `--full` logical hashes and machine IDs. | No file-content download. Fails with `RemotePathNotFound` if `<path>` never appeared in reachable history. |
| `remote commit <id>` | Selects a reachable Commit from complete history, validates its Snapshot and `KCOM` v2 authorship/`history_root`, then inspects the physical ciphertext variants for that Commit ID and reports each Ciphertext ID and validity. | An unreachable ID fails; invalid variants are reported as such. Commit ciphertext authentication is not a file-content audit. |
| `remote summary [--full]` | Complete authenticated history plus physical content-availability inventory, active-writer listing, and shared `KACT` activity records; reports reachable Commit/head counts, conflicts, missing/orphan content counts, writer count, invalid activity count, and recent/full maintenance activity. | Counts and activities are point-in-time observations and do not modify `db.sqlite`; payload AEAD validation requires [Fsck](fsck.md). A concurrent writer can change counts immediately afterward. |

Complete-history queries traverse retained reachable history rather than choosing one head. Physical K2 HEAD objects (`<head-id>-<ct16>`) can outnumber logical heads while obsolete ancestral HEADs await pruning. Commit ID identifies logical content; Ciphertext ID distinguishes its encrypted physical variants. See [Remote Layout and Publication](remote-layout.md) for object naming and HEAD publication.

Scoped tree/stat/get observation can use the locally accepted Commit as a `cached_anchor` to avoid rereading prior ancestry. That shortcut requires proven ancestry linkage for every loaded branch, even when the anchor still has a HEAD object. A concurrent sibling head may descend from the anchor's parent instead; loading then retries without the cached anchor to recover the shared ancestry. `remote heads` always loads authentic head commits without using `cached_anchor` so parent IDs, creation timestamps, and commit authorship (`KCOM` v2) remain complete; see [Cached Anchors and Scoped Observation](history-and-concurrency.md#cached-anchors-and-scoped-observation).

Summary counts are observational and do not authorize deletion; use `remote contents` for complete structural content references and `remote health`/`remote orphans` for maintenance diagnostics.

## Retention state (`remote retention`)

| Command | View built and result | Boundary |
|---|---|---|
| `remote retention` | Loads and authenticates all remote K2 `HEAD` (`KHED` + `KRET`) objects directly, verifies their retention continuity prefixes (`KRET`), computes the consensus `VerifiedRetention`, and reports `history_root`, `sequence`, `retention_id`, policy minimums (`min_history_depth`, `min_history_age_hours`), frontier anchors, and historical continuity steps (`anchor_commitment`). | Retention inspection is read-only; no file-content download or remote write. Divergent incompatible retention prefixes fail closed. |

Retention boundaries embedded inside authenticated K2 HEADs bound retained history and GC reachability without separate Epoch objects. All inspection commands are read-only remotely, with the local cache/permission effects described in [Remote Inspection](remote-inspection.md).
