# Remote Inspection

`kasumi remote ...` uses a separate inspection path from synchronization and
other application operations. Exact syntax is in [Configuration and Usage](../configuration-and-usage.md#remote-inspection). The family reports either an authenticated **logical** history/tree, a physical namespace/maintenance view, or both. A raw listing's existence and shape are not proof that its bytes authenticate.

## Common request path

1. The CLI parses one `InspectionOperation` and validates that its selector belongs to that operation (head, Commit, Content ID, logical path, or destination; or `recovery` source + empty destination). Invalid IDs, paths, and mismatched selectors fail before observation.
2. Inspection resolves the profile in read-only runtime mode, loads the master key according to `key_storage` (`vault` OS credential vault, `file` `key.bin`, or `memory` prompt / environment credentials) or verifies a supplied matching `KASUMI_MASTER_KEY`, derives the keyed remote layout, opens the local/rclone transport, and creates a temporary workspace. It does **not** acquire the ordinary application profile lock or run Sync transaction recovery; another local process or remote writer can change what it sees.
3. The operation chooses its input view. Logical tree/history queries authenticate K2 HEADs (`KHED` + `KRET`), Commit variants, Snapshot/DAG, and retention continuity, using accepted SQLite frontier hints where applicable. `remote retention` loads and verifies all HEADs directly. Physical queries start from the provider listing and then authenticate history/metadata only where their specific report requires it.
4. A typed report or error is returned. The temporary workspace, transport, and key are cleaned up. Read-only path protection may normalize local permissions. `remote get` additionally writes its explicit local destination, `remote restore` creates and populates a verified empty directory outside `local_dir`, and standalone `recovery` decrypts self-describing content objects into an empty destination without needing a profile or SQLite DB. None of these operations publishes a Commit or HEAD, runs GC, writes `remote_activity_cache`, or accepts a new `StoredState` base.

These are point-in-time diagnostics, **not** a consistent remote snapshot against concurrent writers. Missing or invalid authenticated history, selector ambiguity, unsafe destination, unsupported transport result, or defensive history/listing limits fail rather than invent a usable tree. Physical-only listings intentionally make weaker claims. A pending Sync transaction remains pending until Sync, Fsck, `resolve-missing`, `repack`, or GC invokes recovery.

## Choose the view

| Question | Operation owner |
|---|---|
| Which heads, Commits, path history, selected Snapshot, summary, or HEAD retention exist? | [History and Retention Inspection](remote-history-inspection.md): `heads`, `tree`, `commits`, `log`, `commit`, `summary`, `retention` |
| What is in the effective tree, and which content bytes authenticate or restore? | [Content Inspection](remote-content-inspection.md): `stat`, `get`, `restore`, `contents`, `contents <profile> --audit`, `content` |
| Which physical markers/objects, orphan candidates, writers, or health reasons exist? | [Maintenance Inspection](remote-maintenance-inspection.md): `markers`, `objects`, `orphans`, `writers`, `health` |

The [Remote Layout](remote-layout.md) defines keyed object names and Commit ID versus Ciphertext ID; [History and Concurrency](history-and-concurrency.md) explains logical heads and effective-tree resolution. For operations that **change** remote state, see [Synchronization](synchronization.md) and [Garbage Collection](garbage-collection.md). GC performs direct deletion only after one authenticated observation and validation of the complete global deletion plan.

## Inspection progress

Inspection emits stage notifications while listing storage and authenticating history. Remote get and content audit additionally report encoded payload download bytes and object counts. These events observe existing work and are independent of validation and installation.
