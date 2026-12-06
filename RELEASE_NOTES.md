# Kasumi v0.2.1

This release improves performance across remote restore, synchronization, the daemon, and the Web UI.

## Highlights

- **Remote restore** downloads and verifies independent objects in parallel and stages only the requested members of each Micro-Pack.
- **Synchronization** installs files from the same Micro-Pack in parallel, calculates FastCDC chunk boundaries faster, and reduces repeated path lookups during snapshot validation.
- **Daemon and remote commands** do less work during idle polling and single-object inspection. Shorter connection attempts reduce the wait for rclone to start.
- **Web UI** sorts files with a reusable collator, compares similar text files faster, and avoids reading the storage manifest for file lookups.

**Full changelog** [v0.2.0…v0.2.1](https://github.com/auanK/kasumi/compare/v0.2.0...v0.2.1)
