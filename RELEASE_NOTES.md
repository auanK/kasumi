# Kasumi v0.1.4

Lower idle memory usage in the background sync daemon across multi-profile setups, especially on Linux with `rclone` remotes.

## What's Fixed

- **Shared `rclone rcd` pool:** Profiles with compatible `rclone` settings now share one `rclone rcd` process, and idle processes shut down automatically after 60 seconds.
- **Bounded daemon caches and idle eviction:** Commit, thumbnail, web inspection, and warm observation caches are shared or bounded and evicted when idle while keeping fast no-op polls working.
- **Lower Linux RSS growth:** Replaced per-poll worker thread churn with a reusable daemon worker pool, reduced SQLite memory defaults, and enabled glibc arena limits and periodic idle heap trimming on Linux.

[Full Changelog](https://github.com/auanK/kasumi/compare/v0.1.3...v0.1.4)
