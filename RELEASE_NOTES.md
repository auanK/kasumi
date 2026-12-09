# Kasumi v0.1.1

Hotfix release for offline vault recovery reporting in the embedded Web UI and flat `objects/` directory scans.

## What's Fixed

- **Web UI Offline Recovery summary & result display**: Fixed a race where SSE terminal job snapshots without `result` caused `OfflineRecoveryModal` to show `0` restored files and "No recoverable files were found" (or generic error messages on failure) despite restoring files to disk. The modal now fetches the full job result via `GET /v1/jobs/:id` and falls back cleanly to SSE `summary` counters when needed.
- **SSE recovery metrics & flat `objects/` diagnostics**: Included `duplicate_contents_deduplicated` in SSE compact job summaries for recovery jobs, and ensured corrupted-header 64-hex objects scanned directly inside a flat `objects/` folder are reported as `corrupted_object` issues.
- **Release workflow smoke tests**: Updated ephemeral `web.json` placement in Linux and Windows release smoke checks to use `web/web.json`.

**Full Changelog:** https://github.com/auanK/kasumi/compare/v0.1.0...v0.1.1
