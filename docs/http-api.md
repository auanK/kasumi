# Daemon HTTP API

*Back to [Documentation Index](README.md) · CLI & Web UI overview: [Configuration and Usage](configuration-and-usage.md#embedded-web-ui)*

The browser uses the daemon's HTTP API at `http://127.0.0.1:3137` by default. Local IPC clients discover their IPC port from the private `daemon/control.json` in the Kasumi application data directory. Authenticated `GET /v1/status` includes `ipc_port` and `web_port`.

The [OpenAPI contract](api/openapi.yaml) describes every registered operation, request, response and event format.

## Listener and login

Each daemon requires an exclusive listening address for IPC and for the browser. When the configured browser address is in use, startup reports a bind failure before publishing discovery metadata. Configure distinct Web ports or use port zero for independent instances on one host.

To change the browser address, port, or allowed proxy hosts, use the Web UI (**System -> Service -> Web UI & network access**), run `kasumi web listen <addr[:port]> [--allow-host <host>] [--skip-host-check | --no-skip-host-check]`, or create/edit `web/web.json` under Kasumi's data directory and restart the daemon. For example, the following configuration exposes the Web UI on all interfaces (`0.0.0.0:3137`, e.g. Tailscale/LAN servers) while also allowing a reverse proxy serving `kasumi.example` or `*.ts.net`.

```json
{
  "bind": "0.0.0.0",
  "port": 3137,
  "allowed_hosts": ["kasumi.example", "*.ts.net"],
  "skip_host_check": false
}
```

The browser listener accepts session cookies. The CLI uses token authentication on a dynamically assigned loopback port. With Web `bind` set to `127.0.0.1` and `port` set to `0`, both interfaces use the same socket owned by that daemon. Other bind/port combinations use a distinct Web listener. Read the assigned ports from daemon status. When bound to `0.0.0.0` or `::`, direct IPv4/IPv6 literals in `Host` (including Tailscale `100.x.y.z` and LAN addresses) are automatically accepted; `allowed_hosts` also supports `*.domain` wildcard patterns, and `"skip_host_check": true` bypasses `Host` checks behind trusted reverse proxies. Configure the Web UI password on loopback (or via `kasumi web set-password`) before selecting a non-loopback bind address; remote access refuses to start if no password is configured. For HTTPS termination, preserve the public Host and have a loopback proxy overwrite `X-Forwarded-Proto` with `https`. Include the public port in `allowed_hosts` when the browser sends it.

Browser mutations with a body use `Content-Type: application/json`. Every browser mutation requires a matching `Origin` or `Referer`. After login, include the session cookie and an `X-CSRF-Token` header. Error responses return JSON `{"error": "...", "code": "..."}` with machine-readable error codes (such as `duplicate_profile_paths`, `lock_busy`, `remote_busy`, `destination_overlap`, `destination_not_empty`, or `invalid_credentials`).

| Method and resource | Request and result |
| --- | --- |
| `GET /v1/auth/status` | Returns `configured`, `authenticated` and, for an authenticated browser, its `csrf_token`. |
| `POST /v1/auth/password` | First setup takes `bootstrap_token` from the owner-only `web/bootstrap.token` file, a `password` of at least 8 characters, and an optional `username` (defaults to `admin`). Subsequent changes take `current_password`, the new `password`, session authentication and an optional new `username`. A successful change revokes all sessions. |
| `POST /v1/auth/username` | Takes `current_password`, `username`, and session authentication (`X-CSRF-Token`). Updates the configured login username while keeping the current browser session active. |
| `POST /v1/auth/login` | Send the configured `username` and `password`. Returns the CSRF token and sets an HttpOnly, SameSite=Strict cookie (`Max-Age=2592000`). Failed attempts trigger progressive per-address backoff and HTTP 429. |
| `POST /v1/auth/logout` | Revokes the current session and clears its cookie. |

The daemon stores a randomly salted Argon2id verifier in the private `web/password.json` file. Sessions expire after 7 days of inactivity or 30 days total and their hashed records are persisted in the owner-only `web/sessions.json` file across daemon restarts. Explicit logout (`POST /v1/auth/logout`) and password changes revoke all persisted sessions and clear the cookie. Restarting the daemon still rotates any outstanding `web/bootstrap.token`.

## Status and events

The existing `/v1/status`, `/v1/events`, `/v1/sync`, `/v1/pause`, `/v1/resume`, `/v1/unlock`, `/v1/lock`, `/v1/cancel`, `/v1/reload` and `/v1/stop` routes also accept browser authentication. A browser unlock sends the profile name in `profile` with its credentials in the JSON body. A credential input consists of either a 64-digit hexadecimal `master_key` or a `password` and `salt_password` pair.

| Method and resource | Result |
| --- | --- |
| `GET /v1/events/stream` | Server-sent events. `log` events carry a sequence ID, timestamp, kind, profile name and detail. `status` events supply profile progress and job snapshots. Use `Last-Event-ID` or `?since=` to resume from the live ring. |
| `GET /v1/logs` | Reads current and rotated logs. Optional `profile`, `lines` (1–1000) and `full=false` select the profile, history length and omission of detail. |
| `POST /v1/autostart` | Send `enabled: true` or `false`. Updates user-session autostart and returns the resulting status. |
| `GET /v1/web/config` | Returns configured `bind`, `port`, live `active_port`, `allowed_hosts`, and `skip_host_check`. |
| `PATCH /v1/web/config` | Updates `bind`, `port`, `allowed_hosts`, and/or `skip_host_check` in `web/web.json` (fails closed on non-loopback bind without a configured password) and returns `restart_required: true`. |
| `GET /v1/diagnostics` and `GET /v1/diagnostics/{profile}` | Local health, daemon, storage, rclone and ignore-file diagnostics. |

## Profiles

| Method and resource | Request and result |
| --- | --- |
| `GET /v1/profiles` and `GET /v1/profiles/{name}` | Full profile configuration, local state, activity and daemon status. |
| `POST /v1/profiles` | Send `name`, `local_dir`, `remote_dir`, credentials, optional `key_storage` and profile settings (including `icon`). `verify: true` checks the remote before saving the profile. Rejects active `local_dir` overlap with HTTP 409 (`duplicate_profile_paths`). |
| `PATCH /v1/profiles/{name}` | Change local or remote paths, retention, watch, pause, sync interval, bandwidth, concurrency, `rclone_config`, or `icon` (`""`, `preset:<slug>`, or `custom:<hash>`) using the field names returned by GET. Supports `verify: true` and `allow_empty_local: true`. Rejects concurrent updates or active `local_dir` overlap with HTTP 409 (`duplicate_profile_paths`). |
| `POST /v1/profiles/{name}/clone` or `/rename` | Send the destination `name`. Clone also accepts optional `local_dir` and `remote_dir` overrides and starts paused. |
| `POST /v1/profiles/{name}/storage` | Set `key_storage` to `vault`, `file` or `memory`. Supply the key through the key endpoint when switching to a new persistent store. |
| `POST /v1/profiles/{name}/key` | Supply credentials. Set `replace: true` to replace an existing different key. |
| `DELETE /v1/profiles/{name}` | Requires `confirm: true` in the body. Deletion reserves the name until private state and credential cleanup finish. The synchronized directory is preserved. |
| `POST /v1/profiles/{name}/test` | Tests remote connectivity and authentication, optionally overriding `local_dir`, `remote_dir`, `rclone_config`, and `bandwidth_limit` in the JSON body without saving. |
| `GET /v1/profiles/{name}/icon` | Returns the profile's custom icon, OS folder icon (`desktop.ini` / `.directory` / freedesktop theme), or HTTP 204 when a preset/default icon applies. Pass `?mode=auto` to inspect the OS folder icon directly. |
| `POST /v1/profiles/{name}/icon` and `DELETE /v1/profiles/{name}/icon` | Uploads a base64-encoded custom icon (`data_base64`, up to 512 KiB: PNG, safe SVG, ICO, WebP, JPEG, or BMP) stored as `custom:<hash>`, or removes the custom icon and clears `icon`. |
| `GET /v1/rclone/remotes` | Lists locally configured rclone remotes. |
| `POST /v1/profiles/{name}/ignore/check` | Send a `paths` array. Each item includes its disposition (`managed`, `ignored_protected`, `ignored_disposable`, or `unsupported_link`) and matching rule. |
| `POST /v1/profiles/{name}/ignore/init` | Accepts `preset` (default, dev, office or minimal), `dry_run` and `force`. |

## Local explorer

All resources below are relative to `/v1/local/{profile}/`. Supply logical file paths as URL-encoded UTF-8 query values.

| Method and resource | Request and result |
| --- | --- |
| `GET tree` | Lists the profile's saved local synchronization map (`entries`, `commit_id`, `height`, and optional `created_at`) without requiring the vault key. |
| `GET download` | Send `path` and optional `download=1` (forces `Content-Disposition: attachment`). Supports single HTTP byte ranges (206). Rejects unmapped paths, symlinks, and reparse points. |
| `GET thumbnail` | Send `path` and optional `size` (clamped to `48..1400`, default `160`). Returns a scaled cached image/video thumbnail or HTTP 204 when unsupported. Linux thumbnail generation uses FFmpeg with support for the seekable `fd` protocol at `/usr/bin/ffmpeg`. |

## Remote explorer

All resources below are relative to `/v1/remote/{profile}/`. Supply logical file paths as URL-encoded UTF-8 query values.

| Method and resource | Request and result |
| --- | --- |
| `GET summary` | History, shared activities and physical content sizes in bytes for the current tree, retained history and orphans. `unknown_sizes` counts objects without size metadata. |
| `GET heads`, `GET commits`, `GET commits/{id}` | Logical heads, reachable commits with parents and authorship, or one commit with its physical variants. |
| `GET tree` | Optional `head` or `commit` selects a revision. Optional `prefix` selects a subtree and `refresh` bypasses the commit cache. Returns `entries`. Multiple heads require an explicit selection. |
| `GET stat`, `GET log` | Send `path`. Stat optionally accepts `commit` and includes the pack hash or ordered chunks when applicable. Log returns the file's history. |
| `GET diff` | Send `from` and `to` commit IDs for tree changes. Add `path` for side-by-side text up to 1 MiB per revision. A missing side is null. |
| `GET download` | Send `path`, optional `commit`, and optional `download=1` (forces `Content-Disposition: attachment`). A single HTTP bytes range, including suffix and open-ended ranges, returns 206. Chunked reads authenticate only the overlapping chunks. |
| `GET thumbnail` | Send `path`, `hash`, optional `commit`, and optional `size` (`48..1400`). Reuses a cached thumbnail or verifies the local file against the requested hash. If the corresponding local file is unavailable, it can fetch the authenticated snapshot file. Automatic image requests up to 256 px fetch at most 5 MiB, and larger image previews and videos fetch at most 32 MiB. Returns HTTP 204 when unavailable. |
| `POST restore` | Send `dst`, optional `prefix`, `commit`, `dry_run` (defaults to `true`), and `async` (when `true` with `dry_run: false`, returns HTTP 202 + `Location: /v1/jobs/{id}` and runs as a cancellable job with progress). |
| `GET objects`, `GET orphans`, `GET writers`, `GET retention`, `GET health` | Physical inventory, orphan candidates, writers and barriers, HEAD-embedded retention continuity, and vault health. Health exposes `gc_default_grace_hours`, `structured_reasons`, and explains that unreachable objects may still be retained by GC. |
| `GET unknown-objects` | Lists objects outside the profile's recognized content, history, and control namespaces. Each entry includes its full physical identifier. |
| `GET unknown-objects/download` | Send the exact `identifier` returned by `unknown-objects`. The server checks a fresh listing and downloads the stored bytes as an attachment. A single bytes range returns 206. |
| `POST unknown-objects/remove` | Send `identifiers` (1–100 distinct IDs from the unknown inventory) and `confirm: true`. The server checks the selection again and holds a maintenance barrier while deleting. The response includes `removed` and `stopped_reason`. The Web UI follows a successful deletion with a GC dry run. |

## Conflicts and jobs

| Method and resource | Request and result |
| --- | --- |
| `GET /v1/conflicts/{profile}` | Lists canonical paths and their preserved artifacts. `canonical_is_directory` identifies a canonical directory. |
| `GET /v1/conflicts/{profile}/diff` | Send canonical `path` and the full listed `artifact` path. Returns up to 1 MiB per file as hex, original sizes and truncation flags. The canonical side is null for a directory. |
| `GET /v1/conflicts/{profile}/download` | Send canonical `path` and the full listed `artifact` path. Downloads the selected conflict copy as an attachment. |
| `POST /v1/conflicts/{profile}/resolve` | Send `path`, `choice` (`keep_canonical` or `keep_artifact`), optional `artifact` and `dry_run`. Returns `recovery_directory` when superseded copies are moved aside. |
| `GET /v1/conflicts/{profile}/recovery` | Lists stored copies as `entries` with `path`, `restore_path`, `directory`, and downloadable `files` for a saved directory. |
| `GET /v1/conflicts/{profile}/recovery/download` | Send the full listed file `path` to download it as an attachment. |
| `POST /v1/conflicts/{profile}/recovery/restore` | Send the listed `path` and an optional alternate filename `name`. The original directory is used and an occupied target results in HTTP 409. |
| `POST /v1/conflicts/{profile}/recovery/remove` | Send the listed `path` and `confirm: true` to permanently delete that saved file or directory. |
| `POST /v1/profiles/{name}/preview` | Starts a read-only status preview. |
| `POST /v1/maintenance/{profile}/{operation}` | Starts `fsck`, `gc`, `repack` or `resolve-missing`. GC supports `min_age_hours` and repack supports `reclaim_dirty`. Mutating operations default to dry-run. Send `dry_run: false` and `confirm: true` to execute. |
| `POST /v1/maintenance/{profile}/sync` | Queues a sync with optional `initial`, `repair`, `audit_inventory`, `allow_empty_local`, `bandwidth_limit` and `transfer_concurrency`. The job result includes sync counters and the inventory audit when requested. |
| `POST /v1/maintenance/{profile}/remove-writer` | Send `writer_id` or a `writer_ids` array (1–256 items) returned by remote writers inspection. Queues removal of the selected marker(s). |
| `POST /v1/maintenance/{profile}/remove-barrier` | Requires `confirm_abandoned: true`. Send the `barrier_id` returned by remote writers inspection to select an explicit marker. Omitting the ID uses the CLI's selection rules. |
| `GET /v1/jobs` | Lists retained job snapshots (up to 64). Optional `?profile=<name>` filters by profile. |
| `GET /v1/jobs/{id}` | Returns the job state (`running`, `completed`, `failed`, or `cancelled`), timing, latest progress, and final result or error. |
| `POST /v1/jobs/{id}/cancel` | Requests cancellation of a running job (`{"id": <id>, "cancelling": true}`). |
| `POST /v1/recovery` | Runs independent offline vault recovery (works with **0 configured profiles**). Send `source`, `dst`, optional `dry_run`, `async`, `rclone_config`, `bandwidth_limit`, and either `master_key_hex` or `password` + `salt_password`. When `async: true` and `dry_run: false`, returns HTTP 202 + `Location: /v1/jobs/{id}`. |

Job submissions return HTTP 202 with an ID and a `Location` header. The daemon accepts one active job per profile and up to four overall. It keeps the latest 64 job records in memory. Clients can follow progress in the SSE status events and fetch the final result using the job ID.
