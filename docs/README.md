# Kasumi Documentation

Welcome to the Kasumi documentation. Choose a section based on what you want to do, or return to the [project overview](../README.md).

## Start Here

- **[Getting Started](getting-started.md)** — Install Kasumi, verify downloads, create your first encrypted vault, connect a second machine, and enable the background daemon and Web UI.
- **[How It Compares](comparison.md)** — How Kasumi compares with Syncthing, `rclone bisync`, and `restic`/`borg`, and when to choose each tool.

## User Guides & Operations

- **[Best Practices](best-practices.md)** — Multi-machine workflows, conflict resolution, independent backups, scheduled maintenance (`gc`, `repack`, `fsck`), automation, and safe upgrades.
- **[Troubleshooting](troubleshooting.md)** — Symptom-by-symptom diagnosis and safe recovery steps for locks, exit code `2`, conflicts, `rclone`, permissions, and Web UI access.

## Reference

- **[Configuration and Usage](configuration-and-usage.md)** — Complete CLI command reference, `config.toml` schema, background daemon and Web UI options, `--json`/`--quiet`/`--log-file`, `.kasumiignore`, path rules, environment variables, and exit codes.
- **[HTTP API](http-api.md)** — Web UI listener configuration (`web/web.json`), browser authentication, `/v1/*` endpoints, live SSE events, and the [OpenAPI 3.1 contract](api/openapi.yaml).

## Security & Architecture

- **[Security Specification](security.md)** — Threat model, XChaCha20-Poly1305 and Argon2id cryptographic design, local key storage modes (`vault`, `file`, `memory`), metadata privacy, and compromise recovery.
- **[Architecture Map](architecture.md)** — High-level system overview, command side-effects matrix, and links to the deep-dive internal specifications in [`docs/architecture/`](architecture/) (including the [Vault Protocol](architecture/vault-protocol.md)).

## Contributors & Releases

- **[Build and Test](build-and-test.md)** — Toolchains (GCC, Clang, MSVC), CMake presets, Web UI asset bundling, `clang-format`, sanitizers, and CTest suites.
- **[Changelog](../CHANGELOG.md)** · **[Release Notes](../RELEASE_NOTES.md)** · **[Security Policy](../SECURITY.md)**
