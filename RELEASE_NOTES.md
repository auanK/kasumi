# Kasumi v0.1.2

Security update for Web UI sessions, API request handling, and remote history downloads.

## What's Fixed

- **Web UI authentication** now requires the original session token. Existing browser sessions continue to work.
- **Sign-out** is confirmed after the daemon saves the revocation. If saving fails, the Web UI reports the error and lets the user retry.
- **Web API requests** with more than 64 levels of JSON nesting are rejected during parsing.
- **Remote history downloads** enforce byte limits during single and batch transfers of HEADs and commits.

**Full Changelog:** https://github.com/auanK/kasumi/compare/v0.1.1...v0.1.2
