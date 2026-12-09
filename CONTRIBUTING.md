# Contributing to Kasumi

Open a pull request into `main`. Write the subject of each commit in the PR as
`type(scope): description`. Use a lowercase scope that names the affected area
and start the description with a verb.

| Type | Use |
| --- | --- |
| `feat` | User-facing capability |
| `fix` | Bug fix |
| `docs` | Documentation |
| `style` | Formatting |
| `refactor` | Internal restructuring |
| `perf` | Performance improvement |
| `test` | Tests |
| `build` | Build tooling or dependencies |
| `ci` | CI workflows |
| `chore` | Repository maintenance or release preparation |
| `revert` | Reversion of an earlier change |

Examples:

```text
fix(web): show vault-wide download progress
refactor(daemon): group IPC commands
docs(sync): describe transfer progress
chore(release): prepare Kasumi v0.1.1
```

Use `type(scope)!: description` for a breaking change. The **Commit messages**
check validates the commits introduced by the pull request. Kasumi uses merge
commits to record pull request integrations in `main`.
