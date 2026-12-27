# bazelvet

Fast, zero-dependency **Bazel (`MODULE.bazel`, `WORKSPACE`, `.bazelrc`)** archive-integrity, sandboxing, remote-cache TLS, and Bzlmod lockfile linter — built in pure Go 1.22+ with a 0–100 hardening score and Table / JSON / SARIF 2.1.0 output.

## Why bazelvet?

- **Zero dependencies, sub-5ms runs**: Single static Go binary using only the standard library — audits `MODULE.bazel`, `WORKSPACE`, and `.bazelrc` offline in CI/CD without running Bazel.
- **14 high-signal Bazel security rules (`BZ001`–`BZ014`)**: Catches `http_archive`/`http_file`/`http_jar` missing `sha256`/`integrity`, hardcoded `--remote_header`/`--bes_header`/basic-auth cache tokens, plaintext `http://` archive or registry URLs, disabled build sandboxing (`--spawn_strategy=local`/`standalone`/`--sandbox_debug`), `git_repository`/`git_override` tracking mutable branches, `local_path_override` & unpinned `bazel_dep`, plaintext `grpc://` remote cache/BES, `--lockfile_mode=off`, `--noincompatible_strict_action_env` / `--action_env=PATH`, `--nocheck_visibility`, unverified `archive_override`, `--sandbox_writable_path`, missing `module(...)` declaration, and legacy `WORKSPACE`/`--enable_workspace`.
- **0–100 Hardening Score & GitHub Code Scanning SARIF 2.1.0**: Supports `--fail-on`, inline `# bazelvet:ignore` suppressions, and stdin (`-`).
- **One-command demo**: Run `bazelvet --demo` with no files needed to inspect all 14 checks across `MODULE.bazel` and `.bazelrc`.

## Quick Start

```bash
go install github.com/zhaizhoux/bazelvet/cmd/bazelvet@latest

# Try immediately with built-in insecure MODULE.bazel + .bazelrc demo
bazelvet --demo

# Audit all Bazel build configs in a repository recursively
bazelvet .

# Emit SARIF 2.1.0 for GitHub Code Scanning
bazelvet --format sarif --fail-on high . > bazelvet.sarif

# Pipe from stdin
cat MODULE.bazel | bazelvet -
```

## Sample Output (`bazelvet --demo --fail-on none`)

```text
BAZEL demo/MODULE.bazel — hardening score 0/100 [CRITICAL] (7 issue(s))
BAZEL demo/.bazelrc — hardening score 0/100 [CRITICAL] (8 issue(s))

CRITICAL BZ001  demo/MODULE.bazel:3  `http_archive` omits cryptographic `sha256` or `integrity` hash
         fix: Add an immutable `integrity = "sha256-..."` or `sha256 = "..."` digest to every `http_archive`/`http_file`.
CRITICAL BZ003  demo/MODULE.bazel:5  Plaintext `http://` URL configured ("http://artifacts.example.com/dep-1.0.tar.gz")
         fix: Use `https://` for all archive URLs, Bzlmod registries, and HTTP remote caches.
HIGH     BZ006  demo/MODULE.bazel:1  `bazel_dep` omits explicit pinned `version`
         fix: Remove `local_path_override` before merging and pin explicit `version = "..."` on every `bazel_dep`.
HIGH     BZ005  demo/MODULE.bazel:8  `git_override` tracks mutable branch or omits immutable `commit` SHA
         fix: Pin `commit = "<40-char-sha>"` on every `git_repository` and `git_override`.
HIGH     BZ006  demo/MODULE.bazel:19  `local_path_override` breaks hermetic CI builds and registry integrity checks
         fix: Remove `local_path_override` before merging and pin explicit `version = "..."` on every `bazel_dep`.
MEDIUM   BZ013  demo/MODULE.bazel:1  `MODULE.bazel` omits `module(name = ..., version = ...)` declaration
         fix: Add `module(name = "...", version = "0.1.0")` at the top of `MODULE.bazel`.
MEDIUM   BZ011  demo/MODULE.bazel:14  `archive_override` omits `integrity` hash verification
         fix: Specify `integrity = "sha256-..."` on every `archive_override`.
CRITICAL BZ004  demo/.bazelrc:1  `.bazelrc` disables Bazel build sandboxing (`local`/`standalone`/`--sandbox_debug`)
         fix: Remove `--spawn_strategy=local`/`standalone` and `--sandbox_debug` from shared `.bazelrc` files.
CRITICAL BZ002  demo/.bazelrc:3  Hardcoded auth token in `--remote_header` / `--bes_header` (use `--credential_helper`)
         fix: Use `--credential_helper` or CI-injected ephemeral tokens instead of hardcoding secrets in `.bazelrc`.
HIGH     BZ007  demo/.bazelrc:2  Unencrypted `grpc://` remote cache/execution endpoint configured (use `grpcs://`)
         fix: Switch remote gRPC endpoints to `grpcs://`.
HIGH     BZ008  demo/.bazelrc:4  `--lockfile_mode=off` disables Bzlmod `MODULE.bazel.lock` verification
         fix: Use `--lockfile_mode=error` in CI (and commit `MODULE.bazel.lock`).
HIGH     BZ009  demo/.bazelrc:5  `.bazelrc` disables strict action env or leaks host `PATH`
         fix: Enable `--incompatible_strict_action_env` and avoid forwarding broad host environment variables.
HIGH     BZ010  demo/.bazelrc:6  `--nocheck_visibility` disables Bazel package visibility enforcement
         fix: Remove `--nocheck_visibility` / `--check_visibility=false` and declare explicit Bazel `visibility` lists.
MEDIUM   BZ012  demo/.bazelrc:7  `--sandbox_writable_path` grants build actions write access to host filesystem
         fix: Remove `--sandbox_writable_path` and output artifacts strictly to Bazel-declared output paths.
LOW      BZ014  demo/.bazelrc:8  Legacy `--enable_workspace` / `--noenable_bzlmod` flag configured
         fix: Migrate external dependencies to `MODULE.bazel` and remove `--noenable_bzlmod` / `--enable_workspace`.

Summary: 2 file(s) scanned, 15 issue(s) (critical=4 high=7 medium=3 low=1)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `BZ001` | CRITICAL | supply-chain | CWE-494 | `http_archive` / `http_file` / `http_jar` omits cryptographic `sha256` or `integrity` hash |
| `BZ002` | CRITICAL | secrets | CWE-798 | Hardcoded token/header credential committed in `.bazelrc` or basic-auth URL |
| `BZ003` | CRITICAL | tls | CWE-319 | Plaintext `http://` URL configured in archive fetch, `--registry`, or `--remote_cache` |
| `BZ004` | CRITICAL | isolation | CWE-250 | `.bazelrc` disables Bazel build sandboxing (`--spawn_strategy=local`/`standalone` or `--sandbox_debug`) |
| `BZ005` | HIGH | supply-chain | CWE-829 | `git_repository` or `git_override` tracks mutable `branch` instead of immutable `commit` SHA |
| `BZ006` | HIGH | supply-chain | CWE-829 | `MODULE.bazel` commits `local_path_override` or `bazel_dep` without `version` |
| `BZ007` | HIGH | tls | CWE-319 | Unencrypted `grpc://` configured for `--remote_cache`, `--remote_executor`, or `--bes_backend` |
| `BZ008` | HIGH | supply-chain | CWE-345 | `.bazelrc` sets `--lockfile_mode=off` disabling `MODULE.bazel.lock` integrity verification |
| `BZ009` | HIGH | isolation | CWE-284 | `.bazelrc` disables strict action env (`--noincompatible_strict_action_env` or `--action_env=PATH`) |
| `BZ010` | HIGH | security | CWE-284 | `.bazelrc` disables target visibility enforcement (`--nocheck_visibility`) |
| `BZ011` | MEDIUM | supply-chain | CWE-494 | `archive_override` in `MODULE.bazel` omits `integrity` hash verification |
| `BZ012` | MEDIUM | isolation | CWE-732 | `.bazelrc` grants host write access inside sandbox via `--sandbox_writable_path` |
| `BZ013` | MEDIUM | reproducibility | — | `MODULE.bazel` omits `module(name = ..., version = ...)` metadata |
| `BZ014` | LOW | hygiene | — | Legacy `WORKSPACE` file or `--enable_workspace` / `--noenable_bzlmod` used |

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).
