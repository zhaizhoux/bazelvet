package analyzer

// Severity represents the impact level of a bazelvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Rule describes a built-in Bazel Bzlmod/WORKSPACE/.bazelrc security rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Rules is the canonical ordered list of 14 built-in bazelvet rules.
var Rules = []Rule{
	{
		ID:          "BZ001",
		Name:        "UnverifiedHTTPArchive",
		Severity:    SeverityCritical,
		Category:    "supply-chain",
		CWE:         "CWE-494",
		Title:       "`http_archive` / `http_file` / `http_jar` omits cryptographic `sha256` or `integrity` hash",
		Description: "Fetching remote build archives without `sha256` or SRI `integrity` permits silent upstream tarball tampering and build-time RCE.",
		Fix:         "Add an immutable `integrity = \"sha256-...\"` or `sha256 = \"...\"` digest to every `http_archive`/`http_file`.",
	},
	{
		ID:          "BZ002",
		Name:        "HardcodedRemoteBuildToken",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded token/header credential committed in `.bazelrc` or basic-auth URL",
		Description: "Committing `--remote_header=Authorization=...`, `--bes_header`, or `https://user:pass@` exposes remote build cache write credentials (cache poisoning!).",
		Fix:         "Use `--credential_helper` or CI-injected ephemeral tokens instead of hardcoding secrets in `.bazelrc`.",
	},
	{
		ID:          "BZ003",
		Name:        "PlaintextHTTPRemoteURL",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Plaintext `http://` URL configured in archive fetch, `--registry`, or `--remote_cache`",
		Description: "Fetching dependencies or build artifacts over `http://` allows MITM substitution of compiled outputs.",
		Fix:         "Use `https://` for all archive URLs, Bzlmod registries, and HTTP remote caches.",
	},
	{
		ID:          "BZ004",
		Name:        "BuildSandboxingDisabled",
		Severity:    SeverityCritical,
		Category:    "isolation",
		CWE:         "CWE-250",
		Title:       "`.bazelrc` disables Bazel build sandboxing (`--spawn_strategy=local`/`standalone` or `--sandbox_debug`)",
		Description: "Disabling sandboxing breaks hermeticity and lets build actions read/write arbitrary host files, SSH keys, and environment state.",
		Fix:         "Remove `--spawn_strategy=local`/`standalone` and `--sandbox_debug` from shared `.bazelrc` files.",
	},
	{
		ID:          "BZ005",
		Name:        "MutableGitRepositoryBranch",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "`git_repository` or `git_override` tracks mutable `branch` instead of immutable `commit` SHA",
		Description: "Tracking a moving Git branch allows upstream force-pushes to alter build targets without review.",
		Fix:         "Pin `commit = \"<40-char-sha>\"` on every `git_repository` and `git_override`.",
	},
	{
		ID:          "BZ006",
		Name:        "NonHermeticLocalPathOverride",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "`MODULE.bazel` commits `local_path_override` or `bazel_dep` without `version`",
		Description: "Committing `local_path_override` breaks hermetic CI builds and bypasses registry integrity checks.",
		Fix:         "Remove `local_path_override` before merging and pin explicit `version = \"...\"` on every `bazel_dep`.",
	},
	{
		ID:          "BZ007",
		Name:        "PlaintextGRPCRemoteCache",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Unencrypted `grpc://` configured for `--remote_cache`, `--remote_executor`, or `--bes_backend`",
		Description: "Using `grpc://` instead of `grpcs://` transmits source digests, build logs, and remote cache artifacts without TLS.",
		Fix:         "Switch remote gRPC endpoints to `grpcs://`.",
	},
	{
		ID:          "BZ008",
		Name:        "BzlmodLockfileDisabled",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-345",
		Title:       "`.bazelrc` sets `--lockfile_mode=off` disabling `MODULE.bazel.lock` integrity verification",
		Description: "Disabling the Bzlmod lockfile prevents cryptographic verification of transitive module resolutions across builds.",
		Fix:         "Use `--lockfile_mode=error` in CI (and commit `MODULE.bazel.lock`).",
	},
	{
		ID:          "BZ009",
		Name:        "NonHermeticActionEnv",
		Severity:    SeverityHigh,
		Category:    "isolation",
		CWE:         "CWE-284",
		Title:       "`.bazelrc` disables strict action env (`--noincompatible_strict_action_env` or `--action_env=PATH`)",
		Description: "Leaking host `PATH` or disabling strict action env pollutes cache keys and exposes workstation secrets to build actions.",
		Fix:         "Enable `--incompatible_strict_action_env` and avoid forwarding broad host environment variables.",
	},
	{
		ID:          "BZ010",
		Name:        "VisibilityCheckDisabled",
		Severity:    SeverityHigh,
		Category:    "security",
		CWE:         "CWE-284",
		Title:       "`.bazelrc` disables target visibility enforcement (`--nocheck_visibility`)",
		Description: "Disabling visibility checks allows any package to depend on private internal security or crypto targets.",
		Fix:         "Remove `--nocheck_visibility` / `--check_visibility=false` and declare explicit Bazel `visibility` lists.",
	},
	{
		ID:          "BZ011",
		Name:        "UnverifiedArchiveOverride",
		Severity:    SeverityMedium,
		Category:    "supply-chain",
		CWE:         "CWE-494",
		Title:       "`archive_override` in `MODULE.bazel` omits `integrity` hash verification",
		Description: "Overriding a Bzlmod module with an unverified archive bypasses Bazel Central Registry hash checks.",
		Fix:         "Specify `integrity = \"sha256-...\"` on every `archive_override`.",
	},
	{
		ID:          "BZ012",
		Name:        "WritableHostSandboxPath",
		Severity:    SeverityMedium,
		Category:    "isolation",
		CWE:         "CWE-732",
		Title:       "`.bazelrc` grants host write access inside sandbox via `--sandbox_writable_path`",
		Description: "Adding `--sandbox_writable_path` lets build actions persist side effects outside the sandbox on the build host.",
		Fix:         "Remove `--sandbox_writable_path` and output artifacts strictly to Bazel-declared output paths.",
	},
	{
		ID:          "BZ013",
		Name:        "MissingModuleDeclaration",
		Severity:    SeverityMedium,
		Category:    "reproducibility",
		Title:       "`MODULE.bazel` omits `module(name = ..., version = ...)` metadata",
		Description: "Declaring explicit `module(...)` metadata establishes reproducible module identity and compatibility constraints.",
		Fix:         "Add `module(name = \"...\", version = \"0.1.0\")` at the top of `MODULE.bazel`.",
	},
	{
		ID:          "BZ014",
		Name:        "DeprecatedWorkspaceMode",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Legacy `WORKSPACE` file or `--enable_workspace` / `--noenable_bzlmod` used",
		Description: "Bazel `WORKSPACE` is deprecated in Bazel 7 and removed in Bazel 9 in favor of Bzlmod (`MODULE.bazel`).",
		Fix:         "Migrate external dependencies to `MODULE.bazel` and remove `--noenable_bzlmod` / `--enable_workspace`.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// SeverityWeight returns numeric score deduction per finding severity.
func SeverityWeight(s Severity) int {
	switch s {
	case SeverityCritical:
		return 25
	case SeverityHigh:
		return 15
	case SeverityMedium:
		return 7
	case SeverityLow:
		return 2
	default:
		return 0
	}
}

// SeverityRank returns an ordering integer (higher = more severe).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}
