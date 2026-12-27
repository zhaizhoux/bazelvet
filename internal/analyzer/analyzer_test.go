package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const hardenedModule = `module(
    name = "acme_monorepo",
    version = "1.0.0",
)

bazel_dep(name = "rules_go", version = "0.50.1")

http_archive(
    name = "pinned_tool",
    urls = ["https://releases.example.com/tool-1.0.tar.gz"],
    integrity = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
)

git_override(
    module_name = "internal_lib",
    remote = "https://github.com/acme/internal.git",
    commit = "0123456789abcdef0123456789abcdef01234567",
)

archive_override(
    module_name = "custom_pkg",
    urls = ["https://releases.example.com/custom.tar.gz"],
    integrity = "sha256-abcdef0123456789=",
)
`

const hardenedBazelrc = `common --lockfile_mode=error
build --incompatible_strict_action_env
build --remote_cache=grpcs://cache.internal.example.com:443
build --credential_helper=*.example.com=%workspace%/tools/cred-helper.sh
`

const insecureModule = `bazel_dep(name = "rules_go")

http_archive(
    name = "unverified_dep",
    urls = ["http://artifacts.example.com/dep-1.0.tar.gz"],
)

git_override(
    module_name = "internal_lib",
    remote = "https://github.com/acme/internal.git",
    branch = "main",
)

archive_override(
    module_name = "custom_pkg",
    urls = ["https://releases.example.com/custom.tar.gz"],
)

local_path_override(
    module_name = "dev_hack",
    path = "../local-hack",
)
`

const insecureBazelrc = `build --spawn_strategy=local
build --remote_cache=grpc://cache.internal.example.com:9092
build --remote_header=Authorization=Bearer-demo-placeholder-token
build --lockfile_mode=off
build --noincompatible_strict_action_env
build --nocheck_visibility
build --sandbox_writable_path=/tmp/shared-host
common --enable_workspace
`

func TestAnalyzeHardenedBazelClean(t *testing.T) {
	r1, err := AnalyzeContent("MODULE.bazel", hardenedModule, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Findings) != 0 {
		t.Fatalf("expected 0 findings on hardened MODULE.bazel, got %+v", r1.Findings)
	}
	r2, err := AnalyzeContent(".bazelrc", hardenedBazelrc, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Findings) != 0 {
		t.Fatalf("expected 0 findings on hardened .bazelrc, got %+v", r2.Findings)
	}
}

func TestAnalyzeInsecureBazelAllRules(t *testing.T) {
	r1, err := AnalyzeContent("MODULE.bazel", insecureModule, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := AnalyzeContent(".bazelrc", insecureBazelrc, Options{})
	if err != nil {
		t.Fatal(err)
	}
	all := append(r1.Findings, r2.Findings...)
	seen := map[string]bool{}
	for _, f := range all {
		seen[f.RuleID] = true
	}
	expected := []string{
		"BZ001", "BZ002", "BZ003", "BZ004", "BZ005", "BZ006", "BZ007",
		"BZ008", "BZ009", "BZ010", "BZ011", "BZ012", "BZ013", "BZ014",
	}
	for _, id := range expected {
		if !seen[id] {
			t.Errorf("expected rule %s to trigger, findings=%+v", id, all)
		}
	}
	if !r1.ShouldFail(SeverityCritical) || !r2.ShouldFail(SeverityHigh) {
		t.Fatalf("expected ShouldFail true")
	}
}

func TestSuppressionWorkspaceAndWalk(t *testing.T) {
	wsRes, err := AnalyzeContent("WORKSPACE", "workspace(name = \"legacy\")\n", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(wsRes.Findings) != 1 || wsRes.Findings[0].RuleID != "BZ014" {
		t.Fatalf("expected BZ014 on WORKSPACE, got %+v", wsRes.Findings)
	}

	supRes, err := AnalyzeContent(".bazelrc", "# bazelvet:ignore BZ004\nbuild --spawn_strategy=local\n", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(supRes.Findings) != 0 {
		t.Fatalf("expected 0 findings after suppression, got %+v", supRes.Findings)
	}

	dir := t.TempDir()
	bOut := filepath.Join(dir, "bazel-out")
	if err := os.MkdirAll(bOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "MODULE.bazel"), []byte(hardenedModule), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bOut, "MODULE.bazel"), []byte(insecureModule), 0o644); err != nil {
		t.Fatal(err)
	}
	resDir, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if resDir.FilesScanned != 1 || len(resDir.Findings) != 0 {
		t.Fatalf("expected 1 clean file (bazel-out skipped), got files=%d findings=%d", resDir.FilesScanned, len(resDir.Findings))
	}
}

func TestGradeForScore(t *testing.T) {
	if GradeForScore(95) != "HARDENED" || GradeForScore(70) != "MODERATE" || GradeForScore(45) != "WEAK" || GradeForScore(5) != "CRITICAL" {
		t.Fatalf("unexpected GradeForScore mapping")
	}
}
