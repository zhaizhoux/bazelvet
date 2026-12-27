package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/bazelvet/internal/analyzer"
)

func TestWriteFormats(t *testing.T) {
	sample := analyzer.Result{
		FilesScanned: 1,
		Scores: []analyzer.FileScore{
			{File: "MODULE.bazel", Score: 55, Grade: "WEAK", Findings: 2},
		},
		Findings: []analyzer.Finding{
			{
				RuleID:   "BZ001",
				RuleName: "UnverifiedHTTPArchive",
				Severity: analyzer.SeverityCritical,
				Category: "supply-chain",
				CWE:      "CWE-494",
				File:     "MODULE.bazel",
				Line:     3,
				Message:  "http_archive omits sha256",
				Fix:      "Add integrity hash",
			},
			{
				RuleID:   "BZ014",
				RuleName: "DeprecatedWorkspaceMode",
				Severity: analyzer.SeverityLow,
				Category: "hygiene",
				File:     ".bazelrc",
				Line:     8,
				Message:  "Legacy --enable_workspace",
				Fix:      "Migrate to MODULE.bazel",
			},
		},
	}

	var tb bytes.Buffer
	if err := WriteTable(&tb, sample); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "BZ001") || !strings.Contains(tb.String(), "hardening score 55/100") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}

	var jb bytes.Buffer
	if err := WriteJSON(&jb, sample); err != nil {
		t.Fatal(err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Summary.Critical != 1 || parsed.Summary.Low != 1 {
		t.Fatalf("unexpected JSON summary: %+v", parsed.Summary)
	}

	var sb bytes.Buffer
	if err := WriteSARIF(&sb, sample, "0.1.0"); err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sb.Bytes(), &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}

func TestWriteTableEmptyAndPass(t *testing.T) {
	var empty bytes.Buffer
	if err := WriteTable(&empty, analyzer.Result{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(empty.String(), "No Bazel config files found") {
		t.Fatalf("unexpected empty output: %s", empty.String())
	}

	var pass bytes.Buffer
	err := WriteTable(&pass, analyzer.Result{
		FilesScanned: 1,
		Scores:       []analyzer.FileScore{{File: "MODULE.bazel", Score: 100, Grade: "HARDENED"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pass.String(), "PASS") {
		t.Fatalf("unexpected pass output: %s", pass.String())
	}
}
