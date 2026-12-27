package analyzer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options configures analysis behavior.
type Options struct {
	Ignore map[string]bool
}

// Finding represents a single issue detected in MODULE.bazel, WORKSPACE, or .bazelrc.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore holds the 0-100 hardening score for one scanned file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"`
	Grade    string `json:"grade"`
	Findings int    `json:"findings"`
}

// Summary aggregates findings by severity.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Result is the complete output of a bazelvet scan.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summarize computes per-severity finding counts.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		s.Total++
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
	}
	return s
}

// ShouldFail returns true if any finding meets or exceeds minSeverity.
func (r Result) ShouldFail(minSeverity Severity) bool {
	threshold := SeverityRank(minSeverity)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// GradeForScore maps a 0-100 score to a human-readable security grade.
func GradeForScore(score int) string {
	switch {
	case score >= 85:
		return "HARDENED"
	case score >= 65:
		return "MODERATE"
	case score >= 40:
		return "WEAK"
	default:
		return "CRITICAL"
	}
}

var (
	reBasicAuthURL  = regexp.MustCompile(`https?://[^/\s"'@]+:[^/\s"'@]+@[^\s"',\]]+`)
	reHTTPURL       = regexp.MustCompile(`http://[^\s"',\])]+`)
	reGRPCPlain     = regexp.MustCompile(`(?i)--(remote_cache|remote_executor|bes_backend)\s*=\s*grpc://[^\s#]+`)
	reRemoteHeader  = regexp.MustCompile(`(?i)--(remote_header|bes_header)\s*=\s*["']?(authorization|x-api-key|api-key|token)[^#\n]*`)
	reNoSandbox     = regexp.MustCompile(`(?i)(--spawn_strategy\s*=\s*(local|standalone)\b|--strategy\s*=\s*[A-Za-z0-9_.*-]+\s*=\s*(local|standalone)\b|--sandbox_debug\b)`)
	reLockfileOff   = regexp.MustCompile(`(?i)--lockfile_mode\s*=\s*off\b`)
	reStrictEnvOff  = regexp.MustCompile(`(?i)(--noincompatible_strict_action_env\b|--incompatible_strict_action_env\s*=\s*false\b|--action_env\s*=\s*PATH\b)`)
	reNoVisibility  = regexp.MustCompile(`(?i)(--nocheck_visibility\b|--check_visibility\s*=\s*false\b)`)
	reWritablePath  = regexp.MustCompile(`(?i)--sandbox_writable_path\s*=`)
	reLegacyFlag    = regexp.MustCompile(`(?i)(--enable_workspace(\s*=\s*true)?\b|--noenable_bzlmod\b|--enable_bzlmod\s*=\s*false\b)`)
	reCallStart     = regexp.MustCompile(`^\s*(http_archive|http_file|http_jar|git_repository|new_git_repository|git_override|archive_override|local_path_override|bazel_dep|module)\s*\(`)
	reIgnoreComment = regexp.MustCompile(`bazelvet:ignore(?:\s+([A-Za-z0-9_,\s-]+))?`)
)

// AnalyzePaths scans all given files and directories recursively for Bazel files.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	files, err := collectTargets(paths)
	if err != nil {
		return Result{}, err
	}
	res := Result{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, fmt.Errorf("read %s: %w", f, err)
		}
		fileRes, err := AnalyzeContent(f, string(data), opts)
		if err != nil {
			return Result{}, err
		}
		res.FilesScanned += fileRes.FilesScanned
		res.Findings = append(res.Findings, fileRes.Findings...)
		res.Scores = append(res.Scores, fileRes.Scores...)
	}
	return res, nil
}

func isBazelFile(name string) bool {
	low := strings.ToLower(name)
	return low == "module.bazel" || low == "workspace" || low == "workspace.bazel" || low == ".bazelrc" || strings.HasSuffix(low, ".bazelrc")
}

func collectTargets(paths []string) ([]string, error) {
	seen := make(map[string]bool)
	var targets []string
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true,
		"dist": true, "build": true, "target": true,
	}

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", p, err)
		}
		if !info.IsDir() {
			clean := filepath.Clean(p)
			if !seen[clean] {
				seen[clean] = true
				targets = append(targets, clean)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), "bazel-")) && path != p {
					return filepath.SkipDir
				}
				return nil
			}
			if isBazelFile(d.Name()) {
				clean := filepath.Clean(path)
				if !seen[clean] {
					seen[clean] = true
					targets = append(targets, clean)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(targets)
	return targets, nil
}

type callBlock struct {
	fn         string
	startLine  int
	parenDepth int
	hasHash    bool
	hasBranch  bool
	hasCommit  bool
	hasVersion bool
	suppress   map[string]bool
}

// AnalyzeContent audits MODULE.bazel, WORKSPACE, or .bazelrc and returns findings and a 0-100 score.
func AnalyzeContent(filename, content string, opts Options) (Result, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	var findings []Finding
	prevSuppress := map[string]bool{}

	emit := func(ruleID string, line int, msg string, suppress map[string]bool) {
		if opts.Ignore[ruleID] || suppress["*"] || suppress[ruleID] {
			return
		}
		rule, ok := ruleByID[ruleID]
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     filename,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	baseLow := strings.ToLower(filepath.Base(filename))
	isModule := baseLow == "module.bazel"
	isWorkspace := baseLow == "workspace" || baseLow == "workspace.bazel"
	isBazelrc := baseLow == ".bazelrc" || strings.HasSuffix(baseLow, ".bazelrc")

	if isWorkspace && strings.TrimSpace(content) != "" {
		emit("BZ014", 1, "Legacy `WORKSPACE` file used (migrate to Bzlmod `MODULE.bazel`)", nil)
	}

	hasModuleDecl := false
	var curCall *callBlock

	finalizeCall := func(cb *callBlock) {
		if cb == nil {
			return
		}
		switch cb.fn {
		case "http_archive", "http_file", "http_jar":
			if !cb.hasHash {
				emit("BZ001", cb.startLine, fmt.Sprintf("`%s` omits cryptographic `sha256` or `integrity` hash", cb.fn), cb.suppress)
			}
		case "archive_override":
			if !cb.hasHash {
				emit("BZ011", cb.startLine, "`archive_override` omits `integrity` hash verification", cb.suppress)
			}
		case "git_repository", "new_git_repository", "git_override":
			if cb.hasBranch || !cb.hasCommit {
				emit("BZ005", cb.startLine, fmt.Sprintf("`%s` tracks mutable branch or omits immutable `commit` SHA", cb.fn), cb.suppress)
			}
		case "local_path_override":
			emit("BZ006", cb.startLine, "`local_path_override` breaks hermetic CI builds and registry integrity checks", cb.suppress)
		case "bazel_dep":
			if !cb.hasVersion {
				emit("BZ006", cb.startLine, "`bazel_dep` omits explicit pinned `version`", cb.suppress)
			}
		case "module":
			hasModuleDecl = true
		}
	}

	for idx, raw := range lines {
		lineNo := idx + 1
		inlineSuppress := parseSuppressions(raw)
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			prevSuppress = map[string]bool{}
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			if len(inlineSuppress) > 0 {
				prevSuppress = inlineSuppress
			}
			continue
		}

		suppress := mergeSuppressions(prevSuppress, inlineSuppress)
		prevSuppress = map[string]bool{}
		code := stripHashComment(trimmed)

		// BZ002: basic-auth credentials in URLs.
		if m := reBasicAuthURL.FindString(code); m != "" && !strings.Contains(m, "${") {
			emit("BZ002", lineNo, "Hardcoded basic-auth credentials embedded in URL", suppress)
		}

		// BZ003: plaintext http:// URLs (exempt localhost).
		for _, u := range reHTTPURL.FindAllString(code, -1) {
			if !isLocalhostURL(u) {
				emit("BZ003", lineNo, fmt.Sprintf("Plaintext `http://` URL configured (%q)", u), suppress)
			}
		}

		if isBazelrc {
			if reRemoteHeader.MatchString(code) && !strings.Contains(code, "${") {
				emit("BZ002", lineNo, "Hardcoded auth token in `--remote_header` / `--bes_header` (use `--credential_helper`)", suppress)
			}
			if reNoSandbox.MatchString(code) {
				emit("BZ004", lineNo, "`.bazelrc` disables Bazel build sandboxing (`local`/`standalone`/`--sandbox_debug`)", suppress)
			}
			if reGRPCPlain.MatchString(code) {
				emit("BZ007", lineNo, "Unencrypted `grpc://` remote cache/execution endpoint configured (use `grpcs://`)", suppress)
			}
			if reLockfileOff.MatchString(code) {
				emit("BZ008", lineNo, "`--lockfile_mode=off` disables Bzlmod `MODULE.bazel.lock` verification", suppress)
			}
			if reStrictEnvOff.MatchString(code) {
				emit("BZ009", lineNo, "`.bazelrc` disables strict action env or leaks host `PATH`", suppress)
			}
			if reNoVisibility.MatchString(code) {
				emit("BZ010", lineNo, "`--nocheck_visibility` disables Bazel package visibility enforcement", suppress)
			}
			if reWritablePath.MatchString(code) {
				emit("BZ012", lineNo, "`--sandbox_writable_path` grants build actions write access to host filesystem", suppress)
			}
			if reLegacyFlag.MatchString(code) {
				emit("BZ014", lineNo, "Legacy `--enable_workspace` / `--noenable_bzlmod` flag configured", suppress)
			}
			continue
		}

		// Starlark call block tracking for MODULE.bazel & WORKSPACE.
		if curCall == nil {
			if m := reCallStart.FindStringSubmatch(code); m != nil {
				curCall = &callBlock{
					fn:        m[1],
					startLine: lineNo,
					suppress:  suppress,
				}
			}
		}

		if curCall != nil {
			compact := strings.ToLower(strings.ReplaceAll(code, " ", ""))
			if strings.Contains(compact, "sha256=") || strings.Contains(compact, "integrity=") {
				curCall.hasHash = true
			}
			if strings.Contains(compact, "branch=") {
				curCall.hasBranch = true
			}
			if strings.Contains(compact, "commit=") {
				curCall.hasCommit = true
			}
			if strings.Contains(compact, "version=") {
				curCall.hasVersion = true
			}

			opens, closes := countParens(code)
			curCall.parenDepth += opens - closes
			if curCall.parenDepth <= 0 {
				finalizeCall(curCall)
				curCall = nil
			}
		}
	}

	if curCall != nil {
		finalizeCall(curCall)
	}
	if isModule && !hasModuleDecl && strings.TrimSpace(content) != "" {
		emit("BZ013", 1, "`MODULE.bazel` omits `module(name = ..., version = ...)` declaration", nil)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	score := 100
	for _, f := range findings {
		score -= SeverityWeight(f.Severity)
	}
	if score < 0 {
		score = 0
	}

	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores: []FileScore{
			{
				File:     filename,
				Score:    score,
				Grade:    GradeForScore(score),
				Findings: len(findings),
			},
		},
	}, nil
}

func countParens(code string) (int, int) {
	opens, closes := 0, 0
	inString := byte(0)
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if inString != 0 {
			if ch == '\\' && i+1 < len(code) {
				i++
				continue
			}
			if ch == inString {
				inString = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inString = ch
			continue
		}
		if ch == '(' {
			opens++
		} else if ch == ')' {
			closes++
		}
	}
	return opens, closes
}

func stripHashComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return line
}

func isLocalhostURL(u string) bool {
	low := strings.ToLower(u)
	return strings.HasPrefix(low, "http://localhost") ||
		strings.HasPrefix(low, "http://127.0.0.1") ||
		strings.HasPrefix(low, "http://[::1]")
}

func parseSuppressions(raw string) map[string]bool {
	res := map[string]bool{}
	m := reIgnoreComment.FindStringSubmatch(raw)
	if m == nil {
		return res
	}
	list := strings.TrimSpace(m[1])
	if list == "" {
		res["*"] = true
		return res
	}
	for _, part := range strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			res[id] = true
		}
	}
	return res
}

func mergeSuppressions(a, b map[string]bool) map[string]bool {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
