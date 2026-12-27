package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/bazelvet/internal/analyzer"
	"github.com/zhaizhoux/bazelvet/internal/report"
)

var version = "0.1.0"

const demoModule = `bazel_dep(name = "rules_go")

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

const demoBazelrc = `build --spawn_strategy=local
build --remote_cache=grpc://cache.internal.example.com:9092
build --remote_header=Authorization=Bearer-demo-placeholder-token
build --lockfile_mode=off
build --noincompatible_strict_action_env
build --nocheck_visibility
build --sandbox_writable_path=/tmp/shared-host
common --enable_workspace
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bazelvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on severity >= threshold: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. BZ013,BZ014)")
	demo := fs.Bool("demo", false, "Run against built-in insecure MODULE.bazel and .bazelrc")
	listRules := fs.Bool("list-rules", false, "List all built-in rules and exit")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: bazelvet [flags] [file_or_dir ...]\n\n")
		fmt.Fprintf(stderr, "Audit Bazel (MODULE.bazel, WORKSPACE, .bazelrc) for archive hash, sandbox & remote-cache risks.\n")
		fmt.Fprintf(stderr, "Pass '-' to read MODULE.bazel or .bazelrc from stdin.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "bazelvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			fmt.Fprintf(stdout, "%-6s %-8s %-15s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, r.Title)
		}
		return 0
	}

	opts := analyzer.Options{Ignore: parseIgnoreList(*ignore)}

	var (
		res analyzer.Result
		err error
	)

	if *demo {
		r1, err1 := analyzer.AnalyzeContent("demo/MODULE.bazel", demoModule, opts)
		if err1 != nil {
			fmt.Fprintf(stderr, "bazelvet: %v\n", err1)
			return 2
		}
		r2, err2 := analyzer.AnalyzeContent("demo/.bazelrc", demoBazelrc, opts)
		if err2 != nil {
			fmt.Fprintf(stderr, "bazelvet: %v\n", err2)
			return 2
		}
		res = analyzer.Result{
			FilesScanned: r1.FilesScanned + r2.FilesScanned,
			Findings:     append(r1.Findings, r2.Findings...),
			Scores:       append(r1.Scores, r2.Scores...),
		}
	} else {
		targets := fs.Args()
		if len(targets) == 0 {
			targets = []string{"."}
		}
		if len(targets) == 1 && targets[0] == "-" {
			data, readErr := io.ReadAll(stdin)
			if readErr != nil {
				fmt.Fprintf(stderr, "bazelvet: failed to read stdin: %v\n", readErr)
				return 2
			}
			res, err = analyzer.AnalyzeContent("stdin/MODULE.bazel", string(data), opts)
		} else {
			res, err = analyzer.AnalyzePaths(targets, opts)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "bazelvet: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "bazelvet: unsupported format %q (use table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "bazelvet: failed to write output: %v\n", err)
		return 2
	}

	sev := parseSeverity(*failOn)
	if sev == "invalid" {
		fmt.Fprintf(stderr, "bazelvet: invalid -fail-on value %q (use critical, high, medium, low, none)\n", *failOn)
		return 2
	}
	if sev != "" && res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseIgnoreList(raw string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			m[id] = true
		}
	}
	return m
}

func parseSeverity(raw string) analyzer.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "":
		return ""
	case "critical":
		return analyzer.SeverityCritical
	case "high":
		return analyzer.SeverityHigh
	case "medium":
		return analyzer.SeverityMedium
	case "low":
		return analyzer.SeverityLow
	default:
		return "invalid"
	}
}
