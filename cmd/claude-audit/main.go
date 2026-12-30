package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Imagine-27/claude-audit/internal/forensics"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "scan", "freeze":
		run(cmd, os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `claude-audit — Read-only offline forensic scanner & SHA-256 evidence freezer

Usage:
  claude-audit scan   [--claude-dir ~/.claude] [--tmp-dir /tmp] [--repo <path>...] [--out report.md] [--json]
  claude-audit freeze --out <bundle-dir> [--claude-dir ~/.claude] [--tmp-dir /tmp] [--repo <path>...]
`)
}

func run(mode string, args []string) {
	home, _ := os.UserHomeDir()
	defaultTmp := "/tmp"
	if _, err := os.Stat("/private/tmp"); err == nil {
		defaultTmp = "/private/tmp"
	}

	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	claudeDir := fs.String("claude-dir", filepath.Join(home, ".claude"), "Path to ~/.claude directory")
	tmpDir := fs.String("tmp-dir", defaultTmp, "Parent tmp directory holding ephemeral claude-* folders")
	outPath := fs.String("out", "", "Output report file (scan) or output bundle directory (freeze)")
	asJSON := fs.Bool("json", false, "Emit JSON summary to stdout")
	var repos multiFlag
	var trackerRoots multiFlag
	fs.Var(&repos, "repo", "Git repository path to scan for Claude / Opus 5.6 commits (repeatable)")
	fs.Var(&trackerRoots, "tracker-root", "Additional directory to scan for device trackers (repeatable)")
	_ = fs.Parse(args)

	if mode == "freeze" && *outPath == "" {
		fmt.Fprintln(os.Stderr, "error: freeze requires --out <bundle-dir>")
		os.Exit(2)
	}

	sum, err := forensics.ScanClaudeWorkspace(*claudeDir, *tmpDir, repos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		os.Exit(1)
	}

	roots := forensics.DefaultTrackerRoots(home)
	roots = append(roots, trackerRoots...)
	hits, err := forensics.ScanTrackers(roots, 32<<20)
	if err == nil {
		sum.TrackerHits = hits
	}

	var freezeRes *forensics.FreezeResult
	if mode == "freeze" {
		fr, err := forensics.FreezeBundle(*outPath, *claudeDir, *tmpDir, 128<<20)
		if err != nil {
			fmt.Fprintf(os.Stderr, "freeze error: %v\n", err)
			os.Exit(1)
		}
		freezeRes = &fr
		rep := forensics.RenderMarkdownReport(sum, freezeRes, time.Now())
		_ = os.WriteFile(filepath.Join(*outPath, "EVIDENCE_REPORT.md"), []byte(rep), 0o644)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			Summary forensics.AuditSummary  `json:"summary"`
			Freeze  *forensics.FreezeResult `json:"freeze,omitempty"`
		}{Summary: sum, Freeze: freezeRes})
		return
	}

	rep := forensics.RenderMarkdownReport(sum, freezeRes, time.Now())
	if mode == "scan" && *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(rep), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write report: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Print(rep)
}
