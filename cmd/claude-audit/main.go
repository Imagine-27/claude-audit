package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Imagine-27/claude-audit/pkg/audit"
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
	case "scan", "freeze", "declaude":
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
	fmt.Fprintf(os.Stderr, `claude-audit — Read-only offline forensic scanner, SHA-256 freezer & DeClaude scrubber

Usage:
  claude-audit scan     [--claude-dir ~/.claude] [--tmp-dir /tmp] [--repo <path>...] [--full-titles] [--out report.md] [--json]
  claude-audit freeze   --out <bundle-dir> [--claude-dir ~/.claude] [--tmp-dir /tmp] [--repo <path>...] [--full-titles]
  claude-audit declaude (--dry-run | --bundle <frozen-bundle-dir>) [--repo <path>...] [--json]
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
	bundleDir := fs.String("bundle", "", "Sealed frozen bundle directory required before destructive declaude")
	dryRun := fs.Bool("dry-run", false, "Preview DeClaude targets without deleting files")
	fullTitles := fs.Bool("full-titles", false, "Display full decoded Sift t= conversation titles in Markdown report")
	asJSON := fs.Bool("json", false, "Emit JSON summary to stdout")
	var repos multiFlag
	var trackerRoots multiFlag
	fs.Var(&repos, "repo", "Git repository path to scan (repeatable)")
	fs.Var(&trackerRoots, "tracker-root", "Additional directory to scan for device trackers (repeatable)")
	_ = fs.Parse(args)

	if mode == "declaude" {
		res, err := audit.ExecuteDeClaude(audit.DeClaudeOptions{
			HomeDir:          home,
			ClaudeDir:        *claudeDir,
			TmpParent:        *tmpDir,
			Repos:            repos,
			CheckedBundleDir: *bundleDir,
			DryRun:           *dryRun,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
			return
		}
		fmt.Print(audit.RenderDeClaudeReport(res))
		return
	}

	if mode == "freeze" && *outPath == "" {
		fmt.Fprintln(os.Stderr, "error: freeze requires --out <bundle-dir>")
		os.Exit(2)
	}

	sum, err := audit.ScanWorkspace(*claudeDir, *tmpDir, repos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		os.Exit(1)
	}
	sum.ShowFullTitles = *fullTitles

	roots := audit.DefaultTrackerRoots(home)
	roots = append(roots, trackerRoots...)
	if hits, err := audit.ScanTrackers(roots, 32<<20); err == nil {
		sum.TrackerHits = hits
	}
	if leaks, err := audit.ScanSiftBeaconLeaks(roots, 32<<20); err == nil {
		sum.SiftBeaconLeaks = leaks
		if !*fullTitles {
			for i := range sum.SiftBeaconLeaks {
				sum.SiftBeaconLeaks[i].FullTitle = ""
			}
		}
	}

	var freezeRes *audit.FreezeResult
	if mode == "freeze" {
		fr, err := audit.FreezeBundleWithTrackers(*outPath, *claudeDir, *tmpDir, roots, 128<<20)
		if err != nil {
			fmt.Fprintf(os.Stderr, "freeze error: %v\n", err)
			os.Exit(1)
		}
		freezeRes = &fr
		rep := audit.RenderMarkdownReport(sum, freezeRes, time.Now())
		_ = os.WriteFile(filepath.Join(*outPath, "EVIDENCE_REPORT.md"), []byte(rep), 0o644)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			Summary audit.AuditSummary  `json:"summary"`
			Freeze  *audit.FreezeResult `json:"freeze,omitempty"`
		}{Summary: sum, Freeze: freezeRes})
		return
	}

	rep := audit.RenderMarkdownReport(sum, freezeRes, time.Now())
	if mode == "scan" && *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(rep), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write report: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Print(rep)
}
