package audit

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Imagine-27/claude-audit/internal/forensics"
)

type (
	AuditSummary    = forensics.AuditSummary
	TrackerHit      = forensics.TrackerHit
	SiftBeaconLeak  = forensics.SiftBeaconLeak
	SabotageFinding = forensics.SabotageFinding
	FreezeResult    = forensics.FreezeResult
)

func ScanWorkspace(claudeDir, tmpParent string, repos []string) (AuditSummary, error) {
	return forensics.ScanClaudeWorkspace(claudeDir, tmpParent, repos)
}

func DefaultTrackerRoots(home string) []string {
	return forensics.DefaultTrackerRoots(home)
}

func ScanTrackers(roots []string, maxFileBytes int64) ([]TrackerHit, error) {
	return forensics.ScanTrackers(roots, maxFileBytes)
}

func ScanSiftBeaconLeaks(roots []string, maxFileBytes int64) ([]SiftBeaconLeak, error) {
	return forensics.ScanSiftBeaconLeaks(roots, maxFileBytes)
}

func FreezeBundle(outDir, claudeDir, tmpParent string, maxSingleFileBytes int64) (FreezeResult, error) {
	return forensics.FreezeBundle(outDir, claudeDir, tmpParent, maxSingleFileBytes)
}

func FreezeBundleWithTrackers(outDir, claudeDir, tmpParent string, trackerRoots []string, maxSingleFileBytes int64) (FreezeResult, error) {
	return forensics.FreezeBundleWithTrackers(outDir, claudeDir, tmpParent, trackerRoots, maxSingleFileBytes)
}

func InspectDiffForThresholdDrop(source, subject, diff string) []SabotageFinding {
	return forensics.InspectDiffForThresholdDrop(source, subject, diff)
}

func RenderMarkdownReport(sum AuditSummary, freeze *FreezeResult, now time.Time) string {
	return forensics.RenderMarkdownReport(sum, freeze, now)
}

// DeClaudeItem represents one local installation, cache, tracker store, or orphaned
// subagent worktree targeted for removal during a DeClaude pass.
type DeClaudeItem struct {
	Kind  string `json:"kind"`
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

// RepoHookFinding flags a tracked repository file that still invokes the vendor CLI
// or references vendor cloud endpoints so the engineer can scrub it cleanly.
type RepoHookFinding struct {
	Repo    string `json:"repo"`
	RelPath string `json:"rel_path"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// DeClaudeOptions configures PlanDeClaude and ExecuteDeClaude.
type DeClaudeOptions struct {
	HomeDir             string
	ClaudeDir           string
	TmpParent           string
	Repos               []string
	CheckedBundleDir    string
	DryRun              bool
	ExtraCandidatePaths []string
}

// DeClaudeResult reports planned or executed removals and preserved safety boundaries.
type DeClaudeResult struct {
	DryRun           bool              `json:"dry_run"`
	CheckedManifest  string            `json:"checked_manifest,omitempty"`
	Items            []DeClaudeItem    `json:"items"`
	RemovedCount     int               `json:"removed_count"`
	ReclaimedBytes   int64             `json:"reclaimed_bytes"`
	PreservedPaths   []string          `json:"preserved_paths,omitempty"`
	RepoHookFindings []RepoHookFinding `json:"repo_hook_findings,omitempty"`
}

// CheckFrozenBundle confirms that bundleDir contains a non-empty SHA256SUMS.txt manifest
// before any destructive DeClaude cleanup runs.
func CheckFrozenBundle(bundleDir string) (string, error) {
	clean := strings.TrimSpace(bundleDir)
	if clean == "" {
		return "", fmt.Errorf("declaude refused: --bundle <frozen-bundle-dir> is required so perishable evidence is sealed with SHA256SUMS.txt before removal (or pass --dry-run to preview)")
	}
	manifest := filepath.Join(clean, "SHA256SUMS.txt")
	fi, err := os.Stat(manifest)
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		return "", fmt.Errorf("declaude refused: SHA256SUMS.txt not found at %s (run 'audit freeze --out %s' first)", manifest, clean)
	}
	return manifest, nil
}

// isProtectedPath ensures DeClaude NEVER deletes shared local tool binaries,
// corpus indexes, or global rule documents under ~/.claude.
func isProtectedPath(claudeDir, target string) bool {
	if claudeDir == "" {
		return false
	}
	cleanClaude := filepath.Clean(claudeDir)
	cleanTarget := filepath.Clean(target)
	for _, keep := range []string{"tools", "corpus", "CLAUDE.md", "rules"} {
		p := filepath.Join(cleanClaude, keep)
		if cleanTarget == p || strings.HasPrefix(cleanTarget, p+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func dirOrFileSize(root string) int64 {
	fi, err := os.Lstat(root)
	if err != nil {
		return 0
	}
	if !fi.IsDir() {
		return fi.Size()
	}
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// PlanDeClaude enumerates removable Desktop/CLI binaries, Electron tracker caches,
// perishable /tmp scratchpads, and orphaned .claude/worktrees without modifying disk.
func PlanDeClaude(opts DeClaudeOptions) DeClaudeResult {
	res := DeClaudeResult{DryRun: true}
	home := strings.TrimSpace(opts.HomeDir)
	claudeDir := strings.TrimSpace(opts.ClaudeDir)
	if claudeDir == "" && home != "" {
		claudeDir = filepath.Join(home, ".claude")
	}

	if claudeDir != "" {
		for _, keep := range []string{"tools", "corpus", "CLAUDE.md", "rules"} {
			kp := filepath.Join(claudeDir, keep)
			if _, err := os.Stat(kp); err == nil {
				res.PreservedPaths = append(res.PreservedPaths, kp)
			}
		}
	}

	type candidate struct {
		kind string
		path string
	}
	var cands []candidate
	if len(opts.ExtraCandidatePaths) > 0 {
		for _, p := range opts.ExtraCandidatePaths {
			cands = append(cands, candidate{kind: "explicit-target", path: p})
		}
	} else if home != "" {
		cands = append(cands,
			candidate{"desktop-app", "/Applications/Claude.app"},
			candidate{"desktop-cache", filepath.Join(home, "Library", "Application Support", "Claude")},
			candidate{"desktop-cache", filepath.Join(home, "Library", "Caches", "com.anthropic.claudefordesktop")},
			candidate{"desktop-cache", filepath.Join(home, "Library", "HTTPStorages", "com.anthropic.claudefordesktop")},
			candidate{"desktop-cache", filepath.Join(home, "Library", "WebKit", "com.anthropic.claudefordesktop")},
			candidate{"desktop-config", filepath.Join(home, ".config", "Claude")},
			candidate{"desktop-cache", filepath.Join(home, ".cache", "Claude")},
			candidate{"cli-binary", filepath.Join(home, ".local", "bin", "claude")},
			candidate{"cli-binary", "/opt/homebrew/bin/claude"},
			candidate{"cli-binary", "/usr/local/bin/claude"},
		)
	}

	if claudeDir != "" {
		for _, sub := range []string{"projects", "file-history", "uploads", "statsig", "telemetry", "ide", "todos", "shell-snapshots"} {
			cands = append(cands, candidate{"session-store", filepath.Join(claudeDir, sub)})
		}
	}

	if opts.TmpParent != "" {
		matches, _ := filepath.Glob(filepath.Join(opts.TmpParent, "claude-*"))
		sort.Strings(matches)
		for _, m := range matches {
			cands = append(cands, candidate{"ephemeral-tmp", m})
		}
	}

	for _, repo := range opts.Repos {
		if strings.TrimSpace(repo) == "" {
			continue
		}
		wtDir := filepath.Join(repo, ".claude", "worktrees")
		if fi, err := os.Stat(wtDir); err == nil && fi.IsDir() {
			cands = append(cands, candidate{"orphan-repo-worktrees", wtDir})
		}
		res.RepoHookFindings = append(res.RepoHookFindings, scanRepoForVendorHooks(repo)...)
	}

	seen := make(map[string]bool)
	for _, c := range cands {
		clean := filepath.Clean(c.path)
		if clean == "." || clean == "/" || seen[clean] {
			continue
		}
		if isProtectedPath(claudeDir, clean) {
			res.PreservedPaths = append(res.PreservedPaths, clean)
			continue
		}
		if _, err := os.Lstat(clean); err != nil {
			continue
		}
		seen[clean] = true
		sz := dirOrFileSize(clean)
		res.Items = append(res.Items, DeClaudeItem{
			Kind:  c.kind,
			Path:  clean,
			Bytes: sz,
		})
		res.ReclaimedBytes += sz
	}
	return res
}

func scanRepoForVendorHooks(repo string) []RepoHookFinding {
	var out []RepoHookFinding
	for _, rel := range []string{"Makefile", ".claude/settings.json", ".claude/settings.local.json"} {
		full := filepath.Join(repo, rel)
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "claude -p") || strings.Contains(lower, "claude-code") || strings.Contains(lower, "anthropics/") {
				sn := strings.TrimSpace(line)
				if len(sn) > 120 {
					sn = sn[:120]
				}
				out = append(out, RepoHookFinding{
					Repo:    repo,
					RelPath: rel,
					Line:    idx + 1,
					Snippet: sn,
				})
				if len(out) >= 20 {
					return out
				}
			}
		}
	}
	return out
}

// ExecuteDeClaude enforces Freeze-Before-Purge (requiring a checked SHA256SUMS.txt
// bundle unless DryRun is true or zero items exist) and removes planned items.
func ExecuteDeClaude(opts DeClaudeOptions) (DeClaudeResult, error) {
	plan := PlanDeClaude(opts)
	plan.DryRun = opts.DryRun
	if opts.DryRun {
		return plan, nil
	}
	if len(plan.Items) == 0 {
		return plan, nil
	}
	manifest, err := CheckFrozenBundle(opts.CheckedBundleDir)
	if err != nil {
		return plan, err
	}
	plan.CheckedManifest = manifest
	var reclaimed int64
	removed := 0
	for _, item := range plan.Items {
		if isProtectedPath(opts.ClaudeDir, item.Path) {
			continue
		}
		if err := os.RemoveAll(item.Path); err == nil {
			removed++
			reclaimed += item.Bytes
		}
	}
	plan.RemovedCount = removed
	plan.ReclaimedBytes = reclaimed
	return plan, nil
}

// RenderDeClaudeReport formats a DeClaude plan or execution receipt in Markdown.
func RenderDeClaudeReport(res DeClaudeResult) string {
	var b strings.Builder
	if res.DryRun {
		b.WriteString("# DeClaude Dry-Run Preview (Zero Files Deleted)\n\n")
	} else {
		b.WriteString("# DeClaude Execution Receipt\n\n")
	}
	if res.CheckedManifest != "" {
		fmt.Fprintf(&b, "- **Sealed Chain-of-Custody Bundle:** `%s`\n", res.CheckedManifest)
	}
	fmt.Fprintf(&b, "- **Target Artifacts Found:** `%d` (`%.2f MiB`)\n", len(res.Items), float64(res.ReclaimedBytes)/(1024*1024))
	if !res.DryRun {
		fmt.Fprintf(&b, "- **Artifacts Purged:** `%d` (`%.2f MiB` reclaimed)\n", res.RemovedCount, float64(res.ReclaimedBytes)/(1024*1024))
	}
	if len(res.PreservedPaths) > 0 {
		fmt.Fprintf(&b, "- **Protected Sovereign Tooling Preserved:** `%s`\n", strings.Join(res.PreservedPaths, "`, `"))
	}
	if len(res.Items) > 0 {
		b.WriteString("\n## Artifacts\n\n")
		for _, it := range res.Items {
			fmt.Fprintf(&b, "- **`%s`** — `%s` (`%.2f MiB`)\n", it.Kind, it.Path, float64(it.Bytes)/(1024*1024))
		}
	} else {
		b.WriteString("\n- Machine is already clean — zero vendor app, CLI, cache, or orphaned worktree artifacts detected.\n")
	}
	if len(res.RepoHookFindings) > 0 {
		b.WriteString("\n## Repository Hook Lines Flagged for Manual Review\n\n")
		for _, rf := range res.RepoHookFindings {
			fmt.Fprintf(&b, "- `%s:%d`: `%s`\n", filepath.Join(rf.Repo, rf.RelPath), rf.Line, rf.Snippet)
		}
	}
	return b.String()
}
