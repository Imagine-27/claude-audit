package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeClaudeFreezeBeforePurgeAndProtectedPaths(t *testing.T) {
	root := t.TempDir()
	claudeDir := filepath.Join(root, ".claude")
	tmpDir := filepath.Join(root, "tmp")
	repoDir := filepath.Join(root, "repo")
	cacheDir := filepath.Join(root, "Library", "Caches", "Google", "Chrome", "Default", "Cache", "Cache_Data")
	bundleDir := filepath.Join(root, "frozen-bundle")

	for _, keep := range []string{
		filepath.Join(claudeDir, "tools", "custom-cli"),
		filepath.Join(claudeDir, "corpus", "index.db"),
		filepath.Join(claudeDir, "CLAUDE.md"),
	} {
		if err := os.MkdirAll(filepath.Dir(keep), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keep, []byte("KEEP_ME"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, rem := range []string{
		filepath.Join(claudeDir, "projects", "p1", "sess.jsonl"),
		filepath.Join(claudeDir, "file-history", "snap1"),
		filepath.Join(tmpDir, "claude-503", "task.log"),
		filepath.Join(repoDir, ".claude", "worktrees", "wf_1", "README.md"),
	} {
		if err := os.MkdirAll(filepath.Dir(rem), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rem, []byte(`{"role":"assistant","text":"putting the release on hold"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "f_01_0"), []byte("https://s-cdn.anthropic.com/images/394333.gif?t=Claude&ui=12345678-1234-1234-1234-1234567890ab"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "Makefile"), []byte("review:\n\tclaude -p \"check docs\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	roots := DefaultTrackerRoots(root)
	hits, err := ScanTrackers(roots, 0)
	if err != nil || len(hits) == 0 {
		t.Fatalf("expected Sift CNAME hit from DefaultTrackerRoots, got %+v err=%v", hits, err)
	}
	leaks, err := ScanSiftBeaconLeaks(roots, 0)
	if err != nil || len(leaks) != 1 {
		t.Fatalf("expected 1 Sift beacon leak, got %+v err=%v", leaks, err)
	}
	sum, err := ScanWorkspace(claudeDir, tmpDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	sum.TrackerHits = hits
	sum.SiftBeaconLeaks = leaks
	_ = InspectDiffForThresholdDrop("r@1", "s", "-coverage = 90\n+coverage = 50\n")

	opts := DeClaudeOptions{
		HomeDir:   root,
		ClaudeDir: claudeDir,
		TmpParent: tmpDir,
		Repos:     []string{repoDir},
	}

	dryOpts := opts
	dryOpts.DryRun = true
	dryRes, err := ExecuteDeClaude(dryOpts)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if len(dryRes.Items) < 4 {
		t.Fatalf("expected >=4 removable items in dry-run, got %d: %+v", len(dryRes.Items), dryRes.Items)
	}
	if len(dryRes.RepoHookFindings) != 1 {
		t.Fatalf("expected 1 Makefile hook finding, got %+v", dryRes.RepoHookFindings)
	}
	dryMD := RenderDeClaudeReport(dryRes)
	if !strings.Contains(dryMD, "Dry-Run Preview") {
		t.Fatalf("unexpected dry-run report:\n%s", dryMD)
	}

	if _, err := ExecuteDeClaude(opts); err == nil || !strings.Contains(err.Error(), "SHA256SUMS.txt") {
		t.Fatalf("expected Freeze-Before-Purge refusal without bundle, got err=%v", err)
	}

	fr, err := FreezeBundleWithTrackers(bundleDir, claudeDir, tmpDir, roots, 16<<20)
	if err != nil || fr.ManifestSHA256 == "" {
		t.Fatalf("FreezeBundleWithTrackers failed: %+v err=%v", fr, err)
	}
	repMD := RenderMarkdownReport(sum, &fr, time.Now())
	if !strings.Contains(repMD, "394333.gif") {
		t.Fatalf("expected Sift beacon in report:\n%s", repMD)
	}

	opts.CheckedBundleDir = bundleDir
	execRes, err := ExecuteDeClaude(opts)
	if err != nil {
		t.Fatalf("ExecuteDeClaude after freeze failed: %v", err)
	}
	if execRes.RemovedCount < 4 {
		t.Fatalf("expected >=4 items removed, got %d", execRes.RemovedCount)
	}
	execMD := RenderDeClaudeReport(execRes)
	if !strings.Contains(execMD, "Execution Receipt") {
		t.Fatalf("unexpected exec report:\n%s", execMD)
	}

	cleanRes, err := ExecuteDeClaude(DeClaudeOptions{ExtraCandidatePaths: []string{filepath.Join(root, "nonexistent")}})
	if err != nil || len(cleanRes.Items) != 0 {
		t.Fatalf("expected empty clean result, got %+v err=%v", cleanRes, err)
	}
	if !strings.Contains(RenderDeClaudeReport(cleanRes), "Machine is already clean") {
		t.Fatalf("expected clean message")
	}

	for _, keep := range []string{
		filepath.Join(claudeDir, "tools", "custom-cli"),
		filepath.Join(claudeDir, "corpus", "index.db"),
		filepath.Join(claudeDir, "CLAUDE.md"),
	} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("protected path %s was deleted: %v", keep, err)
		}
	}
}
