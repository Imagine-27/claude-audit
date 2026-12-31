package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeClaudeFreezeBeforePurgeAndProtectedPaths(t *testing.T) {
	root := t.TempDir()
	claudeDir := filepath.Join(root, ".claude")
	tmpDir := filepath.Join(root, "tmp")
	repoDir := filepath.Join(root, "repo")
	bundleDir := filepath.Join(root, "frozen-bundle")

	// Seed protected paths that MUST NEVER be deleted (`tools`, `corpus`, `CLAUDE.md`)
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

	// Seed removable artifacts (session store, ephemeral /tmp/claude-*, orphaned .claude/worktrees, Makefile hook)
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
	if err := os.WriteFile(filepath.Join(repoDir, "Makefile"), []byte("review:\n\tclaude -p \"check docs\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := DeClaudeOptions{
		ClaudeDir: claudeDir,
		TmpParent: tmpDir,
		Repos:     []string{repoDir},
	}

	// 1. Dry-run succeeds without a bundle and deletes nothing.
	dryOpts := opts
	dryOpts.DryRun = true
	dryRes, err := ExecuteDeClaude(dryOpts)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if len(dryRes.Items) != 4 {
		t.Fatalf("expected 4 removable items in dry-run, got %d: %+v", len(dryRes.Items), dryRes.Items)
	}
	if len(dryRes.RepoHookFindings) != 1 {
		t.Fatalf("expected 1 Makefile hook finding, got %+v", dryRes.RepoHookFindings)
	}

	// 2. Destructive ExecuteDeClaude MUST refuse if no verified SHA256SUMS.txt bundle exists.
	if _, err := ExecuteDeClaude(opts); err == nil || !strings.Contains(err.Error(), "SHA256SUMS.txt") {
		t.Fatalf("expected Freeze-Before-Purge refusal without bundle, got err=%v", err)
	}

	// 3. FreezeBundle seals evidence first, then ExecuteDeClaude succeeds and preserves protected paths.
	fr, err := FreezeBundle(bundleDir, claudeDir, tmpDir, 16<<20)
	if err != nil || fr.ManifestSHA256 == "" {
		t.Fatalf("FreezeBundle failed: %+v err=%v", fr, err)
	}
	opts.VerifiedBundleDir = bundleDir
	execRes, err := ExecuteDeClaude(opts)
	if err != nil {
		t.Fatalf("ExecuteDeClaude after freeze failed: %v", err)
	}
	if execRes.RemovedCount != 4 {
		t.Fatalf("expected 4 items removed, got %d", execRes.RemovedCount)
	}

	// Verify protected paths survived untouched
	for _, keep := range []string{
		filepath.Join(claudeDir, "tools", "custom-cli"),
		filepath.Join(claudeDir, "corpus", "index.db"),
		filepath.Join(claudeDir, "CLAUDE.md"),
	} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("protected path %s was deleted: %v", keep, err)
		}
	}
	// Verify removable paths are gone
	for _, gone := range []string{
		filepath.Join(claudeDir, "projects"),
		filepath.Join(tmpDir, "claude-503"),
		filepath.Join(repoDir, ".claude", "worktrees"),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, stat err=%v", gone, err)
		}
	}
}
