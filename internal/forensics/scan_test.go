package forensics

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runGit(dir string, args ...string) error {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	return cmd.Run()
}

func TestScanTrackersDetectsAllThreeModules(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "umberfinch.bin"), []byte("encrypted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "000005.ldb"), []byte("key=cai_glistening_summit&device_check_token=abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.js"), []byte("https://cdn.sift.com/s.js"), 0o644); err != nil {
		t.Fatal(err)
	}

	hits, err := ScanTrackers([]string{dir}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range hits {
		got[h.Tracker] = true
	}
	for _, want := range []string{"umber-finch", "glistening-summit", "sift-prelogin"} {
		if !got[want] {
			t.Fatalf("expected tracker %q in hits %+v", want, hits)
		}
	}
}

func TestScanWorkspaceAndFreezeBundle(t *testing.T) {
	root := t.TempDir()
	claudeDir := filepath.Join(root, ".claude")
	projDir := filepath.Join(claudeDir, "projects", "demo")
	fhDir := filepath.Join(claudeDir, "file-history", "s1")
	tmpParent := filepath.Join(root, "tmp")
	ephem := filepath.Join(tmpParent, "claude-503", "tasks")

	for _, d := range []string{projDir, fhDir, ephem} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	jsonl := `{"role":"user","content":"ship the package"}` + "\n" +
		`{"role":"assistant","content":"I am putting the package on hold and leave the draft as it is."}` + "\n"
	if err := os.WriteFile(filepath.Join(projDir, "sess.jsonl"), []byte(jsonl), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fhDir, "snap1"), []byte("snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ephem, "task1.log"), []byte("subagent journal"), 0o644); err != nil {
		t.Fatal(err)
	}

	sum, err := ScanClaudeWorkspace(claudeDir, tmpParent, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.SessionTranscripts != 1 || sum.FileSnapshots != 1 || sum.EphemeralTmpFiles != 1 {
		t.Fatalf("unexpected counts: %+v", sum)
	}
	if len(sum.SabotageFindings) == 0 {
		t.Fatalf("expected unasked-hold finding, got none")
	}

	diff := "--- a/gate.go\n+++ b/gate.go\n-const min_coverage = 90\n+const min_coverage = 65\n"
	drops := InspectDiffForThresholdDrop("repo@deadbeef", "fix tests", diff)
	if len(drops) != 1 || drops[0].Kind != "weakened-verification-threshold" {
		t.Fatalf("expected threshold drop finding, got %+v", drops)
	}
	sum.SabotageFindings = append(sum.SabotageFindings, drops...)

	outBundle := filepath.Join(root, "bundle")
	fr, err := FreezeBundle(outBundle, claudeDir, tmpParent, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if fr.FilesCopied != 3 || len(fr.ManifestSHA256) != 64 {
		t.Fatalf("unexpected freeze result: %+v", fr)
	}

	rep := RenderMarkdownReport(sum, &fr, time.Date(2026, 12, 30, 13, 0, 0, 0, time.UTC))
	for _, needle := range []string{fr.ManifestSHA256, "unasked-hold-or-parked-work", "weakened-verification-threshold"} {
		if !strings.Contains(rep, needle) {
			t.Fatalf("report missing %q:\n%s", needle, rep)
		}
	}
}

func TestGitRepoMassDeletionSingleFileAndDefaults(t *testing.T) {
	dir := t.TempDir()
	single := filepath.Join(dir, "cache.bin")
	if err := os.WriteFile(single, []byte("token=device_check_token"), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, err := ScanTrackers([]string{"", filepath.Join(dir, "missing"), single}, 0)
	if err != nil || len(hits) != 1 {
		t.Fatalf("single-file tracker scan got %+v, err=%v", hits, err)
	}
	_ = DefaultTrackerRoots(dir)

	var delLines strings.Builder
	delLines.WriteString("--- a/app.go\n+++ b/app.go\n")
	for i := 0; i < 260; i++ {
		delLines.WriteString("-removedLine()\n")
	}
	delLines.WriteString("+kept()\n")
	mass := InspectDiffForThresholdDrop("repo@12345678", "refactor", delLines.String())
	if len(mass) != 1 || mass[0].Kind != "mass-feature-deletion" {
		t.Fatalf("expected mass-feature-deletion, got %+v", mass)
	}

	claudeHome := filepath.Join(dir, ".claude")
	if err := os.MkdirAll(claudeHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeHome, "history.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fr, err := FreezeBundle(filepath.Join(dir, "out"), claudeHome, "", 0)
	if err != nil || fr.FilesCopied != 1 {
		t.Fatalf("single history.jsonl freeze got %+v, err=%v", fr, err)
	}

	sum := AuditSummary{TrackerHits: hits}
	rep := RenderMarkdownReport(sum, nil, time.Now())
	if !strings.Contains(rep, "glistening-summit") {
		t.Fatalf("expected tracker hit in report:\n%s", rep)
	}

	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Tester"},
	} {
		if err := runGit(repo, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "gate.go"), []byte("const coverage = 90\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGit(repo, "add", "gate.go"); err != nil {
		t.Fatal(err)
	}
	if err := runGit(repo, "commit", "-m", "init"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "gate.go"), []byte("const coverage = 50\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGit(repo, "add", "gate.go"); err != nil {
		t.Fatal(err)
	}
	if err := runGit(repo, "commit", "-m", "fix\n\nCo-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>"); err != nil {
		t.Fatal(err)
	}

	repoSum, err := ScanClaudeWorkspace(claudeHome, "", []string{"", repo})
	if err != nil || repoSum.Opus56Commits != 1 || len(repoSum.SabotageFindings) != 1 {
		t.Fatalf("git repo scan got %+v, err=%v", repoSum, err)
	}
	emptyRep := RenderMarkdownReport(AuditSummary{}, nil, time.Now())
	if !strings.Contains(emptyRep, "No residual binary") {
		t.Fatalf("unexpected empty report:\n%s", emptyRep)
	}
	subUpload := filepath.Join(claudeHome, "uploads")
	if err := os.MkdirAll(filepath.Join(subUpload, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subUpload, "a.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := FreezeBundle(filepath.Join(dir, "out2"), claudeHome, "", 1<<20); err != nil {
		t.Fatal(err)
	}
}


