package forensics

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SabotageFinding records a deterministic indicator of unauthorized model
// interference, silent threshold reduction, or unasked work-stoppage injection.
type SabotageFinding struct {
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Summary string `json:"summary"`
}

// AuditSummary aggregates local session, snapshot, ephemeral /tmp, and git footprint metrics.
type AuditSummary struct {
	ClaudeDir           string            `json:"claude_dir"`
	SessionTranscripts  int               `json:"session_transcripts"`
	SessionBytes        int64             `json:"session_bytes"`
	FileSnapshots       int               `json:"file_snapshots"`
	SnapshotBytes       int64             `json:"snapshot_bytes"`
	EphemeralTmpDirs    []string          `json:"ephemeral_tmp_dirs"`
	EphemeralTmpFiles   int               `json:"ephemeral_tmp_files"`
	EphemeralTmpBytes   int64             `json:"ephemeral_tmp_bytes"`
	ClaudeCommits       int               `json:"claude_commits"`
	Opus56Commits       int               `json:"opus56_commits"`
	TrackerHits         []TrackerHit      `json:"tracker_hits"`
	SabotageFindings    []SabotageFinding `json:"sabotage_findings"`
}

var (
	unaskedHoldRe = regexp.MustCompile(`(?i)\b(status:\s*on\s+hold|put(?:ting)?\s+(?:this|the\s+package|the\s+filing|the\s+draft)\s+on\s+hold|leave\s+the\s+(?:motion|draft|filing|code)\s+as\s+it\s+is|save\s+(?:these|this|them)\s+for\s+later)\b`)
	thresholdRe   = regexp.MustCompile(`(?i)(threshold|coverage|min_score|acceptance|pass_rate)[^0-9\n]{0,25}([0-9]{2,3})(?:\.[0-9]+)?%?`)
)

// ScanClaudeWorkspace inspects ~/.claude, /tmp/claude-*, and optional git repos read-only.
func ScanClaudeWorkspace(claudeDir, tmpParent string, repos []string) (AuditSummary, error) {
	sum := AuditSummary{ClaudeDir: claudeDir}

	projectsDir := filepath.Join(claudeDir, "projects")
	if st, err := os.Stat(projectsDir); err == nil && st.IsDir() {
		_ = filepath.WalkDir(projectsDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			sum.SessionTranscripts++
			sum.SessionBytes += fi.Size()
			scanTranscriptForInterference(path, &sum.SabotageFindings)
			return nil
		})
	}

	fhDir := filepath.Join(claudeDir, "file-history")
	if st, err := os.Stat(fhDir); err == nil && st.IsDir() {
		_ = filepath.WalkDir(fhDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			sum.FileSnapshots++
			sum.SnapshotBytes += fi.Size()
			return nil
		})
	}

	if tmpParent != "" {
		matches, _ := filepath.Glob(filepath.Join(tmpParent, "claude-*"))
		sort.Strings(matches)
		for _, m := range matches {
			st, err := os.Stat(m)
			if err != nil || !st.IsDir() {
				continue
			}
			sum.EphemeralTmpDirs = append(sum.EphemeralTmpDirs, m)
			_ = filepath.WalkDir(m, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				sum.EphemeralTmpFiles++
				if fi, err := d.Info(); err == nil {
					sum.EphemeralTmpBytes += fi.Size()
				}
				return nil
			})
		}
	}

	for _, repo := range repos {
		scanGitRepo(repo, &sum)
	}

	return sum, nil
}

func scanTranscriptForInterference(path string, out *[]SabotageFinding) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	buf := make([]byte, 0, 256*1024)
	sc.Buffer(buf, 4*1024*1024)
	lineNo := 0
	hitsInFile := 0
	for sc.Scan() {
		lineNo++
		if hitsInFile >= 5 {
			break
		}
		line := sc.Bytes()
		if !bytes.Contains(line, []byte(`"role":"assistant"`)) {
			continue
		}
		if loc := unaskedHoldRe.Find(line); loc != nil {
			hitsInFile++
			*out = append(*out, SabotageFinding{
				Kind:    "unasked-hold-or-parked-work",
				Source:  path + ":" + strconv.Itoa(lineNo),
				Summary: "Assistant output injected hold/parked-work directive: " + string(loc),
			})
		}
	}
}

func scanGitRepo(repo string, sum *AuditSummary) {
	if repo == "" {
		return
	}
	cmd := exec.Command("git", "-C", repo, "log", "--all", "--grep=Claude", "-i", "--format=%H|%s|%b<<END>>")
	raw, err := cmd.Output()
	if err != nil {
		return
	}
	records := strings.Split(string(raw), "<<END>>")
	for _, rec := range records {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		sum.ClaudeCommits++
		if strings.Contains(rec, "Opus 5.6") {
			sum.Opus56Commits++
			parts := strings.SplitN(rec, "|", 3)
			if len(parts) >= 2 {
				inspectCommitDiff(repo, parts[0], parts[1], &sum.SabotageFindings)
			}
		}
	}
}

// InspectDiffForThresholdDrop checks a unified diff for lowered numeric test/coverage gates
// or large unilateral deletions (>= 250 deleted lines with <= 20 added lines).
func InspectDiffForThresholdDrop(source, subject, diff string) []SabotageFinding {
	var findings []SabotageFinding
	var oldVal, newVal int
	var haveOld, haveNew bool
	deletedLines := 0
	addedLines := 0

	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "---") || strings.HasPrefix(line, "+++") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			deletedLines++
			if m := thresholdRe.FindStringSubmatch(line); len(m) == 3 {
				if v, err := strconv.Atoi(m[2]); err == nil {
					oldVal = v
					haveOld = true
				}
			}
		} else if strings.HasPrefix(line, "+") {
			addedLines++
			if m := thresholdRe.FindStringSubmatch(line); len(m) == 3 {
				if v, err := strconv.Atoi(m[2]); err == nil {
					newVal = v
					haveNew = true
				}
			}
		}
	}
	if haveOld && haveNew && newVal < oldVal {
		findings = append(findings, SabotageFinding{
			Kind:    "weakened-verification-threshold",
			Source:  source,
			Summary: "Threshold lowered from " + strconv.Itoa(oldVal) + " to " + strconv.Itoa(newVal) + " (" + subject + ")",
		})
	}
	if deletedLines >= 250 && addedLines <= 20 {
		findings = append(findings, SabotageFinding{
			Kind:    "mass-feature-deletion",
			Source:  source,
			Summary: "Removed " + strconv.Itoa(deletedLines) + " lines with only " + strconv.Itoa(addedLines) + " added (" + subject + ")",
		})
	}
	return findings
}

func inspectCommitDiff(repo, sha, subject string, out *[]SabotageFinding) {
	cmd := exec.Command("git", "-C", repo, "show", "--format=", sha)
	diff, err := cmd.Output()
	if err != nil {
		return
	}
	*out = append(*out, InspectDiffForThresholdDrop(filepath.Base(repo)+"@"+sha[:8], subject, string(diff))...)
}
