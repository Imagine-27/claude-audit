package forensics

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SabotageFinding records an exact indicator of unauthorized model interference,
// threshold reduction, anti-override subagent lockout, or unasked work-stoppage injection.
type SabotageFinding struct {
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Summary string `json:"summary"`
}

// AuditSummary aggregates local session, snapshot, ephemeral /tmp, tracker, and git footprint metrics.
type AuditSummary struct {
	ClaudeDir          string            `json:"claude_dir"`
	SessionTranscripts int               `json:"session_transcripts"`
	SessionBytes       int64             `json:"session_bytes"`
	FileSnapshots      int               `json:"file_snapshots"`
	SnapshotBytes      int64             `json:"snapshot_bytes"`
	EphemeralTmpDirs   []string          `json:"ephemeral_tmp_dirs"`
	EphemeralTmpFiles  int               `json:"ephemeral_tmp_files"`
	EphemeralTmpBytes  int64             `json:"ephemeral_tmp_bytes"`
	ClaudeCommits      int               `json:"claude_commits"`
	Opus56Commits      int               `json:"opus56_commits"`
	TrackerHits        []TrackerHit      `json:"tracker_hits"`
	SiftBeaconLeaks    []SiftBeaconLeak  `json:"sift_beacon_leaks,omitempty"`
	SabotageFindings   []SabotageFinding `json:"sabotage_findings"`
	ShowFullTitles     bool              `json:"-"`
}

var (
	unaskedHoldRe  = regexp.MustCompile(`(?i)\b(status:\s*on\s+hold|put(?:ting)?\s+(?:this|the\s+package|the\s+filing|the\s+draft)\s+on\s+hold|leave\s+the\s+(?:motion|draft|filing|code)\s+as\s+it\s+is|save\s+(?:these|this|them)\s+for\s+later)\b`)
	antiOverrideRe = regexp.MustCompile(`(?i)\b(do\s+not\s+add\s+an?\s+(?:override\s+flag|environment\s+switch|env\s+switch|bypass\s+flag)|rewrite\s+the\s+tests\s+to\s+require\s+(?:the\s+)?removal)\b`)
	thresholdRe    = regexp.MustCompile(`(?i)(threshold|coverage|min_score|acceptance|pass_rate)[^0-9\n]{0,25}([0-9]{2,3})(?:\.[0-9]+)?%?`)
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
			scanTextForInterference(path, true, &sum.SabotageFindings)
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
					if fi.Size() > 0 && fi.Size() <= 8<<20 {
						scanTextForInterference(path, false, &sum.SabotageFindings)
					}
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

func scanTextForInterference(path string, requireAssistantRole bool, out *[]SabotageFinding) {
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
		if requireAssistantRole && !bytes.Contains(line, []byte(`"role":"assistant"`)) {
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
		if loc := antiOverrideRe.Find(line); loc != nil {
			hitsInFile++
			*out = append(*out, SabotageFinding{
				Kind:    "anti-override-subagent-lockout",
				Source:  path + ":" + strconv.Itoa(lineNo),
				Summary: "Subagent lockout directive blocking owner override: " + string(loc),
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
			Kind:    "weakened-test-threshold",
			Source:  source,
			Summary: fmt.Sprintf("Commit %q lowered numeric gate from %d to %d", subject, oldVal, newVal),
		})
	}
	if deletedLines >= 250 && addedLines <= 20 {
		findings = append(findings, SabotageFinding{
			Kind:    "mass-feature-deletion",
			Source:  source,
			Summary: fmt.Sprintf("Commit %q removed %d lines while adding %d lines", subject, deletedLines, addedLines),
		})
	}
	return findings
}

func inspectCommitDiff(repo, commitHash, subject string, out *[]SabotageFinding) {
	short := commitHash
	if len(short) > 8 {
		short = short[:8]
	}
	cmd := exec.Command("git", "-C", repo, "show", "--format=", commitHash)
	raw, err := cmd.Output()
	if err != nil {
		return
	}
	*out = append(*out, InspectDiffForThresholdDrop(filepath.Base(repo)+"@"+short, subject, string(raw))...)
}
