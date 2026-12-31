package forensics

import (
	"fmt"
	"strings"
	"time"
)

// RenderMarkdownReport produces a human- and counsel-readable forensic audit summary
// suitable for App Store refund claims, card-network defective-service disputes, and
// California CLRA / UCL / CIPA / CDAFA preservation packets.
func RenderMarkdownReport(sum AuditSummary, freeze *FreezeResult, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Claude Local Forensic & Device-Tracker Audit Report\n\n")
	fmt.Fprintf(&b, "- **Generated (UTC):** `%s`\n", now.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Mode:** Strictly read-only local inspection (`0` source edits, `0` network calls)\n")
	if freeze != nil && freeze.ManifestSHA256 != "" {
		fmt.Fprintf(&b, "- **Sealed Bundle:** `%s` (`%d` files, `%d` bytes)\n", freeze.OutDir, freeze.FilesCopied, freeze.BytesCopied)
		fmt.Fprintf(&b, "- **Chain-of-Custody `SHA256SUMS.txt` Digest:** `%s`\n", freeze.ManifestSHA256)
	}
	fmt.Fprintf(&b, "\n## 1. Local Workspace & Perishable `/tmp` Footprint\n\n")
	fmt.Fprintf(&b, "- **Session Transcripts (`~/.claude/projects`):** `%d` `.jsonl` files (`%.2f MiB`)\n",
		sum.SessionTranscripts, float64(sum.SessionBytes)/(1024*1024))
	fmt.Fprintf(&b, "- **Before/After File Snapshots (`~/.claude/file-history`):** `%d` snapshots (`%.2f MiB`)\n",
		sum.FileSnapshots, float64(sum.SnapshotBytes)/(1024*1024))
	fmt.Fprintf(&b, "- **Perishable `/tmp/claude-*` Evidence (Wiped on OS Reboot!):** `%d` directories, `%d` files (`%.2f MiB`)\n",
		len(sum.EphemeralTmpDirs), sum.EphemeralTmpFiles, float64(sum.EphemeralTmpBytes)/(1024*1024))
	fmt.Fprintf(&b, "- **Git Commit Footprint:** `%d` Claude-attributed commits (`%d` `Opus 5.6` commits)\n",
		sum.ClaudeCommits, sum.Opus56Commits)

	fmt.Fprintf(&b, "\n## 2. Covert Device-Tracker & Binary-Steering Scan (`umber-finch`, `cai_glistening_summit`, `Sift`, `claude.exe`)\n\n")
	if len(sum.TrackerHits) == 0 {
		fmt.Fprintf(&b, "- No residual binary or LevelDB tracker markers found in currently mounted paths (note: Desktop app removal or v20.3155.2+ updates delete `umberfinch.bin` from `/Applications/Claude.app`; check email install/login receipts spanning Dec. 15–30, 2026).\n")
	} else {
		for _, h := range sum.TrackerHits {
			fmt.Fprintf(&b, "- **`%s`** — %s (`%s`)\n", h.Tracker, h.Indicator, h.Path)
		}
	}

	if len(sum.SiftBeaconLeaks) > 0 {
		fmt.Fprintf(&b, "\n### CNAME-Cloaked Third-Party Sift Plaintext Chat-Title Leaks (`%d` Beacon(s) Found)\n\n", len(sum.SiftBeaconLeaks))
		for _, lk := range sum.SiftBeaconLeaks {
			titleText := lk.PreviewTitle
			if sum.ShowFullTitles && lk.FullTitle != "" {
				titleText = fmt.Sprintf("%q (%d chars)", lk.FullTitle, lk.TitleLength)
			}
			tsLabel := "timestamp not present in cache header"
			if lk.TimestampGMT != "" {
				tsLabel = lk.TimestampGMT
			}
			tlsTag := ""
			if lk.HasSiftTLSChain {
				tlsTag = ", embedded `Sift Science, Inc.` TLS cert"
			}
			chatTag := ""
			if lk.ChatIDPrefix != "" {
				chatTag = fmt.Sprintf(", chat `%s...`", lk.ChatIDPrefix)
			}
			uuidTag := ""
			if lk.HasAccountUUID {
				uuidTag = ", 36-char account UUID"
			}
			fmt.Fprintf(&b, "- **`%s%s`** (%s, `%d` params%s%s%s) — title=%s · `SHA-256 %s` (`%s`)\n",
				lk.BeaconHost, lk.BeaconPath, tsLabel, lk.ParamCount, uuidTag, chatTag, tlsTag, titleText, lk.CacheSHA256[:16], lk.CachePath)
		}
	}

	fmt.Fprintf(&b, "\n## 3. Unauthorized Interference, Threshold Reduction & Anti-Override Lockouts\n\n")
	if len(sum.SabotageFindings) == 0 {
		fmt.Fprintf(&b, "- No automated pattern matches flagged in scanned transcripts/commits.\n")
	} else {
		for _, f := range sum.SabotageFindings {
			fmt.Fprintf(&b, "- **`%s`** (`%s`): %s\n", f.Kind, f.Source, f.Summary)
		}
	}

	fmt.Fprintf(&b, "\n## 4. Consumer Refund & Statutory Preservation Reference\n\n")
	fmt.Fprintf(&b, "- **Governing Forum:** Anthropic Consumer Terms of Service § 13 specifies California law and exclusive jurisdiction in state or federal courts in San Francisco, California (with no consumer arbitration clause or class-action waiver).\n")
	fmt.Fprintf(&b, "- **Relevant Statutory Frameworks (Information Only, Not Legal Advice):** California Consumers Legal Remedies Act (`Cal. Civ. Code §§ 1751, 1770, 1780, 1782`), Unfair Competition Law (`Cal. Bus. & Prof. Code §§ 17200, 17203`), Comprehensive Computer Data Access and Fraud Act (`Cal. Penal Code § 502`), and California Invasion of Privacy Act (`Cal. Penal Code §§ 631, 637.2, 638.51`).\n")
	return b.String()
}
