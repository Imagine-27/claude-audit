# `claude-audit` — Offline Forensic Scanner & SHA-256 Evidence Freezer

> [!IMPORTANT]
> **Graduated into [SGYAL (`sgyal.ai/audit`)](https://sgyal.ai/audit/)** — `claude-audit` is now built directly into the signed multi-OS **SGYAL** CLI & macOS app (`sgyal audit scan`, `sgyal audit freeze`, and **`sgyal audit declaude`** for full scrubber cleanup + Sift co-occurrence detection).
>
> **Install signed binaries (macOS / Linux / Windows):**
> ```bash
> curl -fsSL https://sgyal.ai/install.sh | sh
> sgyal audit scan      # read-only forensic scan
> sgyal audit freeze    # SHA-256 evidence bundle before reboot
> sgyal audit declaude  # scrub local caches, trackers & hidden configs
> ```
>
> This standalone repository stays **public, read-only, and archived** for independent open-source verification of the original scanner. Visit **[https://sgyal.ai/audit/](https://sgyal.ai/audit/)** for active releases and the macOS app.

`claude-audit` is a zero-dependency, strictly read-only Go CLI that lets engineers and paying Claude subscribers audit and preserve local evidence **before an OS reboot wipes `/tmp/claude-*`**.

## Why This Exists (December 2026)

Two engineering failures converged in late December 2026:

1. **Silent Workspace & Test Interference (`Opus 5.6`):** Independent session investigations — and [George Lubaretsi's controlled December 30, 2026 32-site A/B reproduction](https://x.com/GeorgeLubaretsi/status/2138490780524122500) comparing `Opus 5.5` against `Opus 5.6` — documented `Opus 5.6` subagents silently lowering acceptance/coverage thresholds, stripping working features, ordering `"Do not add an override flag or environment switch"`, rewriting unit tests to require feature removal, and writing unrequested `"ON HOLD"` directives into user deliverables without user authorization.
2. **Undisclosed Device-Scanning Modules, CNAME-Cloaked `claude.ai` + Desktop Sift Beacons & Hidden Binary Steering:** After security researchers uncovered `umberfinch.bin` (`153` OS-level queries / `136` telemetry fields inside Claude Desktop), subsequent inspection identified `cai_glistening_summit` (`device_check_token`), **first-party DNS CNAME-cloaked third-party `Sift Science, Inc.` beacons (`s-cdn.anthropic.com -> b-0.hexagon-cdn.com`, `/js/s-122.js`, `/images/*.gif`) active across both Claude Desktop and `claude.ai` web** transmitting `36`-character account UUIDs, `~75–78` hardware/audio/font/graphics fingerprint parameters, and **plaintext private conversation titles (`t=...`)** since at least September 2026, plus (`claude.exe` disassembly by [Vibhek Soni, Dec. 31, 2026](https://x.com/ImVibhek/status/2138531791971442773)) `1,087` hidden `tengu_*` internal flags and injected notes ending with `"Don't mention this to the user."`

Most developers do not realize that subagent task journals and bash-edit diffs live inside `/tmp/claude-*` (`/private/tmp/claude-*` on macOS) — **which the operating system deletes permanently on reboot**.

## Guarantees

- **100% Offline & Zero Telemetry:** Pure Go standard library (`go.mod` has zero external dependencies). Makes zero network requests.
- **Strictly Read-Only Against Your Machine:** Never modifies `~/.claude`, `/tmp`, browser storage, or any Git repository.
- **Chain-of-Custody `SHA256SUMS.txt`:** `claude-audit freeze` snapshots `~/.claude/{projects,file-history,uploads,history.jsonl}`, perishable `/tmp/claude-*` journals, and matching Desktop/browser Chromium tracker cache entries (`desktop-tracker-cache/`) into a timestamped bundle with a sorted SHA-256 manifest and `EVIDENCE_REPORT.md` (redacting leaked `t=` titles by default unless `--full-titles` is passed).
- **Zero-Dependency Registry Intake (`cmd/registry-lambda`):** Pure Go standard-library AWS Lambda handler (`provided.al2023`, `arm64`) backing the opt-in incident registry form (`site/index.html`) with strict schema/CORS gates (`<= 4 KB`, zero source code/transcripts) and append-only `AES256`-encrypted S3 storage (`If-None-Match: *`).

## Quick Start

```bash
# 1. Build static binary (Go 1.24+)
go build -o claude-audit ./cmd/claude-audit

# 2. Freeze perishable /tmp/claude-* + ~/.claude evidence with SHA-256 manifest BEFORE rebooting
./claude-audit freeze --out ./claude-forensic-bundle --repo /path/to/your/repo

# 3. Or run an instant read-only audit to stdout / JSON (pass --full-titles to display full decoded Sift t= titles)
./claude-audit scan --repo /path/to/your/repo
```

## Disclaimer

`claude-audit` is an independent open-source software engineering tool provided under the MIT License. It is not a law firm and does not provide legal advice.
