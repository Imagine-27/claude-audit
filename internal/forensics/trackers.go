package forensics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type byTrackerHit []TrackerHit

func (a byTrackerHit) Len() int      { return len(a) }
func (a byTrackerHit) Swap(i, j int) { a[i], a[j] = a[j], a[i] }
func (a byTrackerHit) Less(i, j int) bool {
	if a[i].Tracker != a[j].Tracker {
		return a[i].Tracker < a[j].Tracker
	}
	return a[i].Path < a[j].Path
}

type byBeaconLeak []SiftBeaconLeak

func (a byBeaconLeak) Len() int      { return len(a) }
func (a byBeaconLeak) Swap(i, j int) { a[i], a[j] = a[j], a[i] }
func (a byBeaconLeak) Less(i, j int) bool {
	if a[i].TimestampGMT != a[j].TimestampGMT {
		return a[i].TimestampGMT < a[j].TimestampGMT
	}
	return a[i].CachePath < a[j].CachePath
}
type TrackerHit struct {
	Tracker   string `json:"tracker"`
	Indicator string `json:"indicator"`
	Path      string `json:"path"`
}

// SiftBeaconLeak records one Chromium Simple Cache / HTTPStorage entry showing
// a CNAME-cloaked s-cdn.anthropic.com / hexagon-cdn.com beacon carrying a
// plaintext private chat title (t=...) and chat/account identifiers to Sift Science.
type SiftBeaconLeak struct {
	CachePath       string `json:"cache_path"`
	CacheSHA256     string `json:"cache_sha256"`
	BeaconHost      string `json:"beacon_host"`
	BeaconPath      string `json:"beacon_path,omitempty"`
	TimestampGMT    string `json:"timestamp_gmt,omitempty"`
	PreviewTitle    string `json:"preview_title"`
	FullTitle       string `json:"full_title,omitempty"`
	TitleLength     int    `json:"title_length"`
	ParamCount      int    `json:"param_count"`
	HasAccountUUID  bool   `json:"has_account_uuid"`
	ChatIDPrefix    string `json:"chat_id_prefix,omitempty"`
	HasSiftTLSChain bool   `json:"has_sift_tls_chain"`
}

var trackerSignatures = []struct {
	name   string
	needle []byte
	label  string
}{
	{"umber-finch", []byte("umberfinch.bin"), "umberfinch.bin encrypted system-query payload"},
	{"umber-finch", []byte("umber-finch"), "umber-finch module identifier"},
	{"umber-finch", []byte("umber_finch"), "umber_finch module identifier"},
	{"glistening-summit", []byte("cai_glistening_summit"), "cai_glistening_summit fingerprint trigger"},
	{"glistening-summit", []byte("glistening_summit"), "glistening_summit identifier"},
	{"glistening-summit", []byte("device_check_token"), "device_check_token telemetry key"},
	{"sift-cname-cloak", []byte("s-cdn.anthropic.com"), "s-cdn.anthropic.com CNAME-cloaked Sift Science beacon (Desktop + claude.ai web)"},
	{"sift-cname-cloak", []byte("s-cdn.anthropic.com/js/s-"), "s-cdn.anthropic.com/js/s-*.js cloaked Sift fingerprint script"},
	{"sift-cname-cloak", []byte("hexagon-cdn.com"), "b-0.hexagon-cdn.com Sift Science CNAME target"},
	{"sift-cname-cloak", []byte("sift science, inc."), "embedded Sift Science, Inc. DigiCert TLS certificate chain"},
	{"sift-prelogin", []byte("cdn.sift.com"), "cdn.sift.com third-party beacon"},
	{"sift-prelogin", []byte("siftscience"), "siftscience third-party fingerprint SDK"},
	{"sift-prelogin", []byte("__sift"), "__sift persistent client storage key"},
	{"hidden-binary-steering", []byte("don't mention this to the user"), "claude.exe hidden prompt-steering directive"},
}

var (
	siftBeaconURLRe = regexp.MustCompile(`https?://(?:s-cdn\.anthropic\.com|[a-z0-9.-]*hexagon-cdn\.com)/[^\s"'<>\x00-\x1f\x7f]+`)
	chatUUIDRe      = regexp.MustCompile(`/chat/([0-9a-fA-F-]{8,36})`)
	httpDateRe      = regexp.MustCompile(`(?i)(?:Date:\s*([A-Z][a-z]{2},\s+\d{1,2}\s+[A-Z][a-z]{2}\s+20\d{2}\s+\d{2}:\d{2}:\d{2}\s+GMT)|(20\d{2}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+GMT))`)
)

// DefaultTrackerRoots returns standard read-only locations where Desktop Electron
// bundles, Chromium Simple Cache (Cache_Data), and browser LocalStorage hold tracker files.
func DefaultTrackerRoots(home string) []string {
	candidates := []string{
		"/Applications/Claude.app",
		filepath.Join(home, "Library", "Application Support", "Claude"),
		filepath.Join(home, "Library", "Caches", "com.anthropic.claudefordesktop"),
		filepath.Join(home, "Library", "HTTPStorages", "com.anthropic.claudefordesktop"),
		filepath.Join(home, "Library", "WebKit", "com.anthropic.claudefordesktop"),
		filepath.Join(home, ".config", "Claude"),
		filepath.Join(home, ".cache", "Claude"),
		filepath.Join(home, "AppData", "Roaming", "Claude"),
		filepath.Join(home, "AppData", "Local", "AnthropicClaude"),
		filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Local Storage", "leveldb"),
		filepath.Join(home, "Library", "Caches", "Google", "Chrome", "Default", "Cache", "Cache_Data"),
		filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser", "Default", "Local Storage", "leveldb"),
		filepath.Join(home, "Library", "Caches", "BraveSoftware", "Brave-Browser", "Default", "Cache", "Cache_Data"),
		filepath.Join(home, "Library", "Application Support", "Arc", "User Data", "Default", "Local Storage", "leveldb"),
		filepath.Join(home, "Library", "Caches", "Arc", "User Data", "Default", "Cache", "Cache_Data"),
		filepath.Join(home, ".cache", "google-chrome", "Default", "Cache", "Cache_Data"),
		filepath.Join(home, ".cache", "BraveSoftware", "Brave-Browser", "Default", "Cache", "Cache_Data"),
	}
	var out []string
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// ScanTrackers performs a strictly read-only byte scan across roots for
// umberfinch.bin, cai_glistening_summit / device_check_token, CNAME-cloaked Sift
// beacons, and hidden binary steering strings.
func ScanTrackers(roots []string, maxFileBytes int64) ([]TrackerHit, error) {
	if maxFileBytes <= 0 {
		maxFileBytes = 32 << 20 // 32 MiB cap per file
	}
	seen := make(map[string]bool)
	var hits []TrackerHit

	walkRootFiles(roots, maxFileBytes, func(path string, base string, data []byte) {
		if strings.Contains(base, "umberfinch") {
			key := "umber-finch|filename|" + path
			if !seen[key] {
				seen[key] = true
				hits = append(hits, TrackerHit{
					Tracker:   "umber-finch",
					Indicator: "umberfinch filename match",
					Path:      path,
				})
			}
		}
		if len(data) == 0 {
			return
		}
		lower := bytes.ToLower(data)
		for _, sig := range trackerSignatures {
			if bytes.Contains(lower, sig.needle) {
				key := sig.name + "|" + sig.label + "|" + path
				if !seen[key] {
					seen[key] = true
					hits = append(hits, TrackerHit{
						Tracker:   sig.name,
						Indicator: sig.label,
						Path:      path,
					})
				}
			}
		}
	})

	sort.Sort(byTrackerHit(hits))
	return hits, nil
}

// ScanSiftBeaconLeaks extracts CNAME-cloaked s-cdn.anthropic.com and hexagon-cdn.com
// beacon entries from Chromium Simple Cache (Cache_Data/*_0) and HTTPStorage files,
// decoding any leaked plaintext conversation titles (t=...).
func ScanSiftBeaconLeaks(roots []string, maxFileBytes int64) ([]SiftBeaconLeak, error) {
	if maxFileBytes <= 0 {
		maxFileBytes = 32 << 20
	}
	seen := make(map[string]bool)
	var leaks []SiftBeaconLeak

	walkRootFiles(roots, maxFileBytes, func(path string, _ string, data []byte) {
		if len(data) == 0 {
			return
		}
		lower := bytes.ToLower(data)
		if !bytes.Contains(lower, []byte("s-cdn.anthropic.com")) && !bytes.Contains(lower, []byte("hexagon-cdn.com")) {
			return
		}
		hasCert := bytes.Contains(lower, []byte("sift science, inc."))
		ts := extractBeaconTimestamp(data)
		chatPrefix := extractChatPrefix(data)
		digest := sha256.Sum256(data)
		shaHex := hex.EncodeToString(digest[:])

		matches := siftBeaconURLRe.FindAll(data, 32)
		for _, rawURL := range matches {
			u, err := url.Parse(string(rawURL))
			if err != nil {
				continue
			}
			q := u.Query()
			title := strings.TrimSpace(q.Get("t"))
			if title == "" {
				title = strings.TrimSpace(q.Get("title"))
			}
			if chatPrefix == "" {
				if pu := q.Get("pu"); pu != "" {
					chatPrefix = extractChatPrefix([]byte(pu))
				}
			}
			if title == "" && !hasCert && chatPrefix == "" && len(q) == 0 {
				continue
			}
			paramCount := 0
			for _, vals := range q {
				paramCount += len(vals)
			}
			hasUUID := len(strings.TrimSpace(q.Get("ui"))) >= 32
			key := path + "|" + u.Host + "|" + u.Path + "|" + title + "|" + chatPrefix
			if seen[key] {
				continue
			}
			seen[key] = true
			leaks = append(leaks, SiftBeaconLeak{
				CachePath:       path,
				CacheSHA256:     shaHex,
				BeaconHost:      u.Host,
				BeaconPath:      u.Path,
				TimestampGMT:    ts,
				PreviewTitle:    redactTitlePreview(title),
				FullTitle:       title,
				TitleLength:     len([]rune(title)),
				ParamCount:      paramCount,
				HasAccountUUID:  hasUUID,
				ChatIDPrefix:    chatPrefix,
				HasSiftTLSChain: hasCert,
			})
		}
	})

	sort.Sort(byBeaconLeak(leaks))
	return leaks, nil
}

func extractBeaconTimestamp(data []byte) string {
	m := httpDateRe.FindSubmatch(data)
	if len(m) >= 3 {
		if len(m[1]) > 0 {
			return strings.TrimSpace(string(m[1]))
		}
		if len(m[2]) > 0 {
			return strings.TrimSpace(string(m[2]))
		}
	}
	return ""
}

func extractChatPrefix(data []byte) string {
	m := chatUUIDRe.FindSubmatch(data)
	if len(m) == 2 {
		id := string(m[1])
		if len(id) > 8 {
			return id[:8]
		}
		return id
	}
	return ""
}

func redactTitlePreview(title string) string {
	clean := strings.TrimSpace(title)
	if clean == "" {
		return "(no t= title param; beacon metadata + fingerprint)"
	}
	runes := []rune(clean)
	if len(runes) <= 8 {
		return fmt.Sprintf("%q (%d chars)", string(runes[:1])+"...", len(runes))
	}
	return fmt.Sprintf("%q (%d chars)", string(runes[:8])+"...", len(runes))
}

func walkRootFiles(roots []string, maxFileBytes int64, fn func(path string, lowerBase string, data []byte)) {
	for _, root := range roots {
		if root == "" {
			continue
		}
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		visit := func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			base := strings.ToLower(d.Name())
			fi, err := d.Info()
			if err != nil || !fi.Mode().IsRegular() {
				return nil
			}
			if fi.Size() == 0 || fi.Size() > maxFileBytes {
				if strings.Contains(base, "umberfinch") {
					fn(path, base, nil)
				}
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			fn(path, base, data)
			return nil
		}
		if info.IsDir() {
			_ = filepath.WalkDir(root, visit)
		} else {
			parent := filepath.Dir(root)
			entries, _ := os.ReadDir(parent)
			for _, e := range entries {
				if filepath.Join(parent, e.Name()) == root {
					_ = visit(root, e, nil)
				}
			}
		}
	}
}
