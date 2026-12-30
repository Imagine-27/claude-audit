package forensics

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// TrackerHit records a local artifact matching one of the three covert device
// fingerprinting or system-interrogation modules identified in December 2026.
type TrackerHit struct {
	Tracker  string `json:"tracker"`
	Indicator string `json:"indicator"`
	Path     string `json:"path"`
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
	{"sift-prelogin", []byte("cdn.sift.com"), "cdn.sift.com third-party beacon"},
	{"sift-prelogin", []byte("siftscience"), "siftscience third-party fingerprint SDK"},
	{"sift-prelogin", []byte("__sift"), "__sift persistent client storage key"},
}

// DefaultTrackerRoots returns standard read-only locations where Desktop Electron
// bundles, caches, and browser LocalStorage hold device-tracker artifacts.
func DefaultTrackerRoots(home string) []string {
	candidates := []string{
		"/Applications/Claude.app",
		filepath.Join(home, "Library", "Application Support", "Claude"),
		filepath.Join(home, "Library", "Caches", "com.anthropic.claudefordesktop"),
		filepath.Join(home, "Library", "HTTPStorages", "com.anthropic.claudefordesktop"),
		filepath.Join(home, "Library", "WebKit", "com.anthropic.claudefordesktop"),
		filepath.Join(home, ".config", "Claude"),
		filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Local Storage", "leveldb"),
		filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser", "Default", "Local Storage", "leveldb"),
		filepath.Join(home, "Library", "Application Support", "Arc", "User Data", "Default", "Local Storage", "leveldb"),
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
// umberfinch.bin, cai_glistening_summit / device_check_token, and Sift beacons.
func ScanTrackers(roots []string, maxFileBytes int64) ([]TrackerHit, error) {
	if maxFileBytes <= 0 {
		maxFileBytes = 32 << 20 // 32 MiB cap per file
	}
	seen := make(map[string]bool)
	var hits []TrackerHit

	for _, root := range roots {
		if root == "" {
			continue
		}
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		walkFn := func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			base := strings.ToLower(d.Name())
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
			fi, err := d.Info()
			if err != nil || fi.Size() == 0 || fi.Size() > maxFileBytes || !fi.Mode().IsRegular() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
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
			return nil
		}
		if info.IsDir() {
			_ = filepath.WalkDir(root, walkFn)
		} else {
			parent := filepath.Dir(root)
			entries, _ := os.ReadDir(parent)
			for _, e := range entries {
				if filepath.Join(parent, e.Name()) == root {
					_ = walkFn(root, e, nil)
				}
			}
		}
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Tracker != hits[j].Tracker {
			return hits[i].Tracker < hits[j].Tracker
		}
		return hits[i].Path < hits[j].Path
	})
	return hits, nil
}
