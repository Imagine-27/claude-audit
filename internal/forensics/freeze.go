package forensics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FreezeResult summarizes a sealed forensic bundle written by FreezeBundle.
type FreezeResult struct {
	OutDir         string `json:"out_dir"`
	FilesCopied    int    `json:"files_copied"`
	BytesCopied    int64  `json:"bytes_copied"`
	ManifestPath   string `json:"manifest_path"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// FreezeBundle copies perishable /tmp/claude-* journals/diffs and ~/.claude
// evidence files into outDir without modifying any source file, writes
// .metadata_never_index, and seals a sorted SHA256SUMS.txt chain-of-custody manifest.
func FreezeBundle(outDir, claudeDir, tmpParent string, maxSingleFileBytes int64) (FreezeResult, error) {
	return FreezeBundleWithTrackers(outDir, claudeDir, tmpParent, nil, maxSingleFileBytes)
}

// FreezeBundleWithTrackers seals ~/.claude, /tmp/claude-*, and any matching Desktop
// tracker or CNAME-cloaked Sift Chromium Simple Cache beacon files from trackerRoots
// into outDir before Desktop uninstallation or DeClaude cleanup removes them.
func FreezeBundleWithTrackers(outDir, claudeDir, tmpParent string, trackerRoots []string, maxSingleFileBytes int64) (FreezeResult, error) {
	if maxSingleFileBytes <= 0 {
		maxSingleFileBytes = 128 << 20 // 128 MiB cap to skip huge binaries in /tmp scratchpads
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return FreezeResult{}, err
	}
	_ = os.WriteFile(filepath.Join(outDir, ".metadata_never_index"), nil, 0o644)

	res := FreezeResult{OutDir: outDir}

	for _, sub := range []string{"projects", "file-history", "uploads", "history.jsonl"} {
		src := filepath.Join(claudeDir, sub)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(outDir, "claude-home", sub)
		c, b, err := copyTreeFiltered(src, dst, maxSingleFileBytes, false)
		if err != nil {
			return res, err
		}
		res.FilesCopied += c
		res.BytesCopied += b
	}

	if tmpParent != "" {
		matches, _ := filepath.Glob(filepath.Join(tmpParent, "claude-*"))
		sort.Strings(matches)
		for _, m := range matches {
			dst := filepath.Join(outDir, "ephemeral-tmp", filepath.Base(m))
			c, b, err := copyTreeFiltered(m, dst, maxSingleFileBytes, true)
			if err != nil {
				return res, err
			}
			res.FilesCopied += c
			res.BytesCopied += b
		}
	}

	if len(trackerRoots) > 0 {
		tc, tb, err := copyMatchingTrackerArtifacts(trackerRoots, filepath.Join(outDir, "desktop-tracker-cache"), maxSingleFileBytes)
		if err != nil {
			return res, err
		}
		res.FilesCopied += tc
		res.BytesCopied += tb
	}

	var relPaths []string
	err := filepath.WalkDir(outDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		if name == ".metadata_never_index" || name == "SHA256SUMS.txt" {
			return nil
		}
		rel, err := filepath.Rel(outDir, path)
		if err == nil {
			relPaths = append(relPaths, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	sort.Strings(relPaths)

	var sb strings.Builder
	for _, rel := range relPaths {
		h, err := sha256File(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil {
			return res, err
		}
		fmt.Fprintf(&sb, "%s  %s\n", h, rel)
	}

	manifestPath := filepath.Join(outDir, "SHA256SUMS.txt")
	if err := os.WriteFile(manifestPath, []byte(sb.String()), 0o644); err != nil {
		return res, err
	}
	mh, err := sha256File(manifestPath)
	if err != nil {
		return res, err
	}
	res.ManifestPath = manifestPath
	res.ManifestSHA256 = mh
	return res, nil
}

func copyMatchingTrackerArtifacts(roots []string, dstRoot string, maxBytes int64) (int, int64, error) {
	files := 0
	var total int64
	seenSrc := make(map[string]bool)
	idx := 0

	walkRootFiles(roots, maxBytes, func(path string, base string, data []byte) {
		if seenSrc[path] {
			return
		}
		matched := strings.Contains(base, "umberfinch")
		if !matched && len(data) > 0 {
			lower := bytes.ToLower(data)
			for _, sig := range trackerSignatures {
				if bytes.Contains(lower, sig.needle) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return
		}
		seenSrc[path] = true
		idx++
		dstName := fmt.Sprintf("%04d_%s", idx, filepath.Base(path))
		n, err := copyOneFile(path, filepath.Join(dstRoot, dstName))
		if err == nil {
			files++
			total += n
		}
	})
	return files, total, nil
}

func copyTreeFiltered(src, dst string, maxBytes int64, skipScratchBuildDirs bool) (int, int64, error) {
	info, err := os.Stat(src)
	if err != nil {
		return 0, 0, nil
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() || info.Size() > maxBytes {
			return 0, 0, nil
		}
		b, err := copyOneFile(src, dst)
		if err != nil {
			return 0, 0, err
		}
		return 1, b, nil
	}

	files := 0
	var total int64
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || (skipScratchBuildDirs && (base == "node_modules" || base == "_build" || base == "vendor" || base == "s")) {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return nil
		}
		n, err := copyOneFile(path, filepath.Join(dst, rel))
		if err != nil {
			return err
		}
		files++
		total += n
		return nil
	})
	return files, total, err
}

func copyOneFile(src, dst string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	return io.Copy(out, in)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
