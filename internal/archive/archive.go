package archive

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const MaxCompressedBytes int64 = 262_144_000 // 250 MiB

type ignoreRule struct {
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
}

// PackageSourceDir archives a project source directory respecting .dockerignore (or .gitignore).
func PackageSourceDir(dir string, maxCompressedBytes int64) ([]byte, string, int, error) {
	return packageDirectory(dir, maxCompressedBytes, true)
}

// PackageStaticDir archives a pre-built static output directory without applying ignore rules.
func PackageStaticDir(dir string, maxCompressedBytes int64) ([]byte, string, int, error) {
	return packageDirectory(dir, maxCompressedBytes, false)
}

func loadIgnoreRules(dir string) []ignoreRule {
	var rules []ignoreRule
	filenames := []string{".gitignore"}
	if _, err := os.Stat(filepath.Join(dir, ".dockerignore")); err == nil {
		filenames = []string{".dockerignore"}
	}
	for _, filename := range filenames {
		f, err := os.Open(filepath.Join(dir, filename))
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			negated := false
			if strings.HasPrefix(line, "!") {
				negated = true
				line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
			}
			if line == "" {
				continue
			}
			dirOnly := strings.HasSuffix(line, "/")
			anchored := strings.HasPrefix(line, "/")
			line = strings.TrimPrefix(line, "./")
			line = strings.TrimPrefix(line, "/")
			line = strings.TrimSuffix(line, "/")
			if line == "" {
				continue
			}
			rules = append(rules, ignoreRule{
				pattern:  line,
				negated:  negated,
				dirOnly:  dirOnly,
				anchored: anchored,
			})
		}
		_ = f.Close()
	}
	return rules
}

func hasNegationRules(rules []ignoreRule) bool {
	for _, r := range rules {
		if r.negated {
			return true
		}
	}
	return false
}

func isIgnoredPath(relSlash string, isDir bool, rules []ignoreRule) bool {
	if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") {
		return true
	}
	ignored := false
	base := path.Base(relSlash)
	for _, rule := range rules {
		if rule.dirOnly && !isDir {
			parent := path.Dir(relSlash)
			matchedParent := false
			for parent != "." && parent != "/" && parent != "" {
				if matchIgnorePattern(parent, path.Base(parent), rule.pattern, rule.anchored) {
					matchedParent = true
					break
				}
				next := path.Dir(parent)
				if next == parent {
					break
				}
				parent = next
			}
			if matchedParent {
				ignored = !rule.negated
			}
			continue
		}
		if matchIgnorePattern(relSlash, base, rule.pattern, rule.anchored) {
			ignored = !rule.negated
		}
	}
	return ignored
}

func matchIgnorePattern(relSlash, base, pattern string, anchored bool) bool {
	if relSlash == pattern || strings.HasPrefix(relSlash, pattern+"/") {
		return true
	}
	if anchored {
		if ok, _ := path.Match(pattern, relSlash); ok {
			return true
		}
	} else {
		if !strings.Contains(pattern, "/") {
			if ok, _ := path.Match(pattern, base); ok {
				return true
			}
		}
		if ok, _ := path.Match(pattern, relSlash); ok {
			return true
		}
	}
	if strings.HasPrefix(pattern, "**/") {
		sub := strings.TrimPrefix(pattern, "**/")
		if ok, _ := path.Match(sub, base); ok {
			return true
		}
		if strings.HasSuffix(relSlash, "/"+sub) || relSlash == sub {
			return true
		}
		if ok, _ := path.Match(sub, relSlash); ok {
			return true
		}
	}
	if idx := strings.Index(pattern, "/**/"); idx >= 0 {
		prefix := pattern[:idx]
		suffix := pattern[idx+4:]
		if strings.HasPrefix(relSlash, prefix+"/") {
			rest := strings.TrimPrefix(relSlash, prefix+"/")
			if matchIgnorePattern(rest, path.Base(rest), suffix, false) {
				return true
			}
		}
	}
	return false
}

func packageDirectory(dir string, maxCompressedBytes int64, applyIgnoreRules bool) ([]byte, string, int, error) {
	if maxCompressedBytes <= 0 {
		maxCompressedBytes = MaxCompressedBytes
	}
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", 0, fmt.Errorf("resolve directory: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, "", 0, fmt.Errorf("stat directory: %w", err)
	}
	info, err := os.Stat(realRoot)
	if err != nil || !info.IsDir() {
		return nil, "", 0, fmt.Errorf("path %q is not a directory", dir)
	}

	var rules []ignoreRule
	keepWalkingIgnoredDirs := false
	if applyIgnoreRules {
		rules = loadIgnoreRules(realRoot)
		keepWalkingIgnoredDirs = hasNegationRules(rules)
	}

	type fileEntry struct {
		relSlash   string
		fullPath   string
		mode       fs.FileMode
		size       int64
		linkTarget string
		isSymlink  bool
	}
	var entries []fileEntry

	err = filepath.WalkDir(realRoot, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == realRoot {
			return nil
		}
		rel, err := filepath.Rel(realRoot, current)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if applyIgnoreRules && isIgnoredPath(relSlash, d.IsDir(), rules) {
			if d.IsDir() && !keepWalkingIgnoredDirs {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(current)
			if err != nil || filepath.IsAbs(linkTarget) {
				return nil
			}
			resolved, err := filepath.EvalSymlinks(current)
			if err != nil {
				return nil
			}
			relTarget, err := filepath.Rel(realRoot, resolved)
			if err != nil || relTarget == ".." || strings.HasPrefix(relTarget, ".."+string(filepath.Separator)) || filepath.IsAbs(relTarget) {
				return nil
			}
			entries = append(entries, fileEntry{
				relSlash:   relSlash,
				fullPath:   current,
				mode:       0o777,
				linkTarget: filepath.ToSlash(linkTarget),
				isSymlink:  true,
			})
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		entries = append(entries, fileEntry{
			relSlash: relSlash,
			fullPath: current,
			mode:     fi.Mode().Perm(),
			size:     fi.Size(),
		})
		return nil
	})
	if err != nil {
		return nil, "", 0, fmt.Errorf("scan directory: %w", err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].relSlash < entries[j].relSlash
	})

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gz)

	for _, entry := range entries {
		if entry.isSymlink {
			hdr := &tar.Header{
				Name:     entry.relSlash,
				Mode:     0o777,
				Size:     0,
				ModTime:  time.Unix(0, 0).UTC(),
				Uid:      0,
				Gid:      0,
				Typeflag: tar.TypeSymlink,
				Linkname: entry.linkTarget,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return nil, "", 0, fmt.Errorf("write tar symlink %s: %w", entry.relSlash, err)
			}
			continue
		}
		hdr := &tar.Header{
			Name:     entry.relSlash,
			Mode:     int64(entry.mode),
			Size:     entry.size,
			ModTime:  time.Unix(0, 0).UTC(),
			Uid:      0,
			Gid:      0,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, "", 0, fmt.Errorf("write tar header %s: %w", entry.relSlash, err)
		}
		f, err := os.Open(entry.fullPath)
		if err != nil {
			return nil, "", 0, fmt.Errorf("open %s: %w", entry.relSlash, err)
		}
		_, copyErr := io.Copy(tw, f)
		_ = f.Close()
		if copyErr != nil {
			return nil, "", 0, fmt.Errorf("archive %s: %w", entry.relSlash, copyErr)
		}
	}

	if err := tw.Close(); err != nil {
		return nil, "", 0, fmt.Errorf("close tar archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, "", 0, fmt.Errorf("close gzip archive: %w", err)
	}

	raw := buf.Bytes()
	if int64(len(raw)) > maxCompressedBytes {
		return nil, "", 0, fmt.Errorf("compressed archive (%d bytes) exceeds limit of %d bytes", len(raw), maxCompressedBytes)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), len(entries), nil
}
