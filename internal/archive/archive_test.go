package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func listTarEntries(t *testing.T, gz []byte) map[string]bool {
	t.Helper()
	gzr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	out := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		out[hdr.Name] = true
	}
}

func TestSourceVsStaticArchiveRules(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("bundle.js\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>hi</h1>"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "bundle.js"), []byte("console.log(1)"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)

	srcBytes, _, _, err := PackageSourceDir(dir, MaxCompressedBytes)
	if err != nil {
		t.Fatalf("PackageSourceDir: %v", err)
	}
	srcEntries := listTarEntries(t, srcBytes)
	if !srcEntries["index.html"] || srcEntries["bundle.js"] || srcEntries[".git/HEAD"] {
		t.Fatalf("unexpected source entries: %v", srcEntries)
	}

	staticBytes, _, _, err := PackageStaticDir(dir, MaxCompressedBytes)
	if err != nil {
		t.Fatalf("PackageStaticDir: %v", err)
	}
	staticEntries := listTarEntries(t, staticBytes)
	if !staticEntries["index.html"] || !staticEntries["bundle.js"] || staticEntries[".git/HEAD"] {
		t.Fatalf("unexpected static entries: %v", staticEntries)
	}
}
