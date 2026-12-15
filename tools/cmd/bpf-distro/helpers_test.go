package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/tehmaze/bpf/internal/distro"
	"github.com/tehmaze/bpf/internal/distro/distrotest"
)

// testdata is the library's fixture directory: the fixtures are shared, so
// the resolver is tested against the same facts in both modules.
var testdata = filepath.Join("..", "..", "..", "internal", "distro", "testdata")

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func readFile(t *testing.T, elem ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{testdata}, elem...)...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// repoFetcher serves the repository fixtures as a mirror would: the primary
// index compressed the way its name says (xz, zstd or gzip), so the whole
// decompression path runs, and real packages as they are.
type repoFetcher struct {
	inner distrotest.Fetcher
}

func newRepoFetcher() *repoFetcher {
	return &repoFetcher{inner: distrotest.Fetcher{Testdata: testdata}}
}

func (f *repoFetcher) Fetch(ctx context.Context, url, want string) (io.ReadCloser, error) {
	rc, err := f.inner.Fetch(ctx, url, want)
	if err != nil || !strings.Contains(url, "primary.xml") {
		return rc, err
	}
	defer func() { _ = rc.Close() }()
	plain, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	switch {
	case strings.HasSuffix(url, ".xz"):
		w, _ := xz.NewWriter(&buf)
		_, _ = w.Write(plain)
		_ = w.Close()
	case strings.HasSuffix(url, ".zst"):
		w, _ := zstd.NewWriter(&buf)
		_, _ = w.Write(plain)
		_ = w.Close()
	case strings.HasSuffix(url, ".gz"):
		w := gzip.NewWriter(&buf)
		_, _ = w.Write(plain)
		_ = w.Close()
	default:
		buf.Write(plain)
	}
	return io.NopCloser(&buf), nil
}

// writeManifest writes a manifest file and returns its path.
func writeManifest(t *testing.T, m *distro.Manifest) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kernels.txt")
	if err := os.WriteFile(p, []byte(m.Format()), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
