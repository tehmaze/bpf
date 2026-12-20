package tetragonvm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPinnedReleases(t *testing.T) {
	rs, err := Releases()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) < 2 {
		t.Fatalf("%d pinned releases, want at least 2", len(rs))
	}
	if _, err := FindRelease(""); err != nil {
		t.Errorf("default release %s is not pinned: %v", DefaultRelease, err)
	}
	if _, err := FindRelease("v0.0.1"); err == nil || !strings.Contains(err.Error(), "have") {
		t.Errorf("unknown release: %v", err)
	}
	for _, r := range rs {
		other := "arm64"
		if r.Arch == "arm64" {
			other = "amd64"
		}
		o, err := FindReleaseFor(r.Tag, other)
		if err != nil {
			t.Errorf("%s is pinned for %s but not for %s: %v", r.Tag, r.Arch, other, err)
		} else if o.Digest == r.Digest {
			t.Errorf("%s has the same digest for both architectures", r.Tag)
		}
	}
	a, _ := FindReleaseFor("", "arm64")
	if a.Tag != DefaultRelease || a.Arch != "arm64" {
		t.Errorf("default arm64 release = %+v", a)
	}
	if _, err := FindReleaseFor("v1.8.0", "riscv64"); err == nil {
		t.Error("an unpinned architecture was found")
	}
}

func TestReleaseURLAndCache(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	f := &Fetcher{Base: "https://example.test/dl/"}
	for _, tt := range []struct{ arch, url string }{
		{"", "https://example.test/dl/v9.9.9/tetragon-v9.9.9-amd64.tar.gz"},
		{"amd64", "https://example.test/dl/v9.9.9/tetragon-v9.9.9-amd64.tar.gz"},
		{"arm64", "https://example.test/dl/v9.9.9/tetragon-v9.9.9-arm64.tar.gz"},
	} {
		if got := f.URL(Release{Tag: "v9.9.9", Arch: tt.arch, Digest: good}); got != tt.url {
			t.Errorf("URL(%q) = %s, want %s", tt.arch, got, tt.url)
		}
	}
}

func TestParseReleasesErrors(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	for name, doc := range map[string]string{
		"fields":    "v1.0.0 amd64\n",
		"no arch":   "v1.0.0 " + good + "\n",
		"tag":       "1.0 amd64 " + good + "\n",
		"arch":      "v1.0.0 s390x " + good + "\n",
		"digest":    "v1.0.0 amd64 sha256:abc\n",
		"duplicate": "v1.0.0 amd64 " + good + "\nv1.0.0 amd64 " + good + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseReleases(doc); err == nil {
				t.Error("no error")
			}
		})
	}
	rs, err := ParseReleases("# c\n\nv1.0.0 amd64 " + good + " # trailing\nv1.0.0 arm64 " + good + "\n")
	if err != nil || len(rs) != 2 || rs[0].Tag != "v1.0.0" || rs[1].Arch != "arm64" {
		t.Errorf("valid doc: %v %v", rs, err)
	}
}

// tarball builds a release tarball shaped like Tetragon's.
func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetch(t *testing.T) {
	const root = "tetragon-v9.9.9-amd64/"
	body := tarball(t, map[string]string{
		root + "usr/local/bin/tetragon":                        "agent",
		root + "usr/local/bin/tetra":                           "cli",
		root + "usr/local/lib/tetragon/bpf/bpf_exit.o":         "obj1",
		root + "usr/local/lib/tetragon/bpf/bpf_fork_v61.o":     "obj2",
		root + "usr/local/lib/tetragon/bpf/README.txt":         "not an object",
		root + "usr/local/lib/tetragon/gops":                   "gops",
		root + "usr/local/lib/tetragon/bpf/../../../../evil.o": "x",
	})
	sum := sha256.Sum256(body)
	rel := Release{Tag: "v9.9.9", Digest: "sha256:" + hex.EncodeToString(sum[:])}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v9.9.9/tetragon-v9.9.9-amd64.tar.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	f := &Fetcher{Base: srv.URL, Client: srv.Client()}

	cache := t.TempDir()
	in, err := f.Fetch(context.Background(), rel, cache)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(in.Binary); string(b) != "agent" {
		t.Errorf("binary = %q", b)
	}
	entries, _ := os.ReadDir(in.BPFDir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "bpf_exit.o,bpf_fork_v61.o" {
		t.Errorf("objects = %v, want only the two .o files", names)
	}
	if _, err := os.Stat(filepath.Join(in.Dir, "tetra")); err == nil {
		t.Error("tetra was extracted")
	}
	if _, err := os.Stat(filepath.Join(cache, "evil.o")); err == nil {
		t.Error("a path outside the stage was written")
	}

	// A second fetch comes from the cache.
	if _, err := f.Fetch(context.Background(), rel, cache); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("%d downloads, want 1", hits.Load())
	}
}

func TestFetchARM64(t *testing.T) {
	body := tarball(t, map[string]string{
		"r/usr/local/bin/tetragon":         "agent-arm64",
		"r/usr/local/lib/tetragon/bpf/a.o": "obj",
	})
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v9.9.9/tetragon-v9.9.9-arm64.tar.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	f := &Fetcher{Base: srv.URL, Client: srv.Client()}
	cache := t.TempDir()
	arm, err := f.Fetch(context.Background(), Release{Tag: "v9.9.9", Arch: "arm64", Digest: digest}, cache)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(arm.Binary); string(b) != "agent-arm64" {
		t.Errorf("binary = %q", b)
	}
	// The same tag and digest for amd64 is a different cache entry, and a
	// different URL, which this server does not serve.
	if _, err := f.Fetch(context.Background(), Release{Tag: "v9.9.9", Arch: "amd64", Digest: digest}, cache); err == nil {
		t.Error("an amd64 fetch was served from the arm64 cache entry")
	}
}

func TestFetchRejects(t *testing.T) {
	good := tarball(t, map[string]string{
		"r/usr/local/bin/tetragon":         "agent",
		"r/usr/local/lib/tetragon/bpf/a.o": "obj",
	})
	sum := sha256.Sum256(good)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name   string
		body   []byte
		status int
		digest string
		want   string
	}{
		{"wrong digest", good, 200, "sha256:" + strings.Repeat("0", 64), "pinned"},
		{"http error", nil, 404, digest, "404"},
		{"no binary", tarball(t, map[string]string{"r/usr/local/lib/tetragon/bpf/a.o": "x"}), 200, "", "no usr/local/bin/tetragon"},
		{"no objects", tarball(t, map[string]string{"r/usr/local/bin/tetragon": "x"}), 200, "", "no BPF objects"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status != 200 {
					http.Error(w, "no", tc.status)
					return
				}
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()
			d := tc.digest
			if d == "" {
				s := sha256.Sum256(tc.body)
				d = "sha256:" + hex.EncodeToString(s[:])
			}
			cache := t.TempDir()
			_, err := (&Fetcher{Base: srv.URL, Client: srv.Client()}).Fetch(context.Background(), Release{Tag: "v9.9.9", Digest: d}, cache)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			entries, _ := os.ReadDir(cache)
			if len(entries) != 0 {
				t.Errorf("failed fetch left %d entries in the cache", len(entries))
			}
		})
	}
}
