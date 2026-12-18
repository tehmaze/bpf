package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// newTestFetcher returns an httpFetcher that talks to srv and caches in a
// temporary directory.
func newTestFetcher(t *testing.T, srv *httptest.Server) *httpFetcher {
	t.Helper()
	f := newHTTPFetcher(t.TempDir(), nil)
	f.client = srv.Client()
	return f
}

func fetchAll(t *testing.T, f *httpFetcher, url, want string) ([]byte, error) {
	t.Helper()
	rc, err := f.Fetch(context.Background(), url, want)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

func TestFetcherVerifiesAndCachesBySHA256(t *testing.T) {
	body := []byte("a package, more or less")
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("User-Agent") != userAgent {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	f := newTestFetcher(t, srv)

	got, err := fetchAll(t, f, srv.URL+"/p.rpm", sha(body))
	if err != nil || string(got) != string(body) {
		t.Fatalf("first fetch: %q, %v", got, err)
	}
	cached := distro.PackageFilePath(f.cache, sha(body))
	if b, err := os.ReadFile(cached); err != nil || string(b) != string(body) {
		t.Errorf("the cache holds %q, %v at %s", b, err, cached)
	}
	// A hit needs no network at all, so a dead server still answers.
	srv.Close()
	got, err = fetchAll(t, f, srv.URL+"/p.rpm", sha(body))
	if err != nil || string(got) != string(body) {
		t.Errorf("cached fetch: %q, %v", got, err)
	}
	if hits.Load() != 1 {
		t.Errorf("%d requests, want 1", hits.Load())
	}
}

func TestFetcherRefusesWrongContentAndLeavesNothingBehind(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("tampered"))
	}))
	defer srv.Close()
	f := newTestFetcher(t, srv)
	want := sha([]byte("the real package"))

	_, err := fetchAll(t, f, srv.URL+"/p.rpm", want)
	if err == nil || !strings.Contains(err.Error(), "sha256 is "+sha([]byte("tampered"))) || !strings.Contains(err.Error(), want) {
		t.Fatalf("error %v: want both hashes named", err)
	}
	var perm *permanentError
	if !errors.As(err, &perm) {
		t.Error("a hash mismatch must not be retried")
	}
	entries, _ := os.ReadDir(filepath.Join(f.cache, "pkgs"))
	if len(entries) != 0 {
		t.Errorf("the cache holds %d files after a mismatch", len(entries))
	}
}

func TestFetcherRetriesServerErrorsButNotNotFound(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch {
		case r.URL.Path == "/missing":
			http.NotFound(w, r)
		case n < 2:
			http.Error(w, "busy", http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	f := newTestFetcher(t, srv)

	if got, err := fetchAll(t, f, srv.URL+"/flaky", sha([]byte("ok"))); err != nil || string(got) != "ok" {
		t.Errorf("flaky server: %q, %v", got, err)
	}
	hits.Store(100)
	before := hits.Load()
	if _, err := fetchAll(t, f, srv.URL+"/missing", ""); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("missing: %v", err)
	}
	if hits.Load()-before != 1 {
		t.Errorf("a 404 was retried %d times", hits.Load()-before-1)
	}
}

func TestFetcherCachesUnverifiedFetchesUnderTheirHash(t *testing.T) {
	// Discovery of a moving target (a live repomd.xml) has no hash to check, but
	// pinning it later must work offline.
	body := []byte("<repomd/>")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	f := newTestFetcher(t, srv)
	if _, err := fetchAll(t, f, srv.URL+"/repodata/repomd.xml", ""); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	got, err := fetchAll(t, f, srv.URL+"/repodata/repomd.xml", sha(body))
	if err != nil || string(got) != string(body) {
		t.Errorf("pinned later: %q, %v", got, err)
	}
}
