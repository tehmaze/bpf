package ociimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func layer(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: "var/link", Typeflag: tar.TypeSymlink, Linkname: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fakeRegistry struct {
	blobs     map[string][]byte // digest -> content, as served
	manifests map[string][]byte // digest -> content, as served
	index     string
	tokens    int
}

func newFakeRegistry(t *testing.T, layers ...[]byte) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{blobs: map[string][]byte{}, manifests: map[string][]byte{}}
	var ld []map[string]any
	for _, l := range layers {
		d := digestOf(l)
		f.blobs[d] = l
		ld = append(ld, map[string]any{"digest": d})
	}
	img, _ := json.Marshal(map[string]any{"layers": ld})
	other, _ := json.Marshal(map[string]any{"layers": []any{}})
	imgD, otherD := digestOf(img), digestOf(other)
	f.manifests[imgD], f.manifests[otherD] = img, other
	idx, _ := json.Marshal(map[string]any{"manifests": []map[string]any{
		{"digest": otherD, "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
		{"digest": imgD, "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
	}})
	f.index = digestOf(idx)
	f.manifests[f.index] = idx
	return f
}

func (f *fakeRegistry) serve(t *testing.T) *Client {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.tokens++
		if r.URL.Query().Get("scope") != "repository:org/img:pull" || r.URL.Query().Get("service") != "fake" {
			http.Error(w, "bad scope", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok"})
	})
	mux.HandleFunc("/v2/org/img/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="fake",scope="repository:org/img:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/v2/org/img/")
		var body []byte
		var ok bool
		if d, found := strings.CutPrefix(p, "manifests/"); found {
			body, ok = f.manifests[d]
		} else if d, found := strings.CutPrefix(p, "blobs/"); found {
			body, ok = f.blobs[d]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, Repo: "org/img"}
}

func collect(c *Client, index, arch string) (map[string]string, error) {
	got := map[string]string{}
	err := c.Extract(context.Background(), index, arch,
		func(n string) bool { return strings.HasPrefix(n, "var/lib/x/") && strings.HasSuffix(n, ".o") },
		func(n string, r io.Reader) error {
			b, err := io.ReadAll(r)
			got[n] = string(b)
			return err
		})
	return got, err
}

func TestExtract(t *testing.T) {
	f := newFakeRegistry(t,
		layer(t, map[string]string{"var/lib/x/a.o": "old", "var/lib/x/skip.txt": "no", "etc/b.o": "no"}),
		layer(t, map[string]string{"/var/lib/x/a.o": "new", "var/lib/x/c.o": "ccc"}),
	)
	c := f.serve(t)
	got, err := collect(c, f.index, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	// Later layers come later: the caller sees "old" then "new" for a.o.
	if got["var/lib/x/a.o"] != "new" || got["var/lib/x/c.o"] != "ccc" || len(got) != 2 {
		t.Errorf("got %v", got)
	}
	if f.tokens != 1 {
		t.Errorf("token fetched %d times, want 1", f.tokens)
	}
}

func TestExtractNoPlatform(t *testing.T) {
	f := newFakeRegistry(t, layer(t, map[string]string{"var/lib/x/a.o": "x"}))
	if _, err := collect(f.serve(t), f.index, "riscv64"); err == nil || !strings.Contains(err.Error(), "no linux/riscv64") {
		t.Errorf("err = %v", err)
	}
}

func TestExtractDigestMismatch(t *testing.T) {
	t.Run("blob", func(t *testing.T) {
		l := layer(t, map[string]string{"var/lib/x/a.o": "x"})
		f := newFakeRegistry(t, l)
		bad := append(bytes.Clone(l), 0) // trailing byte: still valid gzip+tar, wrong digest
		f.blobs[digestOf(l)] = bad
		if _, err := collect(f.serve(t), f.index, "amd64"); !errors.Is(err, ErrDigest) {
			t.Errorf("err = %v, want ErrDigest", err)
		}
	})
	t.Run("manifest", func(t *testing.T) {
		f := newFakeRegistry(t, layer(t, map[string]string{"var/lib/x/a.o": "x"}))
		f.manifests[f.index] = []byte(`{"manifests":[]}`)
		if _, err := collect(f.serve(t), f.index, "amd64"); !errors.Is(err, ErrDigest) {
			t.Errorf("err = %v, want ErrDigest", err)
		}
	})
	t.Run("platform manifest", func(t *testing.T) {
		f := newFakeRegistry(t, layer(t, map[string]string{"var/lib/x/a.o": "x"}))
		for d, b := range f.manifests {
			if d != f.index && bytes.Contains(b, []byte("layers")) && !bytes.Contains(b, []byte(`"layers":[]`)) {
				f.manifests[d] = append(bytes.Clone(b), ' ')
			}
		}
		if _, err := collect(f.serve(t), f.index, "amd64"); !errors.Is(err, ErrDigest) {
			t.Errorf("err = %v, want ErrDigest", err)
		}
	})
}

func TestParseChallenge(t *testing.T) {
	p, ok := parseChallenge(`Bearer realm="https://r/token",service="s",scope="repository:a/b:pull"`)
	if !ok || p["realm"] != "https://r/token" || p["service"] != "s" || p["scope"] != "repository:a/b:pull" {
		t.Errorf("got %v %v", p, ok)
	}
	if _, ok := parseChallenge("Basic realm=x"); ok {
		t.Error("Basic accepted")
	}
}
