package vmrun

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// fakeRegistry serves one two-platform image index and counts blob fetches.
type fakeRegistry struct {
	srv       *httptest.Server
	index     []byte
	blobFetch int
	tagPages  [][]string
}

func newFakeRegistry(t *testing.T, amd64Layer []byte, corruptLayer bool) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{}
	armLayer := layer(t, map[string]string{"boot/vmlinuz": "ARM"})
	mk := func(l []byte) []byte {
		return []byte(fmt.Sprintf(`{"schemaVersion":2,"layers":[{"digest":%q}]}`, digestOf(l)))
	}
	amdM, armM := mk(amd64Layer), mk(armLayer)
	f.index = []byte(fmt.Sprintf(`{"schemaVersion":2,"manifests":[
	  {"digest":%q,"platform":{"os":"linux","architecture":"arm64"}},
	  {"digest":%q,"platform":{"os":"linux","architecture":"amd64"}}]}`, digestOf(armM), digestOf(amdM)))
	blobs := map[string][]byte{digestOf(amd64Layer): amd64Layer, digestOf(armLayer): armLayer}
	if corruptLayer {
		blobs[digestOf(amd64Layer)] = append(append([]byte(nil), amd64Layer...), 0)
	}
	manifests := map[string][]byte{digestOf(f.index): f.index, "6.1": f.index, digestOf(amdM): amdM, digestOf(armM): armM}

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("scope") != "repository:cilium/ci-kernels:pull" {
			http.Error(w, "bad scope", 400)
			return
		}
		_, _ = fmt.Fprint(w, `{"token":"T"}`)
	})
	mux.HandleFunc("/v2/cilium/ci-kernels/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer T" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/v2/cilium/ci-kernels/")
		switch {
		case p == "tags/list":
			page := 0
			if last := r.URL.Query().Get("last"); last != "" {
				page = 1
			}
			if page == 0 && len(f.tagPages) > 1 {
				w.Header().Set("Link", `</v2/next>; rel="next"`)
			}
			_, _ = fmt.Fprintf(w, `{"tags":[%s]}`, quoteJoin(f.tagPages[page]))
		case strings.HasPrefix(p, "manifests/"):
			if b, ok := manifests[strings.TrimPrefix(p, "manifests/")]; ok {
				_, _ = w.Write(b)
				return
			}
			http.NotFound(w, r)
		case strings.HasPrefix(p, "blobs/"):
			f.blobFetch++
			if b, ok := blobs[strings.TrimPrefix(p, "blobs/")]; ok {
				_, _ = w.Write(b)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func quoteJoin(s []string) string {
	var q []string
	for _, x := range s {
		q = append(q, fmt.Sprintf("%q", x))
	}
	return strings.Join(q, ",")
}

func (f *fakeRegistry) reg() *Registry {
	return &Registry{BaseURL: f.srv.URL, Repo: "cilium/ci-kernels"}
}

func TestFetchKernel(t *testing.T) {
	l := layer(t, map[string]string{"usr/lib/modules/x.ko": "mod", "./boot/vmlinuz": "KERNEL"})
	f := newFakeRegistry(t, l, false)
	k := Kernel{Version: "6.1", Tag: "6.1.1", Digest: digestOf(f.index)}
	cache := t.TempDir()

	got, err := f.reg().FetchKernel(context.Background(), k, "amd64", cache)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(got); string(b) != "KERNEL" {
		t.Errorf("vmlinuz = %q, want the amd64 image's", b)
	}
	if !strings.HasPrefix(got, cache) {
		t.Errorf("kernel stored outside the cache: %s", got)
	}
	// The second call is served from the cache.
	if _, err := f.reg().FetchKernel(context.Background(), k, "amd64", cache); err != nil {
		t.Fatal(err)
	}
	if f.blobFetch != 1 {
		t.Errorf("%d blob fetches, want 1 (cache miss then hit)", f.blobFetch)
	}
	// Other architectures cache separately.
	got2, err := f.reg().FetchKernel(context.Background(), k, "arm64", cache)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(got2); string(b) != "ARM" || got2 == got {
		t.Errorf("arm64 kernel = %q at %s", b, got2)
	}
	if _, err := f.reg().FetchKernel(context.Background(), k, "riscv64", t.TempDir()); err == nil || !strings.Contains(err.Error(), "riscv64") {
		t.Errorf("missing platform: %v", err)
	}
}

func TestFetchKernelVerifies(t *testing.T) {
	l := layer(t, map[string]string{"boot/vmlinuz": "KERNEL"})
	f := newFakeRegistry(t, l, true)
	k := Kernel{Version: "6.1", Tag: "6.1.1", Digest: digestOf(f.index)}
	cache := t.TempDir()
	if _, err := f.reg().FetchKernel(context.Background(), k, "amd64", cache); err == nil {
		t.Error("a layer that does not match its digest was accepted")
	}
	if m, _ := filepath.Glob(filepath.Join(cache, "*", "vmlinuz*")); len(m) != 0 {
		t.Errorf("unverified kernel left in the cache: %v", m)
	}

	f = newFakeRegistry(t, l, false)
	k.Digest = digestOf([]byte("something else"))
	if _, err := f.reg().FetchKernel(context.Background(), k, "amd64", t.TempDir()); err == nil {
		t.Error("an unknown digest was accepted")
	}
}

func TestFetchKernelNoVmlinuz(t *testing.T) {
	f := newFakeRegistry(t, layer(t, map[string]string{"etc/hosts": "x"}), false)
	k := Kernel{Version: "6.1", Tag: "6.1.1", Digest: digestOf(f.index)}
	if _, err := f.reg().FetchKernel(context.Background(), k, "amd64", t.TempDir()); err == nil || !strings.Contains(err.Error(), "vmlinuz") {
		t.Errorf("error = %v", err)
	}
}

func TestTagsDigestRefresh(t *testing.T) {
	f := newFakeRegistry(t, layer(t, map[string]string{"boot/vmlinuz": "K"}), false)
	f.tagPages = [][]string{{"6.1", "6.1.9"}, {"6.1.10", "6.1-debug"}}
	ctx := context.Background()
	tags, err := f.reg().Tags(ctx)
	if err != nil || len(tags) != 4 {
		t.Fatalf("Tags = %v, %v (pagination?)", tags, err)
	}
	d, err := f.reg().Digest(ctx, "6.1")
	if err != nil || d != digestOf(f.index) {
		t.Errorf("Digest = %q, %v", d, err)
	}
	// "6.1.10" has no manifest on the fake, so Refresh must fail on it
	// rather than record a digest it never saw.
	if _, err := Refresh(ctx, f.reg(), []string{"6.1"}); err == nil {
		t.Error("Refresh accepted a tag with no manifest")
	}
	if _, err := Refresh(ctx, f.reg(), []string{"9.9"}); err == nil {
		t.Error("Refresh accepted a missing series")
	}
}
