package tetragonobj

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/tetragonobj/ociimage"
	"github.com/tehmaze/bpf/internal/vmrun"
)

const (
	// Repo is the repository and Tag the release that Index was resolved
	// from on 2026-12-20, the latest stable release then.
	Repo = "cilium/tetragon"
	Tag  = "v1.8.0"

	// Index is the digest of the multi-platform image index of Repo:Tag.
	Index = "sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"

	// EnvOptIn is the environment variable that enables the tests that
	// fetch and read the objects, when set to "1".
	EnvOptIn = "BPF_TETRAGON_OBJECTS"

	// registry is the base URL of the registry that hosts Repo.
	registry = "https://quay.io"

	// objectDir is where the image keeps its BPF objects.
	objectDir = "var/lib/tetragon"
)

// Require skips t unless [EnvOptIn] is "1".
func Require(t testing.TB) {
	t.Helper()
	if os.Getenv(EnvOptIn) != "1" {
		t.Skipf("set %s=1 to fetch and read Tetragon's BPF objects", EnvOptIn)
	}
}

// Dir returns the directory with the extracted bpf_*.o files of the pinned
// image, fetching them when the cache has none. It skips t when there is no
// user cache directory and fails it when the fetch fails.
func Dir(t testing.TB) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skipf("no user cache dir: %v", err)
	}
	dir := filepath.Join(cache, "bpf-tetragon", strings.TrimPrefix(Index, "sha256:")[:16])
	if m, _ := filepath.Glob(filepath.Join(dir, "bpf_*.o")); len(m) > 0 {
		return dir
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := fetch(ctx, dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fetch extracts the objects of the pinned image into dir, through a
// temporary directory that is renamed into place once complete.
func fetch(ctx context.Context, dir string) error {
	tmp := dir + ".partial"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	c := &ociimage.Client{BaseURL: registry, Repo: Repo}
	err := c.Extract(ctx, Index, "amd64",
		func(name string) bool {
			base := path.Base(name)
			return path.Dir(name) == objectDir && strings.HasPrefix(base, "bpf_") && strings.HasSuffix(base, ".o")
		},
		func(name string, r io.Reader) error {
			f, err := os.Create(filepath.Join(tmp, path.Base(name)))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, r); err != nil {
				_ = f.Close()
				return err
			}
			return f.Close()
		})
	if err != nil {
		return fmt.Errorf("fetching %s:%s@%s: %w", Repo, Tag, Index, err)
	}
	if m, _ := filepath.Glob(filepath.Join(tmp, "bpf_*.o")); len(m) == 0 {
		return fmt.Errorf("no /%s/bpf_*.o in %s@%s", objectDir, Repo, Index)
	}
	return os.Rename(tmp, dir)
}

// KernelBTFPath returns where the VM runner's cache keeps the vmlinux BTF of
// the pinned amd64 ci-kernel of series version, such as "6.12", and whether
// the file is there.
func KernelBTFPath(version string) (string, bool) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", false
	}
	ks, err := vmrun.Kernels()
	if err != nil {
		return "", false
	}
	for _, k := range ks {
		if k.Version != version {
			continue
		}
		p := filepath.Join(cache, "bpf-loadcheck", strings.TrimPrefix(k.Digest, "sha256:")[:16]+"-amd64", "vmlinux.btf")
		_, err := os.Stat(p)
		return p, err == nil
	}
	return "", false
}

// KernelBTF returns the vmlinux BTF of the pinned ci-kernel of series
// version from the VM runner's cache, or nil when the cache does not hold
// it or it does not parse (which it logs).
func KernelBTF(t testing.TB, version string) *btf.Spec {
	t.Helper()
	p, ok := KernelBTFPath(version)
	if !ok {
		return nil
	}
	spec, err := btf.LoadFile(p)
	if err != nil {
		t.Logf("kernel BTF %s: %v", p, err)
		return nil
	}
	return spec
}
