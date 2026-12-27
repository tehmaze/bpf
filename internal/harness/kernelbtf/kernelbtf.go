package kernelbtf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

const (
	// EnvFetch enables fetching of kernels that are not cached.
	EnvFetch = "BPF_FETCH_KERNELS"

	// EnvCache overrides the kernel cache directory.
	EnvCache = "BPF_KERNEL_CACHE"

	rawName  = "vmlinux.btf"
	noneName = "vmlinux.nobtf"
	arch     = "amd64"
)

// Versions returns the pinned kernel series, oldest first.
func Versions() []string {
	ks, err := vmrun.Kernels()
	if err != nil {
		panic(err)
	}
	vs := make([]string, len(ks))
	for i, k := range ks {
		vs[i] = k.Version
	}
	return vs
}

// CacheDir returns the kernel cache directory shared with bpf-loadcheck.
func CacheDir() string {
	if d := os.Getenv(EnvCache); d != "" {
		return d
	}
	c, err := os.UserCacheDir()
	if err != nil {
		c = os.TempDir()
	}
	return filepath.Join(c, "bpf-loadcheck")
}

var mu sync.Mutex

// Raw returns the raw BTF of the kernel series version. It skips the test when
// the kernel is not cached and fetching is not enabled, and returns
// [ErrNoBTF] for a series without BTF.
func Raw(t testing.TB, version string) ([]byte, error) {
	t.Helper()
	k, ok := kernel(version)
	if !ok {
		t.Fatalf("kernelbtf: unknown kernel series %q", version)
	}
	mu.Lock()
	defer mu.Unlock()

	dir := filepath.Join(CacheDir(), strings.TrimPrefix(k.Digest, "sha256:")[:16]+"-"+arch)
	if b, err := os.ReadFile(filepath.Join(dir, rawName)); err == nil {
		return b, nil
	}
	if _, err := os.Stat(filepath.Join(dir, noneName)); err == nil {
		return nil, ErrNoBTF
	}
	vmlinuz := filepath.Join(dir, "vmlinuz")
	if _, err := os.Stat(vmlinuz); err != nil {
		if os.Getenv(EnvFetch) != "1" {
			t.Skipf("kernel %s is not cached in %s; set %s=1 to fetch it", version, CacheDir(), EnvFetch)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if vmlinuz, err = vmrun.NewRegistry().FetchKernel(ctx, k, arch, CacheDir()); err != nil {
			t.Fatalf("kernelbtf: fetch %s: %v", version, err)
		}
	}
	img, err := os.ReadFile(vmlinuz)
	if err != nil {
		t.Fatalf("kernelbtf: %v", err)
	}
	b, err := Extract(img)
	if errors.Is(err, ErrNoBTF) {
		if err := os.WriteFile(filepath.Join(dir, noneName), nil, 0o644); err != nil {
			t.Logf("kernelbtf: cache: %v", err)
		}
		return nil, ErrNoBTF
	}
	if err != nil {
		t.Fatalf("kernelbtf: extract %s: %v", version, err)
	}
	if err := writeAtomic(filepath.Join(dir, rawName), b); err != nil {
		t.Logf("kernelbtf: cache: %v", err)
	}
	return b, nil
}

// HasBTF reports whether the kernel series version has BTF. It skips the test
// when the kernel is not cached and fetching is not enabled.
func HasBTF(t testing.TB, version string) bool {
	t.Helper()
	_, err := Raw(t, version)
	if err != nil && !errors.Is(err, ErrNoBTF) {
		t.Fatalf("kernelbtf: %v", err)
	}
	return err == nil
}

// Spec returns the parsed vmlinux BTF of the kernel series version. It skips
// the test when the kernel is not cached and fetching is not enabled, and when
// the series has no BTF.
func Spec(t testing.TB, version string) *btf.Spec {
	t.Helper()
	raw, err := Raw(t, version)
	if errors.Is(err, ErrNoBTF) {
		t.Skipf("kernel %s has no vmlinux BTF (it exists since 5.2)", version)
	}
	s, err := btf.Parse(raw)
	if err != nil {
		t.Fatalf("kernelbtf: parse BTF of %s: %v", version, err)
	}
	return s
}

// ErrNotCached is returned by [Cached] for a kernel whose BTF is not in the
// cache.
var ErrNotCached = errors.New("kernelbtf: kernel BTF is not cached")

// Path returns the file that holds the raw vmlinux BTF of the kernel series
// version when [Raw] has cached it before, and [ErrNotCached] otherwise, for
// commands that read BTF from a file.
func Path(version string) (string, error) {
	k, ok := kernel(version)
	if !ok {
		return "", fmt.Errorf("kernelbtf: unknown kernel series %q", version)
	}
	path := filepath.Join(CacheDir(), strings.TrimPrefix(k.Digest, "sha256:")[:16]+"-"+arch, rawName)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: %s in %s", ErrNotCached, version, CacheDir())
	} else if err != nil {
		return "", err
	}
	return path, nil
}

// Cached returns the parsed vmlinux BTF of the kernel series version when
// [Raw] has cached it before, and [ErrNotCached] otherwise. It never fetches
// or extracts, so it suits a test that runs with or without the BTF.
func Cached(version string) (*btf.Spec, error) {
	k, ok := kernel(version)
	if !ok {
		return nil, fmt.Errorf("kernelbtf: unknown kernel series %q", version)
	}
	dir := filepath.Join(CacheDir(), strings.TrimPrefix(k.Digest, "sha256:")[:16]+"-"+arch)
	raw, err := os.ReadFile(filepath.Join(dir, rawName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s in %s", ErrNotCached, version, CacheDir())
	}
	if err != nil {
		return nil, err
	}
	return btf.Parse(raw)
}

func kernel(version string) (vmrun.Kernel, bool) {
	ks, err := vmrun.Kernels()
	if err != nil {
		panic(err)
	}
	for _, k := range ks {
		if k.Version == version {
			return k, true
		}
	}
	return vmrun.Kernel{}, false
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".btf-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(b)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
		return werr
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}
