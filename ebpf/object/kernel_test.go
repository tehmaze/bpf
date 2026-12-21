package object

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/testenv"
)

// kernelSeries returns the pinned series of the harness's kernels.txt
// ("version tag digest" per line), oldest first, with the directory of their
// cached kernel under the bpf-loadcheck cache that internal/harness/kernelbtf
// also uses.
func kernelSeries(t testing.TB) (versions []string, dirs map[string]string) {
	t.Helper()
	f, err := os.Open(testenv.Data(t, "..", "..", "internal", "harness", "vmrun", "kernels.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	cache := os.Getenv("BPF_KERNEL_CACHE")
	if cache == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			c = os.TempDir()
		}
		cache = filepath.Join(c, "bpf-loadcheck")
	}
	dirs = map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 3 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		versions = append(versions, fs[0])
		dirs[fs[0]] = filepath.Join(cache, strings.TrimPrefix(fs[2], "sha256:")[:16]+"-amd64")
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return versions, dirs
}

// kernelBTF returns the vmlinux BTF of a pinned kernel series, or nil when
// the series has none (4.19). It skips the test when the kernel's BTF has not
// been extracted into the cache.
func kernelBTF(t testing.TB, version string) *btf.Spec {
	t.Helper()
	_, dirs := kernelSeries(t)
	dir, ok := dirs[version]
	if !ok {
		t.Fatalf("unknown kernel series %q", version)
	}
	if _, err := os.Stat(filepath.Join(dir, "vmlinux.nobtf")); err == nil {
		return nil
	}
	s, err := btf.LoadFile(filepath.Join(dir, "vmlinux.btf"))
	if os.IsNotExist(err) {
		t.Skipf("kernel %s is not cached in %s; run the kernelbtf tests with BPF_FETCH_KERNELS=1", version, dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// cachedKernelBTF returns the vmlinux BTF of a pinned kernel series from the
// cache, or nil when it is not cached or does not parse (which it logs).
func cachedKernelBTF(t testing.TB, version string) *btf.Spec {
	t.Helper()
	_, dirs := kernelSeries(t)
	dir, ok := dirs[version]
	if !ok {
		return nil
	}
	s, err := btf.LoadFile(filepath.Join(dir, "vmlinux.btf"))
	if err != nil {
		if !os.IsNotExist(err) {
			t.Logf("kernel BTF of %s: %v", version, err)
		}
		return nil
	}
	return s
}
