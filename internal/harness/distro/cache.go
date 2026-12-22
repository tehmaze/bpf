package distro

import (
	"fmt"
	"os"
	"path/filepath"
)

// PackageFilePath is where the cache keeps a fetched, verified file: named by
// its sha256, so a file is its own proof.
func PackageFilePath(cache, sha256 string) string {
	return filepath.Join(cache, "pkgs", sha256)
}

// KernelDir is the cache directory the extracted kernel of a profile lives
// in, keyed by the sha256 of the profile's first package (the kernel image):
// "vmlinuz", "config" and "release" (the uname -r string and a newline).
func KernelDir(cache, sha256 string) string {
	return filepath.Join(cache, "distro", sha256)
}

// Names of the files in a [KernelDir].
const (
	KernelImageFile   = "vmlinuz"
	KernelConfigFile  = "config"
	KernelReleaseFile = "release"
)

// CachedKernel returns the image of the kernel of a profile, which
// "bpf-distro fetch" has to have put in the cache, and the entry of its
// package. An empty cache means LOADCHECK_CACHE, else bpf-loadcheck in the
// user's cache directory.
func (m *Manifest) CachedKernel(profile, cache string) (string, Entry, error) {
	es := m.Profile(profile)
	if len(es) == 0 {
		return "", Entry{}, fmt.Errorf("no distro kernel %q in the manifest", profile)
	}
	if cache == "" {
		cache = os.Getenv("LOADCHECK_CACHE")
	}
	if cache == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", Entry{}, err
		}
		cache = filepath.Join(base, "bpf-loadcheck")
	}
	img := filepath.Join(KernelDir(cache, es[0].SHA256), KernelImageFile)
	if _, err := os.Stat(img); err != nil {
		return "", Entry{}, fmt.Errorf("%w: run \"bpf-distro fetch %s\"", err, profile)
	}
	return img, es[0], nil
}
