package distro

import (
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
