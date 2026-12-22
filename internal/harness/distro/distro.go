package distro

import (
	"context"
	"io"
	"strings"
)

// Entry is one package line of the manifest: a file of a profile, pinned by
// its sha256. A profile may have several (Ubuntu needs the image and the
// modules package for the config); the first one is the kernel image and keys
// the cache directory, see [KernelDir].
type Entry struct {
	// Profile is the profile name, e.g. "rhel-9.4". A name that ends in
	// "-arm64" is of an arm64 kernel, see [ProfileArch]. A "/suffix" marks a
	// cross-check build of the same release ("rhel-9.4/rocky") that only
	// the oracles use.
	Profile string

	// Source selects the [Resolver]: "almalinux", "rocky", "centos",
	// "oracle", and for the deb family "debian" and "launchpad".
	Source string

	// Package is the package file name without its suffix:
	// "kernel-core-5.14.0-427.42.1.el9_4.x86_64".
	Package string

	// SHA256 is the hex sha256 of the package file.
	SHA256 string

	// URL is where the package file lives permanently.
	URL string
}

// Pin pins a package index. The userspace versions of a profile (systemd,
// libseccomp, runc, crun) are read from the indexes of its pins. A profile can
// have several pins (BaseOS and AppStream hold different packages).
type Pin struct {
	// Profile is the profile the index belongs to.
	Profile string

	// Source is the distro source, as for [Entry].
	Source string

	// URL is the index file: repodata/repomd.xml for the RPM family, a
	// snapshot Release or Packages file for the deb family.
	URL string

	// SHA256 is the hex sha256 of the file at URL.
	SHA256 string
}

// Userspace holds the versions of the userspace a profile's distro ships,
// as "version-release" with no epoch ("252-32.el9_4"), and "" for a package
// the distro does not have.
type Userspace struct {
	Systemd    string `json:"systemd"`
	Libseccomp string `json:"libseccomp"`
	Runc       string `json:"runc"`
	Crun       string `json:"crun"`

	// DefaultRuntime is the OCI runtime the distro's container stack uses
	// by default, "" when it is not known.
	DefaultRuntime string `json:"defaultRuntime"`
}

// Kernel is what an [Extractor] pulls out of a package.
type Kernel struct {
	// Release is what uname -r prints, taken from the package metadata and
	// checked against the image.
	Release string

	// Image is the kernel image that qemu boots: a bzImage, or an uncompressed
	// Image for arm64; nil when the package holds none (the Ubuntu
	// modules package).
	Image []byte

	// Config is the kernel's .config; nil when the package holds none.
	Config []byte
}

// Merge adds what o has and k lacks. A profile built from two packages is
// merged this way; a release that differs is an error for the caller to
// raise, so Merge keeps k's.
func (k *Kernel) Merge(o *Kernel) {
	if k.Release == "" {
		k.Release = o.Release
	}
	if k.Image == nil {
		k.Image = o.Image
	}
	if k.Config == nil {
		k.Config = o.Config
	}
}

// Fetcher is the transport. The command implements it with HTTP and a cache;
// tests implement it with fixtures.
type Fetcher interface {
	// Fetch returns the content of url, compressed as published. When
	// sha256 is not empty the content must hash to it and an error says
	// otherwise: nothing unverified is returned. With an empty sha256 the
	// content is unverified, which only discovery of a moving target
	// (a live repomd.xml) may use.
	Fetch(ctx context.Context, url, sha256 string) (io.ReadCloser, error)
}

// Decompress wraps r in a decompressor for format: "gzip", "bzip2", "xz",
// "zstd", or "" or "none" for no compression. The library handles the first
// two and "none" ([StdDecompress]); the command adds xz and zstd. When the
// returned reader is an [io.Closer], callers close it.
type Decompress func(format string, r io.Reader) (io.Reader, error)

// Resolver finds the newest kernel package of a profile in one distro source
// and the package indexes that pin its userspace. It reads indexes through a
// [Fetcher] and never downloads kernels.
type Resolver interface {
	// Resolve returns the package lines for the newest kernel of cur's
	// profile, with the sha256 the source's index states: one for the RPM
	// family, the image and the modules package for Ubuntu. It does not
	// check the package itself: that is the extractor's job after the fetch.
	//
	// For a cross-check profile (a "/suffix" in its name) cur.Package names
	// the build of the base profile, which the resolver pins instead of the
	// newest when its source has that build.
	Resolve(ctx context.Context, cur Entry) ([]Entry, error)

	// Pins returns the currently published package indexes for cur's
	// profile, with their sha256.
	Pins(ctx context.Context, cur Entry) ([]Pin, error)

	// Userspace reads the userspace versions from the pinned indexes. It
	// verifies every index against its pin.
	Userspace(ctx context.Context, pins []Pin) (Userspace, error)
}

// Extractor unpacks a kernel package.
type Extractor interface {
	// Extract reads a package from r, which the caller has already verified
	// against e.SHA256. It returns the kernel image and the config it holds,
	// after checking that the image's version string is the package's.
	// A package that holds neither is an error.
	Extract(e Entry, r io.Reader, dec Decompress) (*Kernel, error)
}

// StdDecompress is a [Decompress] for the formats the standard library can
// read: gzip, bzip2 and none.
func StdDecompress(format string, r io.Reader) (io.Reader, error) {
	return stdDecompress(format, r)
}

// FormatOf returns the compression format a file name's suffix says: "gzip"
// for .gz, "xz" for .xz, "zstd" for .zst, "bzip2" for .bz2 and "" otherwise.
func FormatOf(name string) string {
	switch {
	case strings.HasSuffix(name, ".gz"):
		return "gzip"
	case strings.HasSuffix(name, ".xz"):
		return "xz"
	case strings.HasSuffix(name, ".zst"):
		return "zstd"
	case strings.HasSuffix(name, ".bz2"):
		return "bzip2"
	}
	return ""
}
