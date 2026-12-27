package libseccomp

import (
	"regexp"
	"slices"
	"strings"
)

// Releases returns the releases of the table, oldest first.
func Releases() []string { return slices.Clone(releases) }

// version matches a package version: an optional epoch, the upstream version
// and an optional distribution revision.
var version = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+\.[0-9]+\.[0-9]+)(?:[-+].*)?$`)

// Release returns the release of the table to assume for a libseccomp package
// version, such as "2.5.2-2.el9", "2.6.0-2ubuntu5" or "2.5.4": the newest one
// that is not after the upstream version. beyond is set when that is not the
// version itself, because the version is newer than the table or not in it,
// so the answers for release are assumed. ok is false for a version that does
// not parse or is older than the oldest release.
func Release(packageVersion string) (release string, beyond, ok bool) {
	m := version.FindStringSubmatch(packageVersion)
	if m == nil {
		return "", false, false
	}
	for _, r := range releases {
		c := compare(r, m[1])
		if c > 0 {
			break
		}
		release, beyond, ok = r, c < 0, true
	}
	return release, beyond, ok
}

// compare compares two dotted version numbers.
func compare(a, b string) int {
	return slices.CompareFunc(strings.Split(a, "."), strings.Split(b, "."), func(x, y string) int {
		// The parts are digits: without leading zeros, the longer is the larger.
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
		if len(x) != len(y) {
			return len(x) - len(y)
		}
		return strings.Compare(x, y)
	})
}

// Resolves reports whether a rule for the system call name has an effect on
// arch with release, one of [Releases]. arch is a canonical architecture name
// as package seccomp writes it, such as "x86_64" or "x86". supported is false
// when the release does not know the architecture, or either is unknown.
func Resolves(release, arch, name string) (resolves, supported bool) {
	r := slices.Index(releases, release)
	first, known := archSince[arch]
	if r < 0 || !known || r < int(first) {
		return false, false
	}
	since, ok := nameSince[arch][name]
	gap := slices.Contains(nameGaps[[2]string{arch, name}], uint8(r))
	return ok && r >= int(since) && !gap, true
}
