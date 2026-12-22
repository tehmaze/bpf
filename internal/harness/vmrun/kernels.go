package vmrun

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Image is the OCI repository the kernels come from: cilium's ci-kernels,
// built for cilium/ebpf's CI. An image holds /boot/vmlinuz (the kernel with
// virtio and the BPF options built in) and a few modules we do not need. It is
// published for linux/amd64 and linux/arm64.
const Image = "ghcr.io/cilium/ci-kernels"

//go:embed kernels.txt
var kernelsTxt string

// Kernel is one pinned kernel image.
type Kernel struct {
	// Version is the series, e.g. "6.1": what -kernel takes.
	Version string

	// Tag is the exact release tag the digest was resolved from, e.g. "6.1.194".
	Tag string

	// Digest is the content digest of the multi-arch image index, e.g.
	// "sha256:...". Pulling by digest makes a run reproducible.
	Digest string
}

// Release is what the pinned kernel calls itself in uname: the tag, with the
// ".0" that the tag of a series' first release leaves out ("7.4" is 7.4.0).
func (k Kernel) Release() string {
	if strings.Count(k.Tag, ".") == 1 {
		return k.Tag + ".0"
	}
	return k.Tag
}

var (
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	tagRE     = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?$`)
	digestRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ParseKernels parses the kernels.txt format: one "version tag digest" per
// line, with "#" comments and blank lines ignored. The result is sorted by
// version.
func ParseKernels(text string) ([]Kernel, error) {
	var ks []Kernel
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if before, _, ok := strings.Cut(line, "#"); ok {
			line = before
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return nil, fmt.Errorf("kernels.txt:%d: want \"version tag digest\", got %d fields", i+1, len(f))
		}
		k := Kernel{Version: f[0], Tag: f[1], Digest: f[2]}
		switch {
		case !versionRE.MatchString(k.Version):
			return nil, fmt.Errorf("kernels.txt:%d: bad version %q", i+1, k.Version)
		case !tagRE.MatchString(k.Tag) || !strings.HasPrefix(k.Tag, k.Version):
			return nil, fmt.Errorf("kernels.txt:%d: bad tag %q for version %s", i+1, k.Tag, k.Version)
		case !digestRE.MatchString(k.Digest):
			return nil, fmt.Errorf("kernels.txt:%d: bad digest %q", i+1, k.Digest)
		case seen[k.Version]:
			return nil, fmt.Errorf("kernels.txt:%d: duplicate version %s", i+1, k.Version)
		}
		seen[k.Version] = true
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return CompareVersions(ks[i].Version, ks[j].Version) < 0 })
	return ks, nil
}

// Kernels returns the pinned kernels compiled into the binary.
func Kernels() ([]Kernel, error) { return ParseKernels(kernelsTxt) }

// FormatKernels renders kernels in the kernels.txt format, with the header.
func FormatKernels(ks []Kernel) string {
	var b strings.Builder
	b.WriteString(kernelsHeader)
	for _, k := range ks {
		fmt.Fprintf(&b, "%-5s %-9s %s\n", k.Version, k.Tag, k.Digest)
	}
	return b.String()
}

const kernelsHeader = `# Pinned kernel images: ` + Image + `:<tag>, by index digest.
#
# version  tag  digest
#
# Refresh with "make loadcheck-refresh" (bpf-loadcheck refresh), which resolves
# the newest patch release of each series listed here and rewrites this file.
# Add a series by adding a line with a placeholder tag and digest, or with
# "bpf-loadcheck refresh -add 6.7".
#
# The images do not exist for every release. There is no 4.20, 5.0, 5.1, 5.11,
# 5.12, 5.13 or 6.5, so the Phase 8 feature boundaries (JMP32 at 5.1, atomics
# at 5.12, cpu v4 at 6.6, SECCOMP_RET_USER_NOTIF at 5.0) are bracketed by the
# neighbouring series (4.19/5.4, 5.10/5.15, 6.1/6.6) instead of bisected.
`

// arm64Profiles are the series whose arm64 kernel has a feature profile too.
var arm64Profiles = []string{"6.12", "6.18"}

// ProfileNames returns the names of the feature profiles of the pinned
// kernels: "mainline-6.12", and "mainline-6.12-arm64" for the series that are
// also probed on arm64.
func ProfileNames(ks []Kernel) []string {
	var out []string
	for _, k := range ks {
		out = append(out, "mainline-"+k.Version)
		if slices.Contains(arm64Profiles, k.Version) {
			out = append(out, "mainline-"+k.Version+"-arm64")
		}
	}

	return out
}

// Find returns the pinned kernel for a series such as "6.1".
func Find(ks []Kernel, version string) (Kernel, error) {
	for _, k := range ks {
		if k.Version == version {
			return k, nil
		}
	}
	var have []string
	for _, k := range ks {
		have = append(have, k.Version)
	}
	return Kernel{}, fmt.Errorf("no pinned kernel %q (have %s)", version, strings.Join(have, ", "))
}
