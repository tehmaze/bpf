package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/kernel"
)

// target is a kernel that the programs are judged for.
type target struct {
	// Name is the release ("5.10") or the profile name ("rhel-9.4").
	Name string

	// Release is what uname -r prints on the kernel that a profile was
	// measured on, and is empty for a mainline release.
	Release string

	// Rules is the mainline release whose verifier rules apply. For a
	// profile it is the release that the distribution kernel is based on.
	Rules bpf.KernelVersion

	// Default is set when the command chose the kernel.
	Default bool

	// BTF is the file with the BTF of the kernel, or empty, and BTFWarning
	// says what shows that the file is from another kernel.
	BTF        string
	BTFWarning string

	set *kernel.Set
	btf *btf.Spec
}

// String describes the kernel for the head of the text output.
func (t *target) String() string {
	s := "Linux " + t.Name

	switch {
	case t.Default:
		s += " (the newest release known; choose others with -kernel)"
	case t.Release != "":
		s = fmt.Sprintf("%s (%s, judged by the verifier rules of Linux %s)", t.Name, t.Release, t.Rules)
	}

	if t.BTF != "" {
		s += ", with the BTF in " + t.BTF
	}

	return s
}

// release matches a kernel release such as 5.10 or 5.10.270. It leaves out
// the release strings of distribution kernels, which are not a mainline
// kernel: they have profiles.
var release = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?$`)

// lastMinor is the last release of each finished major version since 4.
var lastMinor = map[uint16]uint16{4: 20, 5: 19, 6: 19}

// knownReleases returns the oldest and the newest mainline release that the
// module has measured.
func knownReleases() (oldest, newest bpf.KernelVersion) {
	for _, p := range kernel.Profiles() {
		if p.Distro != "mainline" {
			continue
		}

		v, err := bpf.ParseKernelVersion(p.Version)
		if err != nil {
			continue
		}

		if oldest.IsZero() || v.Compare(oldest) < 0 {
			oldest = v
		}

		if newest.IsZero() || v.Compare(newest) > 0 {
			newest = v
		}
	}

	return oldest, newest
}

func newestRelease() bpf.KernelVersion {
	_, newest := knownReleases()

	return newest
}

// mainline returns the target of a mainline release.
func mainline(v bpf.KernelVersion) *target {
	return &target{Name: v.String(), Rules: v, set: kernel.Mainline(v)}
}

// parseTargets reads the value of -kernel. An empty list selects the newest
// release. A kernel that is named twice, also by an alias, counts once.
func parseTargets(list string) ([]*target, error) {
	if list == "" {
		t := mainline(newestRelease())
		t.Default = true

		return []*target{t}, nil
	}

	var (
		out  []*target
		seen = map[string]bool{}
	)

	for name := range strings.SplitSeq(list, ",") {
		t, err := parseTarget(strings.TrimSpace(name))
		if err != nil {
			return nil, err
		}

		if !seen[t.Name] {
			seen[t.Name] = true
			out = append(out, t)
		}
	}

	return out, nil
}

func parseTarget(name string) (*target, error) {
	if name == "" {
		return nil, errors.New("empty kernel name")
	}

	if release.MatchString(name) {
		v, err := bpf.ParseKernelVersion(name)
		if err != nil {
			return nil, err
		}

		oldest, newest := knownReleases()
		if v.Compare(oldest) < 0 || v.Compare(newest) > 0 {
			return nil, fmt.Errorf("unknown release %q (known: %s to %s)", name, oldest, newest)
		}

		if last, ok := lastMinor[v.Major]; ok && v.Minor > last {
			return nil, fmt.Errorf("unknown release %q (the last %d.x release is %d.%d)", name, v.Major, v.Major, last)
		}

		return mainline(v), nil
	}

	set, err := kernel.Profile(name)
	if err != nil {
		return nil, fmt.Errorf("unknown kernel %q (want a release such as 5.10, or one of %s)", name, profileList())
	}

	return &target{Name: set.Name(), Release: set.Release(), Rules: set.Kernel(), set: set}, nil
}

// profileList lists the names that -kernel takes besides releases.
func profileList() string {
	var names []string

	for _, p := range kernel.Profiles() {
		names = append(names, p.Name)
		names = append(names, p.Aliases...)
	}

	return strings.Join(names, ", ")
}
