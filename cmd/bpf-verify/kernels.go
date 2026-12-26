package main

import (
	"fmt"
	"regexp"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/kernel"
)

// target is a kernel that the programs are judged for.
type target struct {
	// Name is the release, such as "5.10".
	Name string

	// Default is set when the command chose the kernel.
	Default bool

	set *kernel.Set
}

// String describes the kernel for the head of the text output.
func (t *target) String() string {
	if t.Default {
		return fmt.Sprintf("Linux %s (the newest release known; choose another with -kernel)", t.Name)
	}

	return "Linux " + t.Name
}

// release matches a kernel release such as 5.10 or 5.10.270. It leaves out
// the release strings of distribution kernels, which are not a mainline
// kernel.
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
	return &target{Name: v.String(), set: kernel.Mainline(v)}
}

// parseTarget reads the value of -kernel. An empty name selects the newest
// release.
func parseTarget(name string) (*target, error) {
	if name == "" {
		t := mainline(newestRelease())
		t.Default = true

		return t, nil
	}

	if !release.MatchString(name) {
		return nil, fmt.Errorf("unknown kernel %q (want a release such as 5.10)", name)
	}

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
