package verifier

import (
	"slices"
	"strings"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// probedRelease is a mainline profile whose helpers per program type were
// measured on a kernel of the test matrix.
type probedRelease struct {
	v   bpf.KernelVersion
	set *kernel.Set
}

// probedReleases are the usable mainline profiles of x86_64, which
// [kernel.Mainline] describes, oldest first. A profile is usable when its table
// of helpers per program type tells types apart: a socket filter may not call
// bpf_probe_read on any release, so a table that allows it there was not
// measured.
var probedReleases = sync.OnceValue(func() []probedRelease {
	var out []probedRelease
	for _, info := range kernel.Profiles() {
		if !strings.HasPrefix(info.Name, "mainline-") {
			continue
		}
		s, err := kernel.Profile(info.Name)
		if err != nil || s.Arch() != "x86_64" || s.ProgramHelper(progs.TypeSocketFilter, helperProbeRead) != kernel.Absent {
			continue
		}
		out = append(out, probedRelease{v: s.Kernel(), set: s})
	}
	slices.SortFunc(out, func(a, b probedRelease) int { return a.v.Compare(b.v) })
	return out
})

// helperProbeRead is the ID of bpf_probe_read.
const helperProbeRead = 4

// probedFor returns the newest usable profile of a release no newer than the
// mainline kernel v, the newest of all for the zero version, or nil.
func probedFor(v bpf.KernelVersion) *kernel.Set {
	list := probedReleases()
	for i := len(list) - 1; i >= 0; i-- {
		if v.IsZero() || !list[i].v.AtLeast(bpf.KernelVersion{Major: v.Major, Minor: v.Minor + 1}) {
			return list[i].set
		}
	}
	return nil
}

// typeDeniesHelper reports whether a program of type t may not call helper
// id, as measured on the mainline release that the feature set stands for.
// Sets that are not mainline carry their own table, which ProgramHelper
// already answers from. Only a helper that the measured release has is
// judged: one that came later is left to the version tables.
func (c *config) typeDeniesHelper(t progs.Type, id int32) bool {
	v, ok := c.features.Mainline()
	if !ok || t == progs.TypeUnspec {
		return false
	}
	s := probedFor(v)
	if s == nil || s.Helper(id) != kernel.Present {
		return false
	}
	return s.ProgramHelper(t, id) == kernel.Absent
}
