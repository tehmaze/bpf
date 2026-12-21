package kernel

import (
	"fmt"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
)

// mainlineCache holds the sets of the releases the since tables cover, by
// the version asked for. Sets are immutable, so they are shared.
var mainlineCache sync.Map // bpf.KernelVersion -> *Set

// Mainline returns the set of the mainline Linux release v, computed from the
// since tables of internal/since, which were derived from the kernel sources
// at every tag from v4.19 to v7.3. A feature is [Present] if v is at least
// the release that introduced it, else [Absent]. The tables cover:
//
//   - the instruction set features (and, from the limits, the lifted
//     program size limit), the program, map and attach types, the map flags,
//     the helper IDs and the BTF kinds;
//   - the limits (see [Limit]);
//   - the seccomp actions and filter flags;
//   - the system calls of every architecture, where a call that the newest
//     table does not implement (sys_ni_syscall) is [Absent] on every
//     release.
//
// Everything else is [Unknown]: the helpers per program type (the kernel
// decides in each program type's get_func_proto, so [Set.ProgramHelper] falls
// back to [Set.Helper]), the attach types per program type, the seccomp
// user notification features, bounded loops and callbacks, and every ID
// that the tables do not have. The set also covers all architectures, so
// [Set.Arch] is empty.
//
// The tables stop at v4.19: older versions answer as 4.19, and a release
// newer than v7.3 answers as 7.3 for what the tables know. The zero version
// means the latest kernel and returns the nil set.
func Mainline(v bpf.KernelVersion) *Set {
	if v.IsZero() {
		return nil
	}
	cacheable := v.AtLeast(since.Floor) && since.Newest.AtLeast(v)
	if cacheable {
		if s, ok := mainlineCache.Load(v); ok {
			return s.(*Set)
		}
	}
	s := buildMainline(v)
	if cacheable {
		actual, _ := mainlineCache.LoadOrStore(v, s)
		return actual.(*Set)
	}
	return s
}

func buildMainline(v bpf.KernelVersion) *Set {
	at := v
	if at.Compare(since.Floor) < 0 {
		at = since.Floor
	}
	has := func(first bpf.KernelVersion) State {
		if at.AtLeast(first) {
			return Present
		}
		return Absent
	}
	b := NewBuilder(fmt.Sprintf("mainline-%d.%d", v.Major, v.Minor))
	b.SetKernel(v)
	b.SetDistro(Distro{ID: "mainline", Version: v.String()})

	for f := ISA(0); f < numISA; f++ {
		if first, ok := (*Set)(nil).ISASince(f); ok {
			b.SetISA(f, has(first))
		}
	}
	for f := Feature(0); f < numFeatures; f++ {
		if first, ok := (*Set)(nil).FeatureSince(f); ok {
			b.SetFeature(f, has(first))
		}
	}
	for _, e := range since.ProgTypes {
		b.set(key{cat: catProg, id: e.ID}, has(e.Since))
	}
	for _, e := range since.MapTypes {
		b.set(key{cat: catMap, id: e.ID}, has(e.Since))
	}
	for _, e := range since.AttachTypes {
		b.set(key{cat: catAttach, id: e.ID}, has(e.Since))
	}
	for _, e := range since.MapFlags {
		b.set(key{cat: catMapFlag, id: e.ID}, has(e.Since))
	}
	for _, e := range since.Helpers {
		b.set(key{cat: catHelper, id: e.ID}, has(e.Since))
	}
	for _, e := range since.BTFKinds {
		b.set(key{cat: catBTF, id: e.ID}, has(e.Since))
	}
	for _, e := range since.SeccompActions {
		b.set(key{cat: catSeccompAction, id: e.ID}, has(e.Since))
	}
	for _, e := range since.SeccompFlags {
		b.set(key{cat: catSeccompFlag, id: e.ID}, has(e.Since))
	}
	for l := Limit(0); l < numLimits; l++ {
		if val, ok := since.LimitAt(limitName[l].since, at); ok {
			b.SetLimit(l, val)
		}
	}
	for a, name := range archNames {
		for _, c := range since.Syscalls(since.Arch(a)) {
			st := has(c.Since)
			if c.Never {
				st = Absent
			}
			b.set(key{cat: catSyscall, arch: name, name: c.Name}, st)
		}
	}
	s := b.Set()
	s.mainline = true
	return s
}
