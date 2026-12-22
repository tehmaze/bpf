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
// The helpers per program type come from the recorded profile of the series,
// "mainline-6.1" for 6.1.y (see [Profile]), when there is one. A helper is
// [Present] for a program type if the profile has it there. It is [Absent]
// only if the profile also has it for another program type: a helper that no
// type of the pinned kernel can call may be missing because of how that
// kernel was configured, so it is left to [Set.Helper]. For a series without
// a profile, and for helpers the profile does not settle,
// [Set.ProgramHelper] falls back to [Set.Helper].
//
// Everything else is [Unknown]: the attach types per program type, the
// seccomp user notification features, bounded loops and callbacks, and every
// ID that the tables do not have.
//
// The set describes x86_64, apart from the system calls, which it has for
// every architecture. Another architecture can get a feature later or not at
// all: Linux 6.12 has [progs.AttachTraceKprobeMulti] on x86_64 and lacks it on
// arm64. For arm64 use a profile whose name ends in "-arm64", see [Profile].
// [Set.Arch] is empty, because nothing was measured.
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
	programHelpers(b, v)
	s := b.Set()
	s.mainline = true
	return s
}

// programHelpers copies the helpers per program type of the recorded
// mainline profile of v's series into b, as [Mainline] describes. It does
// nothing for a series without a profile.
func programHelpers(b *Builder, v bpf.KernelVersion) {
	p, err := Profile(fmt.Sprintf("mainline-%d.%d", v.Major, v.Minor))
	if err != nil {
		return
	}
	somewhere := map[int64]bool{} // helper IDs present for some program type
	for k, st := range p.states {
		if k.cat == catHelperProg && st == Present {
			somewhere[k.id] = true
		}
	}
	for k, st := range p.states {
		if k.cat != catHelperProg || (st == Absent && !somewhere[k.id]) {
			continue
		}
		b.set(k, st)
	}
}
