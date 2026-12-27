package kernel_test

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
)

// tagVersions lists every mainline release the since tables were derived
// from: 4.19, 4.20, 5.0 to 5.19, 6.0 to 6.19 and 7.0 to 7.4.
func tagVersions() []bpf.KernelVersion {
	vs := []bpf.KernelVersion{{Major: 4, Minor: 19}, {Major: 4, Minor: 20}}
	// 5.x and 6.x ended at .19; the newest major runs to the newest release
	// of the tables, which every refresh moves on.
	for _, r := range []struct{ major, last uint16 }{{5, 19}, {6, 19}, {since.Newest.Major, since.Newest.Minor}} {
		for m := uint16(0); m <= r.last; m++ {
			vs = append(vs, bpf.KernelVersion{Major: r.major, Minor: m})
		}
	}
	return vs
}

// want is the state of something introduced in first, in release v.
func want(v, first bpf.KernelVersion) kernel.State {
	if v.AtLeast(first) {
		return kernel.Present
	}
	return kernel.Absent
}

func TestTagVersions(t *testing.T) {
	// v4.19 to v7.3 are 46 tags, and every refresh adds the new releases.
	vs := tagVersions()
	if len(vs) < 46 {
		t.Fatalf("%d versions, want at least the 46 tags of v4.19 to v7.3", len(vs))
	}
	if last := vs[len(vs)-1]; last != since.Newest {
		t.Fatalf("last version %v, newest in the tables %v", last, since.Newest)
	}
}

// TestMainlineExact is the exactness oracle: for every release the tables
// cover and every row of every table, Mainline(v) answers what the row says.
func TestMainlineExact(t *testing.T) {
	for _, v := range tagVersions() {
		t.Run(v.String(), func(t *testing.T) {
			s := kernel.Mainline(v)
			check := func(what string, got kernel.State, first bpf.KernelVersion) {
				t.Helper()
				if w := want(v, first); got != w {
					t.Errorf("%s: %v, want %v (since %v)", what, got, w, first)
				}
			}
			for _, e := range since.Helpers {
				check("helper "+e.Name, s.Helper(int32(e.ID)), e.Since)
				// A helper the release lacks is absent for every program
				// type; the answers for the others come from the profile
				// (TestMainlineProgramHelpers).
				if want(v, e.Since) == kernel.Absent && s.ProgramHelper(progs.TypeXDP, int32(e.ID)) != kernel.Absent {
					t.Errorf("program helper %s: %v, want absent (since %v)", e.Name, s.ProgramHelper(progs.TypeXDP, int32(e.ID)), e.Since)
				}
			}
			for _, e := range since.ProgTypes {
				check("prog "+e.Name, s.ProgramType(progs.Type(e.ID)), e.Since)
			}
			for _, e := range since.MapTypes {
				check("map "+e.Name, s.MapType(maps.Type(e.ID)), e.Since)
			}
			for _, e := range since.AttachTypes {
				check("attach "+e.Name, s.AttachType(progs.TypeCgroupSKB, progs.AttachType(e.ID)), e.Since)
			}
			for _, e := range since.MapFlags {
				check("map flag "+e.Name, s.MapFlag(uint32(e.ID)), e.Since)
			}
			for _, e := range since.BTFKinds {
				check("btf "+e.Name, s.BTFKind(kernel.BTFKind(e.ID)), e.Since)
			}
			for _, e := range since.SeccompActions {
				check("seccomp action "+e.Name, s.SeccompAction(kernel.SeccompAction(e.ID)), e.Since)
			}
			for _, e := range since.SeccompFlags {
				check("seccomp flag "+e.Name, s.SeccompFlag(uint32(e.ID)), e.Since)
			}
			covered := map[string]bool{}
			for _, f := range allISA {
				row, ok := since.LookupISA(isaRow(f))
				switch {
				case ok:
					covered[row.Name] = true
					check("isa "+f.String(), s.ISA(f), row.Since)
				case f == kernel.ISALargePrograms:
					check("isa "+f.String(), s.ISA(f), kv(5, 2))
				default:
					if got := s.ISA(f); got != kernel.Unknown {
						t.Errorf("isa %v: %v, want unknown", f, got)
					}
				}
			}
			for _, f := range since.ISA {
				if !covered[f.Name] {
					t.Errorf("isa %s has no kernel.ISA", f.Name)
				}
			}
			for lim := kernel.LimitMaxInsns; lim <= kernel.LimitMaxInsnsUnpriv; lim++ {
				got, st := s.Limit(lim)
				wantV, ok := since.LimitAt(lim.String(), v)
				if !ok || st != kernel.Present || got != wantV {
					t.Errorf("limit %v = %d, %v; want %d", lim, got, st, wantV)
				}
			}
			for a, name := range []string{"x86_64", "x32", "i386", "arm", "aarch64", "riscv64"} {
				for _, c := range since.Syscalls(since.Arch(a)) {
					w := want(v, c.Since)
					if c.Never {
						w = kernel.Absent
					}
					if got := s.Syscall(name, c.Name); got != w {
						t.Errorf("syscall %s %s: %v, want %v", name, c.Name, got, w)
					}
				}
			}
		})
	}
}

func kv(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }

var allISA = []kernel.ISA{
	kernel.ISAJmp32, kernel.ISACallLocal, kernel.ISALdImm64MapValue, kernel.ISACallKfunc,
	kernel.ISAAtomicAdd32, kernel.ISAAtomicLogic, kernel.ISAAtomicFetch, kernel.ISAAtomicXchg,
	kernel.ISAAtomicCmpxchg, kernel.ISAMemsx, kernel.ISASdiv, kernel.ISAMovsx, kernel.ISABswap,
	kernel.ISAGotol, kernel.ISALdImm64Func, kernel.ISAMayGoto, kernel.ISALoadAcquire,
	kernel.ISAStoreRelease, kernel.ISAAddrSpaceCast, kernel.ISAGotox, kernel.ISABoundedLoops,
	kernel.ISALargePrograms, kernel.ISACallbacks,
}

// isaRow returns the since name an ISA constant stands for, by the names of
// the constants: the two atomic load and store constants share a row.
func isaRow(f kernel.ISA) string {
	switch f {
	case kernel.ISALoadAcquire, kernel.ISAStoreRelease:
		return "atomic_load_store"
	}
	return f.String()
}

// TestMainlineAgreesWithPublic checks Mainline against the public answers of
// ebpf and seccomp, which read the same tables through their own code.
func TestMainlineAgreesWithPublic(t *testing.T) {
	for _, v := range tagVersions() {
		t.Run(v.String(), func(t *testing.T) {
			s := kernel.Mainline(v)
			for id := int32(1); id < 400; id++ {
				first, ok := ebpf.HelperSince(id)
				got := s.Helper(id)
				if !ok {
					if got != kernel.Unknown {
						t.Errorf("helper %d: %v, want unknown", id, got)
					}
					continue
				}
				if w := want(v, first); got != w {
					t.Errorf("helper %d (%s): %v, want %v", id, mustName(id), got, w)
				}
			}
			for _, a := range []seccomp.Action{
				seccomp.ActKillProcess, seccomp.ActKillThread, seccomp.ActTrap, seccomp.ActErrno(1),
				seccomp.ActNotify, seccomp.ActTrace(0), seccomp.ActLog, seccomp.ActAllow,
			} {
				if got, w := s.SeccompAction(kernel.SeccompAction(a.Kind())), want(v, seccomp.ActionSince(a)); got != w {
					t.Errorf("seccomp action %v: %v, want %v", a, got, w)
				}
			}
			for _, a := range seccomp.Arches() {
				for name := range a.Syscalls() {
					first, ok := a.SyscallSince(name)
					if !ok {
						t.Fatalf("%v %s: no since", a, name)
					}
					row, inTable := lookup(a, name)
					got := s.Syscall(a.String(), name)
					switch {
					case !inTable:
						// The recorded tables do not have the call at all:
						// Mainline cannot say.
						if got != kernel.Unknown {
							t.Errorf("%v %s: %v, want unknown", a, name, got)
						}
					case row.Never:
						if got != kernel.Absent {
							t.Errorf("%v %s: %v, want absent (never implemented)", a, name, got)
						}
					default:
						if w := want(v, first); got != w {
							t.Errorf("%v %s: %v, want %v (since %v)", a, name, got, w, first)
						}
					}
				}
			}
		})
	}
}

func mustName(id int32) string {
	n, _ := ebpf.HelperName(id)
	return n
}

var sinceArches = map[string]since.Arch{
	"x86_64": since.ArchX86_64, "x32": since.ArchX32, "x86": since.ArchI386, "arm": since.ArchARM,
	"aarch64": since.ArchAARCH64, "riscv64": since.ArchRISCV64,
}

func lookup(a seccomp.Arch, name string) (since.Syscall, bool) {
	return since.LookupSyscall(sinceArches[a.String()], name)
}

// TestSyscallCoverage compares the call names of the since tables with the
// seccomp ones, whose tables are those of Linux 6.12: a call only the since
// tables have must be newer than that, and seccomp has no call the since
// tables lack.
func TestSyscallCoverage(t *testing.T) {
	for _, a := range seccomp.Arches() {
		sa := sinceArches[a.String()]
		for _, c := range since.Syscalls(sa) {
			if _, ok := a.Syscall(c.Name); !ok && !c.Never && !c.Since.AtLeast(kv(6, 13)) {
				t.Errorf("%v: since table has %s (%v), seccomp does not", a, c.Name, c.Since)
			}
		}
		for name := range a.Syscalls() {
			if _, ok := since.LookupSyscall(sa, name); !ok {
				t.Errorf("%v: seccomp has %s, the since table does not", a, name)
			}
		}
	}
}

func TestMainlineShape(t *testing.T) {
	if kernel.Mainline(bpf.KernelVersion{}) != nil {
		t.Error("Mainline(0) is not nil")
	}
	if a, b := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}), kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}); a != b {
		t.Error("Mainline is not cached")
	}
	s := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1})
	if v, ok := s.Mainline(); !ok || v != (bpf.KernelVersion{Major: 6, Minor: 1}) {
		t.Errorf("Mainline() = %v, %v", v, ok)
	}
	if s.Name() != "mainline-6.1" || s.Kernel() != (bpf.KernelVersion{Major: 6, Minor: 1}) || s.Release() != "" {
		t.Errorf("name %q kernel %v release %q", s.Name(), s.Kernel(), s.Release())
	}

	// Older than the floor answers as 4.19 for what the tables know; newer
	// than the tables as the newest. Neither has a recorded profile, so their
	// helpers per program type fall back to Helper.
	old := kernel.Mainline(bpf.KernelVersion{Major: 4, Minor: 9})
	if d := withoutProgramHelpers(old.Diff(kernel.Mainline(since.Floor))); len(d) != 0 {
		t.Errorf("4.9 differs from 4.19: %v", d)
	}
	if old.Name() != "mainline-4.9" {
		t.Errorf("name %q", old.Name())
	}
	future := kernel.Mainline(bpf.KernelVersion{Major: 9, Minor: 0})
	if d := withoutProgramHelpers(future.Diff(kernel.Mainline(since.Newest))); len(d) != 0 {
		t.Errorf("9.0 differs from the newest: %v", d)
	}
	for _, s := range []*kernel.Set{old, future} {
		if got, want := s.ProgramHelper(progs.TypeKprobe, 179), s.Helper(179); got != want {
			t.Errorf("%s: kallsyms_lookup_name in kprobe = %v, want Helper's %v", s.Name(), got, want)
		}
	}

	// What the tables do not cover stays unknown.
	for name, got := range map[string]kernel.State{
		"helper 9999":        s.Helper(9999),
		"prog 9999":          s.ProgramType(9999),
		"map 9999":           s.MapType(9999),
		"flag 0x80000000":    s.MapFlag(0x80000000),
		"notify sizes":       s.SeccompNotify(kernel.NotifySizes),
		"bounded loops":      s.ISA(kernel.ISABoundedLoops),
		"callbacks":          s.ISA(kernel.ISACallbacks),
		"syscall nope":       s.Syscall("x86_64", "no_such_call"),
		"syscall bad arch":   s.Syscall("m68k", "read"),
		"attach 9999":        s.AttachType(progs.TypeXDP, 9999),
		"seccomp action 0x1": s.SeccompAction(1),
		"btf 99":             s.BTFKind(99),
	} {
		if got != kernel.Unknown {
			t.Errorf("%s: %v, want unknown", name, got)
		}
	}
	if got := s.ISA(kernel.ISALargePrograms); got != kernel.Present {
		t.Errorf("large programs in 6.1: %v", got)
	}
	if got := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 1}).ISA(kernel.ISALargePrograms); got != kernel.Absent {
		t.Errorf("large programs in 5.1: %v", got)
	}
	if got := s.ProgramHelper(progs.Type(9999), 1); got != kernel.Present {
		t.Errorf("helper of an unknown type falls back: %v", got)
	}
	if got := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 0}).ProgramHelper(progs.TypeCgroupSysctl, 1); got != kernel.Absent {
		t.Errorf("a helper of a program type the kernel lacks: %v", got)
	}
	if _, ok := s.HelperSince(1); !ok {
		t.Error("HelperSince(1) has no answer")
	}
	if _, ok := s.HelperSince(9999); ok {
		t.Error("HelperSince(9999) has an answer")
	}
}

// TestMainlineProgramHelpers checks that the helpers per program type come
// from the recorded profile of the series, and only where that profile has
// the helper present for some program type.
func TestMainlineProgramHelpers(t *testing.T) {
	v61 := bpf.KernelVersion{Major: 6, Minor: 1}
	s := kernel.Mainline(v61)
	p, err := kernel.Profile("mainline-6.1")
	if err != nil {
		t.Fatal(err)
	}
	// kallsyms_lookup_name (179) is a syscall program helper.
	if got := s.ProgramHelper(progs.TypeSyscall, 179); got != kernel.Present {
		t.Errorf("kallsyms_lookup_name in syscall = %v, want present", got)
	}
	if got := s.ProgramHelper(progs.TypeKprobe, 179); got != kernel.Absent {
		t.Errorf("kallsyms_lookup_name in kprobe = %v, want absent", got)
	}
	if got := s.Helper(179); got != kernel.Present {
		t.Errorf("Helper(kallsyms_lookup_name) = %v, want present", got)
	}
	// Only the helpers come from the profile, not its features: whether the
	// BPF LSM is active depends on the build and the boot parameters, not on
	// the version.
	if got := s.Feature(kernel.FeatureBPFLSM); got != kernel.Unknown {
		t.Errorf("bpf_lsm = %v, want unknown", got)
	}
	if got := s.Feature(kernel.FeatureMainlineTracepointFields); got != kernel.Present {
		t.Errorf("mainline_tracepoint_fields = %v, want present, as the tables say", got)
	}
	// override_return (58) is absent from every program type of the pinned
	// kernels, which were built without CONFIG_BPF_KPROBE_OVERRIDE: the
	// answer stays Helper's.
	if got := s.ProgramHelper(progs.TypeKprobe, 58); got != kernel.Present {
		t.Errorf("override_return in kprobe = %v, want present", got)
	}
	if got := p.ProgramHelper(progs.TypeKprobe, 58); got != kernel.Absent {
		t.Errorf("profile: override_return in kprobe = %v, want absent", got)
	}
}

// withoutProgramHelpers drops the differences in the helpers per program
// type, "helper:<type>:<name>", from d.
func withoutProgramHelpers(d []kernel.Difference) []kernel.Difference {
	var out []kernel.Difference
	for _, x := range d {
		if strings.HasPrefix(x.Key, "helper:") && strings.Count(x.Key, ":") == 2 {
			continue
		}
		out = append(out, x)
	}
	return out
}
