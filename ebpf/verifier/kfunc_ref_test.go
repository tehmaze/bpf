package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Indexes into refExterns.
const (
	xTaskFromPID = iota
	xTaskAcquire
	xTaskRelease
	xCgroupFromID
	xCgroupAcquire
	xCgroupRelease
	xCpumaskCreate
	xCpumaskAcquire
	xCpumaskRelease
	xCpumaskSet
	xCpumaskTest
)

var refExterns = []ebpf.Extern{
	{Name: "bpf_task_from_pid", Kind: ebpf.ExternKfunc},
	{Name: "bpf_task_acquire", Kind: ebpf.ExternKfunc},
	{Name: "bpf_task_release", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cgroup_from_id", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cgroup_acquire", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cgroup_release", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cpumask_create", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cpumask_acquire", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cpumask_release", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cpumask_set_cpu", Kind: ebpf.ExternKfunc},
	{Name: "bpf_cpumask_test_cpu", Kind: ebpf.ExternKfunc},
}

const (
	// hGetCurrentTaskBTF is bpf_get_current_task_btf.
	hGetCurrentTaskBTF = 158
)

// taskBTF is a stand-in for the kernel's BTF with the structs these kfuncs
// take: task_struct has an int at 0 and a pointer to itself at 8.
func taskBTF() *btf.Spec {
	ts := []btf.Type{{}}
	add := func(t btf.Type) uint32 {
		t.ID = uint32(len(ts))
		ts = append(ts, t)
		return t.ID
	}
	i32 := add(btf.Type{Kind: btf.KindInt, Name: "int", Size: 4, Encoding: 1, Bits: 32})
	task := add(btf.Type{Kind: btf.KindStruct, Name: "task_struct", Size: 16})
	ptr := add(btf.Type{Kind: btf.KindPtr, Ref: task})
	ts[task].Members = []btf.Member{{Name: "pid", Type: i32}, {Name: "parent", Type: ptr, Offset: 64}}
	add(btf.Type{Kind: btf.KindStruct, Name: "cgroup", Size: 16})
	add(btf.Type{Kind: btf.KindStruct, Name: "bpf_cpumask", Size: 16})
	return &btf.Spec{Types: ts}
}

func kv(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }

// refVerdict runs the program on release v, as a program of type typ.
func refVerdict(t *testing.T, typ progs.Type, v bpf.KernelVersion, f func(a *ebpf.Assembler)) error {
	t.Helper()
	p := &Program{Instructions: build(t, f), Type: typ, GPL: true, Externs: refExterns}
	_, err := Verify(p, WithKernel(v), WithKernelBTF(taskBTF()))
	return err
}

// taskCycle is what verifier_kfunc_prog_types does with a task: the current
// task's pid is the pid to look up, the result is acquired once more and
// everything is released.
func taskCycle(a *ebpf.Assembler) {
	a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.LdxW(r1, r0, 0), kcall(xTaskFromPID),
		ebpf.Mov64Reg(r6, r0), ebpf.JeqImm(r6, 0, 7),
		ebpf.Mov64Reg(r1, r6), kcall(xTaskAcquire), ebpf.JeqImm(r0, 0, 2),
		ebpf.Mov64Reg(r1, r0), kcall(xTaskRelease),
		ebpf.Mov64Reg(r1, r6), kcall(xTaskRelease))
	exit0(a)
}

// cgroupCycle is the same for a cgroup, found by id 0.
func cgroupCycle(a *ebpf.Assembler) {
	a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID),
		ebpf.Mov64Reg(r6, r0), ebpf.JeqImm(r6, 0, 7),
		ebpf.Mov64Reg(r1, r6), kcall(xCgroupAcquire), ebpf.JeqImm(r0, 0, 2),
		ebpf.Mov64Reg(r1, r0), kcall(xCgroupRelease),
		ebpf.Mov64Reg(r1, r6), kcall(xCgroupRelease))
	exit0(a)
}

// cpumaskCycle makes a cpumask, takes a second reference, which is not
// null, sets and tests a cpu and releases both.
func cpumaskCycle(a *ebpf.Assembler) {
	a.Emit(kcall(xCpumaskCreate), ebpf.Mov64Reg(r6, r0), ebpf.JeqImm(r6, 0, 13),
		ebpf.Mov64Reg(r1, r6), kcall(xCpumaskAcquire), ebpf.Mov64Reg(r7, r0),
		ebpf.Mov64Imm(r1, 0), ebpf.Mov64Reg(r2, r6), kcall(xCpumaskSet),
		ebpf.Mov64Imm(r1, 0), ebpf.Mov64Reg(r2, r7), kcall(xCpumaskTest),
		ebpf.Mov64Reg(r1, r7), kcall(xCpumaskRelease),
		ebpf.Mov64Reg(r1, r6), kcall(xCpumaskRelease))
	exit0(a)
}

var refTypes = []progs.Type{progs.TypeTracepoint, progs.TypePerfEvent, progs.TypeSyscall, progs.TypeRawTracepoint}

// TestRefKfuncAvailability follows the cells of verifier_kfunc_prog_types:
// Linux 6.6 refuses the first kfunc of every program, 6.12 to 6.19 refuse it
// in raw tracepoint programs only, and 7.0 on take them all.
func TestRefKfuncAvailability(t *testing.T) {
	cycles := []struct {
		name, first string
		prog        func(a *ebpf.Assembler)
	}{
		{"task", "bpf_task_from_pid", taskCycle},
		{"cgroup", "bpf_cgroup_from_id", cgroupCycle},
		{"cpumask", "bpf_cpumask_create", cpumaskCycle},
	}
	for _, c := range cycles {
		for _, typ := range refTypes {
			raw := typ == progs.TypeRawTracepoint
			for _, tc := range []struct {
				v       bpf.KernelVersion
				refused bool
			}{
				{kv(6, 6), true}, {kv(6, 12), raw}, {kv(6, 18), raw}, {kv(6, 19), raw},
				{kv(7, 0), false}, {kv(7, 1), false}, {kv(7, 2), false}, {kv(7, 3), false},
				{bpf.KernelVersion{}, false},
			} {
				t.Run(c.name+"/"+typ.String()+"/"+tc.v.String(), func(t *testing.T) {
					err := refVerdict(t, typ, tc.v, c.prog)
					switch {
					case tc.refused:
						var ve *Error
						if !errors.As(err, &ve) || !strings.Contains(ve.Msg, "calling kernel function "+c.first+" is not allowed") {
							t.Fatalf("want the refusal of %s, got %v", c.first, err)
						}
					case err != nil:
						t.Fatalf("want accept, got %v", err)
					}
				})
			}
		}
	}
}

// TestRefKfuncTypes follows TestOracleKptrProgTypes: the program types beside
// the tracing ones that may call the kfuncs of tasks and cgroups, and the
// release that lets them.
func TestRefKfuncTypes(t *testing.T) {
	for typ, from := range map[progs.Type]bpf.KernelVersion{
		progs.TypeSchedCLS: kv(6, 6), progs.TypeXDP: kv(6, 12), progs.TypeCgroupSKB: kv(6, 12), progs.TypeSockOps: kv(6, 18),
		progs.TypeKprobe: kv(8, 0), progs.TypeSocketFilter: kv(8, 0), progs.TypeSchedACT: kv(8, 0),
	} {
		for _, v := range refKfuncReleases {
			want := refuse
			if v.AtLeast(from) {
				want = accept
			}
			if err := refVerdict(t, typ, v, cgroupCycle); verdictOf(err) != want {
				t.Errorf("%v on Linux %v: got %v, want %v", typ, v, err, want)
			}
			if err := refVerdict(t, typ, v, cpumaskCycle); verdictOf(err) != refuse {
				t.Errorf("%v on Linux %v: a cpumask: got %v, want a refusal", typ, v, err)
			}
		}
	}
}

// TestRefKfuncUnjudged covers the releases and program types that no cell
// shows.
func TestRefKfuncUnjudged(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  progs.Type
		v    bpf.KernelVersion
	}{
		{"before the cells", progs.TypeTracepoint, kv(6, 1)},
		{"between cells", progs.TypeTracepoint, kv(6, 9)},
		{"after the cells", progs.TypeTracepoint, kv(7, 4)},
		{"sk_lookup", progs.TypeSKLookup, kv(7, 3)},
		{"cgroup_sockopt", progs.TypeCgroupSockopt, kv(7, 3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := refVerdict(t, tc.typ, tc.v, cgroupCycle); !errors.Is(err, ErrNotImplemented) {
				t.Fatalf("want not implemented, got %v", err)
			}
		})
	}
}

func TestRefKfuncReferences(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prog    func(a *ebpf.Assembler)
		unjudge bool
		want    string
	}{
		{"leak after acquire", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID), ebpf.JeqImm(r0, 0, 1), ebpf.Mov64Reg(r6, r0))
			exit0(a)
		}, false, "Unreleased reference"},
		{"leak of the second reference", func(a *ebpf.Assembler) {
			a.Emit(kcall(xCpumaskCreate), ebpf.Mov64Reg(r6, r0), ebpf.JeqImm(r6, 0, 4),
				ebpf.Mov64Reg(r1, r6), kcall(xCpumaskAcquire),
				ebpf.Mov64Reg(r1, r6), kcall(xCpumaskRelease))
			exit0(a)
		}, false, "Unreleased reference"},
		{"null path holds nothing", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID), ebpf.JneImm(r0, 0, 2))
			exit0(a)
			a.Emit(ebpf.Mov64Reg(r1, r0), kcall(xCgroupRelease))
			exit0(a)
		}, false, ""},
		// The kernel may know that the pointer is not null and skip the
		// path where it is, on which the reference would leak.
		{"second null check", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID), ebpf.JeqImm(r0, 0, 3),
				ebpf.JeqImm(r0, 0, 2), ebpf.Mov64Reg(r1, r0), kcall(xCgroupRelease))
			exit0(a)
		}, true, ""},
		{"null check of a reference that is not null", func(a *ebpf.Assembler) {
			a.Emit(kcall(xCpumaskCreate), ebpf.Mov64Reg(r6, r0), ebpf.JeqImm(r6, 0, 8),
				ebpf.Mov64Reg(r1, r6), kcall(xCpumaskAcquire), ebpf.Mov64Reg(r7, r0),
				ebpf.Mov64Reg(r1, r6), kcall(xCpumaskRelease),
				ebpf.JeqImm(r7, 0, 2), ebpf.Mov64Reg(r1, r7), kcall(xCpumaskRelease))
			exit0(a)
		}, true, ""},
		{"release before the null check", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID), ebpf.Mov64Reg(r1, r0), kcall(xCgroupRelease))
			exit0(a)
		}, false, "possibly NULL pointer"},
		{"load before the null check", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xTaskFromPID), ebpf.LdxW(r2, r0, 0))
			exit0(a)
		}, true, ""},
		{"use after release", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID), ebpf.JeqImm(r0, 0, 5), ebpf.Mov64Reg(r6, r0),
				ebpf.Mov64Reg(r1, r6), kcall(xCgroupRelease), ebpf.Mov64Reg(r1, r6), kcall(xCgroupRelease))
			exit0(a)
		}, false, "is scalar, expected a pointer to struct cgroup"},
		{"release of another struct", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 0), kcall(xCgroupFromID), ebpf.JeqImm(r0, 0, 2), ebpf.Mov64Reg(r1, r0),
				kcall(xTaskRelease))
			exit0(a)
		}, false, "is a pointer to struct cgroup"},
		{"pointer for the scalar", func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r10), kcall(xCgroupFromID))
			exit0(a)
		}, true, ""},
		{"current task as a kfunc argument", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.Mov64Reg(r1, r0), kcall(xTaskAcquire))
			exit0(a)
		}, false, "Unreleased reference"},
		{"pointer member of the current task", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.LdxDW(r1, r0, 8))
			exit0(a)
		}, true, ""},
		{"scalar member of the current task", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.LdxW(r1, r0, 0))
			exit0(a)
		}, false, ""},
		{"load past the current task", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.LdxW(r1, r0, 64))
			exit0(a)
		}, true, ""},
		{"current task as helper memory", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 4), ebpf.Mov64Imm(r3, 0),
				ebpf.CallImm(hProbeReadKernel))
			exit0(a)
		}, true, ""},
		{"arithmetic on the current task", func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.Add64Imm(r0, 4))
			exit0(a)
		}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := refVerdict(t, progs.TypeTracepoint, kv(7, 3), tc.prog)
			switch {
			case tc.unjudge:
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("want not implemented, got %v", err)
				}
			case tc.want != "":
				var ve *Error
				if !errors.As(err, &ve) || !strings.Contains(ve.Msg, tc.want) {
					t.Fatalf("want %q, got %v", tc.want, err)
				}
			case err != nil:
				t.Fatalf("want accept, got %v", err)
			}
		})
	}
}

// TestRefKfuncNeedsBTF checks that a program without the kernel's BTF, which
// cannot name the structs, is not judged.
func TestRefKfuncNeedsBTF(t *testing.T) {
	p := &Program{Instructions: build(t, cgroupCycle), Type: progs.TypeTracepoint, GPL: true, Externs: refExterns}
	if _, err := Verify(p, k73); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("want not implemented, got %v", err)
	}
}

// TestRefKfuncNotGPL checks that a program that is not GPL-compatible is not
// judged.
func TestRefKfuncNotGPL(t *testing.T) {
	p := &Program{Instructions: build(t, cgroupCycle), Type: progs.TypeTracepoint, Externs: refExterns}
	if _, err := Verify(p, k73, WithKernelBTF(taskBTF())); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("want not implemented, got %v", err)
	}
}

// TestBTFMarksPrune checks that two pointers that differ only in what the
// kernel vouches for are told apart in both orders, by the pruning cover and
// by the loop check.
func TestBTFMarksPrune(t *testing.T) {
	for name, mark := range map[string]func(r *regState){
		"trusted":   func(r *regState) { r.BTFTrusted = true },
		"untrusted": func(r *regState) { r.BTFUntrusted = true },
		"guarded":   func(r *regState) { r.BTFGuarded = true },
	} {
		for _, typ := range []ValueType{PtrToBTFID, PtrToBTFIDOrNull} {
			a := newPtr(typ, 0)
			a.BTFID, a.BTFKernel = 3, true
			if typ == PtrToBTFIDOrNull {
				a.ID = 1
			}
			b := a
			mark(&b)
			for _, pair := range [][2]regState{{a, b}, {b, a}} {
				if regCovers(&pair[0], &pair[1], map[uint32]uint32{}) {
					t.Errorf("%s %v: %+v covers %+v", name, typ, pair[0], pair[1])
				}
				if regIdentical(&pair[0], &pair[1], map[uint32]uint32{}, map[uint32]uint32{}) {
					t.Errorf("%s %v: %+v is identical to %+v", name, typ, pair[0], pair[1])
				}
			}
			if !regCovers(&a, &a, map[uint32]uint32{}) || !regCovers(&b, &b, map[uint32]uint32{}) {
				t.Errorf("%s %v: a pointer does not cover itself", name, typ)
			}
		}
	}
}
