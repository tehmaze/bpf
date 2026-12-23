package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The fields of the value of kptrMap.
const (
	kptrOwned  = 8
	kptrCgroup = 16
	kptrWeak   = 24
)

const hKptrXchg = ebpf.HelperKptrXchg

// kptrMap is an array whose 40-byte value has a referenced kptr to a task,
// one to a cgroup and an unreferenced one to a task.
func kptrMap() MapSpec {
	return MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1, Kptrs: []maps.KptrField{
		{Offset: kptrOwned, Tag: maps.TagKptr, Name: "task_struct"},
		{Offset: kptrCgroup, Tag: maps.TagKptr, Name: "cgroup"},
		{Offset: kptrWeak, Tag: maps.TagKptrUntrusted, Name: "task_struct"},
	}}
}

// verdictWant is what a test expects of a program.
type verdictWant uint8

const (
	accept verdictWant = iota
	refuse
	unjudged
)

func (v verdictWant) String() string { return [...]string{"accept", "refuse", "unjudged"}[v] }

func verdictOf(err error) verdictWant {
	var e *Error
	switch {
	case err == nil:
		return accept
	case errors.As(err, &e):
		return refuse
	}
	return unjudged
}

// kptrVerdict runs body with the value of m in R6. A jump to "out" ends it.
func kptrVerdict(t *testing.T, typ progs.Type, v bpf.KernelVersion, m MapSpec, body func(a *ebpf.Assembler)) error {
	t.Helper()
	insns := build(t, func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r6, r0))
		body(a)
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	_, err := Verify(&Program{Instructions: insns, Type: typ, GPL: true, Maps: []MapSpec{m}, Externs: refExterns}, WithKernel(v), WithKernelBTF(taskBTF()))
	return err
}

// kptrProg returns a body of fixed instructions.
func kptrProg(insns ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) { a.Emit(insns...) }
}

// kptrTake emits an exchange of NULL into the field at off.
func kptrTake(a *ebpf.Assembler, off int32) {
	a.Emit(ebpf.Mov64Reg(r1, r6), ebpf.Add64Imm(r1, off), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hKptrXchg))
}

// kptrPut emits an exchange of r into the field at off.
func kptrPut(a *ebpf.Assembler, r ebpf.Register, off int32) {
	a.Emit(ebpf.Mov64Reg(r2, r), ebpf.Mov64Reg(r1, r6), ebpf.Add64Imm(r1, off), ebpf.CallImm(hKptrXchg))
}

// kptrDrop releases the task in R0 unless it is NULL.
func kptrDrop(a *ebpf.Assembler) {
	a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
	a.Emit(ebpf.Mov64Reg(r1, r0), kcall(xTaskRelease))
}

// TestKptrField accesses a value with kptr fields, as TestOracleKptrField
// does: only a load or a store of a whole field, and helpers not at all.
func TestKptrField(t *testing.T) {
	read := func(off, size int32) func(a *ebpf.Assembler) {
		return kptrProg(ebpf.Mov64Reg(r1, r6), ebpf.Add64Imm(r1, off), ebpf.Mov64Imm(r2, size), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hProbeReadKernel))
	}
	moved := func(most int32, access ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxW(r2, r6, 0))
			a.Jump(ebpf.JgtImm(r2, most, 0), "out")
			a.Emit(ebpf.Add64Reg(r6, r2), access)
		}
	}
	for _, tc := range []struct {
		name string
		prog func(a *ebpf.Assembler)
		want verdictWant
	}{
		{"load of the referenced field", kptrProg(ebpf.LdxDW(r1, r6, kptrOwned)), accept},
		{"load of the unreferenced field", kptrProg(ebpf.LdxDW(r1, r6, kptrWeak)), accept},
		{"load of half a field", kptrProg(ebpf.LdxW(r1, r6, kptrWeak)), refuse},
		{"load of the second half", kptrProg(ebpf.LdxW(r1, r6, kptrWeak+4)), refuse},
		{"NULL into the referenced field", kptrProg(ebpf.StDW(r6, kptrOwned, 0)), refuse},
		{"NULL into the unreferenced field", kptrProg(ebpf.StDW(r6, kptrWeak, 0)), accept},
		{"one into the unreferenced field", kptrProg(ebpf.StDW(r6, kptrWeak, 1)), refuse},
		{"a zero register into the unreferenced field", kptrProg(ebpf.Mov64Imm(r1, 0), ebpf.StxDW(r6, r1, kptrWeak)), accept},
		{"a stack pointer into the unreferenced field", kptrProg(ebpf.StxDW(r6, r10, kptrWeak)), refuse},
		{"word before the fields", kptrProg(ebpf.StW(r6, 4, 1)), accept},
		{"word after the fields", kptrProg(ebpf.StW(r6, 32, 1)), accept},
		{"atomic add", kptrProg(ebpf.Mov64Imm(r1, 1), ebpf.AtomicAdd64(r6, r1, kptrWeak)), refuse},
		{"load-acquire", kptrProg(ebpf.AtomicLoadAcq64(r1, r6, kptrWeak)), refuse},
		{"store-release", kptrProg(ebpf.Mov64Imm(r1, 0), ebpf.AtomicStoreRel64(r6, r1, kptrWeak)), refuse},
		{"atomic add beside the fields", kptrProg(ebpf.Mov64Imm(r1, 1), ebpf.AtomicAdd64(r6, r1, 32)), accept},
		{"variable offset that may reach a field", moved(8, ebpf.LdxB(r1, r6, 0)), refuse},
		{"variable offset clear of the fields", moved(7, ebpf.LdxB(r1, r6, 0)), accept},
		{"helper memory over a field", read(4, 8), refuse},
		{"helper memory beside the fields", read(0, 8), accept},
		{"no helper memory within a field", read(12, 0), refuse},
		{"no helper memory between two fields", read(16, 0), accept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := kptrVerdict(t, progs.TypeSchedCLS, kv(7, 3), kptrMap(), tc.prog); verdictOf(err) != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestKptrLoaded uses the pointer that a load from a field gives, as
// TestOracleKptrLoaded does.
func TestKptrLoaded(t *testing.T) {
	for _, field := range []int16{kptrOwned, kptrWeak} {
		for _, tc := range []struct {
			name             string
			use              []ebpf.Instruction
			checked, unknown verdictWant
		}{
			{"nothing", nil, accept, accept},
			{"load of a number", []ebpf.Instruction{ebpf.LdxW(r1, r7, 0)}, accept, refuse},
			{"load through that number", []ebpf.Instruction{ebpf.LdxW(r1, r7, 0), ebpf.LdxW(r1, r1, 0)}, refuse, refuse},
			{"load of a pointer", []ebpf.Instruction{ebpf.LdxDW(r1, r7, 8)}, accept, refuse},
			{"load of half a pointer", []ebpf.Instruction{ebpf.LdxW(r1, r7, 8)}, refuse, refuse},
			{"load past the struct", []ebpf.Instruction{ebpf.LdxDW(r1, r7, 16)}, refuse, refuse},
			{"store", []ebpf.Instruction{ebpf.StW(r7, 0, 1)}, refuse, refuse},
			{"into the unreferenced field", []ebpf.Instruction{ebpf.StxDW(r6, r7, kptrWeak)}, accept, accept},
			{"into the referenced field", []ebpf.Instruction{ebpf.StxDW(r6, r7, kptrOwned)}, refuse, refuse},
			{"exchange", []ebpf.Instruction{ebpf.Mov64Reg(r2, r7), ebpf.Mov64Reg(r1, r6), ebpf.Add64Imm(r1, kptrOwned), ebpf.CallImm(hKptrXchg)}, refuse, refuse},
			{"release", []ebpf.Instruction{ebpf.Mov64Reg(r1, r7), kcall(xTaskRelease)}, refuse, refuse},
			{"probe_read_kernel", []ebpf.Instruction{ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Reg(r3, r7), ebpf.CallImm(hProbeReadKernel)}, accept, accept},
		} {
			for _, null := range []bool{true, false} {
				err := kptrVerdict(t, progs.TypeSchedCLS, kv(7, 3), kptrMap(), func(a *ebpf.Assembler) {
					a.Emit(ebpf.LdxDW(r7, r6, field))
					if null {
						a.Jump(ebpf.JeqImm(r7, 0, 0), "out")
					}
					a.Emit(tc.use...)
				})
				want := tc.unknown
				if null {
					want = tc.checked
				}
				if verdictOf(err) != want {
					t.Errorf("field %d, %s, checked for NULL %v: got %v, want %v", field, tc.name, null, err, want)
				}
			}
		}
	}
}

// TestKptrAcquire passes pointers that the program does not own to the kfuncs
// that acquire and release tasks and cgroups, as TestOracleKptrAcquire does.
func TestKptrAcquire(t *testing.T) {
	load := func(off int16) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r8, r6, off))
			a.Jump(ebpf.JeqImm(r8, 0, 0), "out")
		}
	}
	// acquire takes and gives back a reference to what R8 points to.
	acquire := func(get, put int32) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r8), kcall(get))
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.Mov64Reg(r1, r0), kcall(put))
		}
	}
	task, cgroup := acquire(xTaskAcquire, xTaskRelease), acquire(xCgroupAcquire, xCgroupRelease)
	current := kptrProg(ebpf.CallImm(hGetCurrentTaskBTF), ebpf.Mov64Reg(r8, r0))
	seq := func(parts ...func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			for _, p := range parts {
				p(a)
			}
		}
	}
	either := func(first, second func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r9, r6, 0))
			a.Jump(ebpf.JeqImm(r9, 7, 0), "second")
			first(a)
			a.Jump(ebpf.JA(0), "join")
			a.Label("second")
			second(a)
			a.Label("join")
		}
	}
	for _, tc := range []struct {
		name string
		prog func(a *ebpf.Assembler)

		// want is the verdict in a tracepoint program, sleeps the one in a
		// syscall program, which can sleep.
		want, sleeps verdictWant
	}{
		{"a referenced task", seq(load(kptrOwned), task), accept, refuse},
		{"a referenced cgroup", seq(load(kptrCgroup), cgroup), accept, refuse},
		{"an unreferenced task", seq(load(kptrWeak), task), refuse, refuse},
		{"a task as a cgroup", seq(load(kptrOwned), cgroup), refuse, refuse},
		{"a cgroup as a task", seq(load(kptrCgroup), task), refuse, refuse},
		{"unchecked", seq(kptrProg(ebpf.LdxDW(r8, r6, kptrOwned)), task), refuse, refuse},
		{"twice", seq(load(kptrOwned), task, task), accept, refuse},
		{"leaked", seq(load(kptrOwned), kptrProg(ebpf.Mov64Reg(r1, r8), kcall(xTaskAcquire))), refuse, refuse},
		{"through the unreferenced field", seq(load(kptrOwned), kptrProg(ebpf.StxDW(r6, r8, kptrWeak)), load(kptrWeak), task), refuse, refuse},
		{"from the stack", seq(load(kptrOwned), kptrProg(ebpf.StxDW(r10, r8, -16), ebpf.LdxDW(r8, r10, -16)), task), accept, refuse},
		{"a member of a loaded task", seq(load(kptrOwned), kptrProg(ebpf.LdxDW(r8, r8, 8)), task), unjudged, unjudged},
		{"zero", seq(kptrProg(ebpf.Mov64Imm(r8, 0)), task), refuse, refuse},
		{"the stack", seq(kptrProg(ebpf.Mov64Reg(r8, r10)), task), refuse, refuse},
		{"the map value", seq(kptrProg(ebpf.Mov64Reg(r8, r6)), task), refuse, refuse},
		{"the current task", seq(current, task), accept, accept},
		{"the current task as a cgroup", seq(current, cgroup), refuse, refuse},
		{"the current task released", seq(current, kptrProg(ebpf.Mov64Reg(r1, r8), kcall(xTaskRelease))), refuse, refuse},
		{"referenced, else unreferenced", seq(either(load(kptrOwned), load(kptrWeak)), task), refuse, refuse},
		{"unreferenced, else referenced", seq(either(load(kptrWeak), load(kptrOwned)), task), refuse, refuse},
		{"referenced, else the current task", seq(either(load(kptrOwned), current), task), accept, refuse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range []bpf.KernelVersion{kv(6, 12), kv(7, 3)} {
				if err := kptrVerdict(t, progs.TypeTracepoint, v, kptrMap(), tc.prog); verdictOf(err) != tc.want {
					t.Errorf("Linux %v: got %v, want %v", v, err, tc.want)
				}
				if err := kptrVerdict(t, progs.TypeSyscall, v, kptrMap(), tc.prog); verdictOf(err) != tc.sleeps {
					t.Errorf("a program that sleeps on Linux %v: got %v, want %v", v, err, tc.sleeps)
				}
			}
		})
	}
}

// TestKptrLicense reads through a loaded pointer, which Linux keeps to
// GPL-compatible programs from 6.6 on; loading and storing it takes no license.
func TestKptrLicense(t *testing.T) {
	m := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 40, MaxEntries: 1, Kptrs: []maps.KptrField{{Offset: kptrWeak, Tag: maps.TagKptr, Name: "task_struct"}}}
	for _, gpl := range []bool{true, false} {
		for _, read := range []bool{true, false} {
			insns := build(t, func(a *ebpf.Assembler) {
				lookup(a, 0)
				a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
				a.Emit(ebpf.LdxDW(r7, r0, kptrWeak), ebpf.StxDW(r0, r7, kptrWeak))
				a.Jump(ebpf.JeqImm(r7, 0, 0), "out")
				if read {
					a.Emit(ebpf.LdxW(r1, r7, 0))
				}
				a.Label("out")
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			})
			_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: gpl, Maps: []MapSpec{kptrMap()}}, WithKernel(kv(7, 3)), WithKernelBTF(taskBTF()))
			want := accept
			if read && !gpl {
				want = refuse
			}
			if verdictOf(err) != want {
				t.Errorf("GPL %v, read %v: got %v, want %v", gpl, read, err, want)
			}
			_, err = Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: gpl, Maps: []MapSpec{m}}, WithKernel(kv(6, 1)), WithKernelBTF(taskBTF()))
			if err != nil {
				t.Errorf("Linux 6.1, GPL %v, read %v: %v", gpl, read, err)
			}
		}
	}
}

// TestKptrXchg exchanges pointers, as TestOracleKptrXchg does.
func TestKptrXchg(t *testing.T) {
	// taken leaves the task of the field in R7.
	taken := func(a *ebpf.Assembler) {
		kptrTake(a, kptrOwned)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r7, r0))
	}
	// pick runs one of two parts.
	pick := func(a *ebpf.Assembler, first, second func(a *ebpf.Assembler)) {
		a.Emit(ebpf.LdxDW(r8, r6, 0))
		a.Jump(ebpf.JeqImm(r8, 7, 0), "second")
		first(a)
		a.Jump(ebpf.JA(0), "join")
		a.Label("second")
		second(a)
		a.Label("join")
	}
	zero, one := kptrProg(ebpf.Mov64Imm(r7, 0)), kptrProg(ebpf.Mov64Imm(r7, 1))
	for _, tc := range []struct {
		name string
		prog func(a *ebpf.Assembler)
		want verdictWant
	}{
		{"taken and released", func(a *ebpf.Assembler) { kptrTake(a, kptrOwned); kptrDrop(a) }, accept},
		{"taken and dropped", func(a *ebpf.Assembler) { kptrTake(a, kptrOwned) }, refuse},
		{"taken and put back", func(a *ebpf.Assembler) { taken(a); kptrPut(a, r7, kptrOwned); kptrDrop(a) }, accept},
		{"put back twice", func(a *ebpf.Assembler) {
			taken(a)
			kptrPut(a, r7, kptrOwned)
			kptrDrop(a)
			kptrPut(a, r7, kptrOwned)
			kptrDrop(a)
		}, refuse},
		{"read", func(a *ebpf.Assembler) {
			taken(a)
			a.Emit(ebpf.LdxW(r1, r7, 0), ebpf.Mov64Reg(r1, r7), kcall(xTaskRelease))
		}, accept},
		{"read before its check for NULL", func(a *ebpf.Assembler) {
			kptrTake(a, kptrOwned)
			a.Emit(ebpf.LdxW(r1, r0, 0))
			kptrDrop(a)
		}, refuse},
		{"read after it was put back", func(a *ebpf.Assembler) {
			taken(a)
			kptrPut(a, r7, kptrOwned)
			a.Emit(ebpf.LdxW(r1, r7, 0))
			kptrDrop(a)
		}, refuse},
		{"written", func(a *ebpf.Assembler) { taken(a); a.Emit(ebpf.StW(r7, 0, 1)) }, refuse},
		{"put back unchecked", func(a *ebpf.Assembler) { kptrTake(a, kptrOwned); kptrPut(a, r0, kptrOwned); kptrDrop(a) }, refuse},
		{"a task into the field of a cgroup", func(a *ebpf.Assembler) { taken(a); kptrPut(a, r7, kptrCgroup) }, refuse},
		{"into the unreferenced field", func(a *ebpf.Assembler) { kptrTake(a, kptrWeak); kptrDrop(a) }, refuse},
		{"beside the field", func(a *ebpf.Assembler) { kptrTake(a, 0); kptrDrop(a) }, refuse},
		{"into the middle of the field", func(a *ebpf.Assembler) { kptrTake(a, kptrOwned+4); kptrDrop(a) }, refuse},
		{"one", func(a *ebpf.Assembler) { one(a); kptrPut(a, r7, kptrOwned); kptrDrop(a) }, refuse},
		{"zero or one", func(a *ebpf.Assembler) { pick(a, zero, one); kptrPut(a, r7, kptrOwned); kptrDrop(a) }, refuse},
		{"one or zero", func(a *ebpf.Assembler) { pick(a, one, zero); kptrPut(a, r7, kptrOwned); kptrDrop(a) }, refuse},
		{"zero or a task", func(a *ebpf.Assembler) { pick(a, zero, taken); kptrPut(a, r7, kptrOwned); kptrDrop(a) }, accept},
		{"zero or one stored", func(a *ebpf.Assembler) { pick(a, zero, one); a.Emit(ebpf.StxDW(r6, r7, kptrWeak)) }, refuse},
		{"one or zero stored", func(a *ebpf.Assembler) { pick(a, one, zero); a.Emit(ebpf.StxDW(r6, r7, kptrWeak)) }, refuse},
		{"a loaded task or an owned one", func(a *ebpf.Assembler) {
			pick(a, taken, func(a *ebpf.Assembler) {
				a.Emit(ebpf.LdxDW(r7, r6, kptrOwned))
				a.Jump(ebpf.JeqImm(r7, 0, 0), "out")
			})
			kptrPut(a, r7, kptrOwned)
			kptrDrop(a)
		}, refuse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := kptrVerdict(t, progs.TypeSchedCLS, kv(7, 3), kptrMap(), tc.prog); verdictOf(err) != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestKptrXchgUnderLock covers the exchange under a spin lock, which Linux
// 7.1 started to allow.
func TestKptrXchgUnderLock(t *testing.T) {
	m := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, HasSpinLock: true,
		Kptrs: []maps.KptrField{{Offset: kptrOwned, Tag: maps.TagKptr, Name: "task_struct"}}}
	for _, tc := range []struct {
		v    bpf.KernelVersion
		want verdictWant
	}{{kv(6, 18), refuse}, {kv(7, 0), refuse}, {kv(7, 1), accept}, {kv(7, 3), accept}} {
		err := kptrVerdict(t, progs.TypeSchedCLS, tc.v, m, func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r6), ebpf.CallImm(helperSpinLock))
			kptrTake(a, kptrOwned)
			a.Emit(ebpf.Mov64Reg(r7, r0), ebpf.Mov64Reg(r1, r6), ebpf.CallImm(helperSpinUnlock), ebpf.Mov64Reg(r0, r7))
			kptrDrop(a)
		})
		if verdictOf(err) != tc.want {
			t.Errorf("Linux %v: got %v, want %v", tc.v, err, tc.want)
		}
	}
}

// TestKptrJudged covers the fields, releases and program types that no oracle
// run covers.
func TestKptrJudged(t *testing.T) {
	field := func(tag string) MapSpec {
		return MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, Kptrs: []maps.KptrField{{Offset: 8, Tag: tag, Name: "task_struct"}}}
	}
	other := func(m MapSpec, f func(m *MapSpec)) MapSpec { f(&m); return m }
	for _, tc := range []struct {
		name string
		v    bpf.KernelVersion
		m    MapSpec
		want verdictWant
	}{
		{"unreferenced on 6.1", kv(6, 1), field(maps.TagKptr), accept},
		{"referenced on 6.1", kv(6, 1), field(maps.TagKptrRef), unjudged},
		{"a later tag on 6.1", kv(6, 1), field(maps.TagKptrUntrusted), unjudged},
		{"before 6.1", kv(6, 0), field(maps.TagKptr), unjudged},
		{"between 6.1 and 6.6", kv(6, 3), field(maps.TagKptr), unjudged},
		{"referenced on 6.6", kv(6, 6), field(maps.TagKptr), accept},
		{"per-CPU memory", kv(7, 3), field(maps.TagPercpuKptr), unjudged},
		{"a struct that the kernel does not have", kv(7, 3), other(field(maps.TagKptr), func(m *MapSpec) { m.Kptrs[0].Name = "mine" }), unjudged},
		{"a per-CPU map", kv(6, 6), other(field(maps.TagKptr), func(m *MapSpec) { m.Type = maps.TypePerCPUArray }), accept},
		{"a per-CPU map on 6.1", kv(6, 1), other(field(maps.TagKptr), func(m *MapSpec) { m.Type = maps.TypePerCPUArray }), unjudged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := kptrVerdict(t, progs.TypeSchedCLS, tc.v, tc.m, kptrProg(ebpf.LdxDW(r1, r6, 8))); verdictOf(err) != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
	take := func(a *ebpf.Assembler) { kptrTake(a, kptrOwned); kptrDrop(a) }
	for typ, want := range map[progs.Type]verdictWant{
		progs.TypeSchedCLS: accept, progs.TypeXDP: accept, progs.TypeRawTracepoint: accept,
		progs.TypeKprobe: refuse, progs.TypeSKLookup: unjudged,
	} {
		if err := kptrVerdict(t, typ, kv(7, 3), kptrMap(), take); verdictOf(err) != want {
			t.Errorf("exchange in %v: got %v, want %v", typ, err, want)
		}
	}
}

// TestKptrMapFlags checks a map that has kptrs and that the program can only
// read or only write, which Linux 6.1 still creates: the flag refuses an
// access whether or not it touches a kptr field, and one of a field that the
// flag allows is not judged.
func TestKptrMapFlags(t *testing.T) {
	const field, plain = 8, 16
	load := func(off int16) ebpf.Instruction { return ebpf.LdxDW(r1, r6, off) }
	store := func(off int16) ebpf.Instruction { return ebpf.StDW(r6, off, 0) }
	for _, tc := range []struct {
		name   string
		flags  uint32
		access ebpf.Instruction
		want   verdictWant
	}{
		{"read-only, store over the field", mapFlagRdonlyProg, store(field), refuse},
		{"read-only, store beside the field", mapFlagRdonlyProg, store(plain), refuse},
		{"read-only, load of the field", mapFlagRdonlyProg, load(field), unjudged},
		{"read-only, load beside the field", mapFlagRdonlyProg, load(plain), accept},
		{"write-only, load of the field", mapFlagWronlyProg, load(field), refuse},
		{"write-only, store over the field", mapFlagWronlyProg, store(field), unjudged},
		{"write-only, store beside the field", mapFlagWronlyProg, store(plain), accept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 24, MaxEntries: 1, Flags: tc.flags,
				Kptrs: []maps.KptrField{{Offset: field, Tag: maps.TagKptr, Name: "task_struct"}}}
			if err := kptrVerdict(t, progs.TypeSchedCLS, kernelOf(t, "6.1"), m, kptrProg(tc.access)); verdictOf(err) != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}
