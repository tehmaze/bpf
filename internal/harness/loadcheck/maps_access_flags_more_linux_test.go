package loadcheck

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestOracleMapAccessFlagsValues is TestOracleMapAccessFlagsProgram for the
// two other ways to a value: the cgroup local storage, and the callback of
// bpf_for_each_map_elem, which kernels before 5.13 do not have.
func TestOracleMapAccessFlagsValues(t *testing.T) {
	needDisposableMaps(t)
	kern, _ := RunningKernel()
	if !kern.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2}) {
		t.Skipf("Linux %d.%d does not know the flags", kern.Major, kern.Minor)
	}
	local := func(use ebpf.Instruction) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Imm(ebpf.R2, 0), ebpf.CallImm(ebpf.HelperGetLocalStorage),
			use, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}
	each := func(use ebpf.Instruction) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.LdMapFD(ebpf.R1, 0), ebpf.LdFunc(ebpf.R2, 6), ebpf.Mov64Imm(ebpf.R3, 0), ebpf.Mov64Imm(ebpf.R4, 0),
			ebpf.CallImm(ebpf.HelperForEachMapElem), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
			use, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()} // the callback, at slot 9
	}
	blob, ids := btfFuncs("main", "callback")
	storage := MapSpec{Type: maps.TypeCgroupStorage, KeySize: 16, ValueSize: 8}
	array := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	for _, c := range []struct {
		name     string
		typ      ProgType
		callback bool
		m        MapSpec
		insns    []ebpf.Instruction
	}{
		{"local storage, load", progs.TypeCgroupSKB, false, storage, local(ebpf.LdxDW(ebpf.R1, ebpf.R0, 0))},
		{"local storage, store", progs.TypeCgroupSKB, false, storage, local(ebpf.StDW(ebpf.R0, 0, 1))},
		{"callback, load", progs.TypeSchedCLS, true, array, each(ebpf.LdxDW(ebpf.R1, ebpf.R3, 0))},
		{"callback, store", progs.TypeSchedCLS, true, array, each(ebpf.StDW(ebpf.R3, 0, 1))},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.callback && !kern.AtLeast(bpf.KernelVersion{Major: 5, Minor: 13}) {
				t.Skipf("Linux %d.%d has no bpf_for_each_map_elem", kern.Major, kern.Minor)
			}
			for _, f := range []uint32{0, maps.FlagRdonlyProg, maps.FlagWronlyProg} {
				m := c.m
				m.Flags |= f
				spec := ProgramSpec{Type: c.typ, Instructions: c.insns, Maps: []MapSpec{m}}
				if c.callback {
					spec.BTF, spec.FuncInfo = blob, []FuncInfo{{InsnOff: 0, TypeID: ids[0]}, {InsnOff: 9, TypeID: ids[1]}}
				}
				p, res, err := LoadProgram(spec)
				if err != nil {
					t.Fatal(err)
				}
				loaded := p != nil
				if loaded {
					_ = p.Close()
				} else if f == 0 {
					t.Fatalf("the kernel refuses it with a plain map: %v\n%s", res.Errno, res.Log)
				}
				mp, err := maps.New(ourMapSpec(m))
				if err != nil {
					t.Fatal(err)
				}
				vm, err := ebpf.New(c.insns, ebpf.WithProgramType(c.typ), ebpf.WithMaps(mp), ebpf.WithKernel(kern))
				if err != nil {
					t.Fatal(err)
				}
				env := &ctx.Env{Task: &ctx.Task{CgroupID: 1}}
				if _, err := vm.RunContext(ctx.NewSKB(c.typ, make([]byte, 64)), env); (err == nil) != loaded {
					t.Errorf("flags %#x: kernel loaded it: %v, unverified run: %v", f, loaded, err)
				}
			}
		})
	}
}

// TestOracleMapAccessFlagsFields checks that a value with a spin lock or a
// timer does not go with the program access flags. maps.New has the rule of
// Linux 6.6; older kernels took BPF_F_WRONLY_PROG.
func TestOracleMapAccessFlagsFields(t *testing.T) {
	needDisposableMaps(t)
	kern, _ := RunningKernel()
	if !kern.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}) {
		t.Skipf("Linux %d.%d has no bpf_timer", kern.Major, kern.Minor)
	}
	tb, tk, tv := tmValueBTF(24, 8)
	lb, lk, lv := lsLockBTF(false)
	for _, c := range []struct {
		name     string
		blob     []byte
		key, val uint32
		ours     maps.Spec
	}{
		{"timer", tb.bytes(), tk, tv, maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 24, MaxEntries: 1, HasTimer: true, TimerOff: 8}},
		{"spin lock", lb.bytes(), lk, lv, maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true}},
	} {
		fd, errno, log := loadBTF(c.blob)
		if errno != 0 {
			t.Fatalf("%s: loading the BTF: %v %s", c.name, errno, log)
		}
		for _, f := range []uint32{0, maps.FlagRdonlyProg, maps.FlagWronlyProg} {
			attr := bpfMapCreateAttr{MapType: uint32(c.ours.Type), KeySize: 4, ValueSize: c.ours.ValueSize, MaxEntries: 1, MapFlags: f,
				BTFFD: uint32(fd), BTFKeyType: c.key, BTFValType: c.val}
			m, errno := bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
			if errno == 0 {
				_ = unix.Close(m)
			}
			s := c.ours
			s.Flags = f
			_, err := maps.New(s)
			if f == maps.FlagWronlyProg && !kern.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
				if errno != 0 {
					t.Errorf("%s, flags %#x: %v, but Linux 6.1 and older took it", c.name, f, errno)
				}
				continue
			}
			if (errno == 0) != (err == nil) {
				t.Errorf("%s, flags %#x: kernel %v, maps.New %v", c.name, f, errno, err)
			}
		}
		_ = unix.Close(fd)
	}
}
