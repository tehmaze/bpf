package loadcheck

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The programs of the cpumask kfunc oracle (TestOracleCpumaskKfuncs). Each is
// a sleepable syscall program that creates up to three cpumasks, keeps them
// in r6 to r8, calls the other kfuncs on them and stores every result of
// bpf_cpumask_test_cpu in an 8-byte slot of map 0, which r9 points to. At the
// end it releases every reference that it still holds, since the kernel's
// verifier refuses a program that leaks one. The kernel runs the program with
// BPF_PROG_TEST_RUN; the interpreter runs the very same instructions with the
// number of CPUs of the kernel, and the slots must agree on the width of a
// bool. The file has no build tag, so that the programs also run offline
// (cpumask_kfunc_offline_test.go).
//
// A kfunc call carries the index of its extern in the instruction; the kernel
// form of the program replaces the index by the BTF id of the function.

const (
	cpSlots = 32
	cpValue = 8 * cpSlots

	// cpFirst is the register of the first mask.
	cpFirst = ebpf.R6

	// cpSince is the release that has the cpumask kfuncs.
	cpSince = 3
)

var cpNames = []string{"bpf_cpumask_create", "bpf_cpumask_acquire", "bpf_cpumask_release", "bpf_cpumask_set_cpu", "bpf_cpumask_test_cpu"}

// cpCase is one recorder program. build gets the number of CPUs of the
// machine that runs it.
type cpCase struct {
	name  string
	masks int
	build func(p *cpProg, cpus int32)
}

// cpProg builds the instructions of a case.
type cpProg struct {
	insns  []ebpf.Instruction
	refs   [3]int
	slots  int
	labels []string
}

func (p *cpProg) add(in ...ebpf.Instruction) { p.insns = append(p.insns, in...) }

func (p *cpProg) call(name string) {
	p.add(ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: int32(slices.Index(cpNames, name))}) //nolint:gosec // small
}

func cpReg(i int) ebpf.Register { return cpFirst + ebpf.Register(i) } //nolint:gosec // small

// set calls bpf_cpumask_set_cpu(cpu, mask i).
func (p *cpProg) set(i int, cpu int32) {
	p.add(ebpf.Mov64Imm(ebpf.R1, cpu), ebpf.Mov64Reg(ebpf.R2, cpReg(i)))
	p.call("bpf_cpumask_set_cpu")
}

// test records bpf_cpumask_test_cpu(cpu, mask i).
func (p *cpProg) test(i int, cpu int32) {
	p.add(ebpf.Mov64Imm(ebpf.R1, cpu), ebpf.Mov64Reg(ebpf.R2, cpReg(i)))
	p.call("bpf_cpumask_test_cpu")
	p.add(ebpf.StxDW(ebpf.R9, ebpf.R0, int16(8*p.slots))) //nolint:gosec // small
	p.slots++
	p.labels = append(p.labels, fmt.Sprintf("test_cpu(%d, mask %d)", cpu, i))
}

// acquire makes register to hold a second reference of the mask in from.
func (p *cpProg) acquire(from, to int) {
	p.add(ebpf.Mov64Reg(ebpf.R1, cpReg(from)))
	p.call("bpf_cpumask_acquire")
	p.add(ebpf.Mov64Reg(cpReg(to), ebpf.R0))
	p.refs[to]++
}

// release drops the reference that register i holds.
func (p *cpProg) release(i int) {
	p.add(ebpf.Mov64Reg(ebpf.R1, cpReg(i)))
	p.call("bpf_cpumask_release")
	p.refs[i]--
}

// build1 makes the instructions of a case: the masks first, each followed by
// the check for NULL that sends the program to a label that releases the
// masks before it, then the body, then the release of what is left.
func (c cpCase) build1(cpus int32) *cpProg {
	p := &cpProg{}
	p.add(ebpf.LdMapValue(ebpf.R9, 0, 0))
	var fails []int
	for i := range c.masks {
		p.call("bpf_cpumask_create")
		p.add(ebpf.Mov64Reg(cpReg(i), ebpf.R0))
		fails = append(fails, len(p.insns))
		p.add(ebpf.JeqImm(cpReg(i), 0, 0)) // patched below
		p.refs[i] = 1
	}
	c.build(p, cpus)
	for i := range p.refs {
		for p.refs[i] > 0 {
			p.release(i)
		}
	}
	p.add(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	// One failure label per create: it releases the masks made before it.
	// Wide LdMapValue takes two slots, so a jump offset counts slots.
	for i, at := range fails {
		start := len(p.insns)
		for j := range i {
			p.add(ebpf.Mov64Reg(ebpf.R1, cpReg(j)))
			p.call("bpf_cpumask_release")
		}
		p.add(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
		p.insns[at] = ebpf.JeqImm(cpReg(i), 0, int16(slotsBetween(p.insns, at+1, start))) //nolint:gosec // small
	}
	return p
}

// slotsBetween counts the instruction slots from index a up to index b.
func slotsBetween(insns []ebpf.Instruction, a, b int) int {
	n := 0
	for _, in := range insns[a:b] {
		n += in.Slots()
	}
	return n
}

// cpBuilt is a built case.
type cpBuilt struct {
	cpCase
	insns  []ebpf.Instruction
	slots  int
	labels []string
}

func (c cpCase) built(cpus int32) cpBuilt {
	p := c.build1(cpus)
	return cpBuilt{cpCase: c, insns: p.insns, slots: p.slots, labels: p.labels}
}

func (b cpBuilt) externs() []ebpf.Extern {
	ex := make([]ebpf.Extern, len(cpNames))
	for i, n := range cpNames {
		ex[i] = ebpf.Extern{Name: n, Kind: ebpf.ExternKfunc}
	}
	return ex
}

func (b cpBuilt) mapSpecs() []MapSpec {
	return []MapSpec{{Name: "cp", Type: maps.TypeArray, KeySize: 4, ValueSize: cpValue, MaxEntries: 1, Init: make([]byte, cpValue)}}
}

// since is the release that has the kfuncs.
func (b cpBuilt) since() bpf.KernelVersion { return bpf.KernelVersion{Major: 6, Minor: cpSince} }

// model runs the case in the interpreter on a machine with cpus CPUs, with the
// behaviour of release kv, and returns map 0.
func (b cpBuilt) model(kv bpf.KernelVersion, cpus uint32) ([]byte, error) {
	m0 := maps.NewArray(cpValue, 1)
	if err := m0.Set(0, make([]byte, cpValue)); err != nil {
		return nil, err
	}
	vm, err := ebpf.New(b.insns, ebpf.WithMaps(m0), ebpf.WithHelpers(ebpf.DefaultHelpers()),
		ebpf.WithExterns(b.externs()), ebpf.WithKernel(kv), ebpf.WithProgramType(progs.TypeSyscall))
	if err != nil {
		return nil, err
	}
	if _, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{CPUs: cpus}); err != nil {
		return nil, err
	}
	return m0.Get(0), nil
}

// cpBit returns the n-th result of a map value.
func cpBit(value []byte, i int) uint64 { return uint64(value[8*i]) } // a bool: the low byte

// cpCases are the recorder programs. The numbers around the CPU count n are
// the ones where the kernel decides: n-1 is the last CPU, n the first that
// does not exist.
func cpCases() []cpCase {
	return []cpCase{
		{"empty", 1, func(p *cpProg, n int32) {
			for _, c := range []int32{0, 1, n - 1, n} {
				p.test(0, c)
			}
		}},
		{"set then test", 1, func(p *cpProg, n int32) {
			p.set(0, 0)
			p.set(0, n-1)
			for _, c := range []int32{0, 1, n - 1, n} {
				p.test(0, c)
			}
		}},
		{"other cpu", 1, func(p *cpProg, n int32) {
			p.set(0, 1)
			for _, c := range []int32{0, 1, 2, n - 1} {
				p.test(0, c)
			}
		}},
		{"set twice", 1, func(p *cpProg, n int32) {
			p.set(0, 1)
			p.set(0, 1)
			p.test(0, 1)
			p.test(0, 0)
		}},
		{"out of range", 1, func(p *cpProg, n int32) {
			for _, c := range []int32{n, n + 1, 64, 8191, 8192, -1 << 31, -1} {
				p.set(0, c)
			}
			for _, c := range []int32{n, n + 1, 64, 8191, 8192, -1 << 31, -1, 0, n - 1} {
				p.test(0, c)
			}
		}},
		{"past 64", 1, func(p *cpProg, n int32) {
			p.set(0, 63)
			p.set(0, 64)
			p.set(0, 65)
			for _, c := range []int32{62, 63, 64, 65, 66} {
				p.test(0, c)
			}
		}},
		{"acquire release first", 1, func(p *cpProg, n int32) {
			p.set(0, 1)
			p.acquire(0, 1)
			p.test(1, 1)
			p.release(0)
			p.test(1, 1)
			p.test(1, 0)
			p.set(1, 0)
			p.test(1, 0)
		}},
		{"acquire release second", 1, func(p *cpProg, n int32) {
			p.set(0, 1)
			p.acquire(0, 1)
			p.release(1)
			p.test(0, 1)
			p.set(0, 0)
			p.test(0, 0)
		}},
		{"acquire twice", 1, func(p *cpProg, n int32) {
			p.acquire(0, 1)
			p.acquire(0, 2)
			p.set(1, 1)
			p.test(2, 1)
			p.release(1)
			p.release(0)
			p.test(2, 1)
		}},
		{"several", 3, func(p *cpProg, n int32) {
			p.set(0, 0)
			p.set(1, 1)
			p.set(2, 0)
			p.set(2, n-1)
			for i := range 3 {
				for _, c := range []int32{0, 1, n - 1} {
					p.test(i, c)
				}
			}
		}},
	}
}
