package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
)

func init() {
	kfuncRegistrars = append(kfuncRegistrars, func(s *KfuncSet) {
		s.Register("bpf_cpumask_create", kfuncCpumaskCreate)
		s.Register("bpf_cpumask_acquire", kfuncCpumaskAcquire)
		s.Register("bpf_cpumask_release", kfuncCpumaskRelease)
		s.Register("bpf_cpumask_set_cpu", kfuncCpumaskSetCPU)
		s.Register("bpf_cpumask_test_cpu", kfuncCpumaskTestCPU)
	})
	addKfuncProtos(
		KfuncProto{Name: "bpf_cpumask_create", Ret: RetPtrToBTFIDOrNull, Flags: KfuncAcquire | KfuncRetNull},
		KfuncProto{Name: "bpf_cpumask_acquire", Args: [5]ArgKind{ArgPtrToBTFID}, Ret: RetPtrToBTFID, Flags: KfuncAcquire | KfuncTrustedArgs},
		KfuncProto{Name: "bpf_cpumask_release", Args: [5]ArgKind{ArgPtrToBTFID}, Flags: KfuncRelease},
		KfuncProto{Name: "bpf_cpumask_set_cpu", Args: [5]ArgKind{ArgAnything, ArgPtrToBTFID}, Ret: RetVoid},
		KfuncProto{Name: "bpf_cpumask_test_cpu", Args: [5]ArgKind{ArgAnything, ArgPtrToBTFID}},
	)
}

const (
	// cpumaskBase is the address of the first cpumask: the kernel's direct
	// map, which no region, task or map value of the VM uses.
	cpumaskBase = 0xffff_c900_0000_0000

	// cpumaskStride separates the addresses of the masks of one run.
	cpumaskStride = 0x1000

	// maxCpumasks bounds the masks that one run creates, live or not.
	maxCpumasks = 1024

	// maxCPUs is NR_CPUS of a large x86-64 build, the number of CPUs when
	// [ctx.Env.CPUs] is 0.
	maxCPUs = 8192
)

// cpumask is a struct bpf_cpumask that a run created: its bits and whether
// the program still holds a reference. The references are counted in
// machine.held with the address, like those to tasks.
type cpumask struct {
	bits []uint64
	live bool
}

// cpumaskAt returns the live cpumask that addr names and the program holds a
// reference to, or an error that wraps [bpf.ErrInvalidProgram], as the
// kernel's verifier refuses a pointer that is not an owned reference.
func (c *Call) cpumaskAt(name string, addr uint64) (*cpumask, error) {
	i := (addr - cpumaskBase) / cpumaskStride
	if addr < cpumaskBase || (addr-cpumaskBase)%cpumaskStride != 0 || i >= uint64(len(c.m.masks)) ||
		!c.m.masks[i].live || c.m.held[addr] == 0 {
		return nil, fmt.Errorf("%w: %s of %#x, which is not a cpumask that the program holds a reference to", bpf.ErrInvalidProgram, name, addr)
	}
	return &c.m.masks[i], nil
}

// cpuLimit is the number of CPUs of the modelled machine.
func (c *Call) cpuLimit() uint64 {
	if n := c.Env().CPUs; n != 0 {
		return uint64(n)
	}
	return maxCPUs
}

// kfuncCpumaskCreate implements bpf_cpumask_create(), Linux 6.3: it makes an
// empty cpumask with one reference, which the program owns and must release
// with bpf_cpumask_release (see [ErrReferenceLeak]). Like the kernel's it
// takes a pointer to a struct bpf_cpumask, whose fields the program cannot
// read, so none are modelled. A run that creates more than 1024 masks fails
// with [ErrKptrUnsupported]. Masks live for the run only: bpf_kptr_xchg of a
// cpumask into a map is not supported and fails the run with
// [ErrKptrUnsupported], as the slot is not a struct task_struct.
func kfuncCpumaskCreate(c *Call) (uint64, error) {
	if len(c.m.masks) >= maxCpumasks {
		return 0, fmt.Errorf("%w: more than %d cpumasks in one run", ErrKptrUnsupported, maxCpumasks)
	}
	c.m.masks = append(c.m.masks, cpumask{live: true})
	addr := cpumaskBase + uint64(len(c.m.masks)-1)*cpumaskStride
	c.m.addHeld(addr)
	return addr, nil
}

// kfuncCpumaskAcquire implements bpf_cpumask_acquire(mask), Linux 6.3: it
// takes another reference on a mask the program holds one to and returns it.
func kfuncCpumaskAcquire(c *Call) (uint64, error) {
	if _, err := c.cpumaskAt("bpf_cpumask_acquire", c.R1); err != nil {
		return 0, err
	}
	c.m.addHeld(c.R1)
	return c.R1, nil
}

// kfuncCpumaskRelease implements bpf_cpumask_release(mask), Linux 6.3: it
// drops a reference. A pointer that is not a reference of the program fails
// the run with [bpf.ErrInvalidProgram]; so does any later use of a mask whose
// last reference is gone.
func kfuncCpumaskRelease(c *Call) (uint64, error) {
	mask, err := c.cpumaskAt("bpf_cpumask_release", c.R1)
	if err != nil {
		return 0, err
	}
	c.m.dropHeld(c.R1)
	if c.m.held[c.R1] == 0 {
		mask.live = false
	}
	return 0, nil
}

// kfuncCpumaskSetCPU implements bpf_cpumask_set_cpu(cpu, mask), Linux 6.3: it
// sets the bit of cpu, a 32-bit number. It returns nothing; a cpu at or above
// the number of CPUs ([ctx.Env.CPUs], 8192 when 0) sets nothing. The mask must
// be one the program holds a reference to. The bound is the kernel's: the
// CPUs that are possible on the machine, not the most the build allows.
func kfuncCpumaskSetCPU(c *Call) (uint64, error) {
	mask, err := c.cpumaskAt("bpf_cpumask_set_cpu", c.R2)
	if err != nil {
		return 0, err
	}
	cpu := uint64(uint32(c.R1))
	if cpu >= c.cpuLimit() {
		return 0, nil
	}
	for uint64(len(mask.bits)) <= cpu/64 {
		mask.bits = append(mask.bits, 0)
	}
	mask.bits[cpu/64] |= 1 << (cpu % 64)
	return 0, nil
}

// kfuncCpumaskTestCPU implements bpf_cpumask_test_cpu(cpu, mask), Linux 6.3:
// it returns 1 when the bit of cpu is set and 0 when it is not, and 0 for a
// cpu at or above the number of CPUs, as for set_cpu. The result is a bool.
func kfuncCpumaskTestCPU(c *Call) (uint64, error) {
	mask, err := c.cpumaskAt("bpf_cpumask_test_cpu", c.R2)
	if err != nil {
		return 0, err
	}
	cpu := uint64(uint32(c.R1))
	if cpu >= c.cpuLimit() || cpu/64 >= uint64(len(mask.bits)) {
		return 0, nil
	}
	return mask.bits[cpu/64] >> (cpu % 64) & 1, nil
}
