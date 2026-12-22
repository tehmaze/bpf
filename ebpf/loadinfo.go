package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// LoadInfo is what BPF_PROG_LOAD tells the kernel about a program besides
// its instructions and type. [New] checks its shape and passes it to the
// verifier of [WithVerifier] as [VerifyInput.Load]; the interpreter does not
// use it. Every field means what the kernel would get: a zero field is a
// zero the kernel sees, not a value left unknown. A caller that knows
// nothing does not use [WithLoadInfo]. Package
// [github.com/tehmaze/bpf/ebpf/object] fills it in for the programs of an
// object.
type LoadInfo struct {
	// AttachType is the expected attach type. 0 is a real attach type,
	// [progs.AttachCgroupInetIngress], as it is for the kernel.
	AttachType progs.AttachType

	// AttachTo names the kernel function or hook that a tracing or LSM
	// program attaches to, such as "bpf_fentry_test1" or "file_open".
	AttachTo string

	// Flags are the prog_flags, such as BPF_F_SLEEPABLE.
	Flags uint32

	// License is the license string of the program. As for the kernel, an
	// empty one is not GPL-compatible: a caller that gives LoadInfo only
	// for the attach type gets the GPL-only helpers refused.
	License string

	// BTF and FuncInfo describe the functions of the program, as the BTF
	// and func_info of BPF_PROG_LOAD do. FuncInfo describes the
	// instructions given to New: InsnOff counts 8-byte slots, the first
	// record is at 0, and TypeID names a FUNC in BTF. Both are nil for a
	// program loaded without func_info.
	BTF      *btf.Spec
	FuncInfo []btf.FuncInfo
}

// WithLoadInfo tells [New] the load information of the program. New fails
// when FuncInfo does not fit the instructions or BTF; without the option,
// [VerifyInput.Load] is nil.
func WithLoadInfo(li LoadInfo) Option {
	return func(c *config) { c.load = &li }
}

// checkLoadInfo checks that the func_info of [WithLoadInfo], if any,
// describes insns.
func (c *config) checkLoadInfo(insns []Instruction) error {
	if c.load == nil || len(c.load.FuncInfo) == 0 {
		return nil
	}
	li := c.load
	if li.BTF == nil {
		return fmt.Errorf("ebpf: load info: func_info without BTF")
	}
	starts := make(map[uint32]bool, len(insns))
	var slot uint32
	for _, ins := range insns {
		starts[slot] = true
		slot += uint32(ins.Slots())
	}
	for i, fi := range li.FuncInfo {
		switch {
		case i == 0 && fi.InsnOff != 0:
			return fmt.Errorf("ebpf: load info: first func_info at slot %d, not 0", fi.InsnOff)
		case i > 0 && fi.InsnOff <= li.FuncInfo[i-1].InsnOff:
			return fmt.Errorf("ebpf: load info: func_info %d at slot %d is not after slot %d", i, fi.InsnOff, li.FuncInfo[i-1].InsnOff)
		case !starts[fi.InsnOff]:
			return fmt.Errorf("ebpf: load info: func_info %d at slot %d is not the start of an instruction (were the instructions changed without their func_info?)", i, fi.InsnOff)
		}
		if t := li.BTF.Type(fi.TypeID); t == nil || t.Kind != btf.KindFunc {
			return fmt.Errorf("ebpf: load info: func_info %d: type %d is not a FUNC", i, fi.TypeID)
		}
	}
	return nil
}
