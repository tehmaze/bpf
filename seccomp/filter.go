package seccomp

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// Classic BPF opcodes that seccomp_check_filter in the kernel singles out,
// with the values of <linux/filter.h>. The cbpf opcode constants are not
// exported. opLdAbsW is defined with the compiler's opcodes.
const (
	opLdLenW  = 0x80 // LD W LEN
	opLdxLenW = 0x81 // LDX W LEN
	opLdAbsH  = 0x28 // LD H ABS
	opLdAbsB  = 0x30 // LD B ABS
	opLdIndW  = 0x40 // LD W IND
	opLdIndH  = 0x48 // LD H IND
	opLdIndB  = 0x50 // LD B IND
	opLdxMshB = 0xb1 // LDX B MSH
	opModK    = 0x94 // ALU MOD K
	opModX    = 0x9c // ALU MOD X
)

// isBigEndian classifies order by probing how it decodes a word.
func isBigEndian(order binary.ByteOrder) (bool, error) {
	if order == nil {
		return false, fmt.Errorf("%w: nil byte order", bpf.ErrInvalidProgram)
	}
	switch order.Uint32([]byte{1, 2, 3, 4}) {
	case 0x01020304:
		return true, nil
	case 0x04030201:
		return false, nil
	}
	return false, fmt.Errorf("%w: unsupported byte order %v", bpf.ErrInvalidProgram, order)
}

// ValidateFilter checks prog as the kernel does when a seccomp filter is
// installed: [cbpf.Validate] (bpf_check_classic) and then
// seccomp_check_filter in kernel/seccomp.c. On top of the generic rules, the
// only memory access is LD W ABS at a 4-byte aligned offset below
// [DataSize]; LD H/B ABS, LD IND, LDX MSH and the ancillary loads are
// rejected, as is the modulus ALU operation (MOD), which the kernel does not
// list as allowed. LD LEN and LDX LEN are accepted.
//
// Errors wrap [bpf.ErrInvalidInstruction] or [bpf.ErrInvalidProgram] like
// those of [cbpf.Validate].
func ValidateFilter(prog []cbpf.RawInstruction) error {
	if err := cbpf.Validate(prog); err != nil {
		return err
	}
	return checkFilter(prog)
}

// checkFilter applies the restrictions of seccomp_check_filter alone.
func checkFilter(prog []cbpf.RawInstruction) error {
	for pc, ins := range prog {
		bad := func(format string, a ...any) error {
			return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: %s", bpf.ErrInvalidInstruction, fmt.Sprintf(format, a...))}
		}
		switch ins.Op {
		case opLdAbsW:
			if ins.K >= DataSize || ins.K&3 != 0 {
				return bad("seccomp load at offset %#x is out of bounds or unaligned", ins.K)
			}
		case opLdLenW, opLdxLenW:
		case opModK, opModX:
			return bad("modulus is not allowed in seccomp filters")
		case opLdAbsH, opLdAbsB, opLdIndW, opLdIndH, opLdIndB, opLdxMshB:
			return bad("opcode %#04x is not allowed in seccomp filters", ins.Op)
		}
	}
	return nil
}

// Filter is a seccomp filter ready to run: a classic BPF program, validated
// as the kernel does, over the [Data] of a system call. It is immutable and
// safe for concurrent use.
type Filter struct {
	vm  *cbpf.VM
	big bool
}

// NewFilter validates prog with [ValidateFilter] and compiles it into a
// Filter for a machine of the given byte order, the order in which the
// filter's 32-bit loads see struct seccomp_data (see [Data.Marshal]).
// order must be little or big endian, [binary.NativeEndian] included.
func NewFilter(prog []cbpf.RawInstruction, order binary.ByteOrder) (*Filter, error) {
	big, err := isBigEndian(order)
	if err != nil {
		return nil, err
	}
	vm, err := cbpf.NewRaw(prog, cbpf.WithContext(order, DataSize), cbpf.WithValidator(checkFilter))
	if err != nil {
		return nil, err
	}
	return &Filter{vm: vm, big: big}, nil
}

// Run runs the filter over d and returns its SECCOMP_RET_* verdict. It does
// not allocate.
func (f *Filter) Run(d *Data) (Action, error) {
	var buf [DataSize]byte
	d.put(buf[:], f.big)
	v, err := f.vm.Run(buf[:])
	return Action(v), err
}
