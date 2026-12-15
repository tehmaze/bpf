package cbpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
)

// Limits of classic BPF, as in <linux/filter.h>.
const (
	// MaxInstructions is the maximum program length (BPF_MAXINSNS).
	MaxInstructions = 4096

	// MemWords is the number of scratch memory words (BPF_MEMWORDS).
	MemWords = 16
)

// Classic BPF opcode fields, as in <linux/bpf_common.h>.
const (
	clsMask = 0x07
	clsLD   = 0x00
	clsLDX  = 0x01
	clsST   = 0x02
	clsSTX  = 0x03
	clsALU  = 0x04
	clsJMP  = 0x05
	clsRET  = 0x06
	clsMISC = 0x07

	sizeMask = 0x18
	sizeW    = 0x00
	sizeH    = 0x08
	sizeB    = 0x10

	modeMask = 0xe0
	modeIMM  = 0x00
	modeABS  = 0x20
	modeIND  = 0x40
	modeMEM  = 0x60
	modeLEN  = 0x80
	modeMSH  = 0xa0

	opMask = 0xf0
	aluADD = 0x00
	aluSUB = 0x10
	aluMUL = 0x20
	aluDIV = 0x30
	aluOR  = 0x40
	aluAND = 0x50
	aluLSH = 0x60
	aluRSH = 0x70
	aluNEG = 0x80
	aluMOD = 0x90
	aluXOR = 0xa0

	jmpJA   = 0x00
	jmpJEQ  = 0x10
	jmpJGT  = 0x20
	jmpJGE  = 0x30
	jmpJSET = 0x40

	srcK = 0x00
	srcX = 0x08
	retA = 0x10

	miscTAX = 0x00
	miscTXA = 0x80
)

// Special load offsets, as in <linux/filter.h>.
const (
	skfAdOff  = -0x1000   // ancillary data base; SKF_AD_OFF
	skfNetOff = -0x100000 // relative to the network header
	skfLLOff  = -0x200000 // relative to the link-layer header
)

// isAncillary reports whether k (with skfAdOff added back) names a Linux
// ancillary data load known to the kernel (SKF_AD_* in <linux/filter.h>).
func isAncillary(k uint32) bool {
	n := int32(k) - skfAdOff
	if int32(k) < skfAdOff || n%4 != 0 {
		return false
	}
	return n <= 60 // SKF_AD_PROTOCOL(0) .. SKF_AD_VLAN_TPID(60)
}

// codeAllowed mirrors chk_code_allowed in net/core/filter.c.
var codeAllowed = func() map[uint16]bool {
	m := map[uint16]bool{}
	for _, op := range []uint16{aluADD, aluSUB, aluMUL, aluDIV, aluMOD, aluAND, aluOR, aluXOR, aluLSH, aluRSH} {
		m[clsALU|op|srcK] = true
		m[clsALU|op|srcX] = true
	}
	for _, c := range []uint16{
		clsALU | aluNEG,
		clsLD | sizeW | modeABS, clsLD | sizeH | modeABS, clsLD | sizeB | modeABS,
		clsLD | sizeW | modeLEN,
		clsLD | sizeW | modeIND, clsLD | sizeH | modeIND, clsLD | sizeB | modeIND,
		clsLD | modeIMM, clsLD | modeMEM,
		clsLDX | sizeW | modeLEN, clsLDX | sizeB | modeMSH, clsLDX | modeIMM, clsLDX | modeMEM,
		clsST, clsSTX,
		clsMISC | miscTAX, clsMISC | miscTXA,
		clsRET | srcK, clsRET | retA,
		clsJMP | jmpJA,
	} {
		m[c] = true
	}
	for _, op := range []uint16{jmpJEQ, jmpJGE, jmpJGT, jmpJSET} {
		m[clsJMP|op|srcK] = true
		m[clsJMP|op|srcX] = true
	}
	return m
}()

// isCondJump reports whether code is a conditional jump.
func isCondJump(code uint16) bool {
	return code&clsMask == clsJMP && code&opMask != jmpJA
}

// Validate checks prog the way the Linux kernel does for classic BPF
// (bpf_check_classic in net/core/filter.c): the program must have between 1
// and [MaxInstructions] instructions, use only known opcodes, jump forward
// to an instruction inside the program, address scratch memory below
// [MemWords], not divide or take the modulus by constant zero, not shift by
// a constant of 32 or more, not read a scratch word before every path to it
// has written it, not use an unknown ancillary load, and end with a return.
//
// Errors wrap [bpf.ErrInvalidProgram] or [bpf.ErrInvalidInstruction]; those that
// concern a single instruction are returned as *[bpf.InstructionError] carrying
// its program counter.
func Validate(prog []RawInstruction) error {
	n := len(prog)
	if n == 0 {
		return fmt.Errorf("%w: empty program", bpf.ErrInvalidProgram)
	}
	if n > MaxInstructions {
		return fmt.Errorf("%w: %d instructions exceeds the limit of %d", bpf.ErrInvalidProgram, n, MaxInstructions)
	}
	bad := func(pc int, err error, format string, a ...any) error {
		return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: %s", err, fmt.Sprintf(format, a...))}
	}
	for pc, ins := range prog {
		if !codeAllowed[ins.Op] {
			return bad(pc, bpf.ErrInvalidInstruction, "unknown opcode %#04x", ins.Op)
		}
		switch ins.Op {
		case clsALU | aluDIV | srcK, clsALU | aluMOD | srcK:
			if ins.K == 0 {
				return bad(pc, bpf.ErrInvalidInstruction, "division by constant zero")
			}
		case clsALU | aluLSH | srcK, clsALU | aluRSH | srcK:
			if ins.K >= 32 {
				return bad(pc, bpf.ErrInvalidInstruction, "shift by constant %d", ins.K)
			}
		case clsLD | modeMEM, clsLDX | modeMEM, clsST, clsSTX:
			if ins.K >= MemWords {
				return bad(pc, bpf.ErrInvalidInstruction, "scratch index %d out of range", ins.K)
			}
		case clsJMP | jmpJA:
			if uint64(ins.K) >= uint64(n-pc-1) {
				return bad(pc, bpf.ErrInvalidProgram, "jump +%d leaves the program", ins.K)
			}
		case clsLD | sizeW | modeABS, clsLD | sizeH | modeABS, clsLD | sizeB | modeABS:
			// The kernel accepts any size for an ancillary load (see
			// bpf_anc_helper) and ignores it: libpcap emits LDB and LDH
			// for VLAN_TAG_PRESENT, VLAN_TAG and PKTTYPE.
			if !isAncillary(ins.K) && ins.K >= uint32(0xfffff000) {
				return bad(pc, bpf.ErrInvalidInstruction, "unknown ancillary load %#x", ins.K)
			}
		default:
			if isCondJump(ins.Op) && (pc+int(ins.Jt)+1 >= n || pc+int(ins.Jf)+1 >= n) {
				return bad(pc, bpf.ErrInvalidProgram, "conditional jump (jt=%d, jf=%d) leaves the program", ins.Jt, ins.Jf)
			}
		}
	}
	switch prog[n-1].Op {
	case clsRET | srcK, clsRET | retA:
	default:
		return bad(n-1, bpf.ErrInvalidProgram, "program does not end with a return")
	}
	return checkLoadsAndStores(prog)
}

// checkLoadsAndStores mirrors check_load_and_stores: scratch memory is not
// cleared by the kernel between runs, so a read of a word that some path has
// not written is rejected.
func checkLoadsAndStores(prog []RawInstruction) error {
	masks := make([]uint16, len(prog))
	for i := range masks {
		masks[i] = 0xffff
	}
	var valid uint16
	for pc, ins := range prog {
		valid &= masks[pc]
		switch {
		case ins.Op == clsST || ins.Op == clsSTX:
			valid |= 1 << ins.K
		case ins.Op == clsLD|modeMEM || ins.Op == clsLDX|modeMEM:
			if valid&(1<<ins.K) == 0 {
				return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: read of uninitialised scratch word %d", bpf.ErrInvalidInstruction, ins.K)}
			}
		case ins.Op == clsJMP|jmpJA:
			masks[pc+1+int(ins.K)] &= valid
			valid = 0xffff
		case isCondJump(ins.Op):
			masks[pc+1+int(ins.Jt)] &= valid
			masks[pc+1+int(ins.Jf)] &= valid
			valid = 0xffff
		}
	}
	return nil
}
