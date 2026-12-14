package ebpf

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
)

// isLittle reports whether order is little endian, by probing it so that any
// [binary.ByteOrder] implementation (including binary.NativeEndian) works.
func isLittle(order binary.ByteOrder) bool {
	return order.Uint16([]byte{1, 0}) == 1
}

// Decode decodes raw eBPF bytecode.
//
// The byte order selects both the encoding of the off and imm fields and the
// register nibble layout: little-endian bytecode keeps dst in the low nibble
// of the register byte and src in the high nibble; big-endian bytecode does
// the opposite.
//
// A length that is not a multiple of 8 yields [bpf.ErrShortBuffer]. A
// LD_IMM64 without its second slot, or whose second slot has a non-zero
// opcode, register byte or offset, yields [bpf.ErrInvalidInstruction] wrapped
// in a [*bpf.InstructionError] whose PC is the raw slot index of the
// instruction. Unknown opcodes are accepted and preserved.
func Decode(b []byte, order binary.ByteOrder) ([]Instruction, error) {
	if len(b)%SlotSize != 0 {
		return nil, fmt.Errorf("%w: length %d is not a multiple of %d", bpf.ErrShortBuffer, len(b), SlotSize)
	}
	little := isLittle(order)
	prog := make([]Instruction, 0, len(b)/SlotSize)
	for pc := 0; pc*SlotSize < len(b); {
		s := b[pc*SlotSize : (pc+1)*SlotSize]
		ins := Instruction{
			Op:  Opcode(s[0]),
			Off: int16(order.Uint16(s[2:4])),
			Imm: int32(order.Uint32(s[4:8])),
		}
		if little {
			ins.Dst, ins.Src = Register(s[1]&0x0f), Register(s[1]>>4)
		} else {
			ins.Dst, ins.Src = Register(s[1]>>4), Register(s[1]&0x0f)
		}
		slots := 1
		if ins.Op == OpLdImm64 {
			if (pc+2)*SlotSize > len(b) {
				return nil, &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: truncated LD_IMM64", bpf.ErrInvalidInstruction)}
			}
			n := b[(pc+1)*SlotSize : (pc+2)*SlotSize]
			if n[0] != 0 || n[1] != 0 || order.Uint16(n[2:4]) != 0 {
				return nil, &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: LD_IMM64 second slot has non-zero op, regs or off", bpf.ErrInvalidInstruction)}
			}
			ins.Imm64 = uint64(order.Uint32(n[4:8]))<<32 | uint64(uint32(ins.Imm))
			slots = 2
		}
		prog = append(prog, ins)
		pc += slots
	}
	return prog, nil
}

// Encode encodes a program into raw bytecode using the given byte order, the
// inverse of [Decode]. For LD_IMM64 the value is taken from Imm64. A register
// number above 15 yields [bpf.ErrInvalidInstruction] wrapped in a
// [*bpf.InstructionError] whose PC is the raw slot index of the instruction.
func Encode(prog []Instruction, order binary.ByteOrder) ([]byte, error) {
	little := isLittle(order)
	n := 0
	for _, ins := range prog {
		n += ins.Slots()
	}
	out := make([]byte, n*SlotSize)
	pc := 0
	for _, ins := range prog {
		if ins.Dst > 15 || ins.Src > 15 {
			return nil, &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: register out of range", bpf.ErrInvalidInstruction)}
		}
		s := out[pc*SlotSize : (pc+1)*SlotSize]
		s[0] = byte(ins.Op)
		if little {
			s[1] = byte(ins.Dst) | byte(ins.Src)<<4
		} else {
			s[1] = byte(ins.Dst)<<4 | byte(ins.Src)
		}
		order.PutUint16(s[2:4], uint16(ins.Off))
		if ins.Op == OpLdImm64 {
			order.PutUint32(s[4:8], uint32(ins.Imm64))
			order.PutUint32(out[(pc+1)*SlotSize+4:], uint32(ins.Imm64>>32))
		} else {
			order.PutUint32(s[4:8], uint32(ins.Imm))
		}
		pc += ins.Slots()
	}
	return out, nil
}
