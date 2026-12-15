package ebpf

// Register is an eBPF register number. Valid programs use R0 through R10;
// the encoding has room for 16 values and decoding preserves all of them.
type Register uint8

// Registers.
const (
	// R0 holds return values and helper results.
	R0 Register = iota

	// R1 is the first argument register; it holds the context on entry.
	R1

	// R2 is the second argument register.
	R2

	// R3 is the third argument register.
	R3

	// R4 is the fourth argument register.
	R4

	// R5 is the fifth argument register.
	R5

	// R6 is a callee-saved register.
	R6

	// R7 is a callee-saved register.
	R7

	// R8 is a callee-saved register.
	R8

	// R9 is a callee-saved register.
	R9

	// R10 is the read-only frame pointer.
	R10
)

// RFP is the frame pointer register, an alias of R10.
const RFP = R10

// Instruction is one decoded eBPF instruction.
//
// Jump and call offsets (Off, and Imm for gotol and pseudo-calls) are kept in
// raw 8-byte slot units exactly as encoded; an LD_IMM64 counts as two slots.
type Instruction struct {
	// Op is the opcode byte.
	Op Opcode

	// Dst is the destination register (4 bits on the wire).
	Dst Register

	// Src is the source register (4 bits on the wire).
	Src Register

	// Off is the signed 16-bit offset field.
	Off int16

	// Imm is the signed 32-bit immediate field. For LD_IMM64 it is the low
	// 32 bits of Imm64 as decoded and is ignored by Encode.
	Imm int32

	// Imm64 is the 64-bit immediate of LD_IMM64 and is only meaningful for
	// that instruction. Encode takes it from here, so it is authoritative.
	Imm64 uint64
}

// Slots returns the number of raw 8-byte slots the instruction occupies: 2
// for LD_IMM64 and 1 otherwise.
func (i Instruction) Slots() int {
	if i.Op == OpLdImm64 {
		return 2
	}
	return 1
}

// SlotSize is the size in bytes of one raw instruction slot.
const SlotSize = 8
