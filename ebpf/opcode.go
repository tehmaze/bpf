package ebpf

// Opcode is the 8-bit opcode byte of an eBPF instruction.
//
// The layout depends on the instruction class. For load/store classes it is
// mode(3) | size(2) | class(3); for ALU and jump classes it is
// operation(4) | source(1) | class(3).
type Opcode uint8

// Class is the instruction class, the low three bits of an [Opcode].
type Class uint8

// Instruction classes.
const (
	// ClassLD is non-standard load: LD_IMM64 and the legacy LD_ABS and LD_IND.
	ClassLD Class = 0x00

	// ClassLDX is load from memory into a register.
	ClassLDX Class = 0x01

	// ClassST is store of an immediate to memory.
	ClassST Class = 0x02

	// ClassSTX is store of a register to memory, including atomics.
	ClassSTX Class = 0x03

	// ClassALU is 32-bit arithmetic.
	ClassALU Class = 0x04

	// ClassJMP is 64-bit jumps, calls and exit.
	ClassJMP Class = 0x05

	// ClassJMP32 is 32-bit jumps; with JA it is the long jump gotol.
	ClassJMP32 Class = 0x06

	// ClassALU64 is 64-bit arithmetic.
	ClassALU64 Class = 0x07
)

// Size is the access size of a load or store, bits 3-4 of an [Opcode].
type Size uint8

// Access sizes.
const (
	// SizeW is a 32-bit word.
	SizeW Size = 0x00

	// SizeH is a 16-bit half word.
	SizeH Size = 0x08

	// SizeB is an 8-bit byte.
	SizeB Size = 0x10

	// SizeDW is a 64-bit double word.
	SizeDW Size = 0x18
)

// Bytes returns the access width in bytes.
func (s Size) Bytes() int {
	switch s {
	case SizeW:
		return 4
	case SizeH:
		return 2
	case SizeB:
		return 1
	default:
		return 8
	}
}

// Mode is the addressing mode of a load or store, bits 5-7 of an [Opcode].
type Mode uint8

// Addressing modes.
const (
	// ModeIMM is a 64-bit immediate (LD_IMM64).
	ModeIMM Mode = 0x00

	// ModeABS is legacy absolute packet access.
	ModeABS Mode = 0x20

	// ModeIND is legacy indirect packet access.
	ModeIND Mode = 0x40

	// ModeMEM is regular memory access.
	ModeMEM Mode = 0x60

	// ModeMEMSX is a sign-extending memory load (LDX only).
	ModeMEMSX Mode = 0x80

	// ModeATOMIC is an atomic read-modify-write (STX only). The legacy name
	// for the same value is XADD.
	ModeATOMIC Mode = 0xc0
)

// Source selects the second operand of an ALU or jump instruction, bit 3 of
// an [Opcode].
type Source uint8

// Operand sources.
const (
	// SourceK uses the 32-bit immediate. For the END operation it selects
	// conversion to little endian.
	SourceK Source = 0x00

	// SourceX uses the source register. For the END operation it selects
	// conversion to big endian.
	SourceX Source = 0x08
)

// ALUOp is the arithmetic operation of an ALU or ALU64 instruction, the high
// nibble of an [Opcode].
type ALUOp uint8

// Arithmetic operations.
const (
	// ALUAdd is dst += src.
	ALUAdd ALUOp = 0x00

	// ALUSub is dst -= src.
	ALUSub ALUOp = 0x10

	// ALUMul is dst *= src.
	ALUMul ALUOp = 0x20

	// ALUDiv is dst /= src, or signed division when Off is 1.
	ALUDiv ALUOp = 0x30

	// ALUOr is dst |= src.
	ALUOr ALUOp = 0x40

	// ALUAnd is dst &= src.
	ALUAnd ALUOp = 0x50

	// ALULsh is dst <<= src.
	ALULsh ALUOp = 0x60

	// ALURsh is a logical right shift, dst >>= src.
	ALURsh ALUOp = 0x70

	// ALUNeg is dst = -dst.
	ALUNeg ALUOp = 0x80

	// ALUMod is dst %= src, or signed modulo when Off is 1.
	ALUMod ALUOp = 0x90

	// ALUXor is dst ^= src.
	ALUXor ALUOp = 0xa0

	// ALUMov is dst = src, or a sign-extending move when Off is 8, 16 or 32.
	ALUMov ALUOp = 0xb0

	// ALUArsh is an arithmetic right shift.
	ALUArsh ALUOp = 0xc0

	// ALUEnd is a byte swap: le/be in class ALU, bswap in class ALU64. Imm
	// holds the width in bits (16, 32 or 64).
	ALUEnd ALUOp = 0xd0
)

// JumpOp is the operation of a JMP or JMP32 instruction, the high nibble of
// an [Opcode].
type JumpOp uint8

// Jump operations.
const (
	// JumpA is the unconditional jump (goto, or gotol in JMP32).
	JumpA JumpOp = 0x00

	// JumpEQ jumps if dst == src.
	JumpEQ JumpOp = 0x10

	// JumpGT jumps if dst > src (unsigned).
	JumpGT JumpOp = 0x20

	// JumpGE jumps if dst >= src (unsigned).
	JumpGE JumpOp = 0x30

	// JumpSET jumps if dst & src is non-zero.
	JumpSET JumpOp = 0x40

	// JumpNE jumps if dst != src.
	JumpNE JumpOp = 0x50

	// JumpSGT jumps if dst > src (signed).
	JumpSGT JumpOp = 0x60

	// JumpSGE jumps if dst >= src (signed).
	JumpSGE JumpOp = 0x70

	// JumpCALL calls a helper (Src 0), a local function (Src 1) or a kfunc
	// (Src 2). JMP class only.
	JumpCALL JumpOp = 0x80

	// JumpEXIT returns from the program or function. JMP class only.
	JumpEXIT JumpOp = 0x90

	// JumpLT jumps if dst < src (unsigned).
	JumpLT JumpOp = 0xa0

	// JumpLE jumps if dst <= src (unsigned).
	JumpLE JumpOp = 0xb0

	// JumpSLT jumps if dst < src (signed).
	JumpSLT JumpOp = 0xc0

	// JumpSLE jumps if dst <= src (signed).
	JumpSLE JumpOp = 0xd0

	// JumpCOND is BPF_JCOND, the conditional pseudo jumps: with Src 0 it is
	// may_goto. JMP class only.
	JumpCOND JumpOp = 0xe0
)

// Commonly used complete opcodes.
const (
	// OpLdImm64 is LD | IMM | DW, the 16-byte 64-bit immediate load.
	OpLdImm64 Opcode = Opcode(ClassLD) | Opcode(ModeIMM) | Opcode(SizeDW)

	// OpJA is the unconditional jump with a 16-bit offset.
	OpJA Opcode = Opcode(ClassJMP) | Opcode(JumpA)

	// OpGotol is the unconditional jump with a 32-bit immediate offset.
	OpGotol Opcode = Opcode(ClassJMP32) | Opcode(JumpA)

	// OpCall is a helper, local or kfunc call.
	OpCall Opcode = Opcode(ClassJMP) | Opcode(JumpCALL)

	// OpExit is the program or function exit.
	OpExit Opcode = Opcode(ClassJMP) | Opcode(JumpEXIT)
)

// Pseudo source register values of LD_IMM64 (Src field).
const (
	// PseudoMapFD marks Imm as a map file descriptor.
	PseudoMapFD Register = 1

	// PseudoMapValue marks Imm as a map fd and the next Imm as a value offset.
	PseudoMapValue Register = 2

	// PseudoBTFID marks Imm as a BTF object ID.
	PseudoBTFID Register = 3

	// PseudoFunc marks Imm as a relative instruction offset to a function.
	PseudoFunc Register = 4

	// PseudoMapIdx marks Imm as an index into the map fd array.
	PseudoMapIdx Register = 5

	// PseudoMapIdxValue is PseudoMapValue with Imm as an index.
	PseudoMapIdxValue Register = 6
)

// Pseudo source register values of a CALL instruction (Src field).
const (
	// CallHelper is a call to a kernel helper, Imm being the helper ID.
	CallHelper Register = 0

	// CallPseudo is a bpf-to-bpf call, Imm being a relative offset in slots.
	CallPseudo Register = 1

	// CallKfunc is a call to a kernel function, Imm being its BTF ID.
	CallKfunc Register = 2
)

// AtomicOp is the operation encoded in the Imm field of an atomic
// instruction (STX | ATOMIC).
type AtomicOp int32

// Atomic operations.
const (
	// AtomicAdd is *(dst + off) += src.
	AtomicAdd AtomicOp = 0x00

	// AtomicOr is *(dst + off) |= src.
	AtomicOr AtomicOp = 0x40

	// AtomicAnd is *(dst + off) &= src.
	AtomicAnd AtomicOp = 0x50

	// AtomicXor is *(dst + off) ^= src.
	AtomicXor AtomicOp = 0xa0

	// AtomicFetch is a flag: also return the old value in src.
	AtomicFetch AtomicOp = 0x01

	// AtomicXchg swaps src with *(dst + off); implies fetch.
	AtomicXchg AtomicOp = 0xe0 | AtomicFetch

	// AtomicCmpXchg compares R0 with *(dst + off) and stores src on a match;
	// R0 receives the old value.
	AtomicCmpXchg AtomicOp = 0xf0 | AtomicFetch

	// AtomicLoadAcq is the load-acquire dst = *(src + off), of any size.
	AtomicLoadAcq AtomicOp = 0x100

	// AtomicStoreRel is the store-release *(dst + off) = src, of any size.
	AtomicStoreRel AtomicOp = 0x110
)

// AddrSpaceCastOff is the Off field of a MOV from a register that makes it an
// address space cast (BPF_ADDR_SPACE_CAST). Imm then holds the destination
// address space in its upper and the source address space in its lower 16
// bits; only 0 and 1 are defined.
const AddrSpaceCastOff int16 = 1

// Class returns the instruction class.
func (o Opcode) Class() Class { return Class(o & 0x07) }

// Size returns the access size. It is meaningful for the load and store
// classes only.
func (o Opcode) Size() Size { return Size(o & 0x18) }

// Mode returns the addressing mode. It is meaningful for the load and store
// classes only.
func (o Opcode) Mode() Mode { return Mode(o & 0xe0) }

// Source returns the operand source bit. It is meaningful for the ALU and
// jump classes only.
func (o Opcode) Source() Source { return Source(o & 0x08) }

// ALUOp returns the arithmetic operation. It is meaningful for ClassALU and
// ClassALU64 only.
func (o Opcode) ALUOp() ALUOp { return ALUOp(o & 0xf0) }

// JumpOp returns the jump operation. It is meaningful for ClassJMP and
// ClassJMP32 only.
func (o Opcode) JumpOp() JumpOp { return JumpOp(o & 0xf0) }

// IsLoadStore reports whether the opcode belongs to one of the load or store
// classes.
func (o Opcode) IsLoadStore() bool { return o.Class() <= ClassSTX }

// IsALU reports whether the opcode belongs to ClassALU or ClassALU64.
func (o Opcode) IsALU() bool { c := o.Class(); return c == ClassALU || c == ClassALU64 }

// IsJump reports whether the opcode belongs to ClassJMP or ClassJMP32.
func (o Opcode) IsJump() bool { c := o.Class(); return c == ClassJMP || c == ClassJMP32 }
