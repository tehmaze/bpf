package ciliumebpf

import (
	"errors"
	"fmt"
	"math"

	"github.com/cilium/ebpf/asm"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

// ErrUnresolved is wrapped by the errors that report a symbolic reference of
// a cilium instruction that [FromInstructions] cannot resolve.
var ErrUnresolved = errors.New("ciliumebpf: unresolved reference")

// ErrUnconvertible is wrapped by the errors that report an instruction that
// has no counterpart on the other side, such as a constant that does not fit
// the 32-bit immediate or a helper of another platform.
var ErrUnconvertible = errors.New("ciliumebpf: unconvertible instruction")

// platformLinux is the platform name cilium uses for Linux helper constants.
const platformLinux = "linux"

// atomicMask covers the bits of a cilium opcode that hold the operation of an
// atomic instruction, which is the immediate shifted left by 8.
const atomicMask = 0x0001_ff00

// Option configures [FromInstructions].
type Option func(*options)

type options struct {
	mapIndex func(name string) (int, bool)
}

// MapIndex resolves the maps named by map loads. fn returns the index that
// the loaded instruction carries in its immediate, such as the index into
// [object.Collection.Maps], and false for a name it does not know. Without
// this option a map load that names a map cannot be converted.
func MapIndex(fn func(name string) (int, bool)) Option {
	return func(o *options) { o.mapIndex = fn }
}

// FromInstructions converts cilium instructions to ebpf instructions.
//
// References are resolved as described in the package documentation. Map
// loads that have a map associated (and so no reference) and instructions
// with no reference keep their constant. A kfunc call keeps its constant too,
// the BTF ID cilium has not looked up yet, since the call has nothing to
// resolve inside the stream.
//
// An opcode, constant or register that the encoding cannot hold yields an
// error that wraps [ErrUnconvertible] in a [*bpf.InstructionError] whose PC
// is the raw slot index of the instruction.
func FromInstructions(insns asm.Instructions, opts ...Option) ([]ebpf.Instruction, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	symbols := make(map[string]asm.RawInstructionOffset)
	for iter := insns.Iterate(); iter.Next(); {
		sym := iter.Ins.Symbol()
		if sym == "" {
			continue
		}
		if _, dup := symbols[sym]; dup {
			return nil, &bpf.InstructionError{PC: int(iter.Offset), Err: fmt.Errorf("%w: duplicate symbol %q", ErrUnconvertible, sym)}
		}
		symbols[sym] = iter.Offset
	}

	out := make([]ebpf.Instruction, 0, len(insns))
	for iter := insns.Iterate(); iter.Next(); {
		pc := int(iter.Offset)
		ins := *iter.Ins
		if err := resolve(&ins, iter.Offset, symbols, &o); err != nil {
			return nil, &bpf.InstructionError{PC: pc, Err: err}
		}
		conv, err := fromInstruction(ins)
		if err != nil {
			return nil, &bpf.InstructionError{PC: pc, Err: err}
		}
		out = append(out, conv)
	}
	return out, nil
}

// resolve replaces the reference of ins by the value it stands for.
func resolve(ins *asm.Instruction, at asm.RawInstructionOffset, symbols map[string]asm.RawInstructionOffset, o *options) error {
	ref := ins.Reference()
	if ref == "" {
		return nil
	}

	switch {
	case ins.IsLoadFromMap():
		if o.mapIndex == nil {
			return fmt.Errorf("%w: map %q (no MapIndex option)", ErrUnresolved, ref)
		}
		idx, ok := o.mapIndex(ref)
		if !ok {
			return fmt.Errorf("%w: map %q", ErrUnresolved, ref)
		}
		// The upper half of a direct value load is the value offset.
		ins.Constant = int64(uint64(ins.Constant)&(math.MaxUint32<<32) | uint64(uint32(idx)))

	case ins.IsFunctionReference() || ins.OpCode == opGotol:
		if ins.Constant != -1 {
			return nil
		}
		sym, ok := symbols[ref]
		if !ok {
			return fmt.Errorf("%w: function %q", ErrUnresolved, ref)
		}
		ins.Constant = int64(sym) - int64(at) - 1

	case ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() != asm.Call:
		if ins.Offset != -1 {
			return nil
		}
		sym, ok := symbols[ref]
		if !ok {
			return fmt.Errorf("%w: label %q", ErrUnresolved, ref)
		}
		d := int64(sym) - int64(at) - 1
		if d < math.MinInt16 || d > math.MaxInt16 {
			return fmt.Errorf("%w: jump to %q is out of range", ErrUnconvertible, ref)
		}
		ins.Offset = int16(d)

	case ins.IsKfuncCall():
		// Nothing to resolve in the stream.

	default:
		return fmt.Errorf("%w: %q on %s", ErrUnresolved, ref, ins.OpCode)
	}
	return nil
}

// opGotol is the opcode of gotol (JMP32|JA|K), whose target is in the
// constant.
const opGotol = asm.OpCode(0x06)

// fromInstruction converts one resolved instruction.
func fromInstruction(ins asm.Instruction) (ebpf.Instruction, error) {
	op := ins.OpCode
	off := ins.Offset
	imm := ins.Constant

	switch {
	case op.Class().IsALU():
		base, o := asm.ALUOp(0), int16(0)
		switch op.ALUOp() {
		case asm.SDiv:
			base, o = asm.Div, 1
		case asm.SMod:
			base, o = asm.Mod, 1
		case asm.MovSX8:
			base, o = asm.Mov, 8
		case asm.MovSX16:
			base, o = asm.Mov, 16
		case asm.MovSX32:
			base, o = asm.Mov, 32
		}
		if o != 0 {
			if off != 0 {
				return ebpf.Instruction{}, fmt.Errorf("%w: %s with offset %d", ErrUnconvertible, op, off)
			}
			op, off = op.SetALUOp(base), o
		}

	case op.Class() == asm.StXClass && op.Mode() == asm.AtomicMode:
		imm = int64(uint32(op.AtomicOp() >> 8))
		op &^= atomicMask

	case ins.IsBuiltinCall() && imm >= 0:
		if imm>>28 != 0 {
			return ebpf.Instruction{}, fmt.Errorf("%w: helper %#x is not a Linux helper", ErrUnconvertible, imm)
		}
	}

	if op > 0xff {
		return ebpf.Instruction{}, fmt.Errorf("%w: opcode %#x", ErrUnconvertible, uint32(op))
	}
	if ins.Dst > 15 || ins.Src > 15 {
		return ebpf.Instruction{}, fmt.Errorf("%w: register out of range", ErrUnconvertible)
	}

	out := ebpf.Instruction{
		Op:  ebpf.Opcode(op),
		Dst: ebpf.Register(ins.Dst),
		Src: ebpf.Register(ins.Src),
		Off: off,
	}
	if op.IsDWordLoad() {
		out.Imm = int32(uint32(imm))
		out.Imm64 = uint64(imm)
		return out, nil
	}
	if imm < math.MinInt32 || imm > math.MaxUint32 {
		return ebpf.Instruction{}, fmt.Errorf("%w: constant %#x does not fit the immediate", ErrUnconvertible, imm)
	}
	out.Imm = int32(uint32(imm))
	return out, nil
}

// ToInstructions converts ebpf instructions to cilium instructions.
//
// The result carries no metadata: jump offsets, call immediates, map
// indices and the like are copied as they are, which makes it a
// resolved program. A map load keeps its immediate (a map index or file
// descriptor) and has no map associated.
//
// An immediate or opcode that cilium cannot represent yields an error that
// wraps [ErrUnconvertible] in a [*bpf.InstructionError] whose PC is the raw
// slot index of the instruction. Cilium can marshal nearly every opcode, so
// the restrictions are few: an atomic immediate above 0x1ff, a helper
// number above 2^28-1, and a register above 15.
func ToInstructions(prog []ebpf.Instruction) (asm.Instructions, error) {
	out := make(asm.Instructions, 0, len(prog))
	pc := 0
	for _, ins := range prog {
		conv, err := toInstruction(ins)
		if err != nil {
			return nil, &bpf.InstructionError{PC: pc, Err: err}
		}
		out = append(out, conv)
		pc += ins.Slots()
	}
	return out, nil
}

func toInstruction(ins ebpf.Instruction) (asm.Instruction, error) {
	if ins.Dst > 15 || ins.Src > 15 {
		return asm.Instruction{}, fmt.Errorf("%w: register out of range", ErrUnconvertible)
	}

	op := asm.OpCode(ins.Op)
	off := ins.Off
	imm := int64(ins.Imm)
	if ins.Op == ebpf.OpLdImm64 {
		imm = int64(ins.Imm64)
	}

	out := asm.Instruction{
		OpCode:   op,
		Dst:      asm.Register(ins.Dst),
		Src:      asm.Register(ins.Src),
		Offset:   off,
		Constant: imm,
	}

	switch {
	case out.IsBuiltinCall():
		if imm >= 0 {
			fn, err := asm.BuiltinFuncForPlatform(platformLinux, uint32(imm))
			if err != nil {
				return asm.Instruction{}, fmt.Errorf("%w: %w", ErrUnconvertible, err)
			}
			out.Constant = int64(fn)
		}

	case op.Class().IsALU():
		var ext asm.ALUOp
		switch {
		case op.ALUOp() == asm.Div && off == 1:
			ext, off = asm.SDiv, 0
		case op.ALUOp() == asm.Mod && off == 1:
			ext, off = asm.SMod, 0
		case op.ALUOp() == asm.Mov && off == 8:
			ext, off = asm.MovSX8, 0
		case op.ALUOp() == asm.Mov && off == 16:
			ext, off = asm.MovSX16, 0
		case op.ALUOp() == asm.Mov && off == 32:
			ext, off = asm.MovSX32, 0
		}
		if ext != 0 {
			out.OpCode, out.Offset = op.SetALUOp(ext), off
		}

	case op.Class() == asm.StXClass && op.Mode() == asm.AtomicMode:
		if imm < 0 || imm&^0x1ff != 0 {
			return asm.Instruction{}, fmt.Errorf("%w: atomic operation %#x", ErrUnconvertible, imm)
		}
		out.OpCode = op | asm.OpCode(imm<<8)&atomicMask
	}
	return out, nil
}
