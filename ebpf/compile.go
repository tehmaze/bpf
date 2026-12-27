package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/internal/fields"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// opPlaceholder marks the second slot of an LD_IMM64. It is not a valid
// opcode and is never executed: jumps may not target it and LD_IMM64 skips it.
const opPlaceholder = 0xff

// op is one slot of the flattened program, in the form the interpreter runs.
type op struct {
	// imm64 is the sign-extended immediate, or the LD_IMM64 value.
	imm64 uint64

	// target is the absolute slot of a jump, gotol or bpf-to-bpf call.
	target int32

	// imm is the raw immediate (atomic operation, END width).
	imm int32
	off int16

	// code is the opcode byte.
	code     uint8
	dst, src uint8

	// flags are the marks of a map value load, below.
	flags uint8
}

// opReadOnly marks a map value load whose memory the program must not write:
// a jump table.
const opReadOnly = 1

// opRdonlyProg and opWronlyProg mark a map value load of an array that has the
// flag of that name.
const (
	opRdonlyProg = 1 << (iota + 1)
	opWronlyProg
)

func insnError(pc int, sentinel error, format string, args ...any) error {
	return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: "+format, append([]any{sentinel}, args...)...)}
}

// compile flattens a program into slot-indexed ops, resolves helpers, and
// performs the structural checks that make interpretation memory safe. It is
// the implementation of [Validate].
func compile(insns []Instruction, cfg *config) ([]op, []HelperFunc, error) {
	n := 0
	for _, ins := range insns {
		n += ins.Slots()
		if n > MaxInstructions {
			return nil, nil, insnError(MaxInstructions, bpf.ErrInvalidProgram, "program longer than %d instructions", MaxInstructions)
		}
	}
	if n == 0 {
		return nil, nil, fmt.Errorf("%w: empty program", bpf.ErrInvalidProgram)
	}
	var reach []bool
	if cfg.features != nil {
		reach = reachable(insns)
	}
	ops := make([]op, n)
	var fns []HelperFunc
	fnIndex := map[int32]int32{}
	pc := 0
	last := 0
	for _, ins := range insns {
		// Code a constant branch makes unreachable is not gated, as in the
		// kernel.
		gated := reach != nil && reach[pc]
		dead := reach != nil && !reach[pc]
		o, err := checkInsn(pc, ins, cfg, gated, dead)
		if err != nil {
			return nil, nil, err
		}
		if gated {
			if err := cfg.gate(pc, ins); err != nil {
				return nil, nil, err
			}
		}
		if o.code == uint8(OpCall) && o.src == uint8(CallHelper) {
			if cfg.timers == nil && isTimerHelper(o.imm) && cfg.helpers.isBuiltin(o.imm) {
				return nil, nil, insnError(pc, ErrNoTimers, "helper %d", o.imm)
			}
			idx, ok := fnIndex[o.imm]
			if !ok {
				idx = int32(len(fns))
				fnIndex[o.imm] = idx
				fn := cfg.helpers.fns[o.imm]
				if fn == nil {
					id := o.imm
					fn = func(*Call) (uint64, error) { return 0, fmt.Errorf("%w: helper %d", bpf.ErrUnknownHelper, id) }
				}
				fns = append(fns, fn)
			}
			o.target = idx
		}
		if o.code == uint8(OpCall) && o.src == uint8(CallKfunc) {
			fn, err := cfg.kfunc(pc, o.imm)
			if err != nil {
				return nil, nil, err
			}
			o.target = int32(len(fns))
			fns = append(fns, fn)
		}
		ops[pc] = o
		last = pc
		if ins.Slots() == 2 {
			ops[pc+1].code = opPlaceholder
		}
		pc += ins.Slots()
	}
	// Control flow: resolve targets and make sure execution cannot fall off
	// the end.
	for pc := 0; pc < n; pc++ {
		o := &ops[pc]
		if o.code == opPlaceholder {
			continue
		}
		var rel int64
		switch {
		case o.code == uint8(OpLdImm64) && o.src == uint8(PseudoFunc):
			t := int64(pc) + 1 + int64(o.imm)
			if err := checkFuncTarget(ops, pc, t); err != nil {
				return nil, nil, err
			}
			o.target = int32(t)
			o.imm64 = uint64(regionFunc)<<32 | uint64(t)
			continue
		case o.code == uint8(OpGotox):
			continue
		case o.code == uint8(OpJA):
			rel = int64(o.off)
		case o.code == uint8(OpGotol):
			rel = int64(o.imm)
		case o.code == uint8(OpCall) && o.src == uint8(CallPseudo):
			rel = int64(o.imm)
		case Opcode(o.code).IsJump() && Opcode(o.code) != OpExit && Opcode(o.code)&^Opcode(SourceX) != OpCall:
			rel = int64(o.off)
		default:
			continue
		}
		t := int64(pc) + 1 + rel
		if t < 0 || t >= int64(n) {
			return nil, nil, insnError(pc, bpf.ErrInvalidProgram, "jump target %d out of range", t)
		}
		if ops[t].code == opPlaceholder {
			return nil, nil, insnError(pc, bpf.ErrInvalidProgram, "jump target %d is inside LD_IMM64", t)
		}
		o.target = int32(t)
	}
	switch Opcode(ops[last].code) {
	case OpExit, OpJA, OpGotol, OpGotox:
	default:
		return nil, nil, insnError(last, bpf.ErrInvalidProgram, "program does not end in exit or unconditional jump")
	}
	if err := checkJumpTables(ops, cfg); err != nil {
		return nil, nil, err
	}
	return ops, fns, nil
}

// checkFuncTarget checks the target slot t of the function address loaded by
// the LD_IMM64 at pc. Like the kernel, which makes every such target the
// start of a subprogram, it must lie in the program, not on the second slot
// of an LD_IMM64 and not at slot 0 (the main program is not a callback), and
// the previous instruction must end the function before it: an exit or an
// unconditional jump.
func checkFuncTarget(ops []op, pc int, t int64) error {
	switch {
	case t <= 0 || t >= int64(len(ops)):
		return insnError(pc, bpf.ErrInvalidInstruction, "function address %d out of range", t)
	case ops[t].code == opPlaceholder:
		return insnError(pc, bpf.ErrInvalidInstruction, "function address %d is inside LD_IMM64", t)
	}
	switch Opcode(ops[t-1].code) {
	case OpExit, OpJA, OpGotol, OpGotox:
		return nil
	}
	return insnError(pc, bpf.ErrInvalidInstruction, "function at %d does not start after an exit or unconditional jump", t)
}

func validAtomic(size Size, imm int32) bool {
	switch AtomicOp(imm) {
	case AtomicLoadAcq, AtomicStoreRel:
		return true
	}
	if size != SizeW && size != SizeDW {
		return false
	}
	switch AtomicOp(imm) {
	case AtomicAdd, AtomicAdd | AtomicFetch,
		AtomicOr, AtomicOr | AtomicFetch,
		AtomicAnd, AtomicAnd | AtomicFetch,
		AtomicXor, AtomicXor | AtomicFetch,
		AtomicXchg, AtomicCmpXchg:
		return true
	}
	return false
}

// checkInsn validates one instruction and converts it to an op. Jump targets
// are resolved by the caller. gated says the kernel gate applies to the
// instruction, which compile decides from reachability.
func checkInsn(pc int, ins Instruction, cfg *config, gated, dead bool) (op, error) {
	bad := func(format string, args ...any) (op, error) {
		return op{}, insnError(pc, bpf.ErrInvalidInstruction, format, args...)
	}
	if ins.Dst > 10 || ins.Src > 10 {
		return bad("register out of range (dst=%d src=%d)", ins.Dst, ins.Src)
	}
	code := ins.Op
	o := op{
		imm64: uint64(int64(ins.Imm)),
		imm:   ins.Imm,
		off:   ins.Off,
		code:  uint8(code),
		dst:   uint8(ins.Dst),
		src:   uint8(ins.Src),
	}
	switch code.Class() {
	case ClassLD:
		switch {
		case code == OpLdImm64:
			if ins.Dst == R10 {
				return bad("write to r10")
			}
			o.imm64 = ins.Imm64
			switch ins.Src {
			case 0:
			case PseudoFunc:
				// The target is resolved with the jumps, in compile.
				if uint32(ins.Imm64>>32) != 0 {
					return bad("function load with non-zero second immediate %#x", uint32(ins.Imm64>>32))
				}
			case PseudoMapFD, PseudoMapValue:
				if ins.Imm < 0 || int(ins.Imm) >= len(cfg.maps) {
					return bad("map index %d out of range (%d maps)", ins.Imm, len(cfg.maps))
				}
				hi := uint32(ins.Imm64 >> 32)
				if ins.Src == PseudoMapFD {
					if hi != 0 {
						return bad("map load with non-zero second immediate %#x", hi)
					}
					o.imm64 = uint64(regionMap)<<32 | uint64(ins.Imm)
					break
				}
				mp := cfg.maps[ins.Imm]
				switch mp.Type() {
				case maps.TypeArray:
					if hi >= mp.ValueSize() {
						return bad("map value offset %d outside the %d byte value", hi, mp.ValueSize())
					}
					switch progFlags(mp) {
					case maps.FlagRdonlyProg:
						o.flags = opRdonlyProg
					case maps.FlagWronlyProg:
						o.flags = opWronlyProg
					}
				case maps.TypeInsnArray:
					if _, ok := mp.(jumpTable); !ok {
						return bad("map %d of type insn_array has no jump table", ins.Imm)
					}
					// The program sees the jump table as 8-byte entries. As
					// in the kernel, an offset must address a whole entry.
					if hi%8 != 0 || hi/8 >= mp.MaxEntries() {
						return bad("jump table offset %d outside the %d entries", hi, mp.MaxEntries())
					}
					o.flags = opReadOnly
				default:
					return bad("map value load from %v map %d, want array or insn_array", mp.Type(), ins.Imm)
				}
				o.imm64 = uint64(hi)
			case PseudoBTFID:
				if len(cfg.externs) == 0 {
					return bad("LD_IMM64 pseudo source %d not supported", ins.Src)
				}
				if hi := uint32(ins.Imm64 >> 32); hi != 0 {
					return bad("ksym load with non-zero second immediate %#x", hi)
				}
				v, err := cfg.ksym(pc, ins.Imm)
				if err != nil {
					return op{}, err
				}
				o.imm64 = v
			default:
				return bad("LD_IMM64 pseudo source %d not supported", ins.Src)
			}
		case (code.Mode() == ModeABS || code.Mode() == ModeIND) && code.Size() != SizeDW:
			// Legacy packet access: result in r0, index register is src.
		default:
			return bad("unsupported LD opcode %#02x", uint8(code))
		}
	case ClassLDX:
		if ins.Dst == R10 {
			return bad("write to r10")
		}
		switch {
		case code.Mode() == ModeMEM:
		case code.Mode() == ModeMEMSX && code.Size() != SizeDW:
		default:
			return bad("unsupported LDX opcode %#02x", uint8(code))
		}
	case ClassST:
		if code.Mode() != ModeMEM {
			return bad("unsupported ST opcode %#02x", uint8(code))
		}
	case ClassSTX:
		switch code.Mode() {
		case ModeMEM:
		case ModeATOMIC:
			if !validAtomic(code.Size(), ins.Imm) {
				if code.Size() != SizeW && code.Size() != SizeDW && validAtomic(SizeW, ins.Imm) {
					return bad("atomic of size %d", code.Size().Bytes())
				}
				return bad("unknown atomic operation %#x", ins.Imm)
			}
			switch {
			case AtomicOp(ins.Imm) == AtomicLoadAcq:
				if ins.Dst == R10 {
					return bad("write to r10")
				}
			case AtomicOp(ins.Imm) == AtomicStoreRel:
			case ins.Imm&int32(AtomicFetch) != 0 && AtomicOp(ins.Imm) != AtomicCmpXchg && ins.Src == R10:
				return bad("write to r10")
			}
		default:
			return bad("unsupported STX opcode %#02x", uint8(code))
		}
	case ClassALU, ClassALU64:
		if err := checkALU(ins, code); err != "" {
			return bad("%s", err)
		}
	case ClassJMP, ClassJMP32:
		if err := checkJump(ins, code); err != "" {
			return bad("%s", err)
		}
		if err := checkCall(pc, ins, code, cfg, gated, dead); err != nil {
			return op{}, err
		}
	}
	if fields.Used(uint8(code), uint8(ins.Dst), uint8(ins.Src), ins.Off, ins.Imm) != 0 {
		return bad("%s", fields.Message(uint8(code)))
	}
	return o, nil
}

func checkALU(ins Instruction, code Opcode) string {
	if ins.Dst == R10 {
		return "write to r10"
	}
	is64 := code.Class() == ClassALU64
	switch code.ALUOp() {
	case ALUAdd, ALUSub, ALUMul, ALUOr, ALUAnd, ALULsh, ALURsh, ALUXor, ALUArsh:
		if ins.Off != 0 {
			return "non-zero offset"
		}
	case ALUDiv, ALUMod:
		if ins.Off != 0 && ins.Off != 1 {
			return "offset must be 0 or 1"
		}
	case ALUNeg:
		if ins.Off != 0 || code.Source() != SourceK {
			return "bad NEG encoding"
		}
	case ALUMov:
		switch ins.Off {
		case 0:
		case 8, 16:
			if code.Source() != SourceX {
				return "sign-extending move needs a register source"
			}
		case 32:
			if !is64 || code.Source() != SourceX {
				return "invalid sign-extending move"
			}
		case AddrSpaceCastOff:
			// BPF_ADDR_SPACE_CAST: 64-bit register move, between address
			// spaces 1 and 0 only (check_alu_fields in the kernel).
			if !is64 || code.Source() != SourceX {
				return "invalid address space cast"
			}
			if ins.Imm != 1 && ins.Imm != 1<<16 {
				return "address space casts only convert between address spaces 1 and 0"
			}
		default:
			return "invalid MOV offset"
		}
	case ALUEnd:
		if ins.Off != 0 || (ins.Imm != 16 && ins.Imm != 32 && ins.Imm != 64) {
			return "invalid byte swap width"
		}
		if is64 && code.Source() != SourceK {
			return "bswap needs the immediate source bit"
		}
	default:
		return fmt.Sprintf("unknown ALU operation %#02x", uint8(code))
	}
	return ""
}

func checkJump(ins Instruction, code Opcode) string {
	switch code.JumpOp() {
	case JumpA:
		if code.Source() != SourceK {
			// gotox: the target is in dst, nothing else is used.
			if code.Class() != ClassJMP || ins.Src != 0 || ins.Imm != 0 || ins.Off != 0 {
				return "invalid gotox encoding"
			}
		}
	case JumpCOND:
		// may_goto: the only conditional pseudo jump. Src selects it and is
		// 0 (BPF_MAY_GOTO); the offset is the target.
		if code != OpMayGoto || ins.Dst != 0 || ins.Src != 0 || ins.Imm != 0 {
			return "invalid may_goto encoding"
		}
	case JumpEQ, JumpGT, JumpGE, JumpSET, JumpNE, JumpSGT, JumpSGE, JumpLT, JumpLE, JumpSLT, JumpSLE:
	case JumpCALL:
		// SourceX is CALLX, see checkCall.
		if code.Class() != ClassJMP {
			return "invalid call encoding"
		}
	case JumpEXIT:
		if code.Class() != ClassJMP || code.Source() != SourceK {
			return "invalid exit encoding"
		}
	default:
		return fmt.Sprintf("unknown jump operation %#02x", uint8(code))
	}
	return ""
}

// checkCall validates a CALL instruction. A CALL with the source bit set is
// the indirect call of the ubpf conformance suite (CALLX: the helper ID is in
// the dst register); its target can only be checked at run time.
func checkCall(pc int, ins Instruction, code Opcode, cfg *config, gated, dead bool) error {
	if code == OpCall|Opcode(SourceX) {
		if ins.Src != 0 || ins.Off != 0 || ins.Imm != 0 {
			return insnError(pc, bpf.ErrInvalidInstruction, "reserved fields set in indirect call")
		}
		return nil
	}
	if code != OpCall {
		return nil
	}
	if ins.Dst != 0 || ins.Off != 0 {
		return insnError(pc, bpf.ErrInvalidInstruction, "reserved dst or offset set in call")
	}
	switch ins.Src {
	case CallPseudo:
		return nil
	case CallHelper:
		if !cfg.helpers.Has(ins.Imm) && !dead {
			// A call of a helper that does not exist in code that a constant
			// branch makes unreachable is fine, as in the kernel, whose
			// verifier checks the helper only where it explores; libbpf
			// relies on it for the calls it poisons.
			return insnError(pc, bpf.ErrUnknownHelper, "helper %d", ins.Imm)
		}
		return nil
	default:
		if ins.Src == CallKfunc {
			if gated {
				if err := cfg.gate(pc, ins); err != nil {
					return err
				}
			}
			if len(cfg.externs) > 0 {
				// Resolved by compile.
				_, err := cfg.extern(pc, ins.Imm, ExternKfunc)
				return err
			}
		}
		return insnError(pc, bpf.ErrInvalidInstruction, "kfunc and unknown call kinds are not supported")
	}
}
