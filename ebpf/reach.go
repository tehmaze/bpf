package ebpf

// absReg is the abstract value of a register: a known 64-bit constant, or
// anything.
type absReg struct {
	known bool
	val   uint64
}

// absState is the abstract value of R0 to R9. R10 is the frame pointer and is
// never tracked.
type absState [10]absReg

// meet merges o into s and reports whether s changed: equal constants stay,
// everything else becomes unknown.
func (s *absState) meet(o *absState) bool {
	changed := false
	for i := range s {
		if s[i].known && (!o[i].known || o[i].val != s[i].val) {
			s[i] = absReg{}
			changed = true
		}
	}
	return changed
}

// reachable returns, per slot, whether the instruction at that slot can run.
// It follows the control flow from the entry and prunes the edge of a
// conditional jump whose operands are both known constants, the way the
// kernel verifier never explores a branch that cannot be taken. Subprograms
// are reachable when called or referenced by address. The result is a
// conservative over-approximation: when in doubt an instruction is reachable.
// Out-of-range jumps are ignored; the structural checks report them.
func reachable(insns []Instruction) []bool {
	n := 0
	for _, ins := range insns {
		n += ins.Slots()
	}
	at := make([]int, n)
	for i := range at {
		at[i] = -1
	}
	slot := make([]int, len(insns))
	pc := 0
	for i, ins := range insns {
		at[pc] = i
		slot[i] = pc
		pc += ins.Slots()
	}
	reach := make([]bool, n)
	states := make([]*absState, n)
	var work []int
	// visit merges st into the state at slot t and queues t when the state
	// is new or changed.
	visit := func(t int, st *absState) {
		if t < 0 || t >= n || at[t] < 0 {
			return
		}
		if states[t] == nil {
			c := *st
			states[t] = &c
			reach[t] = true
			work = append(work, t)
			return
		}
		if states[t].meet(st) {
			work = append(work, t)
		}
	}
	var entry absState
	visit(0, &entry)
	for len(work) > 0 {
		pc := work[len(work)-1]
		work = work[:len(work)-1]
		ins := insns[at[pc]]
		st := *states[pc]
		next := pc + ins.Slots()
		code := ins.Op
		switch code.Class() {
		case ClassLD:
			switch code {
			case OpLdImm64:
				switch ins.Src {
				case 0:
					setReg(&st, ins.Dst, absReg{known: true, val: ins.Imm64})
				case PseudoFunc:
					visit(pc+1+int(ins.Imm), &absState{})
					setReg(&st, ins.Dst, absReg{})
				default:
					setReg(&st, ins.Dst, absReg{})
				}
			default:
				// Legacy packet loads write R0 and clobber R1 to R5.
				clobberCall(&st)
			}
		case ClassLDX:
			setReg(&st, ins.Dst, absReg{})
		case ClassSTX:
			if code.Mode() == ModeATOMIC {
				setReg(&st, ins.Src, absReg{})
				setReg(&st, ins.Dst, absReg{})
				setReg(&st, R0, absReg{})
			}
		case ClassALU, ClassALU64:
			setReg(&st, ins.Dst, evalALU(&st, ins))
		case ClassJMP, ClassJMP32:
			switch code.JumpOp() {
			case JumpA:
				switch code {
				case OpJA:
					visit(pc+1+int(ins.Off), &st)
				case OpGotol:
					visit(pc+1+int(ins.Imm), &st)
				default:
					// gotox: the targets are in a jump table, so anything
					// may run.
					for t := range at {
						visit(t, &absState{})
					}
				}
				continue
			case JumpEXIT:
				if code == OpExit {
					continue
				}
			case JumpCALL:
				if code == OpCall && ins.Src == CallPseudo {
					visit(pc+1+int(ins.Imm), &absState{})
				}
				clobberCall(&st)
			case JumpCOND:
				// may_goto: both edges.
				visit(pc+1+int(ins.Off), &st)
			default:
				taken, ok := evalJump(&st, ins)
				if !ok || taken {
					visit(pc+1+int(ins.Off), &st)
				}
				if !ok || !taken {
					visit(next, &st)
				}
				continue
			}
		}
		visit(next, &st)
	}
	return reach
}

func setReg(st *absState, r Register, v absReg) {
	if int(r) < len(st) {
		st[r] = v
	}
}

// clobberCall forgets the registers a call overwrites.
func clobberCall(st *absState) {
	for i := 0; i <= 5; i++ {
		st[i] = absReg{}
	}
}

// operand returns the abstract value of the source operand of an ALU or jump
// instruction. An immediate is sign-extended to 64 bits.
func operand(st *absState, ins Instruction) absReg {
	if ins.Op.Source() == SourceK {
		return absReg{known: true, val: uint64(int64(ins.Imm))}
	}
	if int(ins.Src) < len(st) {
		return st[ins.Src]
	}
	return absReg{}
}

// evalALU returns the new value of the destination of an ALU instruction. It
// folds what is exact and cheap; everything else is unknown.
func evalALU(st *absState, ins Instruction) absReg {
	is64 := ins.Op.Class() == ClassALU64
	if ins.Off != 0 {
		// Signed division and modulo, sign-extending moves, address space
		// casts.
		return absReg{}
	}
	op := ins.Op.ALUOp()
	src := operand(st, ins)
	if op == ALUMov {
		if !src.known {
			return absReg{}
		}
		if !is64 {
			src.val = uint64(uint32(src.val))
		}
		return src
	}
	if int(ins.Dst) >= len(st) || !st[ins.Dst].known || !src.known {
		return absReg{}
	}
	a, b := st[ins.Dst].val, src.val
	var r uint64
	switch op {
	case ALUAdd:
		r = a + b
	case ALUSub:
		r = a - b
	case ALUAnd:
		r = a & b
	case ALUOr:
		r = a | b
	case ALUXor:
		r = a ^ b
	case ALULsh:
		if is64 {
			r = a << (b & 63)
		} else {
			r = uint64(uint32(a) << (b & 31))
		}
	case ALURsh:
		if is64 {
			r = a >> (b & 63)
		} else {
			r = uint64(uint32(a) >> (b & 31))
		}
	default:
		return absReg{}
	}
	if !is64 {
		r = uint64(uint32(r))
	}
	return absReg{known: true, val: r}
}

// evalJump decides a conditional jump. ok is false when an operand is
// unknown.
func evalJump(st *absState, ins Instruction) (taken, ok bool) {
	if int(ins.Dst) >= len(st) {
		return false, false
	}
	d, s := st[ins.Dst], operand(st, ins)
	if !d.known || !s.known {
		return false, false
	}
	a, b := d.val, s.val
	sa, sb := int64(a), int64(b)
	if ins.Op.Class() == ClassJMP32 {
		a, b = uint64(uint32(a)), uint64(uint32(b))
		sa, sb = int64(int32(a)), int64(int32(b))
	}
	switch ins.Op.JumpOp() {
	case JumpEQ:
		return a == b, true
	case JumpNE:
		return a != b, true
	case JumpGT:
		return a > b, true
	case JumpGE:
		return a >= b, true
	case JumpLT:
		return a < b, true
	case JumpLE:
		return a <= b, true
	case JumpSET:
		return a&b != 0, true
	case JumpSGT:
		return sa > sb, true
	case JumpSGE:
		return sa >= sb, true
	case JumpSLT:
		return sa < sb, true
	case JumpSLE:
		return sa <= sb, true
	}
	return false, false
}
