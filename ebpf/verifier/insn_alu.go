package verifier

import (
	"fmt"
	"math"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// aluString is the kernel's name for an ALU operation in its messages.
func aluString(op ebpf.ALUOp) string {
	switch op {
	case ebpf.ALUAdd:
		return "+="
	case ebpf.ALUSub:
		return "-="
	case ebpf.ALUMul:
		return "*="
	case ebpf.ALUDiv:
		return "/="
	case ebpf.ALUOr:
		return "|="
	case ebpf.ALUAnd:
		return "&="
	case ebpf.ALULsh:
		return "<<="
	case ebpf.ALURsh:
		return ">>="
	case ebpf.ALUNeg:
		return "neg"
	case ebpf.ALUMod:
		return "%="
	case ebpf.ALUXor:
		return "^="
	case ebpf.ALUMov:
		return "="
	case ebpf.ALUArsh:
		return "s>>="
	}
	return "endian"
}

// typeName is the kernel's name for the type of a register.
func typeName(r *regState) string {
	switch r.Type {
	case NotInit:
		return "not_init"
	case Scalar:
		return "scalar"
	case PtrToStack:
		return "fp"
	}
	if n, ok := ptrNames[r.Type]; ok {
		return n
	}
	return fmt.Sprintf("type(%d)", uint8(r.Type))
}

// isOrNull reports whether t is a pointer that may still be null.
func isOrNull(t ValueType) bool {
	switch t {
	case PtrToMapValueOrNull, PtrToMemOrNull, PtrToBTFIDOrNull,
		PtrToSockCommonOrNull, PtrToSocketOrNull, PtrToTCPSockOrNull:
		return true
	}
	return false
}

// alu runs an ALU or ALU64 instruction.
func (w *walker) alu(st *verifierState, in *ebpf.Instruction) error {
	f := st.cur()
	is64 := in.Op.Class() == ebpf.ClassALU64
	op := in.Op.ALUOp()
	x := in.Op.Source() == ebpf.SourceX
	d := int(in.Dst)
	switch op {
	case ebpf.ALUMov:
		return w.mov(st, in, is64, x)
	case ebpf.ALUNeg, ebpf.ALUEnd:
		if err := st.checkRegRead(d); err != nil {
			return err
		}
		dst := &f.Regs[d]
		if dst.Type != Scalar {
			if dst.isPtr() && w.c.privileged {
				// A privileged program may turn a pointer into a scalar.
				*dst = regState{Type: Scalar, Var: unknownResult(is64)}
				return nil
			}
			return errf(KindPointerArith, "R%d pointer arithmetic prohibited", d)
		}
		switch {
		case op == ebpf.ALUNeg && w.c.rel.negBounds:
			dst.Var = scalar.ALU(ebpf.ALUNeg, dst.Var, scalar.Const(0), is64)
		case op == ebpf.ALUNeg:
			dst.Var = scalar.Unknown()
		case w.c.rel.endBounds:
			dst.Var = scalar.End(dst.Var, int(in.Imm), x, is64)
		default:
			dst.Var = scalar.Unknown()
		}
		dst.ID, dst.Link, dst.Off = 0, linkEqual, 0
		return nil
	}
	if err := st.checkRegRead(d); err != nil {
		return err
	}
	var src regState
	if x {
		if err := st.checkRegRead(int(in.Src)); err != nil {
			return err
		}
		src = f.Regs[in.Src]
	} else {
		switch op {
		case ebpf.ALUDiv, ebpf.ALUMod:
			if in.Imm == 0 {
				return errf(KindOther, "div by zero")
			}
		case ebpf.ALULsh, ebpf.ALURsh, ebpf.ALUArsh:
			width := int32(32)
			if is64 {
				width = 64
			}
			if in.Imm < 0 || in.Imm >= width {
				return errf(KindOther, "invalid shift %d", in.Imm)
			}
		}
		if is64 {
			src = constScalar(uint64(int64(in.Imm)))
		} else {
			src = constScalar(uint64(uint32(in.Imm)))
		}
	}
	dst := &f.Regs[d]
	if dst.Type == Scalar && src.Type == Scalar {
		dst.Origin = join(dst.Origin, src.Origin)
		id, link, off := w.linkAfterALU(dst, &src, op, is64)
		if (op == ebpf.ALUDiv || op == ebpf.ALUMod) && !w.c.tracksDivMod() || op == ebpf.ALUXor && !w.c.tracksXor() {
			dst.Var = unknownResult(is64)
		} else if in.Off == 1 && (op == ebpf.ALUDiv || op == ebpf.ALUMod) {
			dst.Var = scalar.ALUSigned(op, dst.Var, src.Var, is64)
		} else {
			dst.Var = scalar.ALUWith(op, dst.Var, src.Var, is64, w.c.since(6, 12))
		}
		dst.ID, dst.Link, dst.Off = id, link, off
		return nil
	}
	return w.ptrALU(st, d, op, is64, src)
}

// isKnown reports whether r holds one value, which needs no link to be
// tracked.
func isKnown(r *regState) bool {
	_, ok := r.Var.IsConst()
	return ok
}

// unknownResult is the scalar an operation yields that the verifier does not
// track: anything, zero-extended from 32 bits for a 32-bit operation.
func unknownResult(is64 bool) scalar.Scalar {
	if is64 {
		return scalar.Unknown()
	}
	return scalar.ZeroExt(4)
}

// mov runs a MOV, with or without sign extension.
func (w *walker) mov(st *verifierState, in *ebpf.Instruction, is64, x bool) error {
	f := st.cur()
	d := int(in.Dst)
	if !x {
		if is64 {
			f.Regs[d] = constScalar(uint64(int64(in.Imm)))
		} else {
			f.Regs[d] = constScalar(uint64(uint32(in.Imm)))
		}
		return nil
	}
	s := int(in.Src)
	if err := st.checkRegRead(s); err != nil {
		return err
	}
	src := f.Regs[s]
	switch in.Off {
	case 0:
		if is64 {
			if src.Type == Scalar && src.ID == 0 && !isKnown(&src) && w.c.linksScalars() && d != s {
				src.ID = w.newID()
				f.Regs[s].ID = src.ID
			}
			f.Regs[d] = src
			return nil
		}
		if src.isPtr() {
			if !w.c.privileged {
				return errf(KindPointerArith, "R%d partial copy of pointer", s)
			}
			f.Regs[d] = regState{Type: Scalar, Var: scalar.ZeroExt(4)}
			return nil
		}
		res := regState{Type: Scalar, Var: scalar.ALU(ebpf.ALUMov, src.Var, src.Var, false), Origin: src.Origin}
		if src.Var.UMax <= math.MaxUint32 && w.c.linksSubregCopies() {
			// The copy is the source itself, so they stay linked.
			if src.ID == 0 && !isKnown(&src) && d != s {
				src.ID = w.newID()
				f.Regs[s].ID = src.ID
			}
			res.ID, res.Link, res.Off = src.ID, src.Link, src.Off
		}
		f.Regs[d] = res
	case 8, 16, 32:
		if src.isPtr() {
			if !w.c.privileged {
				return errf(KindPointerArith, "R%d sign extension part of pointer", s)
			}
			f.Regs[d] = unknownScalar()
			return nil
		}
		f.Regs[d] = regState{Type: Scalar, Var: scalar.Movsx(src.Var, int(in.Off), is64), Origin: src.Origin}
	default:
		return notImpl("address space cast")
	}
	return nil
}

// checkSaneOffset applies the kernel's limits to the scalar that is added to
// a pointer, and to the pointer's resulting fixed offset.
func checkSaneOffset(ptr *regState, s scalar.Scalar) error {
	name := typeName(ptr)
	if c, ok := s.IsConst(); ok {
		if v := int64(c); v >= maxVarOff || v <= -maxVarOff {
			return errf(KindPointerArith, "math between %s pointer and %d is not allowed", name, v)
		}
		return nil
	}
	if s.SMin < 0 && (s.SMin == math.MinInt64 || s.SMin+maxVarOff < 0) {
		return errf(KindPointerArith, "math between %s pointer and register with unbounded min value is not allowed", name)
	}
	if s.SMin >= maxVarOff {
		return errf(KindPointerArith, "value %d makes %s pointer be out of bounds", s.SMin, name)
	}
	return nil
}

// ptrALU runs a binary ALU operation where at least one operand is a pointer.
// dst is the destination register and src the second operand.
func (w *walker) ptrALU(st *verifierState, d int, op ebpf.ALUOp, is64 bool, src regState) error {
	f := st.cur()
	dst := f.Regs[d]
	// The offset ends up in the bounds of the pointer.
	dst.needExact()
	src.needExact()
	// Linux 7.4 lets a privileged program make a number of a pointer with
	// any operation but add and subtract.
	if w.c.since(7, 4) && w.c.privileged && op != ebpf.ALUAdd && op != ebpf.ALUSub && (!dst.isPtr() || !src.isPtr()) {
		if dst.isPtr() {
			return w.ptrToNumber(f, d, &dst, src.Var)
		}
		return w.ptrToNumber(f, d, &src, dst.Var)
	}
	switch {
	case dst.isPtr() && src.isPtr():
		if op == ebpf.ALUSub && w.c.privileged {
			f.Regs[d] = unknownScalar()
			return nil
		}
		return errf(KindPointerArith, "R%d pointer %s pointer prohibited", d, aluString(op))
	case dst.Type == Scalar:
		// scalar op pointer: only scalar += pointer makes a pointer.
		if !is64 {
			if op == ebpf.ALUSub && w.c.privileged && w.c.since(5, 10) {
				f.Regs[d] = regState{Type: Scalar, Var: scalar.ZeroExt(4)}
				return nil
			}
			return errf(KindPointerArith, "R%d 32-bit pointer arithmetic prohibited", d)
		}
		if op == ebpf.ALUSub {
			return errf(KindPointerArith, "R%d tried to subtract pointer from scalar", d)
		}
		off := dst
		if op != ebpf.ALUAdd {
			return ptrOpError(d, op, &src)
		}
		return w.addPtr(f, d, &src, off.Var, op)
	}
	if !is64 {
		if op == ebpf.ALUSub && w.c.privileged && w.c.since(5, 10) {
			f.Regs[d] = regState{Type: Scalar, Var: scalar.ZeroExt(4)}
			return nil
		}
		return errf(KindPointerArith, "R%d 32-bit pointer arithmetic prohibited", d)
	}
	if op != ebpf.ALUAdd && op != ebpf.ALUSub {
		return ptrOpError(d, op, &dst)
	}
	if op == ebpf.ALUSub && dst.Type == PtrToStack {
		return errf(KindPointerArith, "R%d subtraction from stack pointer prohibited", d)
	}
	return w.addPtr(f, d, &dst, src.Var, op)
}

// ptrToNumber stores in register d what an operation other than add and
// subtract makes of the pointer ptr and the number off: a number about which
// nothing is known, with all 64 bits also after a 32-bit operation. The
// pointer must be one that arithmetic is allowed on at all.
func (w *walker) ptrToNumber(f *funcState, d int, ptr *regState, off scalar.Scalar) error {
	switch ptr.Type {
	case PtrToBTFID, PtrToFunc:
	case PtrToFlowKeys:
		if _, ok := off.IsConst(); !ok {
			return errf(KindPointerArith, "R%d pointer arithmetic on flow_keys prohibited", d)
		}
	default:
		if err := ptrTypeError(d, ptr); err != nil {
			return err
		}
	}
	f.Regs[d] = unknownScalar()
	return nil
}

// ptrOpError is the error for an operation other than add and subtract on a
// pointer.
func ptrOpError(d int, op ebpf.ALUOp, ptr *regState) error {
	if err := ptrTypeError(d, ptr); err != nil {
		return err
	}
	switch op {
	case ebpf.ALUAnd, ebpf.ALUOr, ebpf.ALUXor:
		return errf(KindPointerArith, "R%d bitwise operator %s on pointer prohibited", d, aluString(op))
	}
	return errf(KindPointerArith, "R%d pointer arithmetic with %s operator prohibited", d, aluString(op))
}

// ptrTypeError rejects the pointer types that allow no arithmetic.
func ptrTypeError(d int, ptr *regState) error {
	if ptr.kernelObject() {
		return notImpl("pointer arithmetic on a pointer to a kernel object")
	}
	switch ptr.Type {
	case PtrToMapValueOrNull, PtrToMemOrNull, PtrToBTFIDOrNull,
		PtrToSockCommonOrNull, PtrToSocketOrNull, PtrToTCPSockOrNull:
		return errf(KindPointerArith, "R%d pointer arithmetic on %s prohibited, null-check it first", d, typeName(ptr))
	case ConstPtrToMap, PtrToPacketEnd, PtrToFunc, PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		return errf(KindPointerArith, "R%d pointer arithmetic on %s prohibited", d, typeName(ptr))
	case PtrToInsn:
		return notImpl("pointer arithmetic on a jump table entry")
	}
	return nil
}

// addPtr stores in register d the pointer ptr moved by off, added or
// subtracted.
func (w *walker) addPtr(f *funcState, d int, ptr *regState, off scalar.Scalar, op ebpf.ALUOp) error {
	if ptr.kernelObject() && ptr.movable() {
		if _, ok := off.IsConst(); !ok {
			return notImpl("pointer to a kernel object moved by a number that is not constant")
		}
	} else if err := ptrTypeError(d, ptr); err != nil {
		return err
	}
	if _, ok := off.IsConst(); !ok && ptr.Type == PtrToFlowKeys && w.c.since(5, 15) {
		return errf(KindPointerArith, "R%d pointer arithmetic on flow_keys prohibited", d)
	}
	if err := checkSaneOffset(ptr, off); err != nil {
		return err
	}
	r := *ptr
	packet := r.Type == PtrToPacket || r.Type == PtrToPacketMeta
	if packet && w.c.rangeByUMax() {
		r.PktOff = scalar.PtrALU(op, r.PktOff, off)
	}
	if c, ok := off.IsConst(); ok {
		delta := int64(c)
		if op == ebpf.ALUSub {
			delta = -delta
		}
		nOff := int64(r.Off) + delta
		if nOff >= maxVarOff || nOff <= -maxVarOff {
			return errf(KindPointerArith, "%s pointer offset %d is not allowed", typeName(ptr), nOff)
		}
		r.Off = int32(nOff)
		f.Regs[d] = r
		return nil
	}
	r.Var = scalar.ALU(op, r.Var, off, true)
	if packet {
		r.ID = w.newID()
		r.Range = 0
		// Linux 7.1 and 7.2 keep the range when a number that cannot
		// be negative is subtracted.
		if op != ebpf.ALUSub || off.SMin < 0 {
			r.PktRange = 0
		}
	}
	f.Regs[d] = r
	return nil
}
