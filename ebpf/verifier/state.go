package verifier

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

// numRegs is the number of eBPF registers, R0 to R10.
const numRegs = 11

// regState is what the verifier knows about one register or one spilled
// stack value.
type regState struct {
	// Type is the kind of value. NotInit means the register is unreadable.
	Type ValueType

	// Var is the value of a Scalar. For a pointer it is the variable part
	// of the offset, on top of Off; a constant zero when the offset is
	// fixed.
	Var scalar.Scalar

	// Off is the fixed part of a pointer's offset.
	Off int32

	// ID ties registers that share a fate: the copies of one map lookup
	// result, which a null check resolves together, and the packet
	// pointers that one bounds check against pkt_end covers. Zero is no
	// relation.
	ID uint32

	// Cut marks a scalar on the stack that a store of fewer bytes than the
	// value has cut short, so that a load of it is not linked to the slot.
	Cut bool

	// Ref is the reference a pointer holds: the ID of the acquisition
	// that a release helper must end, shared by every copy of the pointer
	// and by the pointers derived from it. Zero is none.
	Ref uint32

	// Map is the map a ConstPtrToMap, PtrToMapValue(OrNull) or
	// PtrToMapKey belongs to.
	Map *MapSpec

	// Inner marks a ConstPtrToMap that a lookup in a map of maps found:
	// Map is then the template of the inner maps, not a map the program
	// names.
	Inner bool

	// Range is the number of bytes beyond the pointer, including Off,
	// that a comparison with pkt_end has proven valid. It is the "r=" of
	// the kernel's log.
	Range int

	// PktOff is the whole offset of a packet pointer, Var and Off together,
	// as Linux 7.1 and 7.2 bound it. It is tracked for those releases only
	// (see [config.rangeByUMax]) and is the constant 0 otherwise.
	PktOff scalar.Scalar

	// PktRange is the Range that Linux 7.1 and 7.2 record, counted from the
	// start of the packet: the upper bound of PktOff of the pointer that
	// was compared with pkt_end.
	PktRange uint64

	// MemSize is the size of the memory a PtrToMem(OrNull) points to.
	MemSize int

	// ReadOnly marks a PtrToMem the program may only read.
	ReadOnly bool

	// Dyn is the ID of the dynptr that a slice of its memory came from. The
	// slice stops being usable when that dynptr is destroyed. Zero is none.
	Dyn uint32

	// DynPkt marks a slice of a dynptr over packet data, which every call
	// that changes the packet invalidates, as it does packet pointers.
	DynPkt bool

	// Alloc marks a PtrToMem(OrNull) that bpf_ringbuf_reserve returned,
	// the memory that bpf_ringbuf_submit and bpf_ringbuf_discard take
	// back. A slice of a dynptr is memory too, but not this kind.
	Alloc bool

	// BTFID is the BTF type ID of a PtrToBTFID(OrNull).
	BTFID uint32

	// BTFKernel says that BTFID is a type of the kernel's BTF, which is
	// what a tracing or LSM program's context and a load through such a
	// pointer give. Other BTF pointers, such as a kernel symbol's, name a
	// type of the program's own BTF.
	BTFKernel bool

	// BTFWalked marks a BTF pointer that a load through another BTF
	// pointer produced.
	BTFWalked bool

	// BTFTrusted marks a BTF pointer that the kernel vouches for without a
	// reference: the result of bpf_get_current_task_btf, and with BTFWalked
	// also a pointer that [walker.vouches] accepted. A pointer that holds a
	// reference is told by Ref instead.
	BTFTrusted bool

	// BTFUntrusted marks a BTF pointer that a load from a kptr field or
	// bpf_task_pt_regs gave, or a load through such a pointer: the program
	// may read through it and does not own the object.
	BTFUntrusted bool

	// BTFGuarded marks a BTFUntrusted pointer that a load from a referenced
	// kptr field gave to a program that cannot sleep. The kernel keeps such
	// an object until the program ends, so the program may acquire it.
	BTFGuarded bool

	// BTFPercpu marks the address of a per-CPU variable of the type BTFID,
	// which a program cannot use before bpf_per_cpu_ptr or bpf_this_cpu_ptr
	// turns it into a pointer to one CPU's copy.
	BTFPercpu bool

	// BTFCopy marks a pointer to one CPU's copy of a per-CPU variable that
	// is a struct: the program may read its fields.
	BTFCopy bool

	// BTFWeak marks a PtrToBTFIDOrNull whose null check the kernels do
	// not all ask for, or that no oracle run covers: a program that
	// loads through it before the check is not judged.
	BTFWeak bool

	// Frame is the call frame a PtrToStack points into.
	Frame int

	// Link says how a Scalar with an ID relates to the other scalars that
	// share it. For a Link other than linkEqual, Off is the constant that
	// the relation adds.
	Link linkKind

	// Origin tells which stored states a Scalar was computed from, nil for
	// none. A stored scalar without one counts in full when states are
	// compared.
	Origin *origin
}

// unknownScalar is a scalar of any value.
func unknownScalar() regState {
	return regState{Type: Scalar, Var: scalar.Unknown()}
}

// constScalar is a scalar of exactly v.
func constScalar(v uint64) regState {
	return regState{Type: Scalar, Var: scalar.Const(v)}
}

// notInit is a register that holds nothing readable.
func notInit() regState { return regState{} }

// newPtr is a pointer of type t at a fixed offset off.
func newPtr(t ValueType, off int32) regState {
	return regState{Type: t, Off: off, Var: scalar.Const(0)}
}

// isPtr reports whether r is a pointer of any kind.
func (r *regState) isPtr() bool { return r.Type >= PtrToCtx }

// sizedUnknown is an unknown scalar zero-extended from size bytes.
func sizedUnknown(size int) scalar.Scalar {
	if size >= 8 || size <= 0 {
		return scalar.Unknown()
	}
	m := uint64(1)<<(8*uint(size)) - 1
	s := scalar.Scalar{
		Var:  scalar.Tnum{Mask: m},
		SMin: 0, SMax: int64(m),
		UMin: 0, UMax: m,
		S32Min: math.MinInt32, S32Max: math.MaxInt32,
		U32Min: 0, U32Max: math.MaxUint32,
	}
	if size < 4 {
		s.S32Max = int32(m)
		s.U32Max = uint32(m)
	}
	return s
}

// String renders r in the style of the kernel's verifier log.
func (r regState) String() string {
	switch r.Type {
	case NotInit:
		return "?"
	case Scalar:
		return "scalar(" + scalarDetails(r.Var) + ")"
	case PtrToStack:
		if r.Frame > 0 {
			return fmt.Sprintf("fp[%d]%+d%s", r.Frame, r.Off, varOffString(r))
		}
		if r.Off == 0 && r.Var.Var.Mask == 0 {
			return "fp"
		}
		return fmt.Sprintf("fp%+d%s", r.Off, varOffString(r))
	}
	var parts []string
	if r.ID != 0 {
		parts = append(parts, fmt.Sprintf("id=%d", r.ID))
	}
	if r.Off != 0 {
		parts = append(parts, fmt.Sprintf("off=%d", r.Off))
	}
	switch r.Type {
	case ConstPtrToMap, PtrToMapValue, PtrToMapValueOrNull, PtrToMapKey:
		if r.Map != nil {
			parts = append(parts, fmt.Sprintf("map=%s,ks=%d,vs=%d", r.Map.Name, r.Map.KeySize, r.Map.ValueSize))
		}
	case PtrToPacket, PtrToPacketMeta:
		parts = append(parts, fmt.Sprintf("r=%d", r.Range))
	case PtrToMem, PtrToMemOrNull:
		parts = append(parts, fmt.Sprintf("sz=%d", r.MemSize))
	case PtrToBTFID, PtrToBTFIDOrNull:
		parts = append(parts, fmt.Sprintf("btf_id=%d", r.BTFID))
	}
	if v := varOffDetails(r.Var); v != "" {
		parts = append(parts, v)
	}
	return ptrNames[r.Type] + "(" + strings.Join(parts, ",") + ")"
}

var ptrNames = map[ValueType]string{
	PtrToCtx:            "ctx",
	ConstPtrToMap:       "map_ptr",
	PtrToMapValue:       "map_value",
	PtrToMapValueOrNull: "map_value_or_null",
	PtrToMapKey:         "map_key",
	PtrToPacketMeta:     "pkt_meta",
	PtrToPacket:         "pkt",
	PtrToPacketEnd:      "pkt_end",
	PtrToMem:            "mem",
	PtrToMemOrNull:      "mem_or_null",
	PtrToBTFID:          "ptr_",
	PtrToBTFIDOrNull:    "ptr_or_null_",
	PtrToFunc:           "func",
	PtrToTPBuffer:       "tp_buffer",
	PtrToFlowKeys:       "flow_keys",
	PtrToInsn:           "insn",

	PtrToSockCommon:       "sock_common",
	PtrToSockCommonOrNull: "sock_common_or_null",
	PtrToSocket:           "sock",
	PtrToSocketOrNull:     "sock_or_null",
	PtrToTCPSock:          "tcp_sock",
	PtrToTCPSockOrNull:    "tcp_sock_or_null",
}

func varOffString(r regState) string {
	if v := varOffDetails(r.Var); v != "" {
		return "(" + v + ")"
	}
	return ""
}

// varOffDetails renders the variable offset of a pointer, or "" when the
// offset is fixed.
func varOffDetails(s scalar.Scalar) string {
	if v, ok := s.IsConst(); ok && v == 0 {
		return ""
	}
	return scalarDetails(s)
}

// scalarDetails lists what is known about s beyond "anything".
func scalarDetails(s scalar.Scalar) string {
	if v, ok := s.IsConst(); ok {
		return fmt.Sprintf("imm=%d", int64(v))
	}
	var parts []string
	if s.SMin != math.MinInt64 {
		parts = append(parts, fmt.Sprintf("smin=%d", s.SMin))
	}
	if s.SMax != math.MaxInt64 {
		parts = append(parts, fmt.Sprintf("smax=%d", s.SMax))
	}
	if s.UMin != 0 {
		parts = append(parts, fmt.Sprintf("umin=%d", s.UMin))
	}
	if s.UMax != math.MaxUint64 {
		parts = append(parts, fmt.Sprintf("umax=%d", s.UMax))
	}
	if s.Var.Mask != math.MaxUint64 {
		parts = append(parts, fmt.Sprintf("var_off=(%#x; %#x)", s.Var.Value, s.Var.Mask))
	}
	return strings.Join(parts, ",")
}

// funcState is one call frame.
type funcState struct {
	// Regs are R0 to R10.
	Regs [numRegs]regState

	// Stack is the frame's stack.
	Stack stackState

	// CallSite is the instruction that called this frame, -1 for the main
	// program.
	CallSite int

	// Frame is the frame's depth, 0 for the main program.
	Frame int

	// Subprog is the index of the subprogram the frame runs.
	Subprog int

	// Callback marks a frame that a helper such as bpf_loop called. Its
	// exit returns to the call, which may run it again.
	Callback bool

	// CallbackDepth counts the callback iterations that this frame has
	// walked since its last call of the helper went on past it.
	CallbackDepth int

	// Loops are the loops with ranges that the frame is in, the outermost
	// first, see [walker.enterLoops].
	Loops []*loopEntry
}

// newFuncState returns a frame with R10 set to the frame pointer and every
// other register uninitialised.
func newFuncState(frame, callSite, subprog, stackLimit int, strict bool) *funcState {
	f := &funcState{
		Stack:    newStack(stackLimit, strict),
		CallSite: callSite,
		Frame:    frame,
		Subprog:  subprog,
	}
	f.Regs[10] = newPtr(PtrToStack, 0)
	f.Regs[10].Frame = frame
	return f
}

func (f *funcState) clone() *funcState {
	c := *f
	c.Stack = f.Stack.clone()
	c.Loops = slices.Clone(f.Loops)
	return &c
}

// verifierState is the state of one path through the program.
type verifierState struct {
	// Frames are the call frames, the main program first.
	Frames []*funcState

	// Cur is the index of the running frame.
	Cur int

	// InsnIdx is the instruction the path is about to run.
	InsnIdx int

	// Parent is the state this one was forked from, for the later walk
	// of the pruning cache.
	Parent *verifierState

	// Lock is the spin lock the path holds.
	Lock heldLock

	// MayGotoDepth counts the may_goto instructions the path has passed
	// without jumping, which tells the iterations of a may_goto loop apart.
	MayGotoDepth int

	// Extra marks a path that Linux before 6.6 does not walk: one past a
	// callback that never ran, or into its second iteration.
	Extra bool

	// Forgot marks a path on which the walk gave up a value that the kernel
	// may or may not keep, see walker.nestedLoops.
	Forgot bool

	// Speculative marks a path the CPU may only run speculatively. Unused.
	Speculative bool

	// Refs are the references the path holds, in the order it acquired
	// them.
	Refs []heldRef
}

// heldRef is a reference that the program acquired and must release.
type heldRef struct {
	// ID is the reference, as the pointers holding it carry it in Ref.
	ID uint32

	// Insn is the instruction that acquired it.
	Insn int
}

// acquire records a new reference taken at instruction insn.
func (s *verifierState) acquire(id uint32, insn int) {
	s.Refs = append(s.Refs, heldRef{ID: id, Insn: insn})
}

// holds reports whether the path holds reference id.
func (s *verifierState) holds(id uint32) bool {
	for _, r := range s.Refs {
		if r.ID == id {
			return true
		}
	}
	return false
}

// dropRef forgets reference id, as a null check that finds the pointer
// null does.
func (s *verifierState) dropRef(id uint32) {
	for i, r := range s.Refs {
		if r.ID == id {
			s.Refs = append(s.Refs[:i:i], s.Refs[i+1:]...)
			return
		}
	}
}

// release ends reference id: it is dropped and every pointer that holds
// it, in a register or spilled, becomes unusable. Privileged programs may
// still move the old value around as a number; for the others the kernel
// leaves nothing readable.
func (s *verifierState) release(id uint32, privileged bool) {
	s.dropRef(id)
	// The dynptrs that hold the reference end with it: the original and
	// its clones.
	for _, f := range s.Frames {
		for slot, o := range f.Stack.objs {
			if o.Dyn != 0 && o.Ref == id {
				f.Stack.clearSlot(slot)
			}
		}
	}
	s.eachReg(func(r *regState) bool {
		if r.Ref != id || !r.isPtr() {
			return false
		}
		if privileged {
			*r = unknownScalar()
		} else {
			*r = notInit()
		}
		return true
	})
}

// newVerifierState returns the state at the start of the main program.
func newVerifierState(stackLimit int, strict bool) *verifierState {
	return &verifierState{Frames: []*funcState{newFuncState(0, -1, 0, stackLimit, strict)}}
}

// cur returns the running frame.
func (s *verifierState) cur() *funcState { return s.Frames[s.Cur] }

// clone returns a deep copy. The copy shares nothing mutable with s; its
// Parent is s.Parent.
func (s *verifierState) clone() *verifierState {
	c := *s
	c.Refs = append([]heldRef(nil), s.Refs...)
	c.Frames = make([]*funcState, len(s.Frames))
	for i, f := range s.Frames {
		c.Frames[i] = f.clone()
	}
	return &c
}

// checkRegRead rejects a read of register r that holds nothing.
func (s *verifierState) checkRegRead(r int) error {
	if r < 0 || r >= numRegs {
		return &Error{Insn: -1, Msg: fmt.Sprintf("R%d is invalid", r), Kind: KindStructure}
	}
	if s.cur().Regs[r].Type == NotInit {
		return &Error{Insn: -1, Msg: fmt.Sprintf("R%d !read_ok", r), Kind: KindUninit}
	}
	return nil
}

// covers reports whether every behaviour of cur has already been explored
// from old, so the walk may stop at cur.
//
// A NotInit register in old covers any register in cur: the walk from old
// finished without rejecting, so it never read that register before
// overwriting it. Scalars cover when contained; pointers cover when type,
// map, fixed offset and the rest agree, the variable offset is contained
// and cur has proven at least as much packet range. IDs relate registers:
// old registers that share an ID must share one in cur too, so the map
// goes from an old ID to a cur ID and must be a function. A cur that
// separates registers old related is not covered; a cur that relates more
// is.
//
// Unless exact is set, a scalar of old that no safety check relied on covers
// every scalar. That needs all paths from old to have ended.
func (old *verifierState) covers(cur *verifierState, exact bool) bool {
	if len(old.Frames) != len(cur.Frames) || old.Cur != cur.Cur || len(old.Refs) != len(cur.Refs) {
		return false
	}
	ids := map[uint32]uint32{}
	for i, of := range old.Frames {
		cf := cur.Frames[i]
		if of.CallSite != cf.CallSite || of.Subprog != cf.Subprog || of.Frame != cf.Frame ||
			of.CallbackDepth > cf.CallbackDepth {
			// A frame with fewer iterations behind it has more ahead.
			return false
		}
		for r := range of.Regs {
			if (exact || !of.Regs[r].replaceable(&cf.Regs[r])) && !regCovers(&of.Regs[r], &cf.Regs[r], ids) {
				return false
			}
		}
		if !of.Stack.covers(&cf.Stack, ids, exact) {
			return false
		}
	}
	// The references must match one to one, in order, under the same
	// renaming as the pointers that hold them.
	for i, r := range old.Refs {
		if !idCovers(r.ID, cur.Refs[i].ID, ids) {
			return false
		}
	}
	return lockCovers(old.Lock, cur.Lock, ids)
}

// idCovers records that old ID o stands for cur ID c.
func idCovers(o, c uint32, ids map[uint32]uint32) bool {
	if o == 0 {
		return true
	}
	if c == 0 {
		return false
	}
	if m, ok := ids[o]; ok {
		return m == c
	}
	ids[o] = c
	return true
}

// sameMap reports whether a and b are the same map. Two maps of the same
// shape are not: they may differ in the template of their inner maps, in a
// lock or in frozen contents, which later instructions depend on. Every
// register names its map by the entry in the program's map list.
func sameMap(a, b *MapSpec) bool { return a == b }

// sliceCovers reports whether the dynptr that cur's slice came from relates to
// it as old's does: a slice that a later event may invalidate is not covered
// by one that survives it.
func sliceCovers(old, cur *regState, ids map[uint32]uint32) bool {
	return (old.Dyn == 0) == (cur.Dyn == 0) && old.DynPkt == cur.DynPkt && idCovers(old.Dyn, cur.Dyn, ids)
}

// regCovers reports whether everything cur may hold is explored from old.
func regCovers(old, cur *regState, ids map[uint32]uint32) bool {
	if old.Type == NotInit {
		return true
	}
	if old.Type != cur.Type {
		return false
	}
	if old.Type == Scalar {
		if !cur.Var.Within(old.Var) || cur.Cut && !old.Cut {
			return false
		}
		if old.ID == 0 {
			return true
		}
		return idCovers(old.ID, cur.ID, ids) && old.Link == cur.Link && old.Off == cur.Off
	}
	if old.Off != cur.Off || !cur.Var.Within(old.Var) {
		return false
	}
	if (old.Ref == 0) != (cur.Ref == 0) || !idCovers(old.Ref, cur.Ref, ids) {
		return false
	}
	switch old.Type {
	case PtrToStack:
		return old.Frame == cur.Frame
	case PtrToMapValue:
		// The ID of a pointer to a value with a spin lock names the
		// lock it may take or release.
		return sameMap(old.Map, cur.Map) && (old.Map == nil || !old.Map.HasSpinLock || idCovers(old.ID, cur.ID, ids))
	case ConstPtrToMap:
		return old.Inner == cur.Inner && sameMap(old.Map, cur.Map)
	case PtrToMapKey, PtrToInsn:
		return sameMap(old.Map, cur.Map)
	case PtrToMapValueOrNull:
		return sameMap(old.Map, cur.Map) && idCovers(old.ID, cur.ID, ids)
	case PtrToPacket, PtrToPacketMeta:
		// PktOff must be equal, not merely contained: the range that a
		// comparison records from one pointer depends on how far apart
		// the upper bounds of the pointers are.
		return cur.Range >= old.Range && cur.PktRange >= old.PktRange && cur.PktOff == old.PktOff &&
			idCovers(old.ID, cur.ID, ids)
	case PtrToMem:
		return old.MemSize == cur.MemSize && old.ReadOnly == cur.ReadOnly && old.Alloc == cur.Alloc &&
			sliceCovers(old, cur, ids)
	case PtrToMemOrNull:
		return old.MemSize == cur.MemSize && old.Alloc == cur.Alloc && idCovers(old.ID, cur.ID, ids) &&
			old.ReadOnly == cur.ReadOnly && sliceCovers(old, cur, ids)
	case PtrToBTFID:
		return old.BTFID == cur.BTFID && old.BTFKernel == cur.BTFKernel && old.BTFWalked == cur.BTFWalked &&
			old.BTFTrusted == cur.BTFTrusted && old.BTFUntrusted == cur.BTFUntrusted && old.BTFGuarded == cur.BTFGuarded &&
			old.BTFPercpu == cur.BTFPercpu && old.BTFCopy == cur.BTFCopy
	case PtrToBTFIDOrNull:
		return old.BTFID == cur.BTFID && old.BTFKernel == cur.BTFKernel && old.BTFWalked == cur.BTFWalked &&
			old.BTFTrusted == cur.BTFTrusted && old.BTFUntrusted == cur.BTFUntrusted && old.BTFGuarded == cur.BTFGuarded &&
			old.BTFPercpu == cur.BTFPercpu && old.BTFCopy == cur.BTFCopy && old.BTFWeak == cur.BTFWeak && idCovers(old.ID, cur.ID, ids)
	case PtrToSockCommonOrNull, PtrToSocketOrNull, PtrToTCPSockOrNull:
		return idCovers(old.ID, cur.ID, ids)
	}
	return true
}
