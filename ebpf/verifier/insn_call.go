package verifier

import (
	"bytes"
	"math"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
	"github.com/tehmaze/bpf/kernel"
)

// call runs a CALL instruction.
func (w *walker) call(st *verifierState, in *ebpf.Instruction, pc int) error {
	switch in.Src {
	case ebpf.CallHelper:
		return w.callHelper(st, in)
	case ebpf.CallPseudo:
		return w.callLocal(st, in, pc)
	case ebpf.CallKfunc:
		st.cur().needArgs()
		if w.inTimer && w.p.sleepable() {
			return notImpl("kfunc call in a timer callback of a sleepable program")
		}
		return w.callKfunc(st, in, pc)
	}
	return notImpl("call with source %d", in.Src)
}

// callLocal runs a bpf-to-bpf call: it pushes a frame for the callee.
func (w *walker) callLocal(st *verifierState, in *ebpf.Instruction, pc int) error {
	if len(st.Frames) >= w.lim.frames {
		return errf(KindLimit, "the call stack of %d frames is too deep", len(st.Frames)+1)
	}
	target := pc + 1 + int(in.Imm)
	if len(st.Refs) > 0 {
		// Which releases let references cross a call, and how they
		// account for them, is not modelled.
		return notImpl("call with references held")
	}

	if gf := w.globals[target]; gf != nil {
		if w.inTimer && w.p.sleepable() {
			return notImpl("global function call in a timer callback of a sleepable program")
		}
		return w.callGlobal(st, gf, pc)
	}
	caller := st.cur()
	callee := newFuncState(len(st.Frames), pc, w.g.sub[target], w.lim.stack, !w.c.privileged)
	copy(callee.Regs[1:6], caller.Regs[1:6])
	st.Frames = append(st.Frames, callee)
	st.Cur++
	st.InsnIdx = target
	return nil
}

// rejectsScalarNullMem reports whether the target kernel refuses a scalar
// other than zero for an argument that may be a NULL pointer. Linux 6.6 to
// 6.18 and 7.2 on do; the releases in between and before accept it.
func (c *config) rejectsScalarNullMem() bool {
	v := c.features.Kernel()
	if v.IsZero() {
		return true
	}
	at := func(major, minor uint16) bool { return v.AtLeast(bpf.KernelVersion{Major: major, Minor: minor}) }
	return at(6, 6) && !at(6, 19) || at(7, 2)
}

// constArrayKey reports whether a lookup in the array m with the key that
// register key points at is known to find an element: from Linux 6.18 a
// constant key on the stack that is below the array's size makes the result
// non-null.
func (w *walker) constArrayKey(st *verifierState, key *regState, m *MapSpec) bool {
	if m == nil || !w.c.since(6, 18) || key.Type != PtrToStack || m.KeySize != 4 {
		return false
	}
	if m.Type != maps.TypeArray && m.Type != maps.TypePerCPUArray {
		return false
	}
	if c, ok := key.Var.IsConst(); !ok || c != 0 || key.Frame < 0 || key.Frame >= len(st.Frames) {
		return false
	}
	stk := &st.Frames[key.Frame].Stack
	off := int(key.Off)
	if off%slotSize == -4 && stk.zeroWord(off) {
		// In the upper half of a slot any four zero bytes are the key 0.
		return m.MaxEntries > 0
	}
	// In the lower half the key must be a spill of exactly its size.
	if off%slotSize != 0 || off >= 0 || -off > stk.limit {
		return false
	}
	slot := stk.slotOf(off)
	v := stk.spills[slot]
	if v == nil || stk.sizes[slot] != 4 {
		return false
	}
	c, ok := v.Var.IsConst()
	if v.Type != Scalar || !ok || c >= uint64(m.MaxEntries) {
		return false
	}
	v.need()
	return true
}

// mapFlagInnerMap is BPF_F_INNER_MAP: the template of the inner maps of a
// map of maps stands for maps of any size.
const mapFlagInnerMap = 1 << 12

// innerLookup reports whether a lookup in an inner map of a map of maps is
// known to find an element. For a template of a fixed size it is as in a
// top-level array. For one of any size (BPF_F_INNER_MAP) the oracle has
// Linux 5.10 to 6.18 and 7.1 on refuse the value of an array lookup that was
// read without a null check, and 6.19 and 7.0 accept it, which is left open.
func (w *walker) innerLookup(st *verifierState, key *regState, m *MapSpec) (bool, error) {
	if m.Flags&mapFlagInnerMap == 0 {
		return w.constArrayKey(st, key, m), nil
	}
	if w.c.since(6, 19) && !w.c.since(7, 1) {
		return false, notImpl("lookup in an inner map of any size on Linux 6.19 and 7.0")
	}
	return false, nil
}

// changesMap holds the helpers that a program may not call on a map that it
// can only read (BPF_F_RDONLY_PROG). The kernels from 5.4 to 7.3 take
// map_lookup_elem and map_peek_elem on such a map, and all of them on one
// that the program can only write.
var changesMap = map[string]bool{
	"map_update_elem": true,
	"map_delete_elem": true,
	"map_push_elem":   true,
	"map_pop_elem":    true,
}

// typeMismatch is the error for an argument of the wrong type.
func typeMismatch(regno int, r *regState, expected string) error {
	return errf(KindHelper, "R%d type=%s expected=%s", regno, typeName(r), expected)
}

// checkCtxArg checks a context argument: the context as the program got it.
func checkCtxArg(regno int, r *regState) error {
	if r.Type != PtrToCtx {
		return typeMismatch(regno, r, "ctx")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return errf(KindContext, "variable ctx access var_off=%s disallowed", r.Var.Var)
	}
	if r.Off != 0 || c != 0 {
		return errf(KindContext, "dereference of modified ctx ptr R%d off=%d disallowed", regno, r.Off)
	}
	return nil
}

// callHelper runs a call of a kernel helper.
func (w *walker) callHelper(st *verifierState, in *ebpf.Instruction) error {
	id := in.Imm
	if st.Lock.Map != nil && id != helperSpinUnlock && (id != ebpf.HelperKptrXchg || !w.c.since(7, 1)) {
		return errf(KindHelper, "function calls are not allowed while holding a lock")
	}
	if w.p.Type != progs.TypeUnspec && w.c.features.ProgramHelper(w.p.Type, id) == kernel.Absent {
		return errf(KindHelper, "program of this type cannot use helper %s", helperLabel(id))
	}
	if id == helperTailCall && st.inCallback() {
		return notImpl("tail call in a callback")
	}
	if id == helperTailCall && len(st.Refs) > 0 {
		return errf(KindHelper, "tail_call would lead to reference leak")
	}
	if id == helperTailCall && len(w.g.starts) > 1 && !w.c.since(5, 10) {
		return errf(KindHelper, "tail_calls are not allowed in programs with bpf-to-bpf calls")
	}
	if w.c.typeDeniesHelper(w.p.Type, id) {
		return errf(KindHelper, "program of this type cannot use helper %s", helperLabel(id))
	}
	if name, named := ebpf.HelperName(id); named && !w.c.helperAllowed(w.p.Type, name) {
		return errf(KindHelper, "program of this type cannot use helper %s", helperLabel(id))
	} else if err := w.traceHelper(name); named && err != nil {
		return err
	}
	if done, err := w.kptrXchg(st, id); done {
		return err
	}
	if name, _ := ebpf.HelperName(id); helperTypeUnjudged(w.p.Type, name) {
		return notImpl("helper %s in %v programs", helperLabel(id), w.p.Type)
	}
	if err := socketTypeHelper(w.p.Type, id); err != nil {
		return err
	}
	args := *st.cur()
	if done, err := w.sockHelper(st, id); done {
		args.needArgs()
		return err
	}
	if done, err := w.percpuHelper(st, id); done {
		args.needArgs()
		return err
	}
	if done, err := w.dynptrHelper(st, id); done {
		args.needArgs()
		return err
	}
	if id == helperLoop {
		args.needArgs()
		return w.loopHelper(st)
	}
	if done, err := w.lockHelper(st, id); done {
		args.needArgs()
		return err
	}
	if done, err := w.timerHelper(st, id); done {
		args.needArgs()
		return err
	}
	if name, named := ebpf.HelperName(id); named {
		if err := w.timerSleeps(name); err != nil {
			return err
		}
	}
	if id == helperGetLocalStorage {
		args.needArgs()
		return w.localStorageHelper(st)
	}
	proto, ok := w.c.helper(id)
	if !ok {
		if _, named := ebpf.HelperName(id); named {
			return notImpl("helper %s has no prototype", helperLabel(id))
		}
		return errf(KindHelper, "invalid func %s", helperLabel(id))
	}
	if proto.GPLOnly && !w.p.GPL {
		return errf(KindHelper, "cannot call GPL-restricted function from non-GPL compatible program")
	}
	if name := proto.Name; name == "task_storage_get" || name == "task_storage_delete" {
		if err := w.traceHelper(name); err != nil {
			return err
		}
		args.needArgs()
		return w.taskStorageHelper(st, name)
	}
	if proto.Name == "task_pt_regs" {
		args.needArgs()
		return w.taskPtRegs(st)
	}
	for _, a := range proto.Args {
		switch a {
		case ebpf.ArgPtrToFunc, ebpf.ArgPtrToStackOrNull, ebpf.ArgPtrToBTFID:
			if objectHelpers[proto.Name].object != "" {
				continue
			}
			return notImpl("helper %s takes a callback or kernel object", helperLabel(id))
		}
	}
	f := st.cur()
	if (proto.Name == "copy_from_user" || objectHelpers[proto.Name].ima) && !w.p.sleepable() {
		return errf(KindHelper, "helper call might sleep in a non-sleepable prog")
	}
	for i, a := range proto.Args {
		switch a {
		case ebpf.ArgPtrToMapKey, ebpf.ArgPtrToMapValue, ebpf.ArgPtrToUninitMapValue, ebpf.ArgPtrToMem,
			ebpf.ArgPtrToMemOrNull, ebpf.ArgPtrToUninitMem, ebpf.ArgPtrToLong, ebpf.ArgPtrToInt:
			if err := packetArg(proto.Name, &f.Regs[i+1]); err != nil {
				return err
			}
		}
	}
	if changesPacket[proto.Name] && w.c.since(7, 4) {
		// From Linux 7.4 a helper that may move the packet takes no slice
		// of it: the helper would read through the old address.
		for i, a := range proto.Args {
			if a == ebpf.ArgNone || a == ebpf.ArgAnything {
				continue
			}
			if r := &f.Regs[i+1]; r.DynPkt && (r.Type == PtrToMem || r.Type == PtrToMemOrNull) {
				return errf(KindMemAccess, errPacketAccess)
			}
		}
	}
	var (
		m        *MapSpec
		mInner   bool
		key      regState
		memReg   int
		memWrite bool
		nullReg  int
		alloc    = -1
		sizeMax  = uint64(math.MaxUint64)
	)
	for i, a := range proto.Args {
		regno := i + 1
		if a == ebpf.ArgNone {
			continue
		}
		if err := st.checkRegRead(regno); err != nil {
			return err
		}
		r := &f.Regs[regno]
		if a != ebpf.ArgAnything || proto.Name == "set_retval" {
			r.need()
		}
		if done, err := w.objectArg(proto.Name, a, regno, r); done {
			if err != nil {
				return err
			}
			continue
		}
		if r.kernelObject() && (a != ebpf.ArgAnything || !readsKernelObject(proto.Name, r)) {
			return notImpl("helper %s takes a pointer to a kernel object", helperLabel(id))
		}
		if r.Type == PtrToInsn || r.Type == PtrToMapValue && r.Map != nil && r.Map.Type == maps.TypeInsnArray {
			return notImpl("helper %s takes a jump table", helperLabel(id))
		}
		if done, err := w.skStorageArg(st, proto.Name, regno, m); done {
			r.need()
			if err != nil {
				return err
			}
			continue
		}
		if regno == 1 && proto.Name == "get_netns_cookie" {
			r.need()
			// The context argument may be NULL.
			if isZero(r) {
				continue
			}
			a = ebpf.ArgPtrToCtx
		}
		switch a {
		case ebpf.ArgConstMapPtr:
			if r.Type != ConstPtrToMap {
				return typeMismatch(regno, r, "map_ptr")
			}
			m, mInner = r.Map, r.Inner
			if isMapOfMaps(m) && (r.Inner || proto.Name != "map_lookup_elem") {
				return notImpl("helper %s on a map of maps", helperLabel(id))
			}
			if err := w.socketMapUse(proto.Name, m); err != nil {
				return err
			}
			if m != nil && m.Type == maps.TypeStructOps {
				return notImpl("helper %s on a map of struct_ops", helperLabel(id))
			}
			if m != nil && (!mapAllowed(proto.Name, m.Type) || !w.c.mapHelperAllowed(w.p.Type, proto.Name, m.Type)) {
				return errf(KindHelper, "cannot pass map_type %d into func %s", m.Type, helperLabel(id))
			}
		case ebpf.ArgPtrToMapKey, ebpf.ArgPtrToMapValue, ebpf.ArgPtrToUninitMapValue:
			if isMapOfMaps(m) && m.Inner == nil {
				return notImpl("lookup in a map of maps that has no inner map template")
			}
			if a == ebpf.ArgPtrToMapKey {
				key = *r
			}
			if a == ebpf.ArgPtrToMapValue && w.sockMapValue(m, r) {
				continue
			}
			if a == ebpf.ArgPtrToMapValue && m != nil && (m.Type == maps.TypeSockMap || m.Type == maps.TypeSockHash) {
				return typeMismatch(regno, r, "sock_common, sock, tcp_sock, xdp_sock, ptr_, trusted_ptr_")
			}
			if r.Type == PtrToMem && (r.ReadOnly || !w.c.since(6, 6)) {
				// Linux 6.1 and older take no such memory here, and no
				// release takes read-only memory.
				return typeMismatch(regno, r, "fp, pkt, pkt_meta, map_key, map_value")
			}
			size := 0
			if m != nil {
				size = int(m.KeySize)
				if a != ebpf.ArgPtrToMapKey {
					size = int(m.ValueSize)
				}
			}
			if err := w.helperMem(st, regno, size, a == ebpf.ArgPtrToUninitMapValue); err != nil {
				return err
			}
		case ebpf.ArgPtrToLong, ebpf.ArgPtrToInt:
			size := 8
			if a == ebpf.ArgPtrToInt {
				size = 4
			}
			// bpf_check_mtu reads the length it is given before it
			// writes the MTU back, so the length must be set. From 6.1 the
			// write back is checked too: read-only memory is refused.
			write := proto.Name != "check_mtu"
			if w.readsOutput(proto.Name) {
				// Before 6.1 the kernel reads the result first.
				if err := w.helperMem(st, regno, size, false); err != nil {
					return err
				}
			}
			if err := w.helperMem(st, regno, size, write); err != nil {
				return err
			}
			if !write && r.Type != PtrToStack && w.c.since(6, 1) {
				if err := w.helperMem(st, regno, size, true); err != nil {
					return err
				}
			}
			// The result must be aligned to its size wherever it is, also
			// where a load or store need not be.
			if err := w.checkAlignment(r, 0, size, true); err != nil {
				if proto.Name == "check_mtu" {
					return notImpl("unaligned argument of %s", helperLabel(id))
				}
				return err
			}
			if _, isConst := r.Var.IsConst(); r.Type == PtrToStack && !isConst {
				return notImpl("result of %s at a variable stack offset", helperLabel(id))
			}
		case ebpf.ArgPtrToMem, ebpf.ArgPtrToMemOrNull, ebpf.ArgPtrToUninitMem:
			if a == ebpf.ArgPtrToMemOrNull && isZero(r) {
				memReg, nullReg = 0, regno
				continue
			}
			if a == ebpf.ArgPtrToMemOrNull && r.Type == Scalar && !w.c.rejectsScalarNullMem() {
				// Some releases let any scalar through for a pointer that
				// may be NULL. The size that follows must then be zero.
				memReg, nullReg = 0, regno
				continue
			}
			memReg, memWrite = regno, a == ebpf.ArgPtrToUninitMem
			if r.Type == PtrToMapKey {
				// Not even a size of zero fits a key, so the check waits
				// for the size that follows.
				continue
			}
			if err := w.helperMem(st, regno, 0, memWrite); err != nil {
				return err
			}
		case ebpf.ArgConstSize, ebpf.ArgConstSizeOrZero, ebpf.ArgConstAllocSizeOrZero:
			if a == ebpf.ArgConstAllocSizeOrZero {
				memReg = 0
			}
			if nullReg != 0 {
				// A NULL (or scalar) pointer covers no memory, so only a
				// size of zero goes with it.
				if c, ok := st.cur().Regs[regno].Var.IsConst(); !ok || c != 0 || a == ebpf.ArgConstSize {
					n := &st.cur().Regs[nullReg]
					return typeMismatch(nullReg, n, "fp")
				}
				nullReg = 0
				memReg = 0
				continue
			}
			if memWrite && w.readsOutput(proto.Name) {
				// Before 6.1 the kernel reads the bytes it is going to fill,
				// so they must be initialised.
				if err := w.sizeArg(st, regno, a != ebpf.ArgConstSize, memReg, false, &alloc); err != nil {
					return err
				}
			}
			if err := w.sizeArg(st, regno, a != ebpf.ArgConstSize, memReg, memWrite, &alloc); err != nil {
				return err
			}
			sizeMax = st.cur().Regs[regno].Var.UMax
			memReg = 0
		case ebpf.ArgPtrToCtx:
			if err := checkCtxArg(regno, r); err != nil {
				return err
			}
		case ebpf.ArgPtrToStack:
			if r.Type != PtrToStack {
				return typeMismatch(regno, r, "fp")
			}
		case ebpf.ArgPtrToConstStr:
			if err := constStr(regno, r); err != nil {
				return err
			}
		case ebpf.ArgPtrToAllocMem:
			if r.Type != PtrToMem || !r.Alloc {
				expected := "ringbuf_mem"
				if !w.c.since(6, 6) {
					expected = "alloc_mem"
				}
				return typeMismatch(regno, r, expected)
			}
			if c, ok := r.Var.IsConst(); (r.Off != 0 || !ok || c != 0) && w.c.allocMemOffsetChecked() {
				return errf(KindMemAccess, "R%d must have zero offset when passed to release func or trusted arg to kfunc", regno)
			}
		}
	}
	if m != nil && m.Flags&mapFlagRdonlyProg != 0 && changesMap[proto.Name] {
		return errf(KindMemAccess, "write into map forbidden")
	}
	if proto.Name == "set_retval" && w.c.since(7, 2) {
		// Linux 7.2 holds the value, an int, to the range of an errno.
		if f.Regs[1].Type != Scalar {
			return notImpl("pointer passed to bpf_set_retval")
		}
		if v := f.Regs[1].Var; v.S32Min < -4095 || v.S32Max > 0 {
			return errf(KindReturn, "At bpf_set_retval the register R1 has smin=%d smax=%d should have been in [-4095, 0]",
				v.S32Min, v.S32Max)
		}
	}
	if proto.Name == "getsockopt" {
		// The oracle has a refusal that needs the arguments judged but
		// no program that the kernel took.
		return notImpl("accepting a call of %s", helperLabel(id))
	}
	if proto.Name == "snprintf" {
		// The kernel goes on to check the format string against the
		// arguments, which is not modelled.
		return notImpl("format string of helper %s", helperLabel(id))
	}
	if n := proto.Releases; n >= 1 && n <= 5 {
		r := f.Regs[n]
		if r.Ref == 0 || !st.holds(r.Ref) {
			return errf(KindHelper, "R%d must be referenced when passed to release function", n)
		}
		st.release(r.Ref, w.c.privileged)
	}
	if changesPacket[proto.Name] || id == helperTailCall && w.tailCallChangesPacket(st) {
		clearPacketPointers(st)
	}
	for r := 1; r <= 5; r++ {
		f.Regs[r] = notInit()
	}
	switch proto.Ret {
	case ebpf.RetInteger:
		f.Regs[0] = unknownScalar()
		if boundedBySize[proto.Name] {
			w.boundBySize(&f.Regs[0], sizeMax)
		}
	case ebpf.RetVoid:
		f.Regs[0] = notInit()
	case ebpf.RetPtrToMapValueOrNull:
		if m != nil && (m.Type == maps.TypeSockMap || m.Type == maps.TypeSockHash) {
			// A socket map lookup takes a reference to the socket it
			// finds.
			r := newPtr(PtrToSocketOrNull, 0)
			r.ID = w.newID()
			r.Ref = r.ID
			st.acquire(r.Ref, st.InsnIdx)
			f.Regs[0] = r
			return nil
		}
		r := newPtr(PtrToMapValueOrNull, 0)
		r.Map, r.ID = m, w.newID()
		if proto.Name == "map_lookup_elem" {
			found := false
			if mInner {
				var err error
				if found, err = w.innerLookup(st, &key, m); err != nil {
					return err
				}
			} else {
				found = w.constArrayKey(st, &key, m)
			}
			if found {
				r.Type = PtrToMapValue
				if !m.HasSpinLock {
					// The ID of a value with a lock tells it from the
					// value of another lookup.
					r.ID = 0
				}
			}
		}
		f.Regs[0] = r
	case ebpf.RetPtrToAllocMemOrNull:
		r := newPtr(PtrToMemOrNull, 0)
		r.MemSize, r.ID, r.Alloc = max(alloc, 0), w.newID(), true
		r.Ref = r.ID
		st.acquire(r.Ref, st.InsnIdx)
		f.Regs[0] = r
	case ebpf.RetPtrToSocketOrNull:
		// The lookup takes a reference to the socket it finds, which the
		// program must give back with bpf_sk_release.
		r := newPtr(PtrToSocketOrNull, 0)
		if proto.Name == "skc_lookup_tcp" {
			r.Type = PtrToSockCommonOrNull
		}
		r.ID = w.newID()
		r.Ref = r.ID
		st.acquire(r.Ref, st.InsnIdx)
		f.Regs[0] = r
	case ebpf.RetPtrToBTFID:
		if proto.Name == "get_current_task_btf" {
			return w.currentTask(st)
		}
		return notImpl("helper %s returns a kernel object", helperLabel(id))
	default:
		return notImpl("helper %s returns a kernel object", helperLabel(id))
	}
	return nil
}

// constStr checks a string argument in register regno: a constant offset
// into the value of a frozen, read-only array of one entry, with a NUL byte
// before the end of the value. Anything else is left unjudged, since the
// kernel's refusals are not modelled.
func constStr(regno int, r *regState) error {
	if r.Type != PtrToMapValue || r.Map == nil {
		return notImpl("string argument R%d of type %s", regno, typeName(r))
	}
	m := r.Map
	if m.Type != maps.TypeArray || m.MaxEntries != 1 || m.Flags&mapFlagRdonlyProg == 0 || !m.Frozen || m.Value == nil {
		return notImpl("string argument R%d in a map that is not a frozen read-only array", regno)
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return notImpl("string argument R%d at a variable offset", regno)
	}
	off := int64(r.Off) + int64(c)
	end := min(int64(len(m.Value)), int64(m.ValueSize))
	if off < 0 || off >= end || bytes.IndexByte(m.Value[off:end], 0) < 0 {
		return notImpl("string argument R%d without a NUL in the map value", regno)
	}
	return nil
}

// sizeArg checks the size argument in register regno. When it follows a
// memory argument in memReg, that memory is checked for the largest size the
// register can hold.
func (w *walker) sizeArg(st *verifierState, regno int, zeroOK bool, memReg int, memWrite bool, alloc *int) error {
	r := &st.cur().Regs[regno]
	if r.Type != Scalar {
		return typeMismatch(regno, r, "scalar")
	}
	switch {
	case r.Var.SMin < 0:
		return errf(KindMemAccess, "R%d min value is negative, either use unsigned or 'var &= const'", regno)
	case r.Var.UMin == 0 && !zeroOK:
		// A size that may be zero is as bad as one that is: the kernel
		// refuses it for the helpers that need at least a byte.
		return errf(KindMemAccess, "R%d invalid zero-sized read: u64=[%d,%d]", regno, r.Var.UMin, r.Var.UMax)
	case r.Var.UMax >= maxVarSize:
		return errf(KindMemAccess, "R%d unbounded memory access, use 'var &= const' or 'if (var < const)'", regno)
	}
	if memReg == 0 {
		c, ok := r.Var.IsConst()
		if !ok {
			return errf(KindHelper, "R%d is not a known constant", regno)
		}
		*alloc = int(c)
		return nil
	}
	if r.Var.UMin == 0 && !w.c.since(6, 6) {
		// Older releases check a size that may be zero as zero, too, which
		// is no size for a map key.
		if err := w.helperMem(st, memReg, 0, memWrite); err != nil {
			return err
		}
	}
	return w.helperMem(st, memReg, int(r.Var.UMax), memWrite)
}

// helperMem checks that register regno points to size bytes that a helper
// may read, or write when write is set. A pointer to no bytes must still lie
// within the memory or at its end.
func (w *walker) helperMem(st *verifierState, regno, size int, write bool) error {
	r := &st.cur().Regs[regno]
	switch r.Type {
	case PtrToStack:
		return w.helperStack(st, regno, r, size, write)
	case PtrToMapValue:
		if err := w.checkMapValue(regno, r, 0, size, write); err != nil {
			return err
		}
		return w.kptrUntouched(r, 0, size, "a helper")
	case PtrToMapKey:
		if size == 0 {
			return errf(KindMemAccess, "invalid access to map key, key_size=%d off=%d size=0", mapOf(r).KeySize, r.Off)
		}
		return w.checkMapKey(regno, r, 0, size, write)
	case PtrToPacket, PtrToPacketMeta:
		if write && w.c.since(7, 4) && packetReadOnly(w.p.Type) {
			return errf(KindMemAccess, errPacketAccess)
		}
		if write && !packetWritable(w.p.Type) {
			return errf(KindMemAccess, "cannot write into packet")
		}
		if write && packetWriteUnjudged(w.p.Type) {
			return notImpl("packet write in %v programs", w.p.Type)
		}
		return w.checkPacket(regno, r, 0, size)
	case PtrToMem:
		if write && r.ReadOnly {
			return errf(KindMemAccess, "R%d cannot write into rdonly_mem", regno)
		}
		return w.checkMem(regno, r, 0, size)
	case PtrToCtx:
		if syscallProgram(w.p.Type) {
			return w.syscallHelperMem(regno, r, size)
		}
	case PtrToMapValueOrNull:
		if isMapOfMaps(r.Map) {
			// Linux 5.15 to 7.2 take the result of a lookup in a map of
			// maps, before its null check, as memory the size of the
			// outer value; what is allowed beyond that is not recorded.
			return notImpl("lookup result of a map of maps as helper memory")
		}
	case PtrToBTFID:
		if !write && w.c.since(7, 4) {
			// Linux 7.4 reads a trusted object for a helper after it has
			// checked the access against the struct, which is not
			// modelled.
			return notImpl("kernel object as helper memory")
		}
		if w.trace != nil && w.trace.iter && w.c.since(6, 6) {
			// The kernels from 6.6 on let a helper read some objects.
			return notImpl("kernel object as helper memory in iterator programs")
		}
	}
	return typeMismatch(regno, r, "fp, pkt, pkt_meta, map_key, map_value, mem")
}

// helperStack checks and applies a helper's access to stack memory.
func (w *walker) helperStack(st *verifierState, regno int, r *regState, size int, write bool) error {
	if r.Frame < 0 || r.Frame >= len(st.Frames) {
		return errf(KindMemAccess, "R%d stack frame %d is gone", regno, r.Frame)
	}
	fs := st.Frames[r.Frame]
	lo, hi, variable, err := stackWindow(r, 0)
	if err != nil {
		return err
	}
	if size == 0 && !variable {
		if lo < -int64(fs.Stack.limit) || lo >= 0 {
			return errf(KindMemAccess, "invalid indirect access to stack R%d off=%d size=0", regno, lo)
		}
		return nil
	}
	if lo < -int64(fs.Stack.limit) || hi+int64(max(size, 1)) > 0 {
		if variable {
			return errf(KindMemAccess, "invalid variable-offset indirect access to stack R%d var_off=%s size=%d", regno, r.Var.Var, size)
		}
		return errf(KindMemAccess, "invalid indirect access to stack R%d off=%d size=%d", regno, lo, size)
	}
	w.noteDepth(fs, -int(lo))
	end := int(hi) + size
	if fs.Stack.holdsObj(int(lo), end) {
		if err := w.helperOver(st, fs, regno, int(lo), end, write); err != nil {
			return err
		}
	}
	if write && !variable {
		fs.Stack.markMisc(int(lo), size)
		return nil
	}
	if write && w.c.since(5, 10) {
		fs.Stack.clobber(int(lo), end)
		return nil
	}
	fs.Stack.use(int(lo), end-int(lo))
	// Before Linux 5.10 a write at a variable offset needs bytes that were
	// written before, like a read.
	if !w.c.since(6, 18) {
		// The kernels up to 6.12 do not tell a helper that reads from one
		// that writes here.
		defer fs.Stack.clobber(int(lo), end)
	}
	if w.c.allowUninitStack() {
		return nil
	}
	for a := int(lo); a < end; a++ {
		if fs.Stack.kinds[-a-1] == byteInvalid {
			return errf(KindUninit, "invalid indirect read from stack R%d off %d+%d size %d", regno, lo, a-int(lo), size)
		}
		if !w.c.since(5, 10) && fs.Stack.kinds[-a-1] == byteSpill && fs.Stack.spills[fs.Stack.slotOf(a)].isPtr() {
			// Linux 5.4 lets a helper read spilled scalars only.
			return errf(KindUninit, "invalid indirect read from stack off %d+%d size %d", lo, a-int(lo), size)
		}
	}
	return nil
}

// boundedBySize are the helpers that return at most their size argument, the
// number of bytes they copied, or a negative error.
var boundedBySize = map[string]bool{
	"get_stack":             true,
	"get_task_stack":        true,
	"probe_read_str":        true,
	"probe_read_kernel_str": true,
	"probe_read_user_str":   true,
}

// maxErrno is the largest error number: a helper that fails returns -maxErrno or
// more.
const maxErrno = 4095

// boundBySize caps the signed maximum of the helper result r at the largest
// size the call passed, as the kernel does: the 64-bit bound always, the
// 32-bit one from Linux 5.7. From Linux 5.10 a negative result is an errno.
func (w *walker) boundBySize(r *regState, size uint64) {
	if size > math.MaxInt32 {
		return
	}
	b := scalar.Unknown()
	b.SMax = int64(size)
	if w.c.since(5, 7) {
		b.S32Max = int32(size)
	}
	if w.c.since(5, 10) {
		b.SMin, b.S32Min = -maxErrno, -maxErrno
	}
	if v, ok := r.Var.Meet(b); ok {
		r.Var = v
	}
}

// clearPacketPointers turns every packet pointer of st, the end pointer
// included, into an unknown scalar: the packet data may have moved.
func clearPacketPointers(st *verifierState) {
	st.eachReg(func(x *regState) bool {
		switch x.Type {
		case PtrToPacket, PtrToPacketMeta, PtrToPacketEnd:
		case PtrToMem, PtrToMemOrNull:
			// A slice of a dynptr over packet data goes the same way.
			if !x.DynPkt {
				return false
			}
		default:
			return false
		}
		*x = unknownScalar()
		return true
	})
}

// tailCallChangesPacket reports whether a tail call made in the current
// frame of st makes the packet pointers stale. A tail call that succeeds
// from a subprogram returns to its caller after the program it jumped to
// ran, which may have changed the packet; that holds on every release, so
// the walk stays strict where older kernels did not look. One made by the
// main program never returns, but Linux 6.6 and 6.12 still clear the
// packet pointers there.
func (w *walker) tailCallChangesPacket(st *verifierState) bool {
	return st.Cur > 0 || w.c.since(6, 6) && !w.c.since(6, 18)
}

// readsOutput reports whether the kernel checks the output argument of the
// helper as a read of initialised memory. It does for some helpers before Linux
// 6.1, from which a privileged program may leave the memory uninitialised.
func (w *walker) readsOutput(name string) bool {
	if w.c.since(6, 1) {
		return false
	}
	switch name {
	case "get_stack":
		// The variant for raw tracepoints, which tracing and LSM programs
		// use too.
		return w.trace != nil || w.p.Type == progs.TypeRawTracepoint || w.p.Type == progs.TypeRawTracepointWritable
	case "sysctl_get_name", "sysctl_get_current_value", "sysctl_get_new_value", "strtol", "strtoul":
		return true
	}
	return false
}
