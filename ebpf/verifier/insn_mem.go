package verifier

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier/internal/scalar"
)

const (
	// mapFlagRdonlyProg is BPF_F_RDONLY_PROG: the program may not write the
	// map.
	mapFlagRdonlyProg = 1 << 7

	// mapFlagWronlyProg is BPF_F_WRONLY_PROG: the program may not read the
	// map.
	mapFlagWronlyProg = 1 << 8
)

// uninitStackSince is the first kernel whose verifier lets a privileged
// program read stack bytes that it never wrote: Linux 6.2, which the 6.1
// stable series took over.
var uninitStackSince = bpf.KernelVersion{Major: 6, Minor: 1}

// allowUninitStack reports whether the target kernel lets a privileged
// program read uninitialised stack.
func (c *config) allowUninitStack() bool {
	if !c.privileged {
		return false
	}
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(uninitStackSince)
}

// packetWritable reports whether programs of type t may write packet data
// directly.
func packetWritable(t progs.Type) bool {
	switch t {
	case progs.TypeXDP, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeLWTXmit,
		progs.TypeLWTSeg6Local, progs.TypeSKSKB, progs.TypeSKMsg, progs.TypeCgroupSockopt:
		return true
	}
	return false
}

// packetReadOnly reports whether programs of type t may read packet data
// through a pointer but not write it, which is what the kernel asks from
// Linux 7.4 on before it takes a packet pointer for memory that may be
// written.
func packetReadOnly(t progs.Type) bool {
	switch t {
	case progs.TypeLWTIn, progs.TypeLWTOut, progs.TypeLWTSeg6Local,
		progs.TypeSKReuseport, progs.TypeFlowDissector, progs.TypeCgroupSKB:
		return true
	}
	return false
}

// errPacketAccess is the refusal of Linux 7.4 for a packet pointer that a
// function may not be given.
const errPacketAccess = "function access to the packet is not allowed"

// legacyLoadAllowed reports whether programs of type t may use LD_ABS and
// LD_IND.
func legacyLoadAllowed(t progs.Type) bool {
	switch t {
	case progs.TypeSocketFilter, progs.TypeSchedCLS, progs.TypeSchedACT:
		return true
	}
	return false
}

// legacyLoadSubprogsSince is the first kernel whose verifier accepts LD_ABS
// and LD_IND in a program that has bpf-to-bpf calls. The older ones reject
// the instruction whenever the program has a subprogram.
var legacyLoadSubprogsSince = bpf.KernelVersion{Major: 5, Minor: 10}

// legacyLoadInSubprogs reports whether the target kernel accepts LD_ABS and
// LD_IND next to bpf-to-bpf calls.
func (c *config) legacyLoadInSubprogs() bool {
	v := c.features.Kernel()
	return v.IsZero() || v.AtLeast(legacyLoadSubprogsSince)
}

// loadedScalar is what a load of size bytes from memory of unknown content
// yields.
func loadedScalar(size int, signed bool) regState {
	r := unknownScalar()
	if signed {
		r.Var = scalar.SignExt(size)
	} else {
		r.Var = sizedUnknown(size)
	}
	return r
}

// checkMoved refuses, from Linux 7.1, an access through a pointer whose whole
// offset may be negative. The kernel holds one offset, constant moves
// included, and wants a small upper bound of it: a pointer moved below the
// start of its region is refused although the offset of the instruction brings
// the access back into it. Earlier releases hold the constant apart. desc
// words the message for an access outside the limit bytes of the region.
func (w *walker) checkMoved(regno int, r *regState, insnOff, size, limit int, desc func(off, size int) string) error {
	// Numbers at either end of the range are for the other checks.
	if !w.c.since(7, 1) || r.Var.SMin == math.MinInt64 || r.Var.SMin >= maxVarOff {
		return nil
	}
	smin := r.Var.SMin + int64(r.Off)
	if smin >= 0 {
		return nil
	}
	switch off := smin + int64(insnOff); {
	case off < 0:
		return errf(KindMemAccess, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
	case off+int64(size) > int64(limit):
		return errf(KindMemAccess, "%s\nR%d min value is outside of the allowed memory range", desc(int(off), size), regno)
	}
	return errf(KindMemAccess, "R%d unbounded memory access, make sure to bounds check any such access", regno)
}

// regionCheck checks an access of size bytes at the pointer in r plus insnOff
// against the limit bytes of the region it points into. desc words the
// kernel's message for an access outside it.
func (w *walker) regionCheck(regno int, r *regState, insnOff, size, limit int, desc func(off, size int) string) error {
	if err := w.checkMoved(regno, r, insnOff, size, limit, desc); err != nil {
		return err
	}
	off := int64(r.Off) + int64(insnOff)
	v := r.Var
	if c, ok := v.IsConst(); ok {
		off += int64(c)
		if off < 0 || off+int64(size) > int64(limit) {
			return errf(KindMemAccess, "%s", desc(int(off), size))
		}
		return nil
	}
	if v.SMin < 0 && (v.SMin == math.MinInt64 || off+v.SMin != int64(int32(off+v.SMin))) {
		return errf(KindMemAccess, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
	}
	lo := off + v.SMin
	if lo < 0 || lo+int64(size) > int64(limit) {
		return errf(KindMemAccess, "%s\nR%d min value is outside of the allowed memory range", desc(int(lo), size), regno)
	}
	if v.UMax >= maxVarOff {
		return errf(KindMemAccess, "R%d unbounded memory access, make sure to bounds check any such access", regno)
	}
	hi := off + int64(v.UMax)
	if hi < 0 || hi+int64(size) > int64(limit) {
		return errf(KindMemAccess, "%s\nR%d max value is outside of the allowed memory range", desc(int(hi), size), regno)
	}
	return nil
}

func mapValueDesc(m *MapSpec) func(off, size int) string {
	return func(off, size int) string {
		return fmt.Sprintf("invalid access to map value, value_size=%d off=%d size=%d", m.ValueSize, off, size)
	}
}

// mapOf returns the map of a map pointer, or an empty spec.
func mapOf(r *regState) *MapSpec {
	if r.Map != nil {
		return r.Map
	}
	return &MapSpec{}
}

// checkMapValue checks an access to a map value.
func (w *walker) checkMapValue(regno int, r *regState, insnOff, size int, write bool) error {
	m := mapOf(r)
	if write && m.Flags&mapFlagRdonlyProg != 0 {
		return errf(KindMemAccess, "write into map forbidden, value_size=%d off=%d size=%d", m.ValueSize, int(r.Off)+insnOff, size)
	}
	if !write && m.Flags&mapFlagWronlyProg != 0 {
		return errf(KindMemAccess, "read from map forbidden, value_size=%d off=%d size=%d", m.ValueSize, int(r.Off)+insnOff, size)
	}
	if err := w.regionCheck(regno, r, insnOff, size, int(m.ValueSize), mapValueDesc(m)); err != nil {
		return err
	}
	if err := checkLockBytes(r, insnOff, size); err != nil {
		return err
	}
	return w.checkTimerBytes(r, insnOff, size)
}

// frozenLoad returns the scalar that a load of size bytes yields when the
// kernel reads it from the map at load time: at a constant offset into an
// array that the program cannot write and user space froze. ok is false when
// the kernel does not read it, or when the contents are not known here. An
// array of more than one entry has no address to read from, and the kernel
// refuses the load. Observed on Linux 5.4 to 7.3, with privilege; the access
// is within the value.
func frozenLoad(r *regState, insnOff, size int, signed bool) (v regState, ok bool, err error) {
	m := mapOf(r)
	c, isConst := r.Var.IsConst()
	if m.Type != maps.TypeArray || !m.Frozen || m.Flags&mapFlagRdonlyProg == 0 || !isConst {
		return regState{}, false, nil
	}
	if m.MaxEntries != 1 {
		return regState{}, false, errf(KindMemAccess, "load at a constant offset from a frozen read-only array of %d entries, want 1", m.MaxEntries)
	}
	off := int64(r.Off) + int64(c) + int64(insnOff)
	if off < 0 || off+int64(size) > int64(len(m.Value)) {
		return regState{}, false, nil
	}
	var b [8]byte
	copy(b[:], m.Value[off:off+int64(size)])
	x := binary.LittleEndian.Uint64(b[:])
	if signed {
		s := 64 - 8*uint(size)
		x = uint64(int64(x<<s) >> s)
	}
	return constScalar(x), true, nil
}

// checkPacket checks an access to the packet or its metadata against the
// range that bounds checks proved.
func (w *walker) checkPacket(regno int, r *regState, insnOff, size int) error {
	if r.Var.SMin < 0 {
		return errf(KindMemAccess, "R%d offset is outside of the packet", regno)
	}
	desc := func(off, size int) string {
		return fmt.Sprintf("invalid access to packet, off=%d size=%d, R%d(id=%d,off=%d,r=%d)",
			off, size, regno, r.ID, r.Off, r.Range)
	}
	off := int(r.Off) + insnOff
	if off < 0 || size < 0 || off+size > r.Range {
		return errf(KindMemAccess, "%s", desc(off, size))
	}
	if w.c.rangeByUMax() {
		return checkPacketByUMax(regno, r, insnOff, size)
	}
	return w.checkMoved(regno, r, insnOff, size, r.Range, desc)
}

// checkPacketByUMax is the check that Linux 7.1 and 7.2 make on top, on the
// bounds of the whole offset. It refuses some accesses that are within the
// proven range.
func checkPacketByUMax(regno int, r *regState, insnOff, size int) error {
	smin := r.PktOff.SMin
	if smin < 0 && (smin == math.MinInt64 || smin+int64(insnOff) < 0) {
		return errf(KindMemAccess, "R%d min value is negative, either use unsigned index or do a if (index >=0) check.", regno)
	}
	if r.PktOff.UMax >= maxVarOff {
		return errf(KindMemAccess, "R%d unbounded memory access, make sure to bounds check any such access", regno)
	}
	for _, v := range [...]int64{smin, int64(r.PktOff.UMax)} {
		off := v + int64(insnOff)
		if off < 0 || uint64(off)+uint64(size) > r.PktRange {
			return errf(KindMemAccess, "invalid access to packet, off=%d size=%d, R%d(id=%d,off=%d,r=%d)",
				off, size, regno, r.ID, off, r.PktRange)
		}
	}
	return nil
}

// checkTPBuffer checks an access to the buffer of a writable tracepoint. The
// kernel takes any access at a constant offset that is not negative; the
// attach checks the furthest one against the size of the buffer.
func checkTPBuffer(regno int, r *regState, insnOff, size int) error {
	off := int64(r.Off) + int64(insnOff)
	if off < 0 {
		return errf(KindMemAccess, "R%d invalid tracepoint buffer access: off=%d, size=%d", regno, off, size)
	}
	if c, ok := r.Var.IsConst(); !ok || c != 0 {
		return errf(KindMemAccess, "R%d invalid variable buffer offset: off=%d, var_off=%s", regno, off, r.Var.Var)
	}
	return nil
}

// flowKeysSize is the size of struct bpf_flow_keys from Linux 5.4 on, with
// flags and flow_label.
const flowKeysSize = 56

// checkFlowKeys checks an access to struct bpf_flow_keys. A variable
// offset only gets here before Linux 5.15, which did not check it; that is
// not judged, nor are the smaller structs of releases before 5.4.
func (w *walker) checkFlowKeys(r *regState, insnOff, size int) error {
	if !w.c.since(5, 4) {
		return notImpl("struct bpf_flow_keys before Linux 5.4")
	}
	c, ok := r.Var.IsConst()
	if !ok {
		return notImpl("variable offset into the flow keys")
	}
	off := int64(r.Off) + int64(c) + int64(insnOff)
	if off < 0 || off+int64(size) > flowKeysSize {
		return errf(KindMemAccess, "invalid access to flow keys off=%d size=%d", off, size)
	}
	return nil
}

// checkMem checks an access to a PtrToMem region.
func (w *walker) checkMem(regno int, r *regState, insnOff, size int) error {
	return w.regionCheck(regno, r, insnOff, size, r.MemSize, func(off, size int) string {
		return fmt.Sprintf("invalid access to memory, mem_size=%d off=%d size=%d", r.MemSize, off, size)
	})
}

// checkMapKey checks an access to a map key.
func (w *walker) checkMapKey(regno int, r *regState, insnOff, size int, write bool) error {
	m := mapOf(r)
	if write {
		return errf(KindMemAccess, "R%d cannot write into map_key", regno)
	}
	return w.regionCheck(regno, r, insnOff, size, int(m.KeySize), func(off, size int) string {
		return fmt.Sprintf("invalid access to map key, key_size=%d off=%d size=%d", m.KeySize, off, size)
	})
}

// checkAlignment applies the alignment rule to an access of size bytes at the
// pointer in r plus insnOff. Stack accesses must always be aligned. The other
// regions need to be only with BPF_F_STRICT_ALIGNMENT (and not
// BPF_F_ANY_ALIGNMENT), or when once is set, as it is for atomic operations.
// Packet pointers count the two bytes that the network stack puts before the
// IP header.
func (w *walker) checkAlignment(r *regState, insnOff, size int, once bool) error {
	if size <= 1 {
		return nil
	}
	strict := once || w.p.Flags&FlagStrictAlignment != 0 && w.p.Flags&FlagAnyAlignment == 0
	ipAlign := int64(0)
	var desc string
	switch r.Type {
	case PtrToPacket:
		ipAlign, desc = 2, "packet "
	case PtrToPacketMeta:
		desc = "packet "
	case PtrToMapKey:
		desc = "key "
	case PtrToMapValue:
		desc = "value "
	case PtrToMem:
		desc = "mem "
	case PtrToStack:
		desc, strict = "stack ", true
	default:
		return nil
	}
	if !strict {
		return nil
	}
	t := r.Var.Var.Add(scalar.TnumConst(uint64(ipAlign + int64(r.Off) + int64(insnOff))))
	if (t.Value|t.Mask)&uint64(size-1) == 0 {
		return nil
	}
	return errf(KindMemAccess, "misaligned %saccess off %s+%d+%d size %d", desc, r.Var.Var, r.Off, insnOff, size)
}

// memAccess checks one load or store through the pointer in register regno,
// at insnOff, of size bytes. For a load it returns the value read; for a
// store val is the value written (zero marks the constant zero).
func (w *walker) memAccess(st *verifierState, regno, insnOff, size int, write bool, val regState, zero, signed bool) (regState, error) {
	if err := st.checkRegRead(regno); err != nil {
		return regState{}, err
	}
	f := st.cur()
	r := &f.Regs[regno]
	if err := w.checkAlignment(r, insnOff, size, false); err != nil {
		return regState{}, err
	}
	if write && val.Type == PtrToInsn && r.Type != PtrToStack {
		return regState{}, notImpl("store of a jump table entry outside the stack")
	}
	switch r.Type {
	case PtrToStack:
		return w.stackAccess(st, regno, r, insnOff, size, write, val, zero, signed)
	case PtrToCtx:
		return w.ctxAccess(st, regno, r, insnOff, size, write, val, signed)
	case PtrToMapValue:
		if r.Map != nil && r.Map.Type == maps.TypeInsnArray {
			return w.jumpTableRead(regno, r, insnOff, size, write)
		}
		if err := w.checkMapValue(regno, r, insnOff, size, write); err != nil {
			return regState{}, err
		}
		if v, ok, err := w.kptrAccess(r, insnOff, size, write, &val); err != nil || ok {
			return v, err
		}
		if write && !w.c.privileged && val.isPtr() {
			return regState{}, errf(KindPointerArith, "R%d leaks addr into map", regno)
		}
		if !write && w.c.privileged && w.c.since(5, 4) {
			if v, ok, err := frozenLoad(r, insnOff, size, signed); err != nil || ok {
				return v, err
			}
		}
	case PtrToMapKey:
		if err := w.checkMapKey(regno, r, insnOff, size, write); err != nil {
			return regState{}, err
		}
	case PtrToPacket, PtrToPacketMeta:
		if write && !packetWritable(w.p.Type) {
			return regState{}, errf(KindMemAccess, "cannot write into packet")
		}
		if write && packetWriteUnjudged(w.p.Type) {
			return regState{}, notImpl("packet write in %v programs", w.p.Type)
		}
		if err := w.checkPacket(regno, r, insnOff, size); err != nil {
			return regState{}, err
		}
		if write && !w.c.privileged && val.isPtr() {
			return regState{}, errf(KindPointerArith, "R%d leaks addr into packet", regno)
		}
	case PtrToMem:
		if write && r.ReadOnly {
			return regState{}, errf(KindMemAccess, "R%d cannot write into rdonly_mem", regno)
		}
		if (r.Alloc || r.Dyn != 0) && r.Off != 0 && w.c.allocMemOffsetChecked() {
			// Memory reserved from a ring buffer must be used through the
			// pointer the helper returned.
			return regState{}, errf(KindMemAccess, "dereference of modified alloc_mem ptr R%d off=%d disallowed", regno, r.Off)
		}
		if err := w.checkMem(regno, r, insnOff, size); err != nil {
			return regState{}, err
		}
		if write && !w.c.privileged && val.isPtr() {
			return regState{}, errf(KindPointerArith, "R%d leaks addr into mem", regno)
		}
	case PtrToTPBuffer:
		if err := checkTPBuffer(regno, r, insnOff, size); err != nil {
			return regState{}, err
		}
	case PtrToFlowKeys:
		if err := w.checkFlowKeys(r, insnOff, size); err != nil {
			return regState{}, err
		}
		if write && !w.c.privileged && val.isPtr() {
			return regState{}, errf(KindPointerArith, "R%d leaks addr into flow keys", regno)
		}
	case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		if signed {
			return regState{}, notImpl("sign-extending load through %s", typeName(r))
		}
		if err := w.checkSock(regno, r, insnOff, size, write); err != nil {
			return regState{}, err
		}
	case PtrToBTFID, PtrToBTFIDOrNull:
		if r.BTFPercpu {
			return regState{}, errf(KindMemAccess, "R%d is the address of a per-CPU variable: use bpf_this_cpu_ptr or bpf_per_cpu_ptr", regno)
		}
		if r.BTFCopy && write {
			return regState{}, errf(KindMemAccess, "only read is supported through R%d", regno)
		}
		if !r.BTFKernel || write {
			if r.Type == PtrToBTFID && write && w.trace == nil && w.kptrReadOnly(r) {
				return regState{}, errf(KindMemAccess, "only read is supported through R%d", regno)
			}
			if r.Type == PtrToBTFID {
				return regState{}, notImpl("access through a BTF pointer")
			}
			return regState{}, errf(KindMemAccess, "R%d invalid mem access '%s'", regno, typeName(r))
		}
		return w.btfLoad(regno, r, insnOff, size, signed)
	case ConstPtrToMap:
		if write {
			// The kernel lets a program read the fields of the struct behind
			// a map pointer and nothing else.
			if !w.c.since(5, 10) {
				return regState{}, errf(KindMemAccess, "R%d invalid mem access 'map_ptr'", regno)
			}
			return regState{}, errf(KindMemAccess, "only read from bpf_array is supported")
		}
		return regState{}, notImpl("access to a field of struct bpf_map")
	default:
		return regState{}, errf(KindMemAccess, "R%d invalid mem access '%s'", regno, typeName(r))
	}
	if write {
		return regState{}, nil
	}
	return loadedScalar(size, signed), nil
}

// ctxAccess checks an access to the program context.
func (w *walker) ctxAccess(st *verifierState, regno int, r *regState, insnOff, size int, write bool, val regState, signed bool) (regState, error) {
	if syscallProgram(w.p.Type) && w.c.layout == nil {
		return w.syscallCtxAccess(regno, r, insnOff, size, write, val, signed)
	}
	if _, ok := w.ctx.(unsupportedContext); ok {
		return regState{}, notImpl("context of %v programs", w.p.Type)
	}
	if _, ok := r.Var.IsConst(); !ok {
		return regState{}, errf(KindContext, "variable ctx access var_off=%s disallowed", r.Var.Var)
	}
	if c, _ := r.Var.IsConst(); r.Off != 0 || c != 0 {
		if w.trace != nil && w.trace.iter && w.c.since(6, 19) {
			// Linux 6.18 refuses the access and 7.3 takes it.
			return regState{}, notImpl("access through a moved context pointer in iterator programs")
		}
		return regState{}, errf(KindContext, "dereference of modified ctx ptr R%d off=%d disallowed", regno, int64(r.Off)+int64(c))
	}
	a, ok := w.ctx.Access(insnOff, size, write)
	if !ok {
		if a.Err != nil {
			return regState{}, a.Err
		}
		return regState{}, errf(KindContext, "invalid bpf_context access off=%d size=%d", insnOff, size)
	}
	if write {
		if !w.c.privileged && val.isPtr() {
			return regState{}, errf(KindPointerArith, "R%d leaks addr into ctx", regno)
		}
		return regState{}, nil
	}
	if a.Unsupported {
		return regState{}, notImpl("context field of type %s", typeName(&regState{Type: a.Type}))
	}
	if signed && size < 8 && a.Kernel {
		return regState{}, notImpl("sign-extending load of a narrow trampoline argument")
	}
	if a.Type == Scalar || a.Type == NotInit {
		return loadedScalar(size, signed), nil
	}
	if signed {
		// A sign-extending load cannot yield a pointer.
		return regState{}, errf(KindContext, "invalid bpf_context access off=%d size=%d", insnOff, size)
	}
	p := newPtr(a.Type, 0)
	p.BTFID, p.BTFKernel, p.BTFWeak, p.BTFUntrusted = a.BTFID, a.Kernel, a.Weak, a.Untrusted
	if isOrNull(a.Type) {
		p.ID = w.newID()
	}
	return p, nil
}

// stackWindow works out which stack bytes an access can touch: the lowest
// address, the lowest address of the last possible access and whether the
// offset is variable.
func stackWindow(r *regState, insnOff int) (lo, hi int64, variable bool, err error) {
	base := int64(r.Off) + int64(insnOff)
	if c, ok := r.Var.IsConst(); ok {
		return base + int64(c), base + int64(c), false, nil
	}
	v := r.Var
	if v.SMin < -maxVarOff || v.SMax >= maxVarOff {
		return 0, 0, true, errf(KindMemAccess, "unbounded variable-offset stack access")
	}
	return base + v.SMin, base + v.SMax, true, nil
}

// stackAccess checks and applies a load or store on the stack.
func (w *walker) stackAccess(st *verifierState, regno int, r *regState, insnOff, size int, write bool, val regState, zero, signed bool) (regState, error) {
	if r.Frame < 0 || r.Frame >= len(st.Frames) {
		return regState{}, errf(KindMemAccess, "R%d stack frame %d is gone", regno, r.Frame)
	}
	fs := st.Frames[r.Frame]
	lo, hi, variable, err := stackWindow(r, insnOff)
	if err != nil {
		return regState{}, err
	}
	verb := "read from"
	if write {
		verb = "write to"
	}
	if variable {
		if !w.c.since(5, 10) {
			return regState{}, errf(KindMemAccess, "variable stack access var_off=%s off=%d size=%d", r.Var.Var, int(r.Off)+insnOff, size)
		}
		if lo < -int64(fs.Stack.limit) || hi+int64(size) > 0 {
			return regState{}, errf(KindMemAccess, "invalid variable-offset %s stack R%d var_off=%s off=%d size=%d", verb, regno, r.Var.Var, r.Off, size)
		}
		w.noteDepth(fs, -int(lo))
		return w.stackVar(st, fs, regno, int(lo), int(hi), size, write, val, signed)
	}
	if write {
		if val.Type == PtrToStack && r.Frame != st.Cur {
			// The callee's frame is gone once it returns. The kernel refuses
			// a pointer to the caller's own stack as well.
			return regState{}, errf(KindMemAccess, "cannot spill pointers to stack into stack frame of the caller")
		}
		w.noteDepth(fs, -int(lo))
		if fs.Stack.holdsObj(int(lo), int(lo)+size) {
			if err := w.storeOver(st, fs, int(lo), size); err != nil {
				return regState{}, err
			}
		}
		return regState{}, fs.Stack.write(regno, int(lo), size, val, zero)
	}
	if w.c.allowUninitStack() {
		if err := fs.Stack.check(regno, int(lo), size, false); err != nil {
			return regState{}, err
		}
		fs.Stack.fillInvalid(int(lo), size)
	}
	w.noteDepth(fs, -int(lo))
	if !signed {
		w.assignFillID(&fs.Stack, int(lo), size)
	}
	v, err := fs.Stack.read(regno, int(lo), size)
	if err != nil {
		return regState{}, err
	}
	if signed && v.Type == Scalar {
		if v.ID != 0 && !w.c.since(7, 2) {
			// Before Linux 7.2 the extended value kept the ID of the
			// spilled scalar, and with it bounds that do not hold for it.
			// A program that relies on that is not judged.
			return regState{}, notImpl("sign-extending fill of a scalar that shares an ID")
		}
		// The extended value is a new one: it shares nothing with the
		// spilled scalar that it came from.
		v.Var = scalar.Movsx(v.Var, 8*size, true)
		v.ID, v.Link = 0, 0
	}
	return v, nil
}

// noteDepth records that the frame's stack was used down to depth bytes.
func (w *walker) noteDepth(fs *funcState, depth int) {
	if depth > w.depth[fs.Subprog] {
		w.depth[fs.Subprog] = depth
	}
}

// fillInvalid turns the never-written bytes of a range into unknown ones, so
// that reading them yields an unknown scalar.
func (s *stackState) fillInvalid(off, size int) {
	for a := off; a < off+size; a++ {
		if i := -a - 1; i >= 0 && i < len(s.kinds) && s.kinds[i] == byteInvalid {
			s.kinds[i] = byteMisc
		}
	}
}

// markMisc records that something unknown was written to the bytes of a range.
func (s *stackState) markMisc(off, size int) {
	s.replace(off, size)
	for a := off; a < off+size; a++ {
		s.demote(s.slotOf(a))
		s.kinds[-a-1] = byteMisc
	}
}

// stackVar is a stack access at a variable offset: the bytes at lo to
// hi+size may be touched.
func (w *walker) stackVar(st *verifierState, fs *funcState, regno, lo, hi, size int, write bool, val regState, signed bool) (regState, error) {
	s := &fs.Stack
	if s.holdsObj(lo, hi+size) {
		if write {
			return regState{}, w.varStoreOver(st, fs, lo, hi+size)
		}
		return regState{}, notImpl("variable-offset access that may touch an iterator or a dynptr")
	}
	if write {
		if val.isPtr() {
			return regState{}, errf(KindMemAccess, "invalid size of register spill")
		}
		if w.splitsSpill(s, lo, hi+size) {
			return regState{}, notImpl("a variable-offset write over part of a spilled register")
		}
		for a := lo; a < hi+size; a++ {
			slot := s.slotOf(a)
			s.demote(slot)
			if i := -a - 1; s.kinds[i] != byteInvalid {
				s.kinds[i] = byteMisc
			}
		}
		return regState{}, nil
	}
	s.use(lo, hi+size-lo)
	if !w.c.allowUninitStack() {
		for a := lo; a < hi+size; a++ {
			if s.kinds[-a-1] == byteInvalid {
				return regState{}, errf(KindUninit, "invalid read from stack off %d+%d size %d", lo, a-lo, hi-lo+size)
			}
		}
	}
	for a := lo; a < hi+size; a++ {
		if i := -a - 1; s.kinds[i] == byteSpill && s.spills[i/slotSize].isPtr() {
			return regState{}, errf(KindMemAccess, "invalid size of register fill")
		}
	}
	return loadedScalar(size, signed), nil
}

// splitsSpill reports whether a variable-offset write to the bytes from lo
// to end leaves part of a spilled scalar standing, on a release whose
// handling of the rest is not modelled: the kernel refuses a later fill of
// it before Linux 6.12 and on 6.19, and accepts it on the others.
func (w *walker) splitsSpill(s *stackState, lo, end int) bool {
	v := w.c.features.Kernel()
	if w.c.since(6, 12) && (v.Major != 6 || v.Minor != 19) {
		return false
	}
	s.use(lo, end-lo)
	for slot := s.slotOf(lo); slot >= s.slotOf(end-1); slot-- {
		if s.spills[slot] == nil {
			continue
		}
		base := -(slot + 1) * slotSize
		if lo > base || end < base+slotSize {
			return true
		}
	}
	return false
}

// ldx runs a load.
func (w *walker) ldx(st *verifierState, in *ebpf.Instruction) error {
	size := in.Op.Size().Bytes()
	v, err := w.memAccess(st, int(in.Src), int(in.Off), size, false, regState{}, false, in.Op.Mode() == ebpf.ModeMEMSX)
	if err != nil {
		return err
	}
	st.cur().Regs[in.Dst] = v
	return nil
}

// stx runs a store of a register, an atomic operation or a store of an
// immediate.
func (w *walker) stx(st *verifierState, in *ebpf.Instruction) error {
	size := in.Op.Size().Bytes()
	if in.Op.Class() == ebpf.ClassST {
		// The stored immediate stays known from Linux 5.10 on; 5.4 marks
		// the bytes as written with an unknown value.
		// Linux 6.12 and later spill a zero like any other constant.
		val, zero := constScalar(uint64(int64(in.Imm))), in.Imm == 0 && !w.c.since(6, 12)
		if !w.c.since(5, 10) {
			val, zero = unknownScalar(), false
		}
		if err := w.ctxStoreImm(st, int(in.Dst)); err != nil {
			return err
		}
		_, err := w.memAccess(st, int(in.Dst), int(in.Off), size, true, val, zero, false)
		return err
	}
	if in.Op.Mode() == ebpf.ModeATOMIC {
		return w.atomic(st, in)
	}
	if err := st.checkRegRead(int(in.Src)); err != nil {
		return err
	}
	val := st.cur().Regs[in.Src]
	// Linux 6.6 and later spill a register that is zero like any other.
	zero := false
	if c, ok := val.Var.IsConst(); ok && val.Type == Scalar && c == 0 && !w.c.since(6, 6) {
		zero = true
	}
	_, err := w.memAccess(st, int(in.Dst), int(in.Off), size, true, val, zero, false)
	return err
}

// ctxStoreImm refuses a store of an immediate through a context pointer on
// the kernels that take none, whatever the field: the oracle runs have it
// refused up to Linux 6.1 and accepted from [ctx.StoreImmSince].
func (w *walker) ctxStoreImm(st *verifierState, regno int) error {
	if st.cur().Regs[regno].Type != PtrToCtx || w.c.since(ctx.StoreImmSince.Major, ctx.StoreImmSince.Minor) {
		return nil
	}
	if w.c.since(6, 2) {
		return notImpl("store of an immediate into the context between Linux 6.1 and %v", ctx.StoreImmSince)
	}
	return errf(KindContext, "BPF_ST stores into R%d ctx is not allowed", regno)
}

// atomic runs an atomic read-modify-write.
func (w *walker) atomic(st *verifierState, in *ebpf.Instruction) error {
	f := st.cur()
	op := ebpf.AtomicOp(in.Imm)
	size := in.Op.Size().Bytes()
	d, s := int(in.Dst), int(in.Src)
	at := &f.Regs[d]
	if op == ebpf.AtomicLoadAcq {
		at = &f.Regs[s]
	}
	if at.Type == PtrToMapValue {
		if err := w.kptrUntouched(at, int(in.Off), size, "an atomic instruction"); err != nil {
			return err
		}
	}
	switch op {
	case ebpf.AtomicLoadAcq:
		if err := st.checkRegRead(s); err != nil {
			return err
		}
		if in.Dst != in.Src || !w.c.loadAcquireSameRegQuirk() {
			if err := w.atomicBase(&f.Regs[s], s, "loads from", int(in.Off), size); err != nil {
				return err
			}
		}
		v, err := w.memAccess(st, s, int(in.Off), size, false, regState{}, false, false)
		if err != nil {
			return err
		}
		f.Regs[d] = v
		return nil
	case ebpf.AtomicStoreRel:
		if err := st.checkRegRead(s); err != nil {
			return err
		}
		if err := st.checkRegRead(d); err != nil {
			return err
		}
		if err := w.atomicBase(&f.Regs[d], d, "stores into", int(in.Off), size); err != nil {
			return err
		}
		_, err := w.memAccess(st, d, int(in.Off), size, true, f.Regs[s], false, false)
		return err
	}
	if err := st.checkRegRead(d); err != nil {
		return err
	}
	if err := st.checkRegRead(s); err != nil {
		return err
	}
	if op == ebpf.AtomicCmpXchg {
		if err := st.checkRegRead(0); err != nil {
			return err
		}
	}
	base := &f.Regs[d]
	if err := w.atomicBase(base, d, "stores into", int(in.Off), size); err != nil {
		return err
	}
	if f.Regs[s].isPtr() && !w.c.privileged {
		return errf(KindPointerArith, "R%d leaks addr into mem", s)
	}
	old, err := w.memAccess(st, d, int(in.Off), size, false, regState{}, false, false)
	if err != nil {
		return err
	}
	if _, err := w.memAccess(st, d, int(in.Off), size, true, unknownScalar(), false, false); err != nil {
		return err
	}
	// The fetched value is what a load of the same bytes gives, a spilled
	// constant included.
	res := regState{Type: Scalar, Var: scalar.ZeroExt(size)}
	if old.Type == Scalar {
		res = regState{Type: Scalar, Var: old.Var, Origin: old.Origin}
	}
	switch {
	case op == ebpf.AtomicCmpXchg:
		f.Regs[0] = res
	case op&ebpf.AtomicFetch != 0:
		f.Regs[s] = res
	}
	return nil
}

// The kernels from 6.19 to 7.1 accept a load-acquire from the context when
// the destination and the source register are the same one, where the
// others reject it.
var (
	loadAcquireQuirkFrom  = bpf.KernelVersion{Major: 6, Minor: 19}
	loadAcquireQuirkUntil = bpf.KernelVersion{Major: 7, Minor: 2}
)

func (c *config) loadAcquireSameRegQuirk() bool {
	v := c.features.Kernel()
	return !v.IsZero() && v.AtLeast(loadAcquireQuirkFrom) && !v.AtLeast(loadAcquireQuirkUntil)
}

// atomicBase checks the register that an atomic operation addresses through:
// the context and the packet are off limits, and the access must be aligned
// whatever the program flags say. verb is "loads from" or "stores into".
func (w *walker) atomicBase(base *regState, regno int, verb string, insnOff, size int) error {
	switch base.Type {
	case PtrToCtx, PtrToPacket, PtrToPacketMeta, PtrToPacketEnd, PtrToFlowKeys:
		return errf(KindMemAccess, "BPF_ATOMIC %s R%d %s is not allowed", verb, regno, typeName(base))
	case PtrToStack, PtrToMapValue, PtrToMem, Scalar, NotInit:
	default:
		return errf(KindMemAccess, "R%d invalid mem access '%s'", regno, typeName(base))
	}
	return w.checkAlignment(base, insnOff, size, true)
}

// legacyLoad runs LD_ABS and LD_IND. A load outside the packet returns 0
// from the function it is in, which [walker.implicitExit] follows.
func (w *walker) legacyLoad(st *verifierState, in *ebpf.Instruction) error {
	f := st.cur()
	if !legacyLoadAllowed(w.p.Type) {
		return errf(KindOther, "BPF_LD_[ABS|IND] instructions not allowed for this program type")
	}
	if len(w.g.starts) > 1 && !w.c.legacyLoadInSubprogs() {
		return errf(KindOther, "BPF_LD_[ABS|IND] instructions cannot be mixed with bpf-to-bpf calls")
	}
	if len(st.Refs) > 0 {
		return errf(KindOther, "BPF_LD_[ABS|IND] cannot be mixed with socket references")
	}
	if st.Lock.Map != nil {
		return errf(KindOther, "BPF_LD_[ABS|IND] cannot be used inside bpf_spin_lock-ed region")
	}
	if st.inCallback() {
		// The implicit exit would leave the callback, not the program.
		// Linux 6.1 and 6.19 let it through; the walk refuses it on every
		// release.
		return errf(KindOther, "cannot use BPF_LD_[ABS|IND] within callback")
	}
	if err := st.checkRegRead(6); err != nil {
		return err
	}
	if f.Regs[6].Type != PtrToCtx {
		return errf(KindContext, "at the time of BPF_LD_ABS|IND R6 != pointer to skb")
	}
	if in.Op.Mode() == ebpf.ModeIND {
		if err := st.checkRegRead(int(in.Src)); err != nil {
			return err
		}
		if f.Regs[in.Src].isPtr() && !w.c.privileged {
			return errf(KindPointerArith, "R%d leaks addr as return value", in.Src)
		}
	}
	for r := 1; r <= 5; r++ {
		f.Regs[r] = notInit()
	}
	f.Regs[0] = regState{Type: Scalar, Var: sizedUnknown(in.Op.Size().Bytes())}
	return nil
}

// implicitExit follows the path on which the LD_ABS or LD_IND that st just
// ran fails: the function returns 0. It returns the state the caller
// resumes with, R0 = 0, or nil in the outermost frame: there the program,
// or the global function, returns a scalar, which passes its exit check
// whatever else holds, as no reference or lock can be held at the load.
//
// Linux 6.19 does not follow that path in a subprogram; the walk does on
// every release.
func (w *walker) implicitExit(st *verifierState) (*verifierState, error) {
	if st.Cur == 0 {
		return nil, nil
	}
	alt := st.clone()
	alt.cur().Regs[0] = constScalar(0)
	done, err := w.exit(alt)
	if err != nil || done {
		return nil, err
	}
	return alt, nil
}
