package ctx

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// maxTracingArgs is MAX_BPF_FUNC_ARGS, the most arguments a tracing
// program sees.
const maxTracingArgs = 12

// Tracing is the context of a program of type BPF_PROG_TYPE_TRACING attached
// with fentry, fexit or fmod_ret, or of type BPF_PROG_TYPE_LSM: an array of
// u64, one per argument slot of the traced function, and for fexit, fmod_ret
// and lsm programs one more for the return value. A program reads the
// elements through BTF-typed loads of 8 bytes and cannot store to them.
//
// The kernel also stores the number of arguments at ctx-8, where the
// bpf_get_func_arg, bpf_get_func_ret and bpf_get_func_arg_cnt helpers read
// it. The interpreter has no addressable byte in front of the context, so
// those helpers take the count from the Tracing value itself and a program
// cannot load it from ctx-8.
//
// The real context depends on the BTF prototype of the traced function.
// [NewTracingFunc] builds the context for a function of a BTF spec and
// checks the arguments against its prototype; [NewTracing] takes the
// argument slots as they are. [Lookup] returns the widest shape for the
// attach types of the trampoline programs (12 arguments, and a return value
// for fexit, fmod_ret and lsm), which suits validation and scanning when
// the prototype is not known. The [Layout] of a Tracing value is built for
// its own number of slots, so a load beyond them, of a size other than 8
// bytes, or of the return value of an fentry program is refused with
// [ErrAccess].
//
// The return value of the program is what the VM's Run and RunContext
// return. For fmod_ret and lsm programs a non-zero value replaces the return
// value of the function and the function does not run. The interpreter does
// not check the range of the value of an lsm program ([-4095, 0], or [0, 1]
// for a hook that returns bool on newer kernels): the verifier does.
// Sleepable programs (fentry.s, lsm.s) use the same context.
//
// In fexit, fmod_ret and lsm programs the return value slot holds, before
// the program runs, 0 for the first program in a chain and otherwise the
// value the previous program returned; for fexit, [Tracing.SetRet] sets it
// to the value the function returned.
type Tracing struct {
	layout *Layout
	args   []uint64
	ret    uint64
	hasRet bool
}

var _ Context = (*Tracing)(nil)

// NewTracing returns the context of a call with arguments args. Set hasRet
// for an fexit or fmod_ret program and pass the return value of the
// function as ret; without it ret is ignored and the context has no
// return value, as in an fentry program. It panics for more than 12
// arguments, the most the kernel passes (MAX_BPF_FUNC_ARGS). args is
// copied.
func NewTracing(args []uint64, ret uint64, hasRet bool) *Tracing {
	if len(args) > maxTracingArgs {
		panic(fmt.Sprintf("ctx: %d tracing arguments, at most %d", len(args), maxTracingArgs))
	}
	t := &Tracing{args: append([]uint64(nil), args...), hasRet: hasRet}
	if hasRet {
		t.ret = ret
	}
	t.layout = tracingLayout(len(args), hasRet, nil, false)
	return t
}

// NumArgs returns the number of arguments, not counting the return value.
func (t *Tracing) NumArgs() int { return len(t.args) }

// Arg returns argument n, and 0 for one out of range.
func (t *Tracing) Arg(n int) uint64 {
	if n < 0 || n >= len(t.args) {
		return 0
	}
	return t.args[n]
}

// Ret returns the return value of the traced function and whether the
// context has one (fexit and fmod_ret).
func (t *Tracing) Ret() (uint64, bool) { return t.ret, t.hasRet }

// Layout returns the layout of the arguments array, which differs per
// value.
func (t *Tracing) Layout() *Layout { return t.layout }

// Load returns the element at off: the whole 8-byte slot, or for a load of
// 1, 2 or 4 bytes the little-endian bytes of the slot at off, zero-extended.
// The interpreter checks the access with the layout first, which allows a
// narrow load only in a scalar slot of a context built by [NewTracingFunc].
func (t *Tracing) Load(off, size uint32) (Value, error) {
	switch size {
	case 1, 2, 4, 8:
	default:
		return Value{}, fmt.Errorf("%w: load of %d bytes at offset %d of tracing args", ErrAccess, size, off)
	}
	if off%size != 0 || uint64(off)+uint64(size) > uint64(t.layout.Size) {
		return Value{}, fmt.Errorf("%w: load of %d bytes at offset %d of tracing args", ErrAccess, size, off)
	}
	i := int(off / 8)
	v := t.ret
	if i < len(t.args) {
		v = t.args[i]
	}
	if size < 8 {
		v = v >> (off % 8 * 8) & (1<<(size*8) - 1)
	}
	return Value{Kind: KindScalar, V: v}, nil
}

// Store writes the low size bytes of v into the slot at off, for a context
// whose layout lets the program store (an lsm context built by
// [NewTracingFunc]); every other context refuses with an error wrapping
// [ErrAccess]. The interpreter checks the access with the layout first.
func (t *Tracing) Store(off, size uint32, v uint64) error {
	f, ok := t.layout.FieldAt(off)
	if !ok || !f.Write || (size != 1 && size != 2 && size != 4 && size != 8) || off%size != 0 {
		return fmt.Errorf("%w: tracing context is read-only here (%d bytes at %d)", ErrAccess, size, off)
	}
	slot := &t.ret
	if i := int(off / 8); i < len(t.args) {
		slot = &t.args[i]
	}
	if size == 8 {
		*slot = v
		return nil
	}
	shift := off % 8 * 8
	mask := uint64(1)<<(size*8) - 1
	*slot = *slot&^(mask<<shift) | v&mask<<shift
	return nil
}

// frameSize is the part of a trampoline frame that [Tracing.ReadFrame]
// models: the 12 argument slots of MAX_BPF_FUNC_ARGS and the return value
// slot after them.
const frameSize = (maxTracingArgs + 1) * 8

// ReadFrame copies len(dst) bytes at off of the trampoline frame into dst,
// as bpf_probe_read and its kin see the context pointer of an fentry, fexit,
// fmod_ret or lsm program. That pointer points into the trampoline's stack
// frame, and those helpers are not bound by the verifier's view of the
// context: a program may read past the arguments of the traced function,
// as Tetragon's generic programs do when they read a fixed number of
// argument slots whatever the hook. The frame holds the arguments, then
// the return value slot (when the context has one), then zeros up to 104
// bytes, the widest context. A read past 104 bytes fails.
//
// The zeros are a choice: the kernel leaves those bytes undefined. On the
// kernels from 5.10 to 7.3 a probe read past the return value slot of an
// lsm program on file_open succeeds and returns the rest of the
// trampoline's stack frame: kernel text and heap addresses that change with
// every boot and release. A program that reads them can only ignore them.
func (t *Tracing) ReadFrame(dst []byte, off uint32) bool {
	end := uint64(off) + uint64(len(dst))
	if len(dst) == 0 || end > frameSize {
		return false
	}
	var frame [frameSize]byte
	for i, a := range t.args {
		binary.LittleEndian.PutUint64(frame[i*8:], a)
	}
	if t.hasRet {
		binary.LittleEndian.PutUint64(frame[len(t.args)*8:], t.ret)
	}
	copy(dst, frame[off:end])
	return true
}

// Packet returns nil, false: a tracing program has no packet.
func (t *Tracing) Packet() ([]byte, bool) { return nil, false }

// slotKind is what a slot of a trampoline context holds, as far as the
// verifier's rules for the slot differ.
type slotKind uint8

const (
	// slotOther is a slot that the layout gives no narrow access: a struct
	// passed by value, or a slot past the prototype.
	slotOther slotKind = iota

	// slotScalar is an integer or an enum.
	slotScalar

	// slotPointer is a pointer.
	slotPointer

	// slotPointerWide is a pointer to an integer wider than a byte, such
	// as the loff_t * of vfs_read. Kernels before 6.1 refuse every access
	// to such a slot.
	slotPointerWide
)

// The releases that change what a trampoline context takes, from the oracle
// runs on 5.10, 5.15, 6.1, 6.6, 6.12, 6.18, 6.19 and 7.0 to 7.3. The
// releases between those tested ones are not known: each constant is the
// first tested release that behaves differently from the one before it.
var (
	// tracingPointerWideV61 is the first release that loads a pointer to an
	// integer wider than a byte (5.10 and 5.15 refuse it).
	tracingPointerWideV61 = bpf.KernelVersion{Major: 6, Minor: 1}

	// tracingPointerNarrowEnd is the first release that refuses narrow
	// loads of a pointer slot (5.10 to 6.1 take them at the start of the
	// slot).
	tracingPointerNarrowEnd = bpf.KernelVersion{Major: 6, Minor: 6}

	// lsmStoreEnd is the first release that closes the first window in
	// which an lsm program stores to its arguments and return value slot
	// (5.10 and 5.15 take stores, 6.1 to 6.18 refuse them).
	lsmStoreEnd = bpf.KernelVersion{Major: 6, Minor: 1}

	// lsmStoreAgain and lsmStoreAgainEnd are the second window: 6.19, 7.0,
	// 7.1 and 7.2 take stores again, 7.3 refuses them.
	lsmStoreAgain    = bpf.KernelVersion{Major: 6, Minor: 19}
	lsmStoreAgainEnd = bpf.KernelVersion{Major: 7, Minor: 3}
)

// narrowScalar is the load widths of a typed slot of a trampoline context:
// 1, 2 and 4 bytes, besides the whole slot. The oracle runs on the kernels
// from 5.10 to 7.3 show that the verifier takes them at the start of the
// slot only, never at +4 of an 8-byte slot, for integer and enum slots on
// all of them and for pointer slots up to 6.1.
const narrowScalar = 1<<1 | 1<<2 | 1<<4

// tracingLayout returns the layout of nargs argument slots and, with hasRet,
// a return value slot after them. slots, when not nil, says what each slot
// holds; the slots past its end and those of kind [slotOther] take no narrow
// loads. With lsm the slots also take stores in the releases where lsm
// programs may write their context.
func tracingLayout(nargs int, hasRet bool, slots []slotKind, lsm bool) *Layout {
	n := nargs
	if hasRet {
		n++
	}
	l := &Layout{Type: progs.TypeTracing, Struct: "tracing args", Size: uint32(n) * 8}
	for i := range n {
		name := fmt.Sprintf("arg%d", i)
		if i == nargs {
			name = "ret"
		}
		f := Field{Name: name, Off: uint32(i) * 8, Size: 8, Kind: KindScalar, Read: true}
		if i < len(slots) && slots[i] != slotOther {
			f.Narrow, f.Low = narrowScalar, true
			switch slots[i] {
			case slotPointer:
				f.NarrowUntil = tracingPointerNarrowEnd
			case slotPointerWide:
				f.NarrowUntil = tracingPointerNarrowEnd
				f.Since = tracingPointerWideV61
			}
		}
		if lsm {
			f.Write, f.NarrowStore = true, true
			f.WriteUntil = lsmStoreEnd
			f.WriteAgain, f.WriteAgainUntil = lsmStoreAgain, lsmStoreAgainEnd
		}
		l.Fields = append(l.Fields, f)
	}
	return l
}

// slotKinds returns, for each argument slot of proto and then the return
// value slot, what the slot holds.
func slotKinds(spec *btf.Spec, proto *btf.Type) []slotKind {
	kind := func(id uint32) slotKind {
		t := spec.Strip(id)
		if t == nil {
			return slotOther
		}
		switch t.Kind {
		case btf.KindInt:
			if t.Size <= 8 {
				return slotScalar
			}
		case btf.KindEnum, btf.KindEnum64:
			return slotScalar
		case btf.KindPtr:
			if e := spec.Strip(t.Ref); e != nil && e.Kind == btf.KindInt && e.Size > 1 {
				return slotPointerWide
			}
			return slotPointer
		}
		return slotOther
	}
	var out []slotKind
	for _, p := range proto.Params {
		pt := spec.Strip(p.Type)
		out = append(out, kind(p.Type))
		if pt != nil && (pt.Kind == btf.KindStruct || pt.Kind == btf.KindUnion) && pt.Size > 8 {
			out = append(out, slotOther)
		}
	}
	return append(out, kind(proto.Ref))
}

// Errors returned by [NewTracingFunc].
var (
	// ErrNoFunc reports that the BTF spec has no function with the name of
	// the attach target.
	ErrNoFunc = errors.New("ctx: no such function")

	// ErrBadProto reports a function prototype that the trampoline cannot
	// pass to a program: a variadic one, a parameter of more than 16 bytes,
	// or more than 12 argument slots.
	ErrBadProto = errors.New("ctx: function prototype not supported by tracing programs")

	// ErrArgCount reports that the number of arguments does not match the
	// number of slots of the prototype.
	ErrArgCount = errors.New("ctx: wrong number of arguments")
)

// NewTracingFunc returns the context of a call to the function fn with the
// argument slots args, shaped by the BTF prototype of the function in spec.
// at is the attach type of the program: [progs.AttachTraceFentry],
// [progs.AttachTraceFexit], [progs.AttachModifyReturn] or
// [progs.AttachLSMMAC]; another one is an error.
//
// For [progs.AttachLSMMAC] fn is the name of the LSM hook, such as
// "file_open", and the function looked up is "bpf_lsm_" + fn. For the others
// it is the name of the function itself.
//
// Every parameter takes one slot, except a struct or union passed by value
// of more than 8 and at most 16 bytes, which takes two. The prototype may
// not be variadic, have a parameter of more than 16 bytes, or need more than
// 12 slots (all [ErrBadProto]). len(args) must equal the number of slots
// ([ErrArgCount]); a function that spec does not have gives [ErrNoFunc].
//
// The context has a return value slot for fexit, fmod_ret and lsm when the
// function does not return void, and none for fentry. The slot starts at 0:
// for lsm and fmod_ret it holds the value the previous program in the chain
// returned, which is 0 for the first program. Use [Tracing.SetRet] to give
// an fexit program the value the function returned.
func NewTracingFunc(spec *btf.Spec, at progs.AttachType, fn string, args ...uint64) (*Tracing, error) {
	name := fn
	var wantRet bool
	switch at {
	case progs.AttachTraceFentry:
	case progs.AttachTraceFexit, progs.AttachModifyReturn:
		wantRet = true
	case progs.AttachLSMMAC:
		name = "bpf_lsm_" + fn
		wantRet = true
	default:
		return nil, fmt.Errorf("ctx: attach type %v has no trampoline context", at)
	}
	f := spec.Func(name)
	if f == nil {
		return nil, fmt.Errorf("%w: %s", ErrNoFunc, name)
	}
	proto := spec.Strip(f.Ref)
	if proto == nil || proto.Kind != btf.KindFuncProto {
		return nil, fmt.Errorf("%w: %s does not have a function prototype", ErrBadProto, name)
	}
	slots := 0
	for i, p := range proto.Params {
		if p.Type == 0 {
			if i == len(proto.Params)-1 {
				return nil, fmt.Errorf("%w: %s is variadic", ErrBadProto, name)
			}
			return nil, fmt.Errorf("%w: %s has a void parameter", ErrBadProto, name)
		}
		pt := spec.Strip(p.Type)
		if pt == nil {
			return nil, fmt.Errorf("%w: parameter %d of %s does not resolve", ErrBadProto, i, name)
		}
		slots++
		if pt.Kind != btf.KindStruct && pt.Kind != btf.KindUnion {
			continue
		}
		switch {
		case pt.Size > 16:
			return nil, fmt.Errorf("%w: parameter %d of %s is %d bytes, at most 16", ErrBadProto, i, name, pt.Size)
		case pt.Size > 8:
			slots++
		}
	}
	if slots > maxTracingArgs {
		return nil, fmt.Errorf("%w: %s needs %d slots, at most %d", ErrBadProto, name, slots, maxTracingArgs)
	}
	if len(args) != slots {
		return nil, fmt.Errorf("%w: %s takes %d slots, got %d", ErrArgCount, name, slots, len(args))
	}
	hasRet := wantRet
	if rt := spec.Strip(proto.Ref); rt == nil || rt.Kind == btf.KindVoid {
		hasRet = false
	}
	t := NewTracing(args, 0, hasRet)
	t.layout = tracingLayout(len(args), hasRet, slotKinds(spec, proto), at == progs.AttachLSMMAC)
	return t, nil
}

// SetRet sets the return value slot, for an fexit program that runs after
// the function returned. It panics if the context has no return value slot.
func (t *Tracing) SetRet(v uint64) {
	if !t.hasRet {
		panic("ctx: SetRet on a tracing context without a return value")
	}
	t.ret = v
}
