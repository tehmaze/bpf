package ebpf

import (
	"errors"
	"fmt"
	"maps"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	ebpfmaps "github.com/tehmaze/bpf/ebpf/maps"
)

// HelperFunc implements a helper function. It receives the call arguments
// (r1 to r5) through c and returns the value placed in r0. A returned error
// terminates the run; it is reported as a [*bpf.InstructionError] with the
// PC of the CALL. Helpers that fail in the kernel's manner return a negative
// errno as the value, with a nil error.
//
// A HelperFunc must not retain c or any slice obtained from it after it
// returns.
type HelperFunc func(c *Call) (uint64, error)

// Helper IDs of the default helpers, matching enum bpf_func_id in the Linux
// UAPI.
const (
	// HelperMapLookupElem is bpf_map_lookup_elem(map, key).
	HelperMapLookupElem int32 = 1

	// HelperMapUpdateElem is bpf_map_update_elem(map, key, value, flags).
	HelperMapUpdateElem int32 = 2

	// HelperMapDeleteElem is bpf_map_delete_elem(map, key).
	HelperMapDeleteElem int32 = 3

	// HelperKtimeGetNS is bpf_ktime_get_ns().
	HelperKtimeGetNS int32 = 5

	// HelperTracePrintk is bpf_trace_printk(fmt, fmt_size, arg1, arg2, arg3).
	HelperTracePrintk int32 = 6

	// HelperGetPrandomU32 is bpf_get_prandom_u32().
	HelperGetPrandomU32 int32 = 7

	// HelperGetSMPProcessorID is bpf_get_smp_processor_id().
	HelperGetSMPProcessorID int32 = 8

	// HelperTailCall is bpf_tail_call(ctx, prog_array_map, index).
	HelperTailCall int32 = 12

	// HelperGetCurrentPidTgid is bpf_get_current_pid_tgid().
	HelperGetCurrentPidTgid int32 = 14

	// HelperForEachMapElem is bpf_for_each_map_elem(map, callback_fn,
	// callback_ctx, flags).
	HelperForEachMapElem int32 = 164

	// HelperLoop is bpf_loop(nr_loops, callback_fn, callback_ctx, flags).
	HelperLoop int32 = 181
)

// HelperSet is a table of helper functions by ID. The zero value is not
// usable; create one with [NewHelperSet] or [DefaultHelpers]. A set is read
// when a VM is created, so registering helpers afterwards does not affect
// existing VMs. A HelperSet must not be modified concurrently.
type HelperSet struct {
	fns map[int32]HelperFunc

	// builtin marks the helpers that a default set installed itself and that
	// no Register has replaced since, for checks that apply only to the
	// package's own helpers (see [WithTimers]).
	builtin map[int32]bool
}

// NewHelperSet returns an empty helper set.
func NewHelperSet() *HelperSet {
	return &HelperSet{fns: make(map[int32]HelperFunc)}
}

// Register installs fn as helper id, replacing any previous helper; a nil fn
// removes it.
func (h *HelperSet) Register(id int32, fn HelperFunc) {
	delete(h.builtin, id)
	if fn == nil {
		delete(h.fns, id)
		return
	}
	h.fns[id] = fn
}

// registerBuiltin installs one of the package's own helpers and marks it so.
func (h *HelperSet) registerBuiltin(id int32, fn HelperFunc) {
	h.fns[id] = fn
	if h.builtin == nil {
		h.builtin = make(map[int32]bool)
	}
	h.builtin[id] = true
}

// isBuiltin reports whether helper id is the package's own, as a default set
// installed it.
func (h *HelperSet) isBuiltin(id int32) bool {
	return h.builtin[id]
}

// Has reports whether helper id is registered.
func (h *HelperSet) Has(id int32) bool {
	_, ok := h.fns[id]
	return ok
}

// Lookup returns helper id, so that a caller can wrap it and register the
// wrapper under the same or another ID. It reports false when id is not
// registered.
func (h *HelperSet) Lookup(id int32) (HelperFunc, bool) {
	fn, ok := h.fns[id]
	return fn, ok
}

func (h *HelperSet) snapshot() map[int32]HelperFunc {
	return maps.Clone(h.fns)
}

// callAction is what a helper asked the interpreter to do after it returns.
type callAction uint8

const (
	actContinue callAction = iota
	actExit
	actTail
)

// Call carries the arguments and the machine state of one helper call.
// A Call is only valid during the HelperFunc invocation that receives it.
type Call struct {
	// R1 to R5 are the argument registers at the CALL.
	R1, R2, R3, R4, R5 uint64

	m       *machine
	act     callAction
	exitVal uint64
	tail    *VM
}

func (c *Call) reset() {
	c.act = actContinue
	c.exitVal = 0
	c.tail = nil
}

// Arg returns argument i, 1 to 5 (register r1 to r5), or 0 for any other i.
func (c *Call) Arg(i int) uint64 {
	switch i {
	case 1:
		return c.R1
	case 2:
		return c.R2
	case 3:
		return c.R3
	case 4:
		return c.R4
	case 5:
		return c.R5
	}
	return 0
}

// Bytes returns n readable bytes of guest memory at ptr, aliasing that
// memory. A zero n yields an empty slice. Access outside a region, through a
// NULL or map-handle pointer fails with an error wrapping
// [bpf.ErrOutOfBounds].
func (c *Call) Bytes(ptr, n uint64) ([]byte, error) {
	return c.bytes(ptr, n, false)
}

// WritableBytes is like [Call.Bytes] but requires the memory to be writable;
// the packet region, for example, is not.
func (c *Call) WritableBytes(ptr, n uint64) ([]byte, error) {
	return c.bytes(ptr, n, true)
}

func (c *Call) bytes(ptr, n uint64, write bool) ([]byte, error) {
	if n == 0 {
		return []byte{}, nil
	}
	b := c.m.access(ptr, n, write)
	if b == nil {
		return nil, fmt.Errorf("%w: %d bytes at %#x", bpf.ErrOutOfBounds, n, ptr)
	}
	return b, nil
}

// CString returns the NUL-terminated string at ptr, without the NUL and
// aliasing guest memory. limit bounds the search, counting the NUL; reading
// stops at the end of the region. A missing terminator or a bad pointer fails
// with an error wrapping [bpf.ErrOutOfBounds].
func (c *Call) CString(ptr, limit uint64) ([]byte, error) {
	id := ptr >> 32
	if id >= uint64(len(c.m.regions)) {
		return nil, fmt.Errorf("%w: string at %#x", bpf.ErrOutOfBounds, ptr)
	}
	c.m.growStack(ptr)
	buf := c.m.regions[id].buf
	off := uint64(uint32(ptr)) - uint64(c.m.regions[id].base) // wraps below base
	if off >= uint64(len(buf)) || c.m.regions[id].unreadable {
		return nil, fmt.Errorf("%w: string at %#x", bpf.ErrOutOfBounds, ptr)
	}
	buf = buf[off:]
	if uint64(len(buf)) > limit {
		buf = buf[:limit]
	}
	for i, ch := range buf {
		if ch == 0 {
			return buf[:i], nil
		}
	}
	return nil, fmt.Errorf("%w: unterminated string at %#x", bpf.ErrOutOfBounds, ptr)
}

// Map resolves a map handle, as loaded by LD_IMM64 with source
// [PseudoMapFD], to the map of the running program. A handle that
// bpf_map_lookup_elem returned for a map of maps (see [Call.InnerMapHandle]) resolves
// to the inner map.
func (c *Call) Map(ptr uint64) (ebpfmaps.Map, error) {
	if ptr>>32 == regionMap && uint32(ptr)&innerHandle != 0 {
		i := uint64(uint32(ptr) &^ innerHandle)
		if i >= uint64(len(c.m.inner)) {
			return nil, fmt.Errorf("%w: %#x is not a map handle", bpf.ErrInvalidProgram, ptr)
		}
		return c.m.inner[i], nil
	}
	ms := c.m.vm.maps
	if ptr>>32 != regionMap || uint64(uint32(ptr)) >= uint64(len(ms)) {
		return nil, fmt.Errorf("%w: %#x is not a map handle", bpf.ErrInvalidProgram, ptr)
	}
	return ms[uint32(ptr)], nil
}

// InnerMapHandle returns a handle to an inner map that the program can pass
// to the helpers that take a map, as the kernel's lookup in a map of maps
// does. The same map has the same handle during a run. It fails with
// [ErrInnerMapLimit] after too many distinct inner maps in one run.
func (c *Call) InnerMapHandle(inner ebpfmaps.Map) (uint64, error) {
	return c.m.innerMap(inner)
}

// MapValue maps the storage of a map value (as returned by Lookup) into the
// guest and returns a pointer to it, 0 if value is empty. Mapping the same
// storage again yields the same pointer. It fails with [ErrRegionLimit] after
// too many distinct values in one run.
func (c *Call) MapValue(value []byte) (uint64, error) {
	return c.m.mapRegion(value, true)
}

// valueOf is MapValue for a value of mp, with the access that the flags of mp
// leave a program.
func (c *Call) valueOf(mp ebpfmaps.Map, value []byte) (uint64, error) {
	return c.m.addRegion(valueRegion(mp, value))
}

// writeForbidden returns the error of a helper that changes mp when the map
// is read-only for programs, which the kernel refuses to load.
func writeForbidden(mp ebpfmaps.Map) error {
	if progFlags(mp)&ebpfmaps.FlagRdonlyProg != 0 {
		return fmt.Errorf("%w: write into map forbidden", bpf.ErrInvalidProgram)
	}
	return nil
}

// errHalted is what [Call.Callback] returns when a helper that the callback
// called ended the whole program with [Call.Exit]. The interpreter then stops
// with that exit value, so a helper only has to pass the error on.
var errHalted = errors.New("ebpf: program ended by a helper")

// Callback calls the function whose address fn is, as loaded by LD_IMM64 with
// source [PseudoFunc], like a bpf-to-bpf call made by the helper: the
// function runs in a new stack frame with r1 to r5 set to args (at most
// five, the rest zero), and its r0 is returned. The helper's own registers
// are untouched. This is how bpf_loop, bpf_for_each_map_elem and similar
// kernel helpers call a subprogram.
//
// The callback shares the run's instruction budget and counts as one more
// frame towards the limit of eight, failing with [bpf.ErrCallDepth] beyond
// it. A failure inside the callback is returned as is, carrying the PC of
// the failing instruction. A callback cannot tail call. If a helper that the
// callback calls ends the program with [Call.Exit], Callback returns an
// error that the caller must return unchanged; the run then ends with that
// exit value.
//
// A helper that calls Callback must read its arguments from c before the
// first call: the arguments of helpers that the callback calls overwrite the
// R1 to R5 fields of c, which Callback restores before it returns.
func (c *Call) Callback(fn uint64, args ...uint64) (uint64, error) {
	m := c.m
	if len(args) > 5 {
		return 0, fmt.Errorf("%w: callback with %d arguments", bpf.ErrInvalidProgram, len(args))
	}
	vm := m.vm
	if fn>>32 != regionFunc || fn&0xffffffff >= uint64(len(vm.ops)) || vm.ops[uint32(fn)].code == opPlaceholder {
		return 0, fmt.Errorf("%w: %#x is not a function", bpf.ErrInvalidProgram, fn)
	}
	frame := m.frame + 1
	if frame >= maxFrames {
		return 0, fmt.Errorf("%w: callback in frame %d, at most %d", bpf.ErrCallDepth, frame, maxFrames)
	}
	savedArgs := [5]uint64{c.R1, c.R2, c.R3, c.R4, c.R5}
	savedRegs := m.regs
	savedFrame := m.frame
	m.regs = [16]uint64{}
	copy(m.regs[1:], args)
	m.enterFrame(frame)
	m.regs[10] = stackPtr(frame)
	ret, err := m.loop(int(uint32(fn)), frame)
	m.leaveFrame(frame)
	m.regs = savedRegs
	m.frame = savedFrame
	c.R1, c.R2, c.R3, c.R4, c.R5 = savedArgs[0], savedArgs[1], savedArgs[2], savedArgs[3], savedArgs[4]
	if m.halted {
		return 0, errHalted
	}
	return ret, err
}

// Exit makes the program terminate immediately, as if it had executed EXIT
// with r0 set to r0, regardless of the call depth. The helper's own return
// value is discarded.
func (c *Call) Exit(r0 uint64) {
	c.act = actExit
	c.exitVal = r0
}

// Env returns the environment of the run: the one given to [VM.RunContext], or
// the zero [ctx.Env] for other runs and when none was given. It is never nil.
func (c *Call) Env() *ctx.Env { return c.m.env }

// CPU returns the CPU the run is on, [ctx.Env.CPU]: the slot of per-CPU maps
// that the helpers use.
func (c *Call) CPU() uint32 { return c.m.env.CPU }

// Context returns the context of a run started by [VM.RunContext], nil for
// [VM.Run] and [VM.RunRaw].
func (c *Call) Context() ctx.Context { return c.m.ctx }
