package ebpf

import (
	"fmt"
	"maps"

	"github.com/tehmaze/bpf"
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
)

// HelperSet is a table of helper functions by ID. The zero value is not
// usable; create one with [NewHelperSet] or [DefaultHelpers]. A set is read
// when a VM is created, so registering helpers afterwards does not affect
// existing VMs. A HelperSet must not be modified concurrently.
type HelperSet struct {
	fns map[int32]HelperFunc
}

// NewHelperSet returns an empty helper set.
func NewHelperSet() *HelperSet {
	return &HelperSet{fns: make(map[int32]HelperFunc)}
}

// Register installs fn as helper id, replacing any previous helper; a nil fn
// removes it.
func (h *HelperSet) Register(id int32, fn HelperFunc) {
	if fn == nil {
		delete(h.fns, id)
		return
	}
	h.fns[id] = fn
}

// Has reports whether helper id is registered.
func (h *HelperSet) Has(id int32) bool {
	_, ok := h.fns[id]
	return ok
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
	b := c.m.slice(ptr, n, write)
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
	buf := c.m.regions[id].buf
	off := uint64(uint32(ptr))
	if off >= uint64(len(buf)) {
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
// [PseudoMapFD], to the map of the running program.
func (c *Call) Map(ptr uint64) (ebpfmaps.Map, error) {
	ms := c.m.vm.maps
	if ptr>>32 != regionMap || uint64(uint32(ptr)) >= uint64(len(ms)) {
		return nil, fmt.Errorf("%w: %#x is not a map handle", bpf.ErrInvalidProgram, ptr)
	}
	return ms[uint32(ptr)], nil
}

// MapValue maps the storage of a map value (as returned by Lookup) into the
// guest and returns a pointer to it, 0 if value is empty. Mapping the same
// storage again yields the same pointer. It fails with [ErrRegionLimit] after
// too many distinct values in one run.
func (c *Call) MapValue(value []byte) (uint64, error) {
	return c.m.mapValue(value)
}

// Exit makes the program terminate immediately, as if it had executed EXIT
// with r0 set to r0, regardless of the call depth. The helper's own return
// value is discarded.
func (c *Call) Exit(r0 uint64) {
	c.act = actExit
	c.exitVal = r0
}
