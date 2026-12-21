package ctx

import (
	"encoding/binary"
	"fmt"
)

// RawTracepoint is the context of a raw tracepoint program: struct
// bpf_raw_tracepoint_args, an array of up to 12 u64 arguments of the
// tracepoint's call site, plain memory that the program reads directly.
type RawTracepoint struct {
	layout *Layout
	b      [rawTPMaxArgs * 8]byte
}

var _ Context = (*RawTracepoint)(nil)

// NewRawTracepoint returns a context with the given arguments; the rest read
// as zero. It panics for more than 12 arguments, the most the kernel passes
// (MAX_BPF_FUNC_ARGS).
func NewRawTracepoint(args ...uint64) *RawTracepoint {
	if len(args) > rawTPMaxArgs {
		panic(fmt.Sprintf("ctx: %d raw tracepoint arguments, at most %d", len(args), rawTPMaxArgs))
	}
	r := &RawTracepoint{layout: rawTracepointLayout}
	for i, a := range args {
		binary.LittleEndian.PutUint64(r.b[i*8:], a)
	}
	return r
}

// SetArg sets argument n (0 to 11). An argument out of range is ignored.
func (r *RawTracepoint) SetArg(n int, v uint64) {
	if n >= 0 && n < rawTPMaxArgs {
		binary.LittleEndian.PutUint64(r.b[n*8:], v)
	}
}

// Arg returns argument n, and 0 for one out of range.
func (r *RawTracepoint) Arg(n int) uint64 {
	if n < 0 || n >= rawTPMaxArgs {
		return 0
	}
	return binary.LittleEndian.Uint64(r.b[n*8:])
}

// Layout returns the layout of the arguments array.
func (r *RawTracepoint) Layout() *Layout { return r.layout }

// Load returns the little-endian value of size bytes at off.
func (r *RawTracepoint) Load(off, size uint32) (Value, error) {
	v, err := loadLE(r.b[:], off, size)
	return Value{Kind: KindScalar, V: v}, err
}

// Store refuses every write: raw tracepoint programs cannot store to their
// context. The error wraps [ErrAccess].
func (r *RawTracepoint) Store(off, size uint32, v uint64) error {
	return fmt.Errorf("%w: raw tracepoint context is read-only (%d bytes at %d)", ErrAccess, size, off)
}

// Packet returns nil, false: a raw tracepoint has no packet.
func (r *RawTracepoint) Packet() ([]byte, bool) { return nil, false }
