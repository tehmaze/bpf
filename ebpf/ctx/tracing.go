package ctx

import (
	"fmt"

	"github.com/tehmaze/bpf/ebpf/progs"
)

// maxTracingArgs is MAX_BPF_FUNC_ARGS, the most arguments a tracing
// program sees.
const maxTracingArgs = 12

// Tracing is the context of a BPF_PROG_TYPE_TRACING program attached with
// fentry, fexit or fmod_ret: an array of u64, one per argument of the
// traced function, and for fexit and fmod_ret one more for its return
// value. A program reads the elements through BTF-typed loads of 8 bytes
// and cannot store to them.
//
// The kernel also stores the number of arguments at ctx-8, where the
// bpf_get_func_arg, bpf_get_func_ret and bpf_get_func_arg_cnt helpers read
// it. The interpreter has no addressable byte in front of the context, so
// those helpers take the count from the Tracing value itself and a program
// cannot load it from ctx-8.
//
// The layout of the real context depends on the BTF prototype of the
// traced function, which is why [Lookup] does not return one for
// progs.TypeTracing: pass a Tracing to the VM directly. Its [Layout] is
// built for the number of arguments of the value, so a load beyond them,
// of a size other than 8 bytes, or of the return value of an fentry
// program is refused with [ErrAccess].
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
	n := len(args)
	if hasRet {
		t.ret = ret
		n++
	}
	l := &Layout{Type: progs.TypeTracing, Struct: "tracing args", Size: uint32(n) * 8}
	for i := range n {
		name := fmt.Sprintf("arg%d", i)
		if i == len(args) {
			name = "ret"
		}
		l.Fields = append(l.Fields, Field{Name: name, Off: uint32(i) * 8, Size: 8, Kind: KindScalar, Read: true})
	}
	t.layout = l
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

// Load returns the 8-byte element at off. The interpreter checks the
// access with the layout first, which allows nothing else.
func (t *Tracing) Load(off, size uint32) (Value, error) {
	if size != 8 || off%8 != 0 || uint64(off) >= uint64(t.layout.Size) {
		return Value{}, fmt.Errorf("%w: load of %d bytes at offset %d of tracing args", ErrAccess, size, off)
	}
	i := int(off / 8)
	if i < len(t.args) {
		return Value{Kind: KindScalar, V: t.args[i]}, nil
	}
	return Value{Kind: KindScalar, V: t.ret}, nil
}

// Store refuses every write: tracing programs cannot store to their
// context. The error wraps [ErrAccess].
func (t *Tracing) Store(off, size uint32, v uint64) error {
	return fmt.Errorf("%w: tracing context is read-only (%d bytes at %d)", ErrAccess, size, off)
}

// Packet returns nil, false: a tracing program has no packet.
func (t *Tracing) Packet() ([]byte, bool) { return nil, false }
