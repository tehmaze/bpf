package ctx

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// FieldKind says what a program gets when it loads a context field. Most
// fields are plain numbers; a few are pointers that the kernel produces by
// rewriting the load (convert_ctx_access), so the 32-bit field of the UAPI
// struct yields a 64-bit pointer in the register.
type FieldKind uint8

// Field kinds.
const (
	// KindScalar is a number, read or written as stored.
	KindScalar FieldKind = iota

	// KindPacket is a pointer to the first byte of packet data
	// (PTR_TO_PACKET): xdp_md.data, __sk_buff.data.
	KindPacket

	// KindPacketEnd is a pointer one past the last byte of packet data
	// (PTR_TO_PACKET_END): xdp_md.data_end, __sk_buff.data_end.
	KindPacketEnd

	// KindPacketMeta is a pointer to the metadata in front of the packet
	// data (PTR_TO_PACKET_META): xdp_md.data_meta, __sk_buff.data_meta.
	KindPacketMeta

	// KindSocketOrNull is a pointer to the socket of the packet or NULL
	// (PTR_TO_SOCK_COMMON_OR_NULL): __sk_buff.sk.
	KindSocketOrNull

	// KindFlowKeys is a pointer to struct bpf_flow_keys
	// (PTR_TO_FLOW_KEYS): __sk_buff.flow_keys.
	KindFlowKeys
)

var kindNames = [...]string{"scalar", "packet", "packet_end", "packet_meta", "sock_common_or_null", "flow_keys"}

// String returns a lower-case name of the kind.
func (k FieldKind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return fmt.Sprintf("FieldKind(%d)", uint8(k))
}

// Field is one field of a context struct and the accesses that a program
// type may make to it.
type Field struct {
	// Name is the C name of the field ("data", "cb[2]", "mark").
	Name string

	// Off and Size place the field in the UAPI struct, in bytes.
	Off, Size uint32

	// Kind is what a load of the whole field yields.
	Kind FieldKind

	// Read and Write say whether the program type may load and store the
	// field.
	Read, Write bool

	// Narrow lists the load sizes, in bytes, that are allowed besides Size,
	// as a bit set: bit n set allows an n-byte load (1<<1 | 1<<2 for one and
	// two bytes). A narrow load reads the low-order bytes at the field's
	// offset plus a multiple of the load size, the way the kernel's
	// bpf_ctx_narrow_access_ok permits. Pointer fields have none.
	Narrow uint8

	// Since is the first kernel release where the program type can access
	// the field. Zero means the field is as old as the program type.
	Since bpf.KernelVersion
}

// Layout is the context of one program type: the struct the program's r1
// points to and the rules for accessing it.
type Layout struct {
	// Type is the program type.
	Type progs.Type

	// Struct is the C name of the context struct ("xdp_md", "__sk_buff",
	// "pt_regs").
	Struct string

	// Size is the size of the struct in bytes; accesses at or beyond it are
	// refused.
	Size uint32

	// Fields are the accessible fields in offset order. Bytes not covered
	// by a field cannot be accessed.
	Fields []Field

	// Direct is set for contexts that are plain memory, with no rewriting
	// (pt_regs, tracepoint records): any aligned load inside Size that
	// does not cross a field boundary is allowed, and Fields only names the
	// fields. Direct contexts are read-only.
	Direct bool
}

// Errors returned by [Layout.Access].
var (
	// ErrAccess reports an access that the program type does not allow:
	// outside the struct, of the wrong size, across fields, or a write to a
	// read-only field. The kernel's verifier refuses such a program with
	// "invalid bpf_context access".
	ErrAccess = errors.New("ctx: invalid context access")
)

// Access finds the field that an access of size bytes at off touches and
// checks that the layout allows it, at kernel release v (zero: any release).
// It returns the field, or an error wrapping [ErrAccess].
func (l *Layout) Access(off, size uint32, write bool, v bpf.KernelVersion) (Field, error) {
	panic("ctx: Layout.Access not implemented")
}

// Lookup returns the layout of a program type's context, with attach type
// at for the program types whose context depends on it (zero otherwise).
// It reports false for program types that have no layout yet.
func Lookup(t progs.Type, at progs.AttachType) (*Layout, bool) {
	return nil, false
}

// Context is the context of one run: the memory the program's r1 points to
// and, for packet programs, the packet. Package ebpf runs a program on a
// Context with VM.RunCtx; the contexts of this package ([XDP], [SKB], [Regs],
// [Tracepoint]) implement it.
type Context interface {
	// Layout returns the layout of the context.
	Layout() *Layout

	// Load returns the value that a load of size bytes at off yields. For a
	// pointer field it returns the kind of pointer and an offset into
	// [Context.Packet] (KindPacket, KindPacketEnd, KindPacketMeta) or zero
	// for a NULL socket. The interpreter has checked the access with
	// [Layout.Access] before it calls Load.
	Load(off, size uint32) (Value, error)

	// Store writes v, truncated to size bytes, at off. The interpreter has
	// checked the access with [Layout.Access] before it calls Store.
	Store(off, size uint32, v uint64) error

	// Packet returns the packet buffer that packet pointers are offsets
	// into, and whether the program may write to it. Contexts without a
	// packet return nil, false.
	Packet() ([]byte, bool)
}

// Value is the result of a context load.
type Value struct {
	// Kind is the kind of the field that was loaded.
	Kind FieldKind

	// V is the number for KindScalar, and an offset into the packet buffer
	// for the packet pointer kinds.
	V uint64
}
