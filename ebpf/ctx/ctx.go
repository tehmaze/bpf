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

	// KindBuffer is a pointer to the writable buffer of a tracepoint
	// (PTR_TO_TP_BUFFER): args[0] of a writable raw tracepoint program. The
	// kernel refuses a load that starts at the field and is not the whole
	// field.
	KindBuffer

	// KindSocket is a pointer to a socket that is never NULL
	// (PTR_TO_SOCKET): bpf_sock_addr.sk. A context that has such a field
	// implements [SocketLoader].
	KindSocket

	// KindFullSocketOrNull is a pointer to a socket or NULL
	// (PTR_TO_SOCKET_OR_NULL): bpf_sock_ops.sk and bpf_sk_lookup.sk. The
	// program must test it for NULL before it reads through it.
	KindFullSocketOrNull
)

var kindNames = [...]string{"scalar", "packet", "packet_end", "packet_meta", "sock_common_or_null", "flow_keys", "tp_buffer", "socket", "socket_or_null"}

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
	// two bytes). A narrow load reads the bytes at the field's offset plus
	// a multiple of the load size, the way the kernel's
	// bpf_ctx_narrow_access_ok permits. Pointer fields have none. For a
	// field that is larger than a load (Size above 8), the bits name the
	// load sizes that fit in it, such as 1<<4 for the four-byte words of
	// remote_ip6.
	Narrow uint8

	// Span is set for the one kind of field that accepts any aligned access
	// of 1, 2, 4 or 8 bytes inside it, loads and stores alike:
	// __sk_buff.cb. Narrow is ignored then.
	Span bool

	// NarrowSince is the first release that takes the loads of Narrow, when
	// that is later than Since: the whole-field load is older. Zero means
	// Since.
	NarrowSince bpf.KernelVersion

	// NarrowUntil is the first release that refuses the narrow loads of
	// Narrow again, when an older one took them. Zero means they stay
	// allowed. A zero release in a query means the newest one, which
	// refuses them.
	NarrowUntil bpf.KernelVersion

	// NarrowStore says that a store follows the rules of a narrow load
	// (Narrow, Low, NarrowSince, NarrowUntil) instead of having to cover
	// the whole field.
	NarrowStore bool

	// Low limits the narrow loads to the start of the field: the load must
	// begin at Off. The 4-byte scalars of struct bpf_sock (family, state and
	// the like) take narrow loads only there, never at +1 to +3.
	Low bool

	// NarrowLen, when not zero, limits the narrow loads to the first
	// NarrowLen bytes of the field. bpf_sock.dst_port is a 16-bit value in a
	// 4-byte slot, so it takes 1-byte loads at +0 and +1 and a 2-byte load
	// at +0.
	NarrowLen uint32

	// Wide is set for an address field of 16 bytes (the four words of an
	// IPv6 address in bpf_sock_addr) whose words a program reads with
	// loads of 1, 2 and 4 bytes (Narrow), reads with aligned 8-byte loads
	// and writes with 4-byte stores to any word or aligned 8-byte stores.
	// [Layout.Access] returns the field with its Size set to the size that
	// the kernel converts the access to, 4 or 8 bytes. The 8-byte accesses
	// start at WideSince.
	Wide bool

	// WideSince is the first release that takes the 8-byte accesses of a
	// Wide field. Zero means Since.
	WideSince bpf.KernelVersion

	// Since is the first kernel release where the program type can access
	// the field. Zero means the field is as old as the program type.
	Since bpf.KernelVersion

	// WriteSince is the first release where the program type can store to
	// the field, when that is later than Since. Zero means Since.
	WriteSince bpf.KernelVersion

	// WriteUntil is the first release where the program type cannot store
	// to the field again, after a window that opened at WriteSince. Zero
	// means the window never closes.
	WriteUntil bpf.KernelVersion

	// WriteAgain is the first release of a second window in which the
	// program type can store to the field, after WriteUntil closed the
	// first. Zero means there is no second window.
	WriteAgain bpf.KernelVersion

	// WriteAgainUntil is the first release that closes the second window.
	// Zero means it never closes. A zero release in a query means the
	// newest one, which is then outside the window.
	WriteAgainUntil bpf.KernelVersion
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
	// (pt_regs, tracepoint records, raw tracepoint arguments): any aligned
	// load from Floor up to Size is allowed, whatever the fields, and
	// Fields only names the bytes. A store must lie inside one field that
	// is writable at the release.
	Direct bool

	// Floor is the lowest offset that a Direct layout allows an access at:
	// the kernel refuses a tracepoint program the common header in front
	// of the record.
	Floor uint32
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
//
// The rules are those of the kernel's is_valid_access callbacks: the access
// must be aligned to its size (1, 2, 4 or 8 bytes), lie inside one field,
// have the size of the field or a size that the field's Narrow set lists,
// and for a store the field must be writable, with the size of the whole
// field. A field newer than v is not there. The access is checked as the
// verifier does for a load or a store through r1. A store of an immediate
// (BPF_ST) is checked by [Layout.AccessImm].
func (l *Layout) Access(off, size uint32, write bool, v bpf.KernelVersion) (Field, error) {
	switch size {
	case 1, 2, 4, 8:
	default:
		return Field{}, l.refuse(off, size, write, "size is not 1, 2, 4 or 8")
	}
	if off%size != 0 {
		return Field{}, l.refuse(off, size, write, "unaligned")
	}
	if uint64(off)+uint64(size) > uint64(l.Size) {
		return Field{}, l.refuse(off, size, write, "outside the struct")
	}
	if l.Direct {
		return l.accessDirect(off, size, write, v)
	}
	f, ok := l.FieldAt(off)
	if !ok {
		return Field{}, l.refuse(off, size, write, "no field there")
	}
	if uint64(off)+uint64(size) > uint64(f.Off)+uint64(f.Size) {
		return Field{}, l.refuse(off, size, write, "crosses the end of "+f.Name)
	}
	if !v.IsZero() && !f.Since.IsZero() && v.Compare(f.Since) < 0 {
		return Field{}, l.refuse(off, size, write, f.Name+" needs kernel "+f.Since.String())
	}
	wide := f.Wide && size == 8 && (v.IsZero() || f.WideSince.IsZero() || v.Compare(f.WideSince) >= 0)
	if write {
		if err := l.checkWrite(off, size, f, v); err != nil {
			return Field{}, err
		}
		switch {
		case f.Span:
		case f.Wide:
			if size != 4 && !wide {
				return Field{}, l.refuse(off, size, write, "stores to "+f.Name+" take 4 or 8 bytes")
			}
			f.Size = size
		case size != f.Size && (!f.NarrowStore || !narrowOK(f, off, size, v)):
			return Field{}, l.refuse(off, size, write, "stores to "+f.Name+" take all "+fmt.Sprint(f.Size)+" bytes")
		}
		return f, nil
	}
	if !f.Read {
		return Field{}, l.refuse(off, size, write, f.Name+" is write-only")
	}
	switch {
	case f.Span, size == f.Size:
	case wide:
		f.Size = 8
	case narrowOK(f, off, size, v):
		if f.Wide {
			f.Size = 4
		}
	default:
		return Field{}, l.refuse(off, size, write, "load size does not fit "+f.Name)
	}
	return f, nil
}

// StoreImmSince is the first release whose verifier accepts a store of an
// immediate (BPF_ST) through the context pointer. The oracle runs show that
// 4.19 to 6.1 refuse it and 6.6 and later take it for every field a
// register store may write; the exact release in between is not known, as
// there are no kernels to test between 6.1 and 6.6.
var StoreImmSince = bpf.KernelVersion{Major: 6, Minor: 6}

// AccessImm is [Layout.Access] for a store of an immediate, which kernels
// before [StoreImmSince] refuse whatever the field.
func (l *Layout) AccessImm(off, size uint32, v bpf.KernelVersion) (Field, error) {
	if !v.IsZero() && v.Compare(StoreImmSince) < 0 {
		return Field{}, l.refuse(off, size, true, "BPF_ST into the context needs kernel "+StoreImmSince.String())
	}
	return l.Access(off, size, true, v)
}

// accessDirect is [Layout.Access] for plain-memory contexts.
func (l *Layout) accessDirect(off, size uint32, write bool, v bpf.KernelVersion) (Field, error) {
	if off < l.Floor {
		return Field{}, l.refuse(off, size, write, "below offset "+fmt.Sprint(l.Floor))
	}
	f, ok := l.FieldAt(off)
	if write {
		if !ok {
			return Field{}, l.refuse(off, size, write, "the context is read-only there")
		}
		if uint64(off)+uint64(size) > uint64(f.Off)+uint64(f.Size) {
			return Field{}, l.refuse(off, size, write, "crosses the end of "+f.Name)
		}
		if err := l.checkWrite(off, size, f, v); err != nil {
			return Field{}, err
		}
		return f, nil
	}
	if !ok {
		return Field{Off: off, Size: size, Read: true}, nil
	}
	if !v.IsZero() && !f.Since.IsZero() && v.Compare(f.Since) < 0 {
		return Field{}, l.refuse(off, size, write, f.Name+" needs kernel "+f.Since.String())
	}
	if f.Kind == KindBuffer && off == f.Off && size != f.Size {
		return Field{}, l.refuse(off, size, write, f.Name+" is a pointer: load all "+fmt.Sprint(f.Size)+" bytes")
	}
	return f, nil
}

// narrowOK reports whether f takes a narrow access of size bytes at off at
// release v.
func narrowOK(f Field, off, size uint32, v bpf.KernelVersion) bool {
	return f.Narrow&(1<<size) != 0 && (!f.Low || off == f.Off) &&
		(f.NarrowLen == 0 || off+size <= f.Off+f.NarrowLen) &&
		(v.IsZero() || f.NarrowSince.IsZero() || v.Compare(f.NarrowSince) >= 0) &&
		(f.NarrowUntil.IsZero() || (!v.IsZero() && v.Compare(f.NarrowUntil) < 0))
}

// checkWrite checks that f takes a store at release v.
func (l *Layout) checkWrite(off, size uint32, f Field, v bpf.KernelVersion) error {
	if !f.Write {
		return l.refuse(off, size, true, f.Name+" is read-only")
	}
	if v.IsZero() {
		if !f.WriteAgainUntil.IsZero() {
			return l.refuse(off, size, true, "stores to "+f.Name+" stop at kernel "+f.WriteAgainUntil.String())
		}
		return nil
	}
	if !f.WriteAgain.IsZero() && v.Compare(f.WriteAgain) >= 0 {
		if !f.WriteAgainUntil.IsZero() && v.Compare(f.WriteAgainUntil) >= 0 {
			return l.refuse(off, size, true, "stores to "+f.Name+" stop at kernel "+f.WriteAgainUntil.String())
		}
		return nil
	}
	since := f.WriteSince
	if since.IsZero() {
		since = f.Since
	}
	if !since.IsZero() && v.Compare(since) < 0 {
		return l.refuse(off, size, true, "stores to "+f.Name+" need kernel "+since.String())
	}
	if !f.WriteUntil.IsZero() && v.Compare(f.WriteUntil) >= 0 {
		return l.refuse(off, size, true, "stores to "+f.Name+" stop at kernel "+f.WriteUntil.String())
	}
	return nil
}

func (l *Layout) refuse(off, size uint32, write bool, why string) error {
	op := "load"
	if write {
		op = "store"
	}
	return fmt.Errorf("%w: %s of %d bytes at offset %d of %s: %s", ErrAccess, op, size, off, l.Struct, why)
}

// FieldAt returns the field that covers the byte at off, and false for a
// byte that no field covers.
func (l *Layout) FieldAt(off uint32) (Field, bool) {
	// Fields are few and sorted: a linear scan beats a search.
	for i := range l.Fields {
		f := &l.Fields[i]
		if off >= f.Off && off-f.Off < f.Size {
			return *f, true
		}
	}
	return Field{}, false
}

// lookups are the layout sources of the files of this package, each
// answering for the program types it knows. Lookup asks them in order.
var lookups []func(t progs.Type, at progs.AttachType) (*Layout, bool)

// Lookup returns the layout of a program type's context, with attach type
// at for the program types whose context depends on it (zero otherwise).
// It reports false for program types that have no layout yet. The layouts
// are shared: callers must not modify them.
func Lookup(t progs.Type, at progs.AttachType) (*Layout, bool) {
	for _, f := range lookups {
		if l, ok := f(t, at); ok {
			return l, true
		}
	}
	return nil, false
}

// Context is the context of one run: the memory the program's r1 points to
// and, for packet programs, the packet. Package ebpf runs a program on a
// Context with VM.RunContext; the contexts of this package ([XDP], [SKB], [Regs],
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

// Versioned is implemented by contexts that model one kernel release: the
// helpers whose behaviour changed between releases follow it. A zero
// version is the newest behaviour.
type Versioned interface {
	KernelVersion() bpf.KernelVersion
}

// Headers is implemented by contexts of packets with link and network
// headers, which the legacy packet loads LD_ABS and LD_IND address. [SKB]
// implements it.
type Headers interface {
	// Offsets returns indexes into [Context.Packet]: where an LD_ABS
	// offset of zero reads (the start of the data), where SKF_LL_OFF
	// offsets start (the link layer header) and where SKF_NET_OFF offsets
	// start (the network header).
	Offsets() (data, link, network int)
}
