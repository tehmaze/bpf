package verifier

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// ctxAccess is what a context access yields.
type ctxAccess struct {
	// Type is the type of the loaded value: Scalar, or a pointer such as
	// PtrToPacket for __sk_buff.data.
	Type ValueType

	// Size is the size of the field the kernel converts the access to.
	Size int

	// Unsupported marks a field the verifier cannot model yet, such as a
	// socket pointer.
	Unsupported bool

	// BTFID is the BTF type ID of a PtrToBTFID.
	BTFID uint32

	// Kernel says that BTFID is a type of the kernel's BTF.
	Kernel bool

	// Weak marks a PtrToBTFIDOrNull whose null check is not judged: see
	// [regState.BTFWeak].
	Weak bool

	// Untrusted marks a BTF pointer that may be loaded through and that
	// no helper takes as a trusted one.
	Untrusted bool

	// Err, when set on a refused access, is the error to report in place
	// of the generic one.
	Err error
}

// ctxRules describes the context of one program type.
type ctxRules interface {
	// Access checks a load (write false) or store of size bytes at off and
	// reports what it yields. ok is false for an access the kernel
	// refuses.
	Access(off, size int, write bool) (a ctxAccess, ok bool)
}

// layoutRules adapts a [ctx.Layout] to the rules the walk uses.
type layoutRules struct {
	l *ctx.Layout
	v bpf.KernelVersion
}

func (r layoutRules) Access(off, size int, write bool) (ctxAccess, bool) {
	if off < 0 || size <= 0 {
		return ctxAccess{}, false
	}
	f, err := r.l.Access(uint32(off), uint32(size), write, r.v)
	if err != nil {
		return ctxAccess{}, false
	}
	a := ctxAccess{Type: Scalar, Size: int(f.Size)}
	switch f.Kind {
	case ctx.KindPacket:
		a.Type = PtrToPacket
	case ctx.KindPacketEnd:
		a.Type = PtrToPacketEnd
	case ctx.KindPacketMeta:
		a.Type = PtrToPacketMeta
	case ctx.KindBuffer:
		a.Type = PtrToTPBuffer
	case ctx.KindFlowKeys:
		a.Type = PtrToFlowKeys
	case ctx.KindSocketOrNull:
		a.Type = PtrToSockCommonOrNull
	case ctx.KindSocket:
		a.Type = PtrToSocket
	case ctx.KindFullSocketOrNull:
		a.Type = PtrToSocketOrNull
	case ctx.KindScalar:
	default:
		a.Unsupported = true
	}
	return a, true
}

// contextFor picks the context rules of a program: the layout given with
// [WithContext], else the one of package ctx, else the layouts built in.
func contextFor(p *Program, c *config) ctxRules {
	l := c.layout
	if l == nil {
		l, _ = ctx.Lookup(p.Type, p.AttachType)
	}
	if l != nil {
		return layoutRules{l: l, v: c.features.Kernel()}
	}
	return builtinContext(p.Type, p.AttachType)
}

// unsupportedContext is the context of a program type that the package has
// no layout for. Verify cannot judge a program that touches it.
type unsupportedContext struct{}

func (unsupportedContext) Access(int, int, bool) (ctxAccess, bool) { return ctxAccess{}, false }

// builtinContext returns the context layout of a program type.
func builtinContext(t progs.Type, a progs.AttachType) ctxRules {
	switch t {
	case progs.TypeSocketFilter:
		return skbContext{kind: skbSocketFilter}
	case progs.TypeSchedCLS, progs.TypeSchedACT:
		return skbContext{kind: skbTC}
	case progs.TypeXDP:
		return xdpContext{devmap: a == progs.AttachXDPDevMap}
	}
	return unsupportedContext{}
}

// skbKind selects the variant of struct __sk_buff a program type sees.
type skbKind uint8

const (
	skbSocketFilter skbKind = iota
	skbTC
)

// Offsets and sizes in struct __sk_buff, from include/uapi/linux/bpf.h.
const (
	skbMark         = 8
	skbQueueMapping = 12
	skbPriority     = 32
	skbTCIndex      = 44
	skbCb           = 48
	skbCbEnd        = 68
	skbTCClassid    = 72
	skbData         = 76
	skbDataEnd      = 80
	skbFamily       = 88
	skbLocalPort    = 136
	skbDataMeta     = 140
	skbFlowKeys     = 144
	skbTstamp       = 152
	skbWireLen      = 160
	skbSk           = 168
	skbHwtstamp     = 184
	skbSize         = 192
)

// skbContext is struct __sk_buff as a socket filter or a traffic control
// program sees it.
type skbContext struct {
	kind skbKind
}

func (c skbContext) Access(off, size int, write bool) (ctxAccess, bool) {
	if off < 0 || off >= skbSize || size <= 0 || off%size != 0 {
		return ctxAccess{}, false
	}
	tc := c.kind == skbTC
	inRange := func(lo, hi int) bool { return off >= lo && off < hi }
	if !tc {
		switch {
		case inRange(skbTCClassid, skbTCClassid+4), inRange(skbData, skbDataEnd+4),
			inRange(skbFamily, skbLocalPort+4), inRange(skbDataMeta, skbDataMeta+4),
			inRange(skbTstamp, skbTstamp+8), inRange(skbWireLen, skbWireLen+4),
			inRange(skbHwtstamp, skbHwtstamp+8):
			return ctxAccess{}, false
		}
	}
	if write {
		switch {
		case inRange(skbCb, skbCbEnd):
			return ctxAccess{Type: Scalar, Size: size}, off+size <= skbCbEnd
		case !tc:
			return ctxAccess{}, false
		case inRange(skbMark, skbMark+4), inRange(skbQueueMapping, skbQueueMapping+4),
			inRange(skbPriority, skbPriority+4), inRange(skbTCIndex, skbTCIndex+4),
			inRange(skbTCClassid, skbTCClassid+4), inRange(skbTstamp, skbTstamp+8):
			return ctxAccess{Type: Scalar, Size: size}, size == 4 || off == skbTstamp && size == 8
		}
		return ctxAccess{}, false
	}
	switch {
	case inRange(skbCb, skbCbEnd):
		return ctxAccess{Type: Scalar, Size: size}, off+size <= skbCbEnd
	case inRange(skbData, skbData+4):
		return ctxAccess{Type: PtrToPacket, Size: 4}, size == 4
	case inRange(skbDataEnd, skbDataEnd+4):
		return ctxAccess{Type: PtrToPacketEnd, Size: 4}, size == 4
	case inRange(skbDataMeta, skbDataMeta+4):
		return ctxAccess{Type: PtrToPacketMeta, Size: 4}, size == 4
	case inRange(skbFlowKeys, skbFlowKeys+8), inRange(skbSk, skbSk+8):
		return ctxAccess{Type: PtrToBTFIDOrNull, Size: 8, Unsupported: true}, size == 8
	case inRange(skbTstamp, skbTstamp+8), inRange(skbHwtstamp, skbHwtstamp+8):
		return ctxAccess{Type: Scalar, Size: size}, size == 8
	}
	// Every other field is a 32-bit one that may be read narrow.
	return ctxAccess{Type: Scalar, Size: size}, size <= 4
}

// Offsets in struct xdp_md.
const (
	xdpData           = 0
	xdpDataEnd        = 4
	xdpDataMeta       = 8
	xdpEgressIfindex  = 20
	xdpContextSize    = 24
	xdpContextFieldSz = 4
)

// xdpContext is struct xdp_md.
type xdpContext struct {
	// devmap is set for a program attached to a devmap, which may read
	// egress_ifindex.
	devmap bool
}

func (c xdpContext) Access(off, size int, write bool) (ctxAccess, bool) {
	if write || off < 0 || off >= xdpContextSize || size != xdpContextFieldSz || off%size != 0 {
		return ctxAccess{}, false
	}
	switch off {
	case xdpData:
		return ctxAccess{Type: PtrToPacket, Size: 4}, true
	case xdpDataEnd:
		return ctxAccess{Type: PtrToPacketEnd, Size: 4}, true
	case xdpDataMeta:
		return ctxAccess{Type: PtrToPacketMeta, Size: 4}, true
	case xdpEgressIfindex:
		return ctxAccess{Type: Scalar, Size: 4}, c.devmap
	}
	return ctxAccess{Type: Scalar, Size: 4}, true
}
