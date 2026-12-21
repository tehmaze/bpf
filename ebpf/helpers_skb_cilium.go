package ebpf

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the packet helpers that Cilium's tc and XDP datapath calls,
// in helpers_skb_cilium.go.
const (
	// HelperL3CsumReplace is bpf_l3_csum_replace(skb, offset, from, to,
	// flags).
	HelperL3CsumReplace int32 = 10

	// HelperL4CsumReplace is bpf_l4_csum_replace(skb, offset, from, to,
	// flags).
	HelperL4CsumReplace int32 = 11

	// HelperSkbGetTunnelKey is bpf_skb_get_tunnel_key(skb, key, size,
	// flags).
	HelperSkbGetTunnelKey int32 = 20

	// HelperSkbSetTunnelKey is bpf_skb_set_tunnel_key(skb, key, size,
	// flags).
	HelperSkbSetTunnelKey int32 = 21

	// HelperRedirect is bpf_redirect(ifindex, flags).
	HelperRedirect int32 = 23

	// HelperSkbChangeType is bpf_skb_change_type(skb, type).
	HelperSkbChangeType int32 = 32

	// HelperSkbChangeTail is bpf_skb_change_tail(skb, len, flags).
	HelperSkbChangeTail int32 = 38

	// HelperXDPGetBuffLen is bpf_xdp_get_buff_len(xdp_md).
	HelperXDPGetBuffLen int32 = 188

	// HelperXDPLoadBytes is bpf_xdp_load_bytes(xdp_md, offset, buf, len).
	HelperXDPLoadBytes int32 = 189
)

// Flags and constants of the packet helpers of this file, as in the kernel's
// uapi.
const (
	// CsumFieldMask is BPF_F_HDR_FIELD_MASK: the size of the field that
	// bpf_l3_csum_replace and bpf_l4_csum_replace replace, 0, 2 or 4.
	CsumFieldMask = 0xf

	// CsumPseudoHdr is BPF_F_PSEUDO_HDR: the field is part of the
	// pseudo header, so the packet's complete checksum covers it too.
	CsumPseudoHdr = 1 << 4

	// CsumMarkMangled0 is BPF_F_MARK_MANGLED_0: a UDP checksum that comes
	// out as 0 is stored as 0xffff, and a checksum that is 0 to begin with
	// is left alone.
	CsumMarkMangled0 = 1 << 5

	// CsumMarkEnforce is BPF_F_MARK_ENFORCE: with CsumMarkMangled0, also
	// change a checksum that is 0.
	CsumMarkEnforce = 1 << 6

	// CsumIPv6 is BPF_F_IPV6, accepted by bpf_l4_csum_replace of newer
	// kernels only.
	CsumIPv6 = 1 << 7

	// Flags of the tunnel key helpers.
	tunInfoIPv6  = 1 << 0
	tunZeroCsum  = 1 << 1
	tunDontFrag  = 1 << 2
	tunSeqNumber = 1 << 3
	tunNoKey     = 1 << 4

	// tunnelKeySize is sizeof(struct bpf_tunnel_key).
	tunnelKeySize = 44

	pktTypeOtherHost = 3

	skbEPROTO = 71

	// RedirectIngress is BPF_F_INGRESS, the only flag of bpf_redirect.
	RedirectIngress = 1

	tcActShot, tcActRedirect = 2, 7
	xdpAborted, xdpRedirect  = 0, 4
)

// Releases where the helpers of this file changed, as the oracle saw them:
// 5.4 refuses BPF_F_IPV6 and 5.10 accepts it; sizeof(struct bpf_tunnel_key) is
// 28 on 4.19 to 5.15 and 44 on 6.1 and later (a size of 44 gives -EINVAL
// before); BPF_F_NO_TUNNEL_KEY is refused on 4.19 to 6.1 and accepted from
// 6.6. The releases in between were not tested, and the gates name the first
// release that was seen to accept.
var (
	csumIPv6Since       = bpf.KernelVersion{Major: 5, Minor: 10}
	tunnelKey44Since    = bpf.KernelVersion{Major: 6, Minor: 1}
	tunnelNoKeySince    = bpf.KernelVersion{Major: 6, Minor: 6}
	tunnelGetFlagsSince = bpf.KernelVersion{Major: 6, Minor: 1}
)

const (
	// tunGetFlags is BPF_F_TUNINFO_FLAGS: the get returns the tunnel flags
	// in tunnel_flags, where it returns 0 in tunnel_ext otherwise.
	tunGetFlags = 1 << 4
)

func init() {
	registrars = append(registrars, registerSkbCiliumHelpers)
}

// registerSkbCiliumHelpers adds the packet helpers of Cilium's datapath to a
// default set.
//
//	 10 bpf_l3_csum_replace   0, -EINVAL or -EFAULT; tc programs only
//	 11 bpf_l4_csum_replace   0, -EINVAL or -EFAULT; tc programs only
//	 20 bpf_skb_get_tunnel_key   0, -EINVAL or -EPROTO; the key is zeroed on error
//	 21 bpf_skb_set_tunnel_key   0 or -EINVAL
//	 23 bpf_redirect          TC_ACT_REDIRECT (7) or XDP_REDIRECT (4); see [ctx.Redirect]
//	 32 bpf_skb_change_type   0 or -EINVAL
//	 38 bpf_skb_change_tail   0 or -EINVAL; tc programs only
//	188 bpf_xdp_get_buff_len  the length of the packet (5.18)
//	189 bpf_xdp_load_bytes    0, -EFAULT or -EINVAL (5.18)
//
// bpf_l3_csum_replace and bpf_l4_csum_replace update the 16-bit checksum at
// offset (from the start of the packet, as the program sees it) incrementally
// (RFC 1624). The low four bits of flags are the size of the replaced field:
// 2 or 4 bytes, with from and to the old and new value, or 0, with from 0 and
// to the difference as bpf_csum_diff computes it. Flags above the field size
// give -EINVAL; an offset above 0xffff, an odd offset or a checksum past the
// end of the packet -EFAULT; any other size, or a size of 0 with a nonzero
// from, -EINVAL. The l4 helper also takes BPF_F_PSEUDO_HDR, which on a packet
// with a complete checksum ([ctx.SKB.CsumComplete]) updates [ctx.SKB.Csum]
// too, BPF_F_MARK_MANGLED_0 and BPF_F_MARK_ENFORCE, and, from [csumIPv6Since],
// BPF_F_IPV6. Packets with CHECKSUM_PARTIAL are not modelled.
//
// bpf_skb_change_tail makes the packet len bytes long, cutting it or growing
// it with zero bytes. Flags must be 0 and len at most 16064 (BPF_SKB_MAX_LEN
// of 4 KiB pages) and at least the offset of the network header (14 in a tc
// program), else -EINVAL.
//
// bpf_skb_change_type sets skb->pkt_type to type, which and the current type
// must be PACKET_HOST (0) to PACKET_OTHERHOST (3), else -EINVAL.
//
// bpf_redirect records the target in [ctx.SKB.Redirect] or
// [ctx.XDP.Redirect] and returns the verdict that makes it happen. Bad flags
// (anything but BPF_F_INGRESS in a tc program, anything in an XDP program)
// return TC_ACT_SHOT or XDP_ABORTED and record nothing.
//
// bpf_xdp_load_bytes copies len bytes from offset of the packet; an offset
// or length above 0xffff gives -EFAULT, a range past the end -EINVAL. The VM
// has no fragments, so bpf_xdp_get_buff_len is the length of the linear
// packet.
//
// bpf_skb_set_tunnel_key puts a key in [ctx.SKB.Tunnel]; bpf_skb_get_tunnel_key
// reads it. Key is struct bpf_tunnel_key, 28 bytes up to 5.15 and 44 from 6.1
// (the size in between is not known); a size of 44 gives -EINVAL before. The
// sizes 8, 22, 24 and 28 are accepted by every release, and a shorter key is
// zero-extended on a set. A get without tunnel metadata, or with flags other
// than BPF_F_TUNINFO_IPV6 and BPF_F_TUNINFO_FLAGS (16), gives -EINVAL, an
// address family that differs from the flag -EPROTO, and the size 8 for an
// IPv6 key -EINVAL. BPF_F_TUNINFO_FLAGS is -EINVAL up to 5.15 and accepted
// from 6.1 (releases in between untested); it returns the tunnel flags in
// the two bytes at offset 22 (see [ctx.TunnelKey.TunnelFlags]); without it
// they are 0. On a set, BPF_F_NO_TUNNEL_KEY (16) gives -EINVAL up to 6.1 and
// is accepted from 6.6. See [ctx.TunnelKey] for how a set and a get see the
// addresses.
func registerSkbCiliumHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperL3CsumReplace, func(c *Call) (uint64, error) { return helperCsumReplace(c, false) })
	h.Register(HelperL4CsumReplace, func(c *Call) (uint64, error) { return helperCsumReplace(c, true) })
	h.Register(HelperSkbChangeTail, helperSkbChangeTail)
	h.Register(HelperSkbChangeType, helperSkbChangeType)
	h.Register(HelperRedirect, helperRedirect)
	h.Register(HelperXDPGetBuffLen, func(c *Call) (uint64, error) {
		x, ok := c.Context().(*ctx.XDP)
		if !ok {
			return 0, fmt.Errorf("%w: bpf_xdp_get_buff_len needs an XDP context", bpf.ErrInvalidProgram)
		}
		return uint64(len(x.Data())), nil
	})
	h.Register(HelperXDPLoadBytes, helperXDPLoadBytes)
	h.Register(HelperSkbGetTunnelKey, helperSkbGetTunnelKey)
	h.Register(HelperSkbSetTunnelKey, helperSkbSetTunnelKey)
}

// csumAdd is csum_add: a 32-bit sum with the carry added back.
func csumAdd(a, b uint32) uint32 {
	s := a + b
	if s < b {
		s++
	}
	return s
}

// csumFold is csum_fold: the 32-bit sum folded to 16 bits and complemented.
func csumFold(s uint32) uint16 {
	s = s&0xffff + s>>16
	s = s&0xffff + s>>16
	return uint16(^s)
}

func helperCsumReplace(c *Call, l4 bool) (uint64, error) {
	name := "l3_csum_replace"
	if l4 {
		name = "l4_csum_replace"
	}
	s, err := skbOf(c, name)
	if err != nil {
		return 0, err
	}
	if _, writable := s.Packet(); !writable {
		return 0, fmt.Errorf("%w: bpf_%s is not available to this program type", bpf.ErrInvalidProgram, name)
	}
	flags := c.R5
	allowed := uint64(CsumFieldMask)
	if l4 {
		allowed |= CsumPseudoHdr | CsumMarkMangled0 | CsumMarkEnforce
		if s.Kernel.IsZero() || s.Kernel.AtLeast(csumIPv6Since) {
			allowed |= CsumIPv6
		}
	}
	if flags&^allowed != 0 {
		return negErrno(eINVAL), nil
	}
	off := uint64(uint32(c.R2))
	data := s.Data()
	if off > 0xffff || off&1 != 0 || off+2 > uint64(len(data)) {
		return negErrno(eFAULT), nil
	}
	field := data[off : off+2]
	sum := binary.LittleEndian.Uint16(field)
	if l4 && flags&CsumMarkMangled0 != 0 && flags&CsumMarkEnforce == 0 && sum == 0 {
		return 0, nil
	}
	from, to := uint32(c.R3), uint32(c.R4)
	pseudo := l4 && flags&CsumPseudoHdr != 0
	var diff uint32 // the sum to add to the complement of the checksum
	switch flags & CsumFieldMask {
	case 0:
		if c.R3 != 0 {
			return negErrno(eINVAL), nil
		}
		diff = to
	case 2:
		diff = csumAdd(^uint32(uint16(from)), uint32(uint16(to)))
	case 4:
		diff = csumAdd(^from, to)
	default:
		return negErrno(eINVAL), nil
	}
	sum = csumFold(csumAdd(diff, ^uint32(sum)))
	if pseudo && s.CsumComplete {
		s.Csum = ^csumAdd(diff, ^s.Csum)
	}
	if l4 && flags&CsumMarkMangled0 != 0 && sum == 0 {
		sum = 0xffff
	}
	binary.LittleEndian.PutUint16(field, sum)
	return 0, nil
}

func helperSkbChangeTail(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_change_tail")
	if err != nil {
		return 0, err
	}
	if _, writable := s.Packet(); !writable {
		return 0, fmt.Errorf("%w: bpf_skb_change_tail is not available to this program type", bpf.ErrInvalidProgram)
	}
	data, _, net := s.Offsets()
	minLen := uint64(net - data)
	n := uint64(uint32(c.R2))
	if c.R3 != 0 || n < minLen || n > skbMaxLen {
		return negErrno(eINVAL), nil
	}
	s.ResizeTail(int(n))
	pkt, writable := s.Packet()
	c.m.regions[regionPacket] = region{buf: clampRegion(pkt), writable: writable}
	return 0, nil
}

func helperSkbChangeType(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_change_type")
	if err != nil {
		return 0, err
	}
	t := uint32(c.R2)
	if s.PktType > pktTypeOtherHost || t > pktTypeOtherHost {
		return negErrno(eINVAL), nil
	}
	s.PktType = t
	return 0, nil
}

func helperRedirect(c *Call) (uint64, error) {
	r := &ctx.Redirect{Ifindex: uint32(c.R1), Flags: c.R2}
	switch p := c.Context().(type) {
	case *ctx.SKB:
		if r.Flags&^RedirectIngress != 0 {
			return tcActShot, nil
		}
		p.Redirect = r
		return tcActRedirect, nil
	case *ctx.XDP:
		if r.Flags != 0 {
			return xdpAborted, nil
		}
		p.Redirect = r
		return xdpRedirect, nil
	}
	return 0, fmt.Errorf("%w: bpf_redirect needs a socket buffer or XDP context", bpf.ErrInvalidProgram)
}

func helperXDPLoadBytes(c *Call) (uint64, error) {
	x, ok := c.Context().(*ctx.XDP)
	if !ok {
		return 0, fmt.Errorf("%w: bpf_xdp_load_bytes needs an XDP context", bpf.ErrInvalidProgram)
	}
	n := uint64(uint32(c.R4))
	to, err := c.WritableBytes(c.R3, n)
	if err != nil {
		return 0, err
	}
	off := uint64(uint32(c.R2))
	if off > 0xffff || n > 0xffff {
		return negErrno(eFAULT), nil
	}
	data := x.Data()
	if off+n > uint64(len(data)) {
		return negErrno(eINVAL), nil
	}
	copy(to, data[off:])
	return 0, nil
}

// tunnelSize reports whether size is a layout of struct bpf_tunnel_key that
// the modelled kernel accepts.
func tunnelSize(k bpf.KernelVersion, size uint64) bool {
	switch size {
	case tunnelKeySize:
		return k.IsZero() || k.AtLeast(tunnelKey44Since)
	case 8, 22, 24, 28:
		return true
	}
	return false
}

func helperSkbGetTunnelKey(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_get_tunnel_key")
	if err != nil {
		return 0, err
	}
	size, flags := uint64(uint32(c.R3)), c.R4
	to, err := c.WritableBytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	fail := func(errno int) (uint64, error) {
		clear(to)
		return negErrno(errno), nil
	}
	t := s.Tunnel
	allowed := uint64(tunInfoIPv6)
	if s.Kernel.IsZero() || s.Kernel.AtLeast(tunnelGetFlagsSince) {
		allowed |= tunGetFlags
	}
	if t == nil || flags&^allowed != 0 {
		return fail(eINVAL)
	}
	if t.IPv6 != (flags&tunInfoIPv6 != 0) {
		return fail(skbEPROTO)
	}
	// The 8-byte layout holds one IPv4 address, so an IPv6 key does not fit.
	if !tunnelSize(s.Kernel, size) || (t.IPv6 && size == 8) {
		return fail(eINVAL)
	}
	var key [tunnelKeySize]byte
	le := binary.NativeEndian
	le.PutUint32(key[0:], t.ID)
	for i, w := range t.Src {
		if !t.IPv6 && i > 0 {
			break
		}
		le.PutUint32(key[4+4*i:], w)
	}
	key[20], key[21] = t.TOS, t.TTL
	if flags&tunGetFlags != 0 {
		binary.BigEndian.PutUint16(key[22:], t.TunnelFlags())
	}
	le.PutUint32(key[24:], t.Label)
	for i, w := range t.Dst {
		if !t.IPv6 && i > 0 {
			break
		}
		le.PutUint32(key[28+4*i:], w)
	}
	copy(to, key[:])
	return 0, nil
}

func helperSkbSetTunnelKey(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_set_tunnel_key")
	if err != nil {
		return 0, err
	}
	size, flags := uint64(uint32(c.R3)), c.R4
	allowed := uint64(tunInfoIPv6 | tunZeroCsum | tunDontFrag | tunSeqNumber)
	if s.Kernel.IsZero() || s.Kernel.AtLeast(tunnelNoKeySince) {
		allowed |= tunNoKey
	}
	if flags&^allowed != 0 {
		return negErrno(eINVAL), nil
	}
	if !tunnelSize(s.Kernel, size) {
		return negErrno(eINVAL), nil
	}
	from, err := c.Bytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	var key [tunnelKeySize]byte
	copy(key[:], from)
	le := binary.NativeEndian
	ipv6 := flags&tunInfoIPv6 != 0
	label := le.Uint32(key[24:])
	if (!ipv6 && label != 0) || le.Uint16(key[22:]) != 0 {
		return negErrno(eINVAL), nil
	}
	t := &ctx.TunnelKey{ID: le.Uint32(key[0:]), IPv6: ipv6, TOS: key[20], TTL: key[21], Flags: flags}
	words := 1
	if ipv6 {
		words = 4
		t.Label = label & 0xfffff
	}
	for i := range words {
		t.Dst[i] = le.Uint32(key[4+4*i:])
		t.Src[i] = le.Uint32(key[28+4*i:])
	}
	s.Tunnel = t
	return 0, nil
}
