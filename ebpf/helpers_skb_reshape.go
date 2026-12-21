package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the packet helpers that reshape a packet or its tunnel
// metadata, in helpers_skb_reshape.go.
const (
	// HelperSkbGetTunnelOpt is bpf_skb_get_tunnel_opt(skb, opt, size).
	HelperSkbGetTunnelOpt int32 = 29

	// HelperSkbSetTunnelOpt is bpf_skb_set_tunnel_opt(skb, opt, size).
	HelperSkbSetTunnelOpt int32 = 30

	// HelperSkbChangeProto is bpf_skb_change_proto(skb, proto, flags).
	HelperSkbChangeProto int32 = 31

	// HelperSkbAdjustRoom is bpf_skb_adjust_room(skb, len_diff, mode,
	// flags).
	HelperSkbAdjustRoom int32 = 50
)

// The modes and flags of bpf_skb_adjust_room, as in the kernel's uapi.
const (
	// AdjRoomNet is BPF_ADJ_ROOM_NET: the room is after the network
	// header.
	AdjRoomNet = 0

	// AdjRoomMAC is BPF_ADJ_ROOM_MAC: the room is after the link layer
	// header.
	AdjRoomMAC = 1

	// AdjRoomFixedGSO is BPF_F_ADJ_ROOM_FIXED_GSO: leave gso_size alone.
	AdjRoomFixedGSO = 1 << 0

	// AdjRoomEncapL3IPv4 is BPF_F_ADJ_ROOM_ENCAP_L3_IPV4: the room is for
	// an outer IPv4 header, and the packet becomes the inner packet of an
	// encapsulation.
	AdjRoomEncapL3IPv4 = 1 << 1

	// AdjRoomEncapL3IPv6 is BPF_F_ADJ_ROOM_ENCAP_L3_IPV6.
	AdjRoomEncapL3IPv6 = 1 << 2

	// AdjRoomEncapL4GRE is BPF_F_ADJ_ROOM_ENCAP_L4_GRE.
	AdjRoomEncapL4GRE = 1 << 3

	// AdjRoomEncapL4UDP is BPF_F_ADJ_ROOM_ENCAP_L4_UDP.
	AdjRoomEncapL4UDP = 1 << 4

	// AdjRoomNoCsumReset is BPF_F_ADJ_ROOM_NO_CSUM_RESET: keep the
	// checksum state of the packet.
	AdjRoomNoCsumReset = 1 << 5

	// AdjRoomEncapL2Eth is BPF_F_ADJ_ROOM_ENCAP_L2_ETH: the room holds an
	// inner Ethernet header.
	AdjRoomEncapL2Eth = 1 << 6

	// AdjRoomDecapL3IPv4 is BPF_F_ADJ_ROOM_DECAP_L3_IPV4: the bytes
	// removed are an outer header, and an IPv4 packet is left.
	AdjRoomDecapL3IPv4 = 1 << 7

	// AdjRoomDecapL3IPv6 is BPF_F_ADJ_ROOM_DECAP_L3_IPV6.
	AdjRoomDecapL3IPv6 = 1 << 8

	// AdjRoomDecapL4GRE is BPF_F_ADJ_ROOM_DECAP_L4_GRE.
	AdjRoomDecapL4GRE = 1 << 9

	// AdjRoomDecapL4UDP is BPF_F_ADJ_ROOM_DECAP_L4_UDP.
	AdjRoomDecapL4UDP = 1 << 10

	// AdjRoomEncapL2Shift is BPF_ADJ_ROOM_ENCAP_L2_SHIFT: the bit where
	// BPF_F_ADJ_ROOM_ENCAP_L2(len) puts the length of the inner link
	// layer header, in a byte.
	AdjRoomEncapL2Shift = 56

	adjRoomEncapL3 = AdjRoomEncapL3IPv4 | AdjRoomEncapL3IPv6
	adjRoomEncapL4 = AdjRoomEncapL4GRE | AdjRoomEncapL4UDP
	adjRoomEncapL2 = AdjRoomEncapL2Eth | 0xff<<AdjRoomEncapL2Shift
	adjRoomDecapL3 = AdjRoomDecapL3IPv4 | AdjRoomDecapL3IPv6
	adjRoomDecapL4 = AdjRoomDecapL4GRE | AdjRoomDecapL4UDP

	// adjRoomEarlyBad are the unknown flags that even the newest releases
	// refuse before the length, protocol and mode checks: the sweep saw bit 20
	// refused early and bit 12 late, so the boundary is a guess (bit 16).
	adjRoomEarlyBad = 0x00ffffffffff0000

	// adjRoomMaxDiff is the largest len_diff, in either direction.
	adjRoomMaxDiff = 0xfff

	// tunnelOptsMax is IP_TUNNEL_OPTS_MAX.
	tunnelOptsMax = 255

	skbEALREADY  = 114
	ethHdrLen    = 14
	ipv4HdrLen   = 20
	ipv6HdrLen   = 40
	protoGrowLen = ipv6HdrLen - ipv4HdrLen

	// skb->protocol as a little-endian host reads it: the network order
	// EtherType, bpf_htons(ETH_P_IP) and bpf_htons(ETH_P_IPV6).
	skbProtoIPv4 = 0x0008
	skbProtoIPv6 = 0xdd86
)

// Releases where the flags of bpf_skb_adjust_room appeared, as the first
// pinned release that accepts them (the first sweep saw NO_CSUM_RESET accepted
// on 5.10 and ENCAP_L2_ETH refused there and accepted on 5.15; adjRoomFlagsLate
// is the release that checks unknown flags after the length, protocol and mode
// checks, where earlier ones check them first): before the first of these only flags 0
// is accepted, and MAC mode gives -ENOTSUPP. The dates come from the kernel
// history and are first guesses that the oracle corrects: the encapsulation
// flags, FIXED_GSO and BPF_ADJ_ROOM_MAC from 5.4, NO_CSUM_RESET from 5.15,
// the L3 decap flags from 6.6 and the L4 decap flags from 7.3.
var (
	adjRoomFlagsSince   = bpf.KernelVersion{Major: 5, Minor: 4}
	adjRoomNoCsumSince  = bpf.KernelVersion{Major: 5, Minor: 10}
	adjRoomL2EthSince   = bpf.KernelVersion{Major: 5, Minor: 15}
	adjRoomFlagsLate    = bpf.KernelVersion{Major: 7, Minor: 3}
	adjRoomDecapL3Since = bpf.KernelVersion{Major: 6, Minor: 6}
	adjRoomDecapL4Since = bpf.KernelVersion{Major: 7, Minor: 3}
	adjRoomModeMACSince = bpf.KernelVersion{Major: 5, Minor: 4}
)

func init() {
	registrars = append(registrars, registerSkbReshapeHelpers)
	addProtos(
		HelperProto{ID: HelperSkbGetTunnelOpt, Name: "skb_get_tunnel_opt", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToUninitMem, ArgConstSize}},
		HelperProto{ID: HelperSkbSetTunnelOpt, Name: "skb_set_tunnel_opt", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToMem, ArgConstSize}},
	)
}

// skbSince reports whether the modelled kernel of s is v or newer; the zero
// kernel is the newest.
func skbSince(s *ctx.SKB, v bpf.KernelVersion) bool {
	return s.Kernel.IsZero() || s.Kernel.AtLeast(v)
}

// registerSkbReshapeHelpers adds the helpers that change the room in a packet
// and the options of its tunnel metadata to a default set.
//
//	29 bpf_skb_get_tunnel_opt   the length of the options, -ENOENT or -ENOMEM; the buffer is zeroed on error
//	30 bpf_skb_set_tunnel_opt   0, -EINVAL or -ENOMEM
//	31 bpf_skb_change_proto     0, -EINVAL, -ENOTSUPP or -ENOMEM; tc programs only
//	50 bpf_skb_adjust_room      0, -EINVAL, -EFAULT, -EALREADY or -ENOTSUPP; tc programs only
//
// bpf_skb_adjust_room grows the packet by len_diff bytes, or cuts -len_diff
// bytes of it when that is negative. The bytes go in or out after the network
// header (mode BPF_ADJ_ROOM_NET, 0, at the end of the 20 bytes of an IPv4
// header or the 40 of an IPv6 header, whatever the options the IPv4 header
// has) or after the link layer header (BPF_ADJ_ROOM_MAC, 1); added bytes are
// zero. The headers in front stay where they are, and the data pointers move.
// The checks come in this order:
//
//   - flags that the release does not know give -EINVAL;
//   - len_diff above 4095 or below -4095 gives -EFAULT;
//   - a packet whose skb->protocol is not IPv4 or IPv6 gives -ENOTSUPP;
//   - a mode that is not 0 or 1 gives -ENOTSUPP;
//   - a decapsulation flag on a grow gives -EINVAL;
//   - a shrink that takes the whole of the packet after the link layer
//     header, or leaves less than a network header (20 bytes for IPv4 and 40
//     for IPv6, or the size that BPF_F_ADJ_ROOM_DECAP_L3_IPV4 or _IPV6
//     names), and a grow that makes the packet longer than 16064 bytes
//     (BPF_SKB_MAX_LEN) give -ENOTSUPP;
//   - a shrink with flags other than FIXED_GSO, NO_CSUM_RESET and the decap
//     flags gives -EINVAL, and a grow with flags other than FIXED_GSO,
//     NO_CSUM_RESET and the encap flags too;
//   - on a grow with an ENCAP_L3 flag: both L3 flags, or both L4 flags, give
//     -EINVAL, as does ENCAP_L2_ETH when the inner link layer length
//     BPF_F_ADJ_ROOM_ENCAP_L2(len) is below 14 and any length above len_diff;
//     a packet that an earlier call made an encapsulation gives -EALREADY
//     ([ctx.SKB.Encapsulation]). The L4 and L2 flags do nothing without an
//     L3 flag.
//
// A shrink with one of BPF_F_ADJ_ROOM_DECAP_L3_IPV4 and _IPV6 sets
// skb->protocol to that of the flag, and a grow with ENCAP_L3_IPV4 or _IPV6
// to the protocol of the outer header the flag names. A shrink that would cut
// past the end of the packet gives -ENOMEM (unverified). Both DECAP_L3 flags
// give -EINVAL, and so does a DECAP_L4 flag in MAC mode without a DECAP_L3
// flag (the sweep saw both on 6.6 and 7.3). From
// [adjRoomFlagsLate] the unknown flags are checked after the mode instead of
// before the length. The GSO state and the inner header
// offsets that the helper keeps are not visible to a program in a test run
// and are not modelled, nor is the checksum state that NO_CSUM_RESET
// preserves. Releases before [adjRoomFlagsSince] accept flags 0 only and
// refuse MAC mode; the others appear with their releases (see the vars).
//
// bpf_skb_change_proto turns an IPv4 packet into an IPv6 packet, or the other
// way round, by growing or shrinking the room after the link layer header by
// 20 bytes and setting skb->protocol; it does not touch the headers, the
// program writes them. Flags other than 0 give -EINVAL, and anything but
// IPv4 to IPv6 or IPv6 to IPv4 -ENOTSUPP, the same protocol included. The
// argument is a 16 bit network order protocol, so only its low 16 bits count.
// An IPv6 packet too short to lose the 20 bytes gives -ENOMEM.
//
// bpf_skb_set_tunnel_opt stores size bytes of options in the tunnel
// metadata that bpf_skb_set_tunnel_key made earlier in the run
// ([ctx.TunnelKey.Opts]), replacing the ones it had. It gives -EINVAL when
// the packet has no such metadata (none at all, or metadata that the host
// set, [ctx.TunnelKey.Received]) or size is not a multiple of 4, and
// -ENOMEM above 255 bytes (IP_TUNNEL_OPTS_MAX), so 252 is the most. A size
// of 0 removes the options. bpf_skb_set_tunnel_key starts the metadata
// without options.
//
// bpf_skb_get_tunnel_opt copies the options to the buffer, zero-fills what
// is left of size and returns the length of the options. A packet without
// metadata, or without options in it, gives -ENOENT, and a buffer shorter
// than the options -ENOMEM; the buffer is zeroed on either error.
func registerSkbReshapeHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSkbAdjustRoom, helperSkbAdjustRoom)
	h.Register(HelperSkbChangeProto, helperSkbChangeProto)
	h.Register(HelperSkbSetTunnelOpt, helperSkbSetTunnelOpt)
	h.Register(HelperSkbGetTunnelOpt, helperSkbGetTunnelOpt)
}

// adjRoomFlagsOf returns the flags that bpf_skb_adjust_room of the modelled
// kernel accepts at all.
func adjRoomFlagsOf(s *ctx.SKB) uint64 {
	var f uint64
	if skbSince(s, adjRoomFlagsSince) {
		f |= adjRoomEncapL3 | adjRoomEncapL4 | adjRoomEncapL2 | AdjRoomFixedGSO
		if !skbSince(s, adjRoomL2EthSince) {
			f &^= AdjRoomEncapL2Eth
		}
	}
	if skbSince(s, adjRoomNoCsumSince) {
		f |= AdjRoomNoCsumReset
	}
	if skbSince(s, adjRoomDecapL3Since) {
		f |= adjRoomDecapL3
	}
	if skbSince(s, adjRoomDecapL4Since) {
		f |= adjRoomDecapL4
	}
	return f
}

// writableSKB is skbOf for the helpers that only programs which may write
// the packet can call.
func writableSKB(c *Call, name string) (*ctx.SKB, error) {
	s, err := skbOf(c, name)
	if err != nil {
		return nil, err
	}
	if _, writable := s.Packet(); !writable {
		return nil, fmt.Errorf("%w: bpf_%s is not available to this program type", bpf.ErrInvalidProgram, name)
	}
	return s, nil
}

// repointPacket makes the packet region of the VM follow a change in the
// size of the packet.
func repointPacket(c *Call, s *ctx.SKB) {
	pkt, writable := s.Packet()
	c.m.regions[regionPacket] = region{buf: clampRegion(pkt), writable: writable}
}

func helperSkbAdjustRoom(c *Call) (uint64, error) {
	s, err := writableSKB(c, "skb_adjust_room")
	if err != nil {
		return 0, err
	}
	diff, mode, flags := int32(c.R2), uint32(c.R3), c.R4
	shrink := diff < 0
	abs := uint64(diff)
	if shrink {
		abs = -uint64(int64(diff))
	}
	late := skbSince(s, adjRoomFlagsLate)
	old := !skbSince(s, adjRoomFlagsSince)
	if !late && flags&^adjRoomFlagsOf(s) != 0 {
		return negErrno(eINVAL), nil
	}
	if late && flags&adjRoomEarlyBad != 0 {
		return negErrno(eINVAL), nil
	}
	modeOK := mode == AdjRoomNet || (mode == AdjRoomMAC && skbSince(s, adjRoomModeMACSince))
	if old && !modeOK {
		return negErrno(skbENOTSUPP), nil
	}
	if abs > adjRoomMaxDiff {
		return negErrno(eFAULT), nil
	}
	var base int
	switch uint16(s.Protocol) {
	case skbProtoIPv4:
		base = ipv4HdrLen
	case skbProtoIPv6:
		base = ipv6HdrLen
	default:
		return negErrno(skbENOTSUPP), nil
	}
	_, _, net := s.Offsets()
	off := net
	if !modeOK {
		return negErrno(skbENOTSUPP), nil
	}
	if mode == AdjRoomNet {
		off += base
	}

	if late && flags&^adjRoomFlagsOf(s) != 0 {
		return negErrno(eINVAL), nil
	}

	minLen := base
	if flags&(adjRoomDecapL3|adjRoomDecapL4) != 0 {
		switch {
		case !shrink,
			flags&adjRoomDecapL3 == adjRoomDecapL3,
			flags&adjRoomDecapL3 == 0 && mode == AdjRoomMAC:
			return negErrno(eINVAL), nil
		}
		switch flags & adjRoomDecapL3 {
		case AdjRoomDecapL3IPv4:
			minLen = ipv4HdrLen
		case AdjRoomDecapL3IPv6:
			minLen = ipv6HdrLen
		}
	}
	pkt, _ := s.Packet()
	curLen := len(pkt) - net
	if (shrink && (abs >= uint64(curLen) || uint64(curLen)-abs < uint64(minLen))) ||
		(!shrink && uint64(len(s.Data()))+abs > skbMaxLen) {
		return negErrno(skbENOTSUPP), nil
	}

	if shrink {
		if flags&^(AdjRoomFixedGSO|AdjRoomNoCsumReset|adjRoomDecapL3|adjRoomDecapL4) != 0 {
			return negErrno(eINVAL), nil
		}
		// The kernel cannot cut what the packet does not have.
		if uint64(off)+abs > uint64(len(pkt)) {
			return negErrno(skbENOMEM), nil
		}
		s.RemoveRoom(off, int(abs))
		switch flags & adjRoomDecapL3 {
		case AdjRoomDecapL3IPv4:
			s.Protocol = skbProtoIPv4
		case AdjRoomDecapL3IPv6:
			s.Protocol = skbProtoIPv6
		}
		repointPacket(c, s)
		return 0, nil
	}

	if flags&^(AdjRoomFixedGSO|AdjRoomNoCsumReset|adjRoomEncapL3|adjRoomEncapL4|adjRoomEncapL2) != 0 {
		return negErrno(eINVAL), nil
	}
	encap := flags&adjRoomEncapL3 != 0
	if encap {
		inner := flags >> AdjRoomEncapL2Shift & 0xff
		switch {
		case flags&adjRoomEncapL3 == adjRoomEncapL3, flags&adjRoomEncapL4 == adjRoomEncapL4,
			flags&AdjRoomEncapL2Eth != 0 && inner < ethHdrLen:
			return negErrno(eINVAL), nil
		case s.Encapsulation:
			return negErrno(skbEALREADY), nil
		case inner > abs:
			return negErrno(eINVAL), nil
		}
	}
	s.InsertRoom(off, int(abs))
	if encap {
		s.Encapsulation = true
		s.Protocol = skbProtoIPv4
		if flags&AdjRoomEncapL3IPv6 != 0 {
			s.Protocol = skbProtoIPv6
		}
	}
	repointPacket(c, s)
	return 0, nil
}

func helperSkbChangeProto(c *Call) (uint64, error) {
	s, err := writableSKB(c, "skb_change_proto")
	if err != nil {
		return 0, err
	}
	if c.R3 != 0 {
		return negErrno(eINVAL), nil
	}
	_, _, net := s.Offsets()
	switch to, from := uint16(c.R2), uint16(s.Protocol); {
	case from == skbProtoIPv4 && to == skbProtoIPv6:
		s.InsertRoom(net, protoGrowLen)
		s.Protocol = skbProtoIPv6
	case from == skbProtoIPv6 && to == skbProtoIPv4:
		if pkt, _ := s.Packet(); len(pkt) < net+protoGrowLen {
			return negErrno(skbENOMEM), nil
		}
		s.RemoveRoom(net, protoGrowLen)
		s.Protocol = skbProtoIPv4
	default:
		return negErrno(skbENOTSUPP), nil
	}
	repointPacket(c, s)
	return 0, nil
}

func helperSkbSetTunnelOpt(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_set_tunnel_opt")
	if err != nil {
		return 0, err
	}
	size := uint64(uint32(c.R3))
	from, err := c.Bytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	if s.Tunnel == nil || s.Tunnel.Received || size&3 != 0 {
		return negErrno(eINVAL), nil
	}
	if size > tunnelOptsMax {
		return negErrno(skbENOMEM), nil
	}
	s.Tunnel.Opts = append([]byte(nil), from...)
	return 0, nil
}

func helperSkbGetTunnelOpt(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_get_tunnel_opt")
	if err != nil {
		return 0, err
	}
	size := uint64(uint32(c.R3))
	to, err := c.WritableBytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	switch t := s.Tunnel; {
	case t == nil || len(t.Opts) == 0:
		clear(to)
		return negErrno(eNOENT), nil
	case size < uint64(len(t.Opts)):
		clear(to)
		return negErrno(skbENOMEM), nil
	default:
		n := copy(to, t.Opts)
		clear(to[n:])
		return uint64(n), nil
	}
}
