package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/fnv"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the packet metadata helpers in helpers_skb.go.
const (
	// HelperSkbPullData is bpf_skb_pull_data(skb, len).
	HelperSkbPullData int32 = 39

	// HelperCsumUpdate is bpf_csum_update(skb, csum).
	HelperCsumUpdate int32 = 40

	// HelperSkbChangeHead is bpf_skb_change_head(skb, len, flags).
	HelperSkbChangeHead int32 = 43

	// HelperGetSocketCookie is bpf_get_socket_cookie(ctx).
	HelperGetSocketCookie int32 = 46

	// HelperGetHashRecalc is bpf_get_hash_recalc(skb).
	HelperGetHashRecalc int32 = 34

	// HelperSkbLoadBytesRelative is bpf_skb_load_bytes_relative(skb, offset,
	// to, len, start_header).
	HelperSkbLoadBytesRelative int32 = 68

	// HelperGetNetNSCookie is bpf_get_netns_cookie(ctx).
	HelperGetNetNSCookie int32 = 122

	// HelperSkcToTCPRequestSock is bpf_skc_to_tcp_request_sock(sk).
	HelperSkcToTCPRequestSock int32 = 139

	// HelperCheckMTU is bpf_check_mtu(ctx, ifindex, mtu_len, len_diff,
	// flags).
	HelperCheckMTU int32 = 163

	// HelperXDPStoreBytes is bpf_xdp_store_bytes(xdp_md, offset, buf, len).
	HelperXDPStoreBytes int32 = 190
)

// Constants of the packet metadata helpers: the start headers of
// bpf_skb_load_bytes_relative, the results and flags of bpf_check_mtu and the
// errnos of the helpers, all as in the kernel's uapi.
const (
	hdrStartMAC = 0
	hdrStartNet = 1

	// MTUCheckSegs is BPF_MTU_CHK_SEGS, the flag of bpf_check_mtu that
	// checks the segments of a GSO packet instead of the whole packet.
	MTUCheckSegs = 1

	// The results of bpf_check_mtu.
	mtuCheckSuccess    = 0
	mtuCheckFragNeeded = 1
	mtuCheckSegsTooBig = 2

	skbENOMEM   = 12
	skbENODEV   = 19
	skbENOTSUPP = 524

	// skbMaxLen is BPF_SKB_MAX_LEN, the longest packet that
	// bpf_skb_change_head makes: a four-page allocation less the
	// skb_shared_info that it holds.
	skbMaxLen = 4*4096 - 320
)

func init() {
	registrars = append(registrars, registerSkbMetaHelpers)
	addProtos(
		// The context of bpf_get_netns_cookie may be NULL.
		HelperProto{ID: HelperGetNetNSCookie, Name: "get_netns_cookie", Args: [5]ArgKind{ArgAnything}},
		HelperProto{ID: HelperCheckMTU, Name: "check_mtu", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToInt, ArgAnything, ArgAnything}},
		HelperProto{ID: HelperCsumUpdate, Name: "csum_update", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything}},
		HelperProto{ID: HelperSkbLoadBytesRelative, Name: "skb_load_bytes_relative", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToUninitMem, ArgConstSize, ArgAnything}},
		HelperProto{ID: HelperXDPStoreBytes, Name: "xdp_store_bytes", Args: [5]ArgKind{ArgPtrToCtx, ArgAnything, ArgPtrToMem, ArgConstSize}},
	)
}

// registerSkbMetaHelpers adds the packet metadata helpers to a default set.
// They work on the typed contexts of [VM.RunContext]; called with another
// kind of context, a helper fails the run with [bpf.ErrInvalidProgram], where
// the kernel's verifier would have refused the program.
//
//	 34 bpf_get_hash_recalc          the flow hash of the packet, never 0
//	 39 bpf_skb_pull_data            0 or -ENOMEM
//	 40 bpf_csum_update              the new skb->csum, or -ENOTSUPP (524)
//	 43 bpf_skb_change_head          0 or -EINVAL; tc programs only
//	 46 bpf_get_socket_cookie        the cookie of skb->sk, 0 without one
//	 68 bpf_skb_load_bytes_relative  0 or -EFAULT; the buffer is zeroed on error
//	122 bpf_get_netns_cookie         [ctx.Env.NetNSCookie] (5.7)
//	139 bpf_skc_to_tcp_request_sock  [ctx.Socket.Addr] of a request socket, else NULL (5.9)
//	163 bpf_check_mtu                0, 1 or 2, or -EINVAL or -ENODEV (5.12)
//	190 bpf_xdp_store_bytes          0, -EFAULT or -EINVAL (5.18)
//
// bpf_skb_pull_data makes the first len bytes (all of them when len is 0)
// linear. The model's packets always are, so the call changes nothing
// and fails with -ENOMEM when len is more than the packet has. The verifier
// forgets the packet pointers after the call, and so must the program.
//
// bpf_csum_update adds csum to skb->csum with end-around carry and returns the
// sum, but only when the packet has a complete checksum (CHECKSUM_COMPLETE,
// [ctx.SKB.CsumComplete]); any other packet gets -ENOTSUPP. The kernel's test
// run makes packets without one.
//
// bpf_skb_change_head makes room for len bytes in front of the packet, zeroed
// and now its first bytes, and the data pointers move with it. Flags must be
// 0, and the packet may not pass 16064 bytes (BPF_SKB_MAX_LEN of 4 KiB pages),
// else -EINVAL. The packet is the Ethernet frame for tc programs.
//
// bpf_get_socket_cookie returns the cookie of [ctx.SKB.Sk], 0 for a packet
// without a socket. bpf_get_netns_cookie takes any context, or NULL, and
// returns the same value for all of them.
//
// bpf_get_hash_recalc returns skb->hash when it is set. The kernel computes
// the hash of an unhashed packet from the flow keys with a jhash seeded by a
// random number chosen at boot, so no model can reproduce it: the hash is
// then FNV-1a (32 bit) over the protocol, the two address and port pairs
// (the lower pair first, so that both directions of a flow give the same hash
// as the kernel's does), with 0 turned into 1. Like the kernel, the helper
// stores the result in skb->hash.
//
// bpf_skb_load_bytes_relative reads len bytes at offset from the start of the
// MAC header (0) or the network header (1). An offset above 0xffff, a start
// header other than those, or a range that passes the end of the packet
// gives -EFAULT, with the destination zeroed.
//
// bpf_check_mtu compares the packet length plus len_diff (or the layer 3 length
// in *mtu_len, when it is not 0, plus the link header length) with the MTU
// plus the link header length of the device, ifindex 0 meaning the packet's
// own device, and stores the device's MTU in *mtu_len. It returns 0 when the
// packet fits and 1 when it does not; a GSO skb that is above the MTU as a
// whole fits, unless BPF_MTU_CHK_SEGS (1) is set and its segments do not,
// which gives 2. The flag is only for skb and needs *mtu_len and len_diff to
// be 0. Other flags, and any flag for XDP, give -EINVAL; an unknown device
// -ENODEV; on an error *mtu_len keeps its value (observed on 5.15 to 7.3).
// The devices are [ctx.Env.Devices], by default the loopback of the
// test run ([ctx.Loopback]). The GSO segment length is the headers from the
// network header to the payload plus gso_size.
//
// bpf_xdp_store_bytes copies len bytes to offset of the packet, from data on;
// an offset or length above 0xffff gives -EFAULT, a range past the end
// of the packet -EINVAL.
//
// bpf_skc_to_tcp_request_sock returns the kernel address of a request socket
// (a TCP socket in state TCP_NEW_SYN_RECV), and NULL for every other socket.
func registerSkbMetaHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSkbPullData, helperSkbPullData)
	h.Register(HelperCsumUpdate, helperCsumUpdate)
	h.Register(HelperSkbChangeHead, helperSkbChangeHead)
	h.Register(HelperGetSocketCookie, helperGetSocketCookie)
	h.Register(HelperGetHashRecalc, helperGetHashRecalc)
	h.Register(HelperSkbLoadBytesRelative, helperSkbLoadBytesRelative)
	h.Register(HelperGetNetNSCookie, func(c *Call) (uint64, error) { return c.Env().NetNSCookie, nil })
	h.Register(HelperCheckMTU, helperCheckMTU)
	h.Register(HelperXDPStoreBytes, helperXDPStoreBytes)
	h.Register(HelperSkcToTCPRequestSock, func(c *Call) (uint64, error) {
		s, _, err := c.sockArg()
		if s == nil || err != nil || s.Protocol != ctx.ProtoTCP || s.State != ctx.TCPNewSynRecv {
			return 0, err
		}
		return s.Addr, nil
	})
}

// skbOf returns the socket buffer context of a run, or the error of a helper
// that the program type cannot call.
func skbOf(c *Call, name string) (*ctx.SKB, error) {
	s, ok := c.Context().(*ctx.SKB)
	if !ok {
		return nil, fmt.Errorf("%w: bpf_%s needs a socket buffer context", bpf.ErrInvalidProgram, name)
	}
	return s, nil
}

func helperSkbPullData(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_pull_data")
	if err != nil {
		return 0, err
	}
	if uint64(uint32(c.R2)) > uint64(len(s.Data())) {
		return negErrno(skbENOMEM), nil
	}
	return 0, nil
}

func helperCsumUpdate(c *Call) (uint64, error) {
	s, err := skbOf(c, "csum_update")
	if err != nil {
		return 0, err
	}
	if !s.CsumComplete {
		return negErrno(skbENOTSUPP), nil
	}
	sum := s.Csum + uint32(c.R2)
	if sum < uint32(c.R2) {
		sum++
	}
	s.Csum = sum
	return uint64(sum), nil
}

func helperSkbChangeHead(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_change_head")
	if err != nil {
		return 0, err
	}
	if _, writable := s.Packet(); !writable {
		return 0, fmt.Errorf("%w: bpf_skb_change_head is not available to this program type", bpf.ErrInvalidProgram)
	}
	room := uint32(c.R2)
	size := uint32(len(s.Data()))
	if c.R3 != 0 || size+room < size || size+room > skbMaxLen {
		return negErrno(eINVAL), nil
	}
	s.PushHead(int(room))
	pkt, writable := s.Packet()
	c.m.regions[regionPacket] = region{buf: clampRegion(pkt), writable: writable}
	return 0, nil
}

// helperGetSocketCookie implements bpf_get_socket_cookie. With a [ctx.SKB]
// it returns the cookie of the packet's socket. With a [ctx.Iter] (iter/tcp,
// iter/udp) r1 is a struct sock_common pointer and the result is the Cookie
// of the [ctx.Socket] of Env.Sockets with that Addr, 0 for NULL or an unknown
// pointer. With a [ctx.SockAddr] or a [ctx.CgroupSock] it is the Cookie of
// the context's socket.
func helperGetSocketCookie(c *Call) (uint64, error) {
	if _, ok := c.Context().(*ctx.Iter); ok {
		for _, sk := range c.Env().Sockets {
			if sk != nil && c.R1 != 0 && sk.Addr == c.R1 {
				return sk.Cookie, nil
			}
		}
		return 0, nil
	}
	if h, ok := c.Context().(ctx.SocketHolder); ok {
		// The sock_addr and sock contexts of the cgroup hooks.
		if sk := h.Socket(); sk != nil {
			return sk.Cookie, nil
		}
		return 0, nil
	}
	s, err := skbOf(c, "get_socket_cookie")
	if err != nil {
		return 0, err
	}
	if s.Sk == nil {
		return 0, nil
	}
	return s.Sk.Cookie, nil
}

func helperGetHashRecalc(c *Call) (uint64, error) {
	s, err := skbOf(c, "get_hash_recalc")
	if err != nil {
		return 0, err
	}
	if s.Hash == 0 {
		s.Hash = flowHash(s)
	}
	return uint64(s.Hash), nil
}

// flowHash is the model's flow hash of the packet: the same for both
// directions of a flow, never 0. See [registerSkbMetaHelpers].
func flowHash(s *ctx.SKB) uint32 {
	pkt, _ := s.Packet()
	_, _, netOff := s.Offsets()
	var proto byte
	var src, dst []byte
	var ports []byte
	if len(pkt) >= ethHeaderLen {
		l3 := pkt[min(netOff, len(pkt)):]
		switch binary.BigEndian.Uint16(pkt[12:]) {
		case 0x0800:
			if len(l3) >= 20 {
				proto, src, dst = l3[9], l3[12:16], l3[16:20]
				ihl := int(l3[0]&15) * 4
				if frag := binary.BigEndian.Uint16(l3[6:]) & 0x3fff; frag == 0 && ihl >= 20 && len(l3) >= ihl+4 {
					ports = l3[ihl : ihl+4]
				}
			}
		case 0x86dd:
			if len(l3) >= 40 {
				proto, src, dst = l3[6], l3[8:24], l3[24:40]
				if len(l3) >= 44 {
					ports = l3[40:44]
				}
			}
		}
	}
	switch proto {
	case 6, 17, 33, 132, 136: // TCP, UDP, DCCP, SCTP, UDP-Lite
	default:
		ports = nil
	}
	var sport, dport []byte
	if len(ports) == 4 {
		sport, dport = ports[:2], ports[2:]
	}
	a, b := append(append([]byte(nil), src...), sport...), append(append([]byte(nil), dst...), dport...)
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	f := fnv.New32a()
	_, _ = f.Write([]byte{proto})
	_, _ = f.Write(a)
	_, _ = f.Write(b)
	if h := f.Sum32(); h != 0 {
		return h
	}
	return 1
}

const ethHeaderLen = 14

func helperSkbLoadBytesRelative(c *Call) (uint64, error) {
	s, err := skbOf(c, "skb_load_bytes_relative")
	if err != nil {
		return 0, err
	}
	n := uint64(uint32(c.R4))
	to, err := c.WritableBytes(c.R3, n)
	if err != nil {
		return 0, err
	}
	pkt, _ := s.Packet()
	_, link, network := s.Offsets()
	var start int
	switch uint32(c.R5) {
	case hdrStartMAC:
		start = link
	case hdrStartNet:
		start = network
	default:
		clear(to)
		return negErrno(eFAULT), nil
	}
	off := uint64(uint32(c.R2))
	if off > 0xffff || uint64(start)+off+n > uint64(len(pkt)) {
		clear(to)
		return negErrno(eFAULT), nil
	}
	copy(to, pkt[uint64(start)+off:])
	return 0, nil
}

func helperXDPStoreBytes(c *Call) (uint64, error) {
	x, ok := c.Context().(*ctx.XDP)
	if !ok {
		return 0, fmt.Errorf("%w: bpf_xdp_store_bytes needs an XDP context", bpf.ErrInvalidProgram)
	}
	n := uint64(uint32(c.R4))
	from, err := c.Bytes(c.R3, n)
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
	copy(data[off:], from)
	return 0, nil
}

// deviceOf finds the device that bpf_check_mtu means: ifindex, or cur (the
// device of the packet) when ifindex is 0.
func deviceOf(env *ctx.Env, ifindex, cur uint32) (ctx.Device, bool) {
	if ifindex == 0 {
		ifindex = cur
	}
	devs := env.Devices
	if len(devs) == 0 {
		devs = []ctx.Device{ctx.Loopback}
	}
	for _, d := range devs {
		if d.Ifindex == ifindex {
			return d, true
		}
	}
	return ctx.Device{}, false
}

func helperCheckMTU(c *Call) (uint64, error) {
	var (
		length  int32 // the length of the packet
		cur     uint32
		isSKB   bool
		gsoSize uint32
		segHdr  int
	)
	switch p := c.Context().(type) {
	case *ctx.SKB:
		isSKB = true
		length, cur, gsoSize = int32(len(p.Data())), p.Ifindex, p.GSOSize
		segHdr = gsoHeaderLen(p)
	case *ctx.XDP:
		length, cur = int32(len(p.Data())), p.IngressIfindex
	default:
		return 0, fmt.Errorf("%w: bpf_check_mtu needs a socket buffer or XDP context", bpf.ErrInvalidProgram)
	}
	field, err := c.WritableBytes(c.R3, 4)
	if err != nil {
		return 0, err
	}
	mtuLen := binary.NativeEndian.Uint32(field)
	lenDiff, flags := int32(c.R4), c.R5
	set := func(mtu uint32) { binary.NativeEndian.PutUint32(field, mtu) }

	if !isSKB {
		if flags != 0 {
			return negErrno(eINVAL), nil
		}
	} else if flags&^MTUCheckSegs != 0 || (flags&MTUCheckSegs != 0 && (lenDiff != 0 || mtuLen != 0)) {
		return negErrno(eINVAL), nil
	}
	dev, ok := deviceOf(c.Env(), uint32(c.R2), cur)
	if !ok {
		return negErrno(skbENODEV), nil
	}
	devLen := int32(dev.MTU + dev.HardHeaderLen)
	if mtuLen != 0 {
		length = int32(mtuLen + dev.HardHeaderLen)
	}
	length += lenDiff
	ret := uint64(mtuCheckSuccess)
	switch {
	case !isSKB:
		if length > devLen {
			ret = mtuCheckFragNeeded
		}
	case length <= devLen:
	case gsoSize == 0:
		ret = mtuCheckFragNeeded
	case flags&MTUCheckSegs != 0 && uint64(segHdr)+uint64(gsoSize) > uint64(dev.MTU):
		ret = mtuCheckSegsTooBig
	}
	set(dev.MTU)
	return ret, nil
}

// gsoHeaderLen is the length of the headers that every segment of a GSO
// packet repeats, from the network header to the end of the transport
// header.
func gsoHeaderLen(s *ctx.SKB) int {
	pkt, _ := s.Packet()
	_, _, netOff := s.Offsets()
	l3 := pkt[min(netOff, len(pkt)):]
	var ipLen int
	var proto byte
	switch {
	case s.Family == ctx.AFInet && len(l3) >= 20:
		ipLen, proto = int(l3[0]&15)*4, l3[9]
	case s.Family == ctx.AFInet6 && len(l3) >= 40:
		ipLen, proto = 40, l3[6]
	default:
		return 0
	}
	l4 := l3[min(ipLen, len(l3)):]
	switch {
	case proto == 6 && len(l4) >= 13:
		return ipLen + int(l4[12]>>4)*4
	case proto == 17:
		return ipLen + 8
	}
	return ipLen
}
