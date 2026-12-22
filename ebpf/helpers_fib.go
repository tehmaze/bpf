package ebpf

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the forwarding helpers, in helpers_fib.go.
const (
	// HelperFibLookup is bpf_fib_lookup(ctx, params, plen, flags).
	HelperFibLookup int32 = 69

	// HelperRedirectNeigh is bpf_redirect_neigh(ifindex, params, plen,
	// flags).
	HelperRedirectNeigh int32 = 152

	// HelperRedirectPeer is bpf_redirect_peer(ifindex, flags).
	HelperRedirectPeer int32 = 155
)

// Flags of bpf_fib_lookup and its results, as in the kernel's uapi.
const (
	// FibLookupDirect is BPF_FIB_LOOKUP_DIRECT: look in the main table only,
	// skipping the routing rules.
	FibLookupDirect = 1 << 0

	// FibLookupOutput is BPF_FIB_LOOKUP_OUTPUT: look up the route as for
	// a locally generated packet. The kernel still needs forwarding on the
	// input device.
	FibLookupOutput = 1 << 1

	// FibLookupSkipNeigh is BPF_FIB_LOOKUP_SKIP_NEIGH: do not look up the
	// neighbour, so none of smac, dmac and h_vlan_* is written.
	FibLookupSkipNeigh = 1 << 2

	// FibLookupTBID is BPF_FIB_LOOKUP_TBID: with FibLookupDirect, look in
	// the table that params->tbid names.
	FibLookupTBID = 1 << 3

	// FibLookupSrc is BPF_FIB_LOOKUP_SRC: return the source address that
	// the route selects.
	FibLookupSrc = 1 << 4

	// FibLookupMark is BPF_FIB_LOOKUP_MARK: take params->mark into the
	// lookup, for policy routing, which the model does not have.
	FibLookupMark = 1 << 5
)

// The return codes of bpf_fib_lookup, BPF_FIB_LKUP_RET_*.
const (
	FibRetSuccess     = 0
	FibRetBlackhole   = 1
	FibRetUnreachable = 2
	FibRetProhibit    = 3
	FibRetNotFwded    = 4
	FibRetFwdDisabled = 5
	FibRetUnsuppLWT   = 6
	FibRetNoNeigh     = 7
	FibRetFragNeeded  = 8
	FibRetNoSrcAddr   = 9
)

// Layout of struct bpf_fib_lookup, which is 64 bytes in every release.
const (
	fibParamsSize = 64

	fibOffFamily  = 0
	fibOffTotLen  = 6 // tot_len on input, mtu_result on output
	fibOffIfindex = 8
	fibOffMetric  = 12 // tos or flowinfo on input, rt_metric on output
	fibOffSrc     = 16
	fibOffDst     = 32
	fibOffTBID    = 48 // tbid on input, h_vlan_proto and h_vlan_TCI on output
	fibOffSMAC    = 52 // mark on input, smac and dmac on output
	fibOffDMAC    = 58

	fibAFInet  = 2
	fibAFInet6 = 10

	fibEAFNOSUPPORT = 97

	// redirectNeighSize is sizeof(struct bpf_redir_neigh).
	redirectNeighSize = 20

	vlanHLen = 4
)

// The first release in the oracle's set that accepts each flag of
// bpf_fib_lookup; an older kernel gives -EINVAL for it. The gates are what
// the sweep observed: 5.10 refuses BPF_FIB_LOOKUP_SKIP_NEIGH, _TBID and _SRC
// and 5.15 accepts them; _MARK is refused up to 6.6 and accepted on 6.12.
// The pinned kernels are stable releases with backports, so these name the
// first stable series that shows the flag, not the mainline release that
// introduced it.
var (
	fibSkipNeighSince = bpf.KernelVersion{Major: 5, Minor: 15}
	fibTBIDSince      = bpf.KernelVersion{Major: 5, Minor: 15}
	fibSrcSince       = bpf.KernelVersion{Major: 5, Minor: 15}
	fibMarkSince      = bpf.KernelVersion{Major: 6, Minor: 12}

	// fibMTUResultSince is the first release that writes mtu_result: 5.10
	// leaves the two bytes at offset 6 as the program set them (tot_len),
	// on success and on FRAG_NEEDED alike, and 5.15 writes the MTU.
	fibMTUResultSince = bpf.KernelVersion{Major: 5, Minor: 15}

	// redirectPeerFlag2Since is the first release where bpf_redirect_peer
	// accepts a flag at bit 1: the oracle saw TC_ACT_REDIRECT for flags 2
	// on 7.3, and TC_ACT_SHOT on 7.2 and every older kernel. What the flag
	// does is not known; the model keeps it in [ctx.Redirect.Flags].
	redirectPeerFlag2Since = bpf.KernelVersion{Major: 7, Minor: 3}
)

// redirectPeerFlag2 is the bpf_redirect_peer flag of bit 1, accepted from
// 7.3.
const redirectPeerFlag2 = 1 << 1

func init() {
	registrars = append(registrars, registerFibHelpers)
	addProtos(
		HelperProto{ID: HelperFibLookup, Name: "fib_lookup", GPLOnly: true, Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToMem, ArgConstSize, ArgAnything}},
		HelperProto{ID: HelperRedirectNeigh, Name: "redirect_neigh", Args: [5]ArgKind{ArgAnything, ArgPtrToMemOrNull, ArgConstSizeOrZero, ArgAnything}},
		HelperProto{ID: HelperRedirectPeer, Name: "redirect_peer", Args: [5]ArgKind{ArgAnything, ArgAnything}},
	)
}

// registerFibHelpers adds the forwarding helpers to a default set, on the
// routes, neighbours and devices of the [ctx.Env] of the run.
//
//	 69 bpf_fib_lookup      a BPF_FIB_LKUP_RET_* code, or -EINVAL, -ENODEV or -EAFNOSUPPORT
//	152 bpf_redirect_neigh  TC_ACT_REDIRECT (7) or TC_ACT_SHOT (2); tc only (5.10)
//	155 bpf_redirect_peer   TC_ACT_REDIRECT (7) or TC_ACT_SHOT (2); tc only (5.10)
//
// bpf_fib_lookup answers what the kernel would do with a packet, from the
// plain tables of the host: [ctx.Env.Routes] searched by longest prefix,
// [ctx.Env.Neighbours] and [ctx.Env.Devices]. There are no routing rules,
// no route cache and no multipath. Params is struct bpf_fib_lookup, 64 bytes
// in every release; plen below 64, or flags that the kernel does not know
// (see the gates below), give -EINVAL, an unknown family -EAFNOSUPPORT and an
// unknown params->ifindex -ENODEV. Only the low 32 bits of flags count, as
// in the kernel.
//
// The lookup goes as follows. The input device needs forwarding
// ([ctx.Device.Forwarding] or Forwarding6), else the lookup returns
// FWD_DISABLED and leaves the struct alone, with or without
// BPF_FIB_LOOKUP_OUTPUT (every release in the oracle's set does). An IPv6
// address that is multicast, link-local or loopback gives NOT_FWDED. The route is the longest
// match for the destination in the main table; with BPF_FIB_LOOKUP_DIRECT
// and BPF_FIB_LOOKUP_TBID in the table that params->tbid names (params->tbid
// is then cleared), and NOT_FWDED when no route is in that table. A lookup
// without BPF_FIB_LOOKUP_DIRECT also finds the addresses of the devices
// as local routes. No route, or a local route, gives NOT_FWDED; a blackhole,
// unreachable or prohibit route BLACKHOLE, UNREACHABLE or PROHIBIT.
//
// For a unicast route the helper checks the MTU, if the program is XDP or
// if tot_len is not 0: tot_len above the route's MTU ([ctx.Route.MTU], else
// the device's) gives FRAG_NEEDED with the MTU in mtu_result. A tc program
// without tot_len has its packet checked against the egress device instead,
// where a packet longer than MTU plus the link header and 4 bytes of VLAN
// header that is not GSO gives FRAG_NEEDED; mtu_result is then the device's
// MTU.
//
// Then the helper writes ifindex (the egress device), rt_metric
// ([ctx.Route.Metric]) and, for a route with a gateway, the gateway as
// the destination address. With BPF_FIB_LOOKUP_SRC it writes the source
// address of the route, or the address of the egress device that is on
// the next hop's subnet, else its first one of the family; none gives
// NO_SRC_ADDR. A next hop without a neighbour entry gives NO_NEIGH, with
// those fields written. Otherwise the helper clears h_vlan_proto and
// h_vlan_TCI, writes smac, the egress device's [ctx.Device.MAC], and dmac,
// the neighbour's address. BPF_FIB_LOOKUP_SKIP_NEIGH skips the neighbour
// check and writes none of h_vlan_*, smac and dmac (observed on every release
// that accepts it).
//
// The flags BPF_FIB_LOOKUP_SKIP_NEIGH, BPF_FIB_LOOKUP_TBID and
// BPF_FIB_LOOKUP_SRC are accepted from 5.15, and BPF_FIB_LOOKUP_MARK from
// 6.12; 5.10 and before give -EINVAL. Releases before 5.15 do not write
// mtu_result, so tot_len stays as the program set it. These are the
// observations of the stable kernels in the oracle's set, which carry
// backports; they are not the mainline release of each change.
//
// bpf_redirect_neigh records a [ctx.Redirect] of kind [ctx.RedirectNeigh]
// and returns TC_ACT_REDIRECT. A nonzero flags, or a plen that is not 0 and
// below 20 (the size of struct bpf_redir_neigh), return TC_ACT_SHOT and
// record nothing. With params, the redirect records the next hop's family
// and address from it.
//
// bpf_redirect_peer records a [ctx.Redirect] of kind [ctx.RedirectPeer]
// and returns TC_ACT_REDIRECT, or TC_ACT_SHOT for a nonzero flags, except
// that 7.3 and later accept flags 2 (what it does is not known), which
// [ctx.Redirect.Flags] keeps. The
// kernel only carries out a peer redirect at tc ingress, where the test run
// cannot tell, so the model does not check.
func registerFibHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperFibLookup, helperFibLookup)
	h.Register(HelperRedirectNeigh, helperRedirectNeigh)
	h.Register(HelperRedirectPeer, helperRedirectPeer)
}

// fibFlagMask is the set of flags that a kernel of version v accepts. A zero
// version is the newest.
func fibFlagMask(v bpf.KernelVersion) uint32 {
	mask := uint32(FibLookupDirect | FibLookupOutput)
	has := func(since bpf.KernelVersion) bool { return v.IsZero() || v.AtLeast(since) }
	if has(fibSkipNeighSince) {
		mask |= FibLookupSkipNeigh
	}
	if has(fibTBIDSince) {
		mask |= FibLookupTBID
	}
	if has(fibSrcSince) {
		mask |= FibLookupSrc
	}
	if has(fibMarkSince) {
		mask |= FibLookupMark
	}
	return mask
}

func helperFibLookup(c *Call) (uint64, error) {
	var (
		skb    *ctx.SKB
		kernel bpf.KernelVersion
	)
	switch p := c.Context().(type) {
	case *ctx.SKB:
		skb, kernel = p, p.Kernel
	case *ctx.XDP:
		kernel = p.Kernel
	default:
		return 0, fmt.Errorf("%w: bpf_fib_lookup needs a socket buffer or XDP context", bpf.ErrInvalidProgram)
	}
	flags := uint32(c.R4)
	if int32(c.R3) < fibParamsSize || flags&^fibFlagMask(kernel) != 0 {
		return negErrno(eINVAL), nil
	}
	p, err := c.WritableBytes(c.R2, fibParamsSize)
	if err != nil {
		return 0, err
	}
	switch p[fibOffFamily] {
	case fibAFInet, fibAFInet6:
	default:
		return negErrno(fibEAFNOSUPPORT), nil
	}
	v6 := p[fibOffFamily] == fibAFInet6
	env := c.Env()

	var dst netip.Addr
	if v6 {
		dst = netip.AddrFrom16([16]byte(p[fibOffDst:]))
		if fibStrict6(dst) || fibStrict6(netip.AddrFrom16([16]byte(p[fibOffSrc:]))) {
			return FibRetNotFwded, nil
		}
	} else {
		dst = netip.AddrFrom4([4]byte(p[fibOffDst:]))
	}
	in, ok := deviceOf(env, binary.NativeEndian.Uint32(p[fibOffIfindex:]), 0)
	if !ok {
		return negErrno(skbENODEV), nil
	}
	forwarding := in.Forwarding
	if v6 {
		forwarding = in.Forwarding6
	}
	// Whatever the flags say: BPF_FIB_LOOKUP_OUTPUT does not skip the check
	// (the oracle saw FWD_DISABLED with it on every release).
	if !forwarding {
		return FibRetFwdDisabled, nil
	}

	var rt ctx.Route
	if flags&FibLookupDirect != 0 {
		var table uint32
		if flags&FibLookupTBID != 0 {
			table = binary.NativeEndian.Uint32(p[fibOffTBID:])
			binary.NativeEndian.PutUint32(p[fibOffTBID:], 0)
		}
		if !env.HasTable(table) {
			return FibRetNotFwded, nil
		}
		rt, ok = env.FindRoute(table, dst)
	} else {
		if fibIsLocal(env, dst) {
			return FibRetNotFwded, nil
		}
		rt, ok = env.FindRoute(0, dst)
	}
	if !ok {
		return FibRetNotFwded, nil
	}
	switch rt.Type {
	case ctx.RouteBlackhole:
		return FibRetBlackhole, nil
	case ctx.RouteUnreachable:
		return FibRetUnreachable, nil
	case ctx.RouteProhibit:
		return FibRetProhibit, nil
	case ctx.RouteUnicast:
	default:
		return FibRetNotFwded, nil
	}

	out, _ := deviceOf(env, rt.Ifindex, 0)
	out.Ifindex = rt.Ifindex
	totLen := uint32(binary.NativeEndian.Uint16(p[fibOffTotLen:]))
	checkMTU := skb == nil || totLen != 0
	putMTU := func(v uint32) {
		if kernel.IsZero() || kernel.AtLeast(fibMTUResultSince) {
			binary.NativeEndian.PutUint16(p[fibOffTotLen:], uint16(v))
		}
	}
	var mtu uint32
	if checkMTU {
		mtu = rt.MTU
		if mtu == 0 {
			mtu = out.MTU
			if !v6 {
				mtu = min(mtu, 65535)
			}
		}
		if totLen > mtu {
			putMTU(mtu)
			return FibRetFragNeeded, nil
		}
	}

	binary.NativeEndian.PutUint32(p[fibOffIfindex:], out.Ifindex)
	binary.NativeEndian.PutUint32(p[fibOffMetric:], rt.Metric)
	next := dst
	if rt.Gateway.IsValid() {
		next = rt.Gateway.Unmap()
		fibPutAddr(p[fibOffDst:], next)
		if next.Is6() {
			p[fibOffFamily] = fibAFInet6
		}
	}
	if flags&FibLookupSrc != 0 {
		src, found := rt.Src, rt.Src.IsValid()
		if !found {
			src, found = fibSelectSrc(out, next)
		}
		if !found {
			clear(p[fibOffSrc : fibOffSrc+16])
			return FibRetNoSrcAddr, nil
		}
		fibPutAddr(p[fibOffSrc:], src)
	}

	var nb ctx.Neighbour
	if flags&FibLookupSkipNeigh == 0 {
		nb, ok = env.FindNeighbour(out.Ifindex, next)
		if !ok {
			return FibRetNoNeigh, nil
		}
	}
	if flags&FibLookupSkipNeigh == 0 {
		clear(p[fibOffTBID : fibOffTBID+4])
		copy(p[fibOffSMAC:], out.MAC[:])
		copy(p[fibOffDMAC:], nb.MAC[:])
	}
	switch {
	case checkMTU:
		putMTU(mtu)
	default:
		putMTU(out.MTU)
		if uint64(len(skb.Data())) > uint64(out.MTU)+uint64(out.HardHeaderLen)+vlanHLen && skb.GSOSize == 0 {
			return FibRetFragNeeded, nil
		}
	}
	return FibRetSuccess, nil
}

// fibStrict6 reports whether an IPv6 address needs a strict lookup, that is
// a device, which the helper does not do: multicast, link-local and loopback.
func fibStrict6(a netip.Addr) bool {
	return a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLoopback()
}

// fibIsLocal reports whether a is an address of a device, which the kernel
// has as a local route.
func fibIsLocal(env *ctx.Env, a netip.Addr) bool {
	devs := env.Devices
	if len(devs) == 0 {
		devs = []ctx.Device{ctx.Loopback}
	}
	for _, d := range devs {
		for _, p := range d.Addrs {
			if p.Addr().Unmap() == a {
				return true
			}
		}
	}
	return false
}

// fibSelectSrc picks the source address for a packet to next out of the
// device: the address whose subnet holds the next hop, else the first
// address of the family that is not link-local.
func fibSelectSrc(dev ctx.Device, next netip.Addr) (netip.Addr, bool) {
	var first netip.Addr
	for _, p := range dev.Addrs {
		a := p.Addr().Unmap()
		if a.Is4() != next.Is4() || a.IsLinkLocalUnicast() {
			continue
		}
		if p.Contains(next) {
			return a, true
		}
		if !first.IsValid() {
			first = a
		}
	}
	return first, first.IsValid()
}

// fibPutAddr stores a in the 16 bytes of an address field of struct
// bpf_fib_lookup: four bytes for IPv4, with the rest left alone, and sixteen
// for IPv6.
func fibPutAddr(field []byte, a netip.Addr) {
	if a.Is4() {
		b := a.As4()
		copy(field, b[:])
		return
	}
	b := a.As16()
	copy(field, b[:])
}

func helperRedirectNeigh(c *Call) (uint64, error) {
	s, err := skbOf(c, "redirect_neigh")
	if err != nil {
		return 0, err
	}
	plen := int32(c.R3)
	if (plen != 0 && plen < redirectNeighSize) || c.R4 != 0 {
		return tcActShot, nil
	}
	r := &ctx.Redirect{Ifindex: uint32(c.R1), Kind: ctx.RedirectNeigh}
	if plen != 0 {
		p, err := c.Bytes(c.R2, redirectNeighSize)
		if err != nil {
			return 0, err
		}
		r.NexthopFamily = binary.NativeEndian.Uint32(p)
		switch r.NexthopFamily {
		case fibAFInet:
			r.Nexthop = netip.AddrFrom4([4]byte(p[4:]))
		case fibAFInet6:
			r.Nexthop = netip.AddrFrom16([16]byte(p[4:]))
		}
	}
	s.Redirect = r
	return tcActRedirect, nil
}

func helperRedirectPeer(c *Call) (uint64, error) {
	s, err := skbOf(c, "redirect_peer")
	if err != nil {
		return 0, err
	}
	allowed := uint64(0)
	if s.Kernel.IsZero() || s.Kernel.AtLeast(redirectPeerFlag2Since) {
		allowed = redirectPeerFlag2
	}
	if c.R2&^allowed != 0 {
		return tcActShot, nil
	}
	s.Redirect = &ctx.Redirect{Ifindex: uint32(c.R1), Flags: c.R2, Kind: ctx.RedirectPeer}
	return tcActRedirect, nil
}
