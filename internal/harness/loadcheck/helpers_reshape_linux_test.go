//go:build linux

package loadcheck

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The oracle tests of this file compare the helpers that reshape a packet or
// its tunnel metadata with the kernel's, on BPF_PROG_TEST_RUN:
// bpf_skb_adjust_room, bpf_skb_change_proto and the tunnel option helpers.
// Each case records the return value of every call and the skb fields the
// program reads after it (len and protocol), and compares the packet that
// comes back; the run is the one of helpers_skb_linux_test.go, with the
// interpreter at the kernel's own release, so a flag that this kernel does
// not know must be refused by the model as it is by the kernel. Every case
// is run on every kernel: the first release that accepts a flag, a mode or
// a behaviour is read off the sweep, and the gates in
// ebpf/helpers_skb_reshape.go (adjRoom*Since) are set to it.
//
// Frames that the kernel's test run refuses (an IPv6 frame under 54 bytes)
// skip; the interpreter's behaviour on those is covered by the unit tests.
//
// What a test run cannot reach stays unverified: the GSO state, the inner
// header offsets and the checksum state of the packet, which are not fields
// of __sk_buff.

// reshapeStep is one helper call of a case: the helper and its arguments
// after the context. Each call records its result, skb->len and
// skb->protocol in the slots 3i, 3i+1 and 3i+2.
type reshapeStep struct {
	helper int32
	args   []uint64
}

// Offsets in __sk_buff of the fields that a step reads back.
const (
	reshapeLenOff      = 0
	reshapeProtocolOff = 16
)

func reshapeBody(steps []reshapeStep) []ebpf.Instruction {
	var body []ebpf.Instruction
	for i, st := range steps {
		body = append(body, ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
		for j, a := range st.args {
			body = append(body, metaImm64(ebpf.R2+ebpf.Register(j), a))
		}
		body = append(body, ebpf.CallImm(st.helper), metaStore(3*i, ebpf.R0),
			ebpf.LdxW(ebpf.R2, ebpf.R6, reshapeLenOff), metaStore(3*i+1, ebpf.R2),
			ebpf.LdxW(ebpf.R2, ebpf.R6, reshapeProtocolOff), metaStore(3*i+2, ebpf.R2))
	}
	return body
}

// adjust is a bpf_skb_adjust_room step.
func adjust(diff int32, mode, flags uint64) reshapeStep {
	return reshapeStep{ebpf.HelperSkbAdjustRoom, []uint64{uint64(int64(diff)), mode, flags}}
}

// proto is a bpf_skb_change_proto step.
func proto(p, flags uint64) reshapeStep {
	return reshapeStep{ebpf.HelperSkbChangeProto, []uint64{p, flags}}
}

// tail is a bpf_skb_change_tail step, to make a packet of a length that a
// test run does not accept as input.
func tail(n uint64) reshapeStep {
	return reshapeStep{ebpf.HelperSkbChangeTail, []uint64{n, 0}}
}

const (
	roomNet = ebpf.AdjRoomNet
	roomMAC = ebpf.AdjRoomMAC

	htonsIPv4 = 0x0008
	htonsIPv6 = 0xdd86
)

func reshapeFrames() map[string][]byte {
	arp := bytes.Clone(metaTCPFrame)
	arp[12], arp[13] = 0x08, 0x06
	v6 := metaFrameV6(120, "2001:db8::1", "2001:db8::2", 1000, 80)
	return map[string][]byte{
		"v4":       metaTCPFrame,
		"v6":       v6,
		"arp":      arp,
		"v4 min":   metaTCPFrame[:34],
		"v6 min":   v6[:54],
		"v6 short": v6[:40],
	}
}

// reshapeOracle runs the cases on the kernel and the interpreter.
func reshapeOracle(t *testing.T, helper int32, cases []struct {
	name  string
	frame string
	steps []reshapeStep
}) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	frames := reshapeFrames()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := frames[tc.frame]
			if !ok {
				t.Fatalf("no frame %q", tc.frame)
			}
			// A truncated IPv6 frame that releases before 5.10 run makes the
			// helper read past the packet: the bytes that come back are
			// garbage, so only the results and lengths are compared there.
			garbage := tc.frame == "v6 short" && !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10})
			kr := metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: helper, frame: f, body: reshapeBody(tc.steps), noPacket: garbage})
			if kr != nil {
				for i := range tc.steps {
					t.Logf("kernel: step %d returned %d, len %d, protocol %#x", i, int64(kr.slots[3*i]), kr.slots[3*i+1], kr.slots[3*i+2])
				}
			}
		})
	}
}

// TestOracleSkbAdjustRoom compares bpf_skb_adjust_room: the result, the
// length, the protocol and the packet after a grow or a shrink in both modes
// of IPv4 and IPv6 packets; every flag, alone and in the combinations the
// kernel refuses; and the errors (a shrink into the network header, encap on a
// shrink, decap on a grow, a bad mode, unknown flags, a packet that is not IP,
// and the length limits). The first release that accepts a mode or a flag shows as the
// kernel where the case stops returning -EINVAL or -ENOTSUPP.
func TestOracleSkbAdjustRoom(t *testing.T) {
	const (
		fixed   = ebpf.AdjRoomFixedGSO
		noCsum  = ebpf.AdjRoomNoCsumReset
		e4      = ebpf.AdjRoomEncapL3IPv4
		e6      = ebpf.AdjRoomEncapL3IPv6
		gre     = ebpf.AdjRoomEncapL4GRE
		udp     = ebpf.AdjRoomEncapL4UDP
		eth     = ebpf.AdjRoomEncapL2Eth
		d4      = ebpf.AdjRoomDecapL3IPv4
		d6      = ebpf.AdjRoomDecapL3IPv6
		dgre    = ebpf.AdjRoomDecapL4GRE
		dudp    = ebpf.AdjRoomDecapL4UDP
		l2eth   = 14 << ebpf.AdjRoomEncapL2Shift
		l2len20 = 20 << ebpf.AdjRoomEncapL2Shift
	)
	type step = reshapeStep
	one := func(name, frame string, diff int32, mode, flags uint64) struct {
		name  string
		frame string
		steps []step
	} {
		return struct {
			name  string
			frame string
			steps []step
		}{name, frame, []step{adjust(diff, mode, flags)}}
	}
	cases := []struct {
		name  string
		frame string
		steps []step
	}{
		one("v4 net grow", "v4", 8, roomNet, 0),
		one("v4 net grow 4", "v4", 4, roomNet, 0),
		one("v4 net grow 0", "v4", 0, roomNet, 0),
		one("v4 net shrink", "v4", -8, roomNet, 0),
		one("v4 net shrink to the header", "v4", -66, roomNet, 0),
		one("v4 net shrink into the header", "v4", -67, roomNet, 0),
		one("v4 net shrink all", "v4", -86, roomNet, 0),
		one("v4 net shrink more", "v4", -90, roomNet, 0),
		one("v4 mac grow", "v4", 8, roomMAC, 0),
		one("v4 mac shrink", "v4", -8, roomMAC, 0),
		one("v4 mac shrink 14", "v4", -14, roomMAC, 0),
		one("v4 mac shrink 66", "v4", -66, roomMAC, 0),
		one("v4 mac shrink 67", "v4", -67, roomMAC, 0),
		one("v6 net grow", "v6", 8, roomNet, 0),
		one("v6 net shrink", "v6", -8, roomNet, 0),
		one("v6 net shrink to the header", "v6", -66, roomNet, 0),
		one("v6 net shrink into the header", "v6", -67, roomNet, 0),
		one("v6 mac grow", "v6", 8, roomMAC, 0),
		one("v6 mac shrink", "v6", -20, roomMAC, 0),
		one("v4 minimal packet, shrink", "v4 min", -1, roomNet, 0),
		one("v4 minimal packet, grow", "v4 min", 12, roomNet, 0),
		one("v6 minimal packet, shrink", "v6 min", -1, roomNet, 0),
		one("v6 minimal packet, grow", "v6 min", 12, roomMAC, 0),
		one("v6 truncated packet, grow", "v6 short", 12, roomNet, 0),
		one("v6 truncated packet, shrink", "v6 short", -4, roomNet, 0),

		one("len_diff 4095", "v4", 4095, roomNet, 0),
		one("len_diff 4096", "v4", 4096, roomNet, 0),
		one("len_diff -4095", "v4", -4095, roomMAC, 0),
		one("len_diff -4096", "v4", -4096, roomNet, 0),
		one("len_diff 0x7fffffff", "v4", 0x7fffffff, roomNet, 0),
		one("len_diff min", "v4", -0x80000000, roomNet, 0),
		{"len_diff with high bits", "v4", []step{{ebpf.HelperSkbAdjustRoom, []uint64{1<<32 | 8, roomNet, 0}}}},
		{"len_diff -1 as 64 bits", "v4", []step{{ebpf.HelperSkbAdjustRoom, []uint64{0xffffffff, roomNet, 0}}}},
		{"grow to the length limit", "v4", []step{tail(16000), adjust(64, roomNet, 0)}},
		{"grow past the length limit", "v4", []step{tail(16000), adjust(65, roomNet, 0)}},
		{"grow far past the length limit", "v4", []step{tail(16000), adjust(4095, roomNet, 0)}},
		{"shrink from the length limit", "v4", []step{tail(16000), adjust(-4095, roomMAC, 0)}},

		one("mode 2", "v4", 8, 2, 0),
		one("mode 3", "v4", 8, 3, 0),
		one("mode 0xffffffff", "v4", 8, 0xffffffff, 0),
		{"mode 1<<32", "v4", []step{{ebpf.HelperSkbAdjustRoom, []uint64{8, 1 << 32, 0}}}},
		{"mode 1<<32 + 1", "v4", []step{{ebpf.HelperSkbAdjustRoom, []uint64{8, 1<<32 | 1, 0}}}},
		one("not ip, grow", "arp", 8, roomNet, 0),
		one("not ip, shrink", "arp", -8, roomNet, 0),
		one("not ip, mac mode", "arp", 8, roomMAC, 0),
		one("not ip, flags", "arp", 8, roomNet, 1<<20),
		one("not ip, len_diff", "arp", 5000, roomNet, 0),

		one("flag 1<<11", "v4", 8, roomNet, 1<<11),
		one("flag 1<<12", "v4", 8, roomNet, 1<<12),
		one("flag 1<<31", "v4", 8, roomNet, 1<<31),
		one("flag 1<<32", "v4", 8, roomNet, 1<<32),
		one("flag 1<<55", "v4", 8, roomNet, 1<<55),
		one("flag 1<<63", "v4", 8, roomNet, 1<<63),
		one("flag unknown, bad length", "v4", 5000, roomNet, 1<<12),
		one("flag unknown, bad mode", "v4", 8, 2, 1<<12),
		one("flag unknown, not ip", "arp", 8, roomNet, 1<<12),
		one("bad length, bad mode", "v4", 5000, 2, 0),
		one("bad mode, not ip", "arp", 8, 2, 0),
		one("late flag 11, not ip", "arp", 8, roomNet, 1<<11),
		one("late flag 13, not ip", "arp", 8, roomNet, 1<<13),
		one("late flag 14, not ip", "arp", 8, roomNet, 1<<14),
		one("late flag 15, not ip", "arp", 8, roomNet, 1<<15),
		one("late flag 16, not ip", "arp", 8, roomNet, 1<<16),
		one("late flag 17, not ip", "arp", 8, roomNet, 1<<17),
		one("late flag 24, not ip", "arp", 8, roomNet, 1<<24),
		one("late flag 32, not ip", "arp", 8, roomNet, 1<<32),
		one("late flag 40, not ip", "arp", 8, roomNet, 1<<40),
		one("late flag 55, not ip", "arp", 8, roomNet, 1<<55),
		one("late flag 63, not ip", "arp", 8, roomNet, 1<<63),
		one("decap l4 alone in net mode", "v4", -8, roomNet, dudp),
		one("decap l4 with l3 in net mode", "v4", -28, roomNet, d4|dudp),
		one("bad length, not ip", "arp", 5000, roomNet, 0),

		one("fixed gso, grow", "v4", 8, roomNet, fixed),
		one("fixed gso, shrink", "v4", -8, roomNet, fixed),
		one("no csum reset, grow", "v4", 8, roomNet, noCsum),
		one("no csum reset, shrink", "v4", -8, roomMAC, noCsum),
		one("fixed gso and no csum reset", "v4", 8, roomNet, fixed|noCsum),

		one("encap v4", "v4", 20, roomMAC, e4),
		one("encap v6", "v4", 40, roomMAC, e6),
		one("encap v4 in udp", "v4", 28, roomMAC, e4|udp),
		one("encap v4 in gre", "v4", 24, roomMAC, e4|gre),
		one("encap v6 in udp", "v4", 48, roomMAC, e6|udp),
		one("encap v6 in gre", "v4", 44, roomMAC, e6|gre),
		one("encap in net mode", "v4", 28, roomNet, e4|udp),
		one("encap a v6 packet", "v6", 28, roomMAC, e4|udp),
		one("encap with l2 eth", "v4", 50, roomMAC, e4|udp|eth|l2eth),
		one("encap with l2 length only", "v4", 50, roomMAC, e4|udp|l2eth),
		one("encap with l2 eth, no length", "v4", 50, roomMAC, e4|udp|eth),
		one("encap with l2 length 20", "v4", 50, roomMAC, e4|udp|eth|l2len20),
		one("encap with l2 length above the room", "v4", 10, roomMAC, e4|udp|eth|l2eth),
		one("encap with l2 length equal to the room", "v4", 14, roomMAC, e4|eth|l2eth),
		one("encap with l2 length 255", "v4", 100, roomMAC, e4|eth|0xff<<ebpf.AdjRoomEncapL2Shift),
		one("encap with l2 length 255, small room", "v4", 20, roomMAC, e4|0xff<<ebpf.AdjRoomEncapL2Shift),
		one("encap with both l3", "v4", 28, roomMAC, e4|e6|udp),
		one("encap with both l4", "v4", 28, roomMAC, e4|gre|udp),
		one("encap with all", "v4", 28, roomMAC, e4|e6|gre|udp|eth|l2eth),
		one("encap fixed gso", "v4", 28, roomMAC, e4|udp|fixed),
		one("encap no csum reset", "v4", 28, roomMAC, e4|udp|noCsum),
		one("l4 flag without l3", "v4", 8, roomNet, udp),
		one("gre flag without l3", "v4", 8, roomNet, gre),
		one("both l4 flags without l3", "v4", 8, roomNet, gre|udp),
		one("l2 flag without l3", "v4", 8, roomNet, eth|l2eth),
		one("l2 length without l3", "v4", 8, roomNet, l2eth),
		one("encap on a shrink", "v4", -8, roomMAC, e4),
		one("encap l4 on a shrink", "v4", -8, roomMAC, udp),
		one("encap l2 on a shrink", "v4", -8, roomMAC, eth|l2eth),
		{"encap twice", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(28, roomMAC, e4|udp)}},
		{"encap, grow, encap", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(8, roomNet, 0), adjust(28, roomMAC, e4|gre)}},
		{"encap, encap with a bad flag", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(28, roomMAC, e4|e6)}},
		{"encap, shrink", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(-28, roomMAC, 0)}},
		{"encap, shrink, encap", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(-28, roomMAC, 0), adjust(28, roomMAC, e4|udp)}},

		one("decap v4", "v4", -20, roomMAC, d4),
		one("decap v6", "v4", -20, roomMAC, d6),
		one("decap v4, net mode", "v4", -8, roomNet, d4),
		one("decap v6 of a v6 packet", "v6", -40, roomMAC, d6),
		one("decap v4 of a v6 packet", "v6", -40, roomMAC, d4),
		one("decap v4 to the header", "v4", -66, roomNet, d4),
		one("decap v6 to the header", "v4", -46, roomNet, d6),
		one("decap v6 leaving a v4 header", "v4", -50, roomNet, d6),
		one("decap v4 leaving a v4 header", "v4", -66, roomNet, d4),
		one("decap v4 leaving a v6 header", "v6", -66, roomNet, d4),
		one("decap v4 into the header", "v6", -67, roomNet, d4),
		one("decap v4 of a v6 minimal packet", "v6 min", -20, roomMAC, d4),
		one("decap both l3", "v4", -20, roomMAC, d4|d6),
		one("decap l3 and fixed gso", "v4", -20, roomMAC, d4|fixed),
		one("decap l3 and no csum reset", "v4", -20, roomMAC, d4|noCsum),
		one("decap l3 and encap l3", "v4", -20, roomMAC, d4|e4),
		one("decap l3 and encap l4", "v4", -20, roomMAC, d4|udp),
		one("decap on a grow", "v4", 20, roomMAC, d4),
		one("decap v6 on a grow", "v4", 20, roomMAC, d6),
		one("decap on a zero grow", "v4", 0, roomMAC, d4),
		one("decap l4 gre", "v4", -4, roomMAC, dgre),
		one("decap l4 udp", "v4", -8, roomMAC, dudp),
		one("decap l4 gre and udp", "v4", -8, roomMAC, dgre|dudp),
		one("decap l3 and l4", "v4", -28, roomMAC, d4|dudp),
		one("decap l4 on a grow", "v4", 8, roomMAC, dudp),
		one("decap l4 alone, to the header", "v4", -66, roomNet, dudp),
		one("decap l4 alone, into the header", "v4", -67, roomNet, dudp),
		{"encap, decap", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(-28, roomMAC, d4)}},
		{"encap, decap, encap", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(-28, roomMAC, d4), adjust(28, roomMAC, e4|udp)}},
		{"encap, decap l4, encap", "v4", []step{adjust(28, roomMAC, e4|udp), adjust(-8, roomMAC, dudp), adjust(28, roomMAC, e4|udp)}},
		{"decap, then net mode on the new protocol", "v4", []step{adjust(-20, roomMAC, d6), adjust(-10, roomNet, 0)}},
		{"decap, then shrink below the new header", "v4", []step{adjust(-20, roomMAC, d6), adjust(-42, roomNet, 0)}},
		{"decap, then shrink to the new header", "v4", []step{adjust(-20, roomMAC, d6), adjust(-26, roomNet, 0)}},
	}
	reshapeOracle(t, ebpf.HelperSkbAdjustRoom, cases)
}

// TestOracleSkbChangeProto compares bpf_skb_change_proto: IPv4 to IPv6 and
// back, a protocol that is the same or neither, one in host order, one with
// high bits set, flags, a packet that is not IP, a packet too short to lose
// the 20 bytes, and the calls after a change, which see the new protocol.
func TestOracleSkbChangeProto(t *testing.T) {
	type step = reshapeStep
	cases := []struct {
		name  string
		frame string
		steps []step
	}{
		{"v4 to v6", "v4", []step{proto(htonsIPv6, 0)}},
		{"v6 to v4", "v6", []step{proto(htonsIPv4, 0)}},
		{"v4 to v4", "v4", []step{proto(htonsIPv4, 0)}},
		{"v6 to v6", "v6", []step{proto(htonsIPv6, 0)}},
		{"v4 to arp", "v4", []step{proto(0x0608, 0)}},
		{"v4 to zero", "v4", []step{proto(0, 0)}},
		{"v4 to host order ip", "v4", []step{proto(0x0800, 0)}},
		{"v4 to host order ipv6", "v4", []step{proto(0x86dd, 0)}},
		{"v4 to v6 with high bits", "v4", []step{proto(1<<32|htonsIPv6, 0)}},
		{"v4 to v6 with 16 high bits", "v4", []step{proto(0xffff0000|htonsIPv6, 0)}},
		{"v6 to v4 with high bits", "v6", []step{proto(1<<63|htonsIPv4, 0)}},
		{"v4 to v6, flags 1", "v4", []step{proto(htonsIPv6, 1)}},
		{"v4 to v6, flags 1<<32", "v4", []step{proto(htonsIPv6, 1<<32)}},
		{"v4 to arp, flags 1", "v4", []step{proto(0x0608, 1)}},
		{"v6 to v4, flags 2", "v6", []step{proto(htonsIPv4, 2)}},
		{"arp to v6", "arp", []step{proto(htonsIPv6, 0)}},
		{"arp to v4", "arp", []step{proto(htonsIPv4, 0)}},
		{"v4 minimal to v6", "v4 min", []step{proto(htonsIPv6, 0)}},
		{"v6 minimal to v4", "v6 min", []step{proto(htonsIPv4, 0)}},
		{"v6 short to v4", "v6 short", []step{proto(htonsIPv4, 0)}},
		{"v4 to v6 and back", "v4", []step{proto(htonsIPv6, 0), proto(htonsIPv4, 0)}},
		{"v6 to v4 and back", "v6", []step{proto(htonsIPv4, 0), proto(htonsIPv6, 0)}},
		{"v4 to v6 twice", "v4", []step{proto(htonsIPv6, 0), proto(htonsIPv6, 0)}},
		{"v4 to v6, net grow", "v4", []step{proto(htonsIPv6, 0), adjust(8, roomNet, 0)}},
		{"v4 to v6, net shrink to the header", "v4", []step{proto(htonsIPv6, 0), adjust(-66, roomNet, 0)}},
		{"v4 to v6, net shrink into the header", "v4", []step{proto(htonsIPv6, 0), adjust(-67, roomNet, 0)}},
		{"v6 to v4, net shrink to the header", "v6", []step{proto(htonsIPv4, 0), adjust(-86, roomNet, 0)}},
		{"v6 to v4, net shrink into the header", "v6", []step{proto(htonsIPv4, 0), adjust(-87, roomNet, 0)}},
		{"v4 to v6, mac shrink", "v4", []step{proto(htonsIPv6, 0), adjust(-30, roomMAC, 0)}},
		{"grow, then v4 to v6", "v4", []step{adjust(8, roomNet, 0), proto(htonsIPv6, 0)}},
		{"change tail, then v4 to v6", "v4", []step{tail(16000), proto(htonsIPv6, 0)}},
		{"change tail to the limit, then v4 to v6", "v4", []step{tail(16064), proto(htonsIPv6, 0)}},
	}
	reshapeOracle(t, ebpf.HelperSkbChangeProto, cases)
}

// reshapeTunnel is one case of the tunnel option helpers: a key set (or not),
// options of size bytes set from a stack buffer filled with the words 1, 2,
// 3 and so on (or not), options got into a buffer of getSize bytes that
// starts out as 0xff. The slots are the results of the three calls, the first
// two words of the buffer, the last word of the options and the word after
// them (or 0 where the buffer ends).
type reshapeTunnel struct {
	name    string
	skipKey bool
	size    int32 // 0: no set
	getSize int32 // 0: no get
	again   int32 // a second set of this size, after the first
	rekey   bool  // a second set_tunnel_key, after the options
}

// TestOracleSkbTunnelOpt compares bpf_skb_set_tunnel_opt and
// bpf_skb_get_tunnel_opt: options of 4, 8 and 252 bytes set and got back,
// the upper limit (255 is IP_TUNNEL_OPTS_MAX, but the size has to be a
// multiple of 4), sizes that are not a multiple of 4, a set without
// bpf_skb_set_tunnel_key, a get without metadata or without options, a buffer
// that is too small or too large, and a second set or a second key.
func TestOracleSkbTunnelOpt(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	const (
		keyOff = -48  // struct bpf_tunnel_key, 44 bytes
		bufOff = -304 // the buffer of 256 bytes
	)
	cases := []reshapeTunnel{
		{name: "4", size: 4, getSize: 4},
		{name: "8", size: 8, getSize: 8},
		{name: "12", size: 12, getSize: 12},
		{name: "28", size: 28, getSize: 28},
		{name: "128", size: 128, getSize: 128},
		{name: "252", size: 252, getSize: 252},
		{name: "256", size: 256, getSize: 256},
		{name: "255", size: 255, getSize: 256},
		{name: "254", size: 254, getSize: 256},
		{name: "253", size: 253, getSize: 256},
		{name: "1", size: 1, getSize: 4},
		{name: "2", size: 2, getSize: 4},
		{name: "3", size: 3, getSize: 4},
		{name: "5", size: 5, getSize: 8},
		{name: "6", size: 6, getSize: 8},
		{name: "7", size: 7, getSize: 8},
		{name: "10", size: 10, getSize: 12},
		{name: "0", size: 0, getSize: 4},
		{name: "unaligned, no key", skipKey: true, size: 6, getSize: 8},
		{name: "aligned, no key", skipKey: true, size: 8, getSize: 8},
		{name: "above the limit, no key", skipKey: true, size: 256, getSize: 8},
		{name: "key only", getSize: 8},
		{name: "no key, no options", skipKey: true, getSize: 8},
		{name: "get into a larger buffer", size: 8, getSize: 16},
		{name: "get into a much larger buffer", size: 4, getSize: 256},
		{name: "get into a smaller buffer", size: 8, getSize: 4},
		{name: "get into a buffer one word short", size: 12, getSize: 8},
		{name: "get into a smaller buffer, 252", size: 252, getSize: 248},
		{name: "get into the smallest buffer", size: 252, getSize: 4},
		{name: "get 1 byte", size: 8, getSize: 1},
		{name: "get 2 bytes", size: 4, getSize: 2},
		{name: "get 7 bytes", size: 8, getSize: 7},
		{name: "get 9 bytes", size: 8, getSize: 9},
		{name: "get an unaligned length, exact", size: 4, getSize: 4},
		{name: "set again, shorter", size: 8, getSize: 8, again: 4},
		{name: "set again, longer", size: 4, getSize: 12, again: 12},
		{name: "set again, empty", size: 8, getSize: 8, again: 0},
		{name: "set again, unaligned", size: 8, getSize: 8, again: 6},
		{name: "set again, above the limit", size: 8, getSize: 8, again: 256},
		{name: "set, then a new key", size: 8, getSize: 8, rekey: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body []ebpf.Instruction
			// The key: an IPv4 tunnel to 10.1.2.3 with the id 5, zero
			// elsewhere.
			for off := int16(0); off < 44; off += 4 {
				body = append(body, ebpf.StW(ebpf.R10, keyOff+off, 0))
			}
			body = append(body, ebpf.StW(ebpf.R10, keyOff, 5), ebpf.StW(ebpf.R10, keyOff+4, 0x0a010203))
			fill := func(v func(i int) int32) {
				for i := int16(0); i < 64; i++ {
					body = append(body, ebpf.StW(ebpf.R10, bufOff+4*i, v(int(i))))
				}
			}
			setKey := func(slot int) {
				body = append(body, metaCall(ebpf.HelperSkbSetTunnelKey, slot,
					ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, keyOff), ebpf.Mov64Imm(ebpf.R3, 44), ebpf.Mov64Imm(ebpf.R4, 0))...)
			}
			setOpt := func(slot int, size int32) {
				fill(func(i int) int32 { return int32(i + 1) })
				body = append(body, metaCall(ebpf.HelperSkbSetTunnelOpt, slot,
					ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, bufOff), ebpf.Mov64Imm(ebpf.R3, size))...)
			}
			if tc.skipKey {
				body = append(body, ebpf.Mov64Imm(ebpf.R2, 0), metaStore(0, ebpf.R2))
			} else {
				setKey(0)
			}
			if tc.size == 0 && tc.name != "0" {
				body = append(body, ebpf.Mov64Imm(ebpf.R2, 0), metaStore(1, ebpf.R2))
			} else {
				setOpt(1, tc.size)
			}
			if tc.again != 0 || tc.name == "set again, empty" {
				setOpt(7, tc.again)
			}
			if tc.rekey {
				setKey(8)
			}
			if tc.getSize != 0 {
				fill(func(int) int32 { return -1 })
				body = append(body, metaCall(ebpf.HelperSkbGetTunnelOpt, 2,
					ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, bufOff), ebpf.Mov64Imm(ebpf.R3, tc.getSize))...)
				last := int16(bufOff + (tc.getSize-1)&^3)
				body = append(body,
					ebpf.LdxW(ebpf.R2, ebpf.R10, bufOff), metaStore(3, ebpf.R2),
					ebpf.LdxW(ebpf.R2, ebpf.R10, bufOff+4), metaStore(4, ebpf.R2),
					ebpf.LdxW(ebpf.R2, ebpf.R10, last), metaStore(5, ebpf.R2))
				if end := int16(bufOff + (tc.getSize+3)&^3); end < bufOff+256 {
					body = append(body, ebpf.LdxW(ebpf.R2, ebpf.R10, end), metaStore(6, ebpf.R2))
				}
			}
			kr := metaRun(t, k, metaCase{typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbSetTunnelOpt, frame: metaTCPFrame, body: body})
			if kr != nil {
				t.Logf("kernel: set_tunnel_key %d, set_tunnel_opt %d, get_tunnel_opt %d, again %d, rekey %d",
					int64(kr.slots[0]), int64(kr.slots[1]), int64(kr.slots[2]), int64(kr.slots[7]), int64(kr.slots[8]))
			}
		})
	}

	// The tunnel flags that bpf_skb_get_tunnel_key reports after options
	// were set: the kernel may add the option bits (TUNNEL_GENEVE_OPT and
	// the others) to what a set key has. The interpreter does not model
	// them, so this case reports the kernel's word and compares nothing
	// else.
	t.Run("tunnel flags after options", func(t *testing.T) {
		var body []ebpf.Instruction
		for off := int16(0); off < 44; off += 4 {
			body = append(body, ebpf.StW(ebpf.R10, keyOff+off, 0))
		}
		for i := int16(0); i < 64; i++ {
			body = append(body, ebpf.StW(ebpf.R10, bufOff+4*i, int32(i+1)))
		}
		body = append(body, metaCall(ebpf.HelperSkbSetTunnelKey, 0,
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, keyOff), ebpf.Mov64Imm(ebpf.R3, 44), ebpf.Mov64Imm(ebpf.R4, 0))...)
		body = append(body, metaCall(ebpf.HelperSkbSetTunnelOpt, 1,
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, bufOff), ebpf.Mov64Imm(ebpf.R3, 8))...)
		body = append(body, metaCall(ebpf.HelperSkbGetTunnelKey, 2,
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, keyOff), ebpf.Mov64Imm(ebpf.R3, 44), ebpf.Mov64Imm(ebpf.R4, 1<<4))...)
		body = append(body, ebpf.LdxW(ebpf.R2, ebpf.R10, keyOff+20), metaStore(3, ebpf.R2))
		kr := metaRun(t, k, metaCase{
			typ: progs.TypeSchedCLS, helper: ebpf.HelperSkbSetTunnelOpt, frame: metaTCPFrame, body: body,
			compare: func(slot int) bool { return slot != 3 },
		})
		if kr != nil {
			t.Logf("kernel: tos, ttl and tunnel flags word %#x", kr.slots[3])
		}
	})
}
