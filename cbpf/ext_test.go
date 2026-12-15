package cbpf

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

// Test helpers building raw classic instructions.

func stmt(code uint16, k uint32) RawInstruction { return RawInstruction{Op: code, K: k} }

func jump(code uint16, k uint32, jt, jf uint8) RawInstruction {
	return RawInstruction{Op: code, Jt: jt, Jf: jf, K: k}
}

// ldAnc loads the ancillary datum n (SKF_AD_OFF + n) into A.
func ldAnc(n uint32) RawInstruction { return stmt(clsLD|sizeW|modeABS, uint32(0xfffff000)+n) }

// kneg converts a negative constant to the k of an instruction.
func kneg(v int32) uint32 { return uint32(v) }

var (
	retAcc = stmt(clsRET|retA, 0)
	tax    = stmt(clsMISC|miscTAX, 0)
	txa    = stmt(clsMISC|miscTXA, 0)
)

// TestAncillaryPrograms runs small classic programs that use the ancillary
// loads and the negative offsets (SKF_LL_OFF, SKF_NET_OFF). The programs,
// packets and expected values are written for this repository from the
// documented semantics of the Linux socket filter: an ancillary load
// replaces the data access, a negative offset below SKF_AD_OFF is relative to
// the link layer or the network header, and an access outside the packet ends
// the program with 0. Each case runs once per packet length, over a prefix of
// the same buffer, with the same metadata.
func TestAncillaryPrograms(t *testing.T) {
	const (
		skfLL   = -0x200000 // SKF_LL_OFF
		skfNet  = -0x100000 // SKF_NET_OFF
		ethHLen = 14

		pktType  = 2 // PACKET_BROADCAST
		mark     = 0x0badcafe
		rxHash   = 0x5eed1234
		queue    = 9
		vlanTCI  = 0x2064
		ifIndex  = 41
		haType   = 772
		protocol = 0x86dd
	)
	ne := binary.NativeEndian
	nla := func(nlLen, typ uint16) []byte {
		b := make([]byte, 4)
		ne.PutUint16(b, nlLen)
		ne.PutUint16(b[2:], typ)
		return b
	}
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	// A buffer with a recognisable word at its end, to address from either end.
	marker := make([]byte, 0x24)
	copy(marker[0x20:], []byte{0x7f, 0x31, 0x4d, 0x92})
	// An IPv6 UDP packet; the metadata below says the protocol is IPv6.
	udp := ether(protocol, ipv6(17, zeros(8)))
	// Netlink attributes: a nested container (type 3, 12 bytes) holding types
	// 5 and 6, then top-level types 7 and 9.
	attrs := cat([]byte{0, 0}, nla(12, 3|1<<15), nla(4, 5), nla(4, 6), nla(4, 7), nla(4, 9))

	type sub struct {
		size int
		want uint32
	}
	tests := []struct {
		name  string
		insns []RawInstruction
		data  []byte
		subs  []sub
		fail  bool // the program is rejected by the checker
	}{
		// Ancillary data from the metadata, independent of the packet length.
		{"pkttype compared", []RawInstruction{
			ldAnc(skfAdPkttype), jump(clsJMP|jmpJEQ|srcK, pktType, 0, 1), stmt(clsRET|srcK, 111), stmt(clsRET|srcK, 222),
		}, nil, []sub{{0, 111}, {60, 111}}, false},
		{"mark", []RawInstruction{ldAnc(skfAdMark), retAcc}, nil, []sub{{0, mark}, {60, mark}}, false},
		{"rxhash", []RawInstruction{ldAnc(skfAdRxhash), retAcc}, nil, []sub{{0, rxHash}, {60, rxHash}}, false},
		{"queue", []RawInstruction{ldAnc(skfAdQueue), retAcc}, nil, []sub{{0, queue}, {60, queue}}, false},
		{"vlan tag", []RawInstruction{ldAnc(skfAdVlanTag), retAcc}, nil, []sub{{0, vlanTCI}, {60, vlanTCI}}, false},
		{"vlan tag present", []RawInstruction{ldAnc(skfAdVlanTagPresent), retAcc}, nil, []sub{{0, 1}, {60, 1}}, false},
		{"ifindex", []RawInstruction{ldAnc(skfAdIfindex), retAcc}, nil, []sub{{0, ifIndex}, {60, ifIndex}}, false},
		{"hatype", []RawInstruction{ldAnc(skfAdHatype), retAcc}, nil, []sub{{0, haType}, {60, haType}}, false},
		{"cpu repeats", []RawInstruction{
			ldAnc(skfAdCPU), tax, ldAnc(skfAdCPU), stmt(clsALU|aluSUB|srcX, 0), retAcc,
		}, nil, []sub{{0, 0}, {60, 0}}, false},
		{"protocol between packet loads", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, 0), jump(clsJMP|jmpJEQ|srcK, 0x11, 1, 0), stmt(clsRET|srcK, 0),
			ldAnc(skfAdProtocol), tax,
			stmt(clsLD|sizeB|modeABS, 1), jump(clsJMP|jmpJEQ|srcK, 0x22, 1, 0), stmt(clsRET|srcK, 0),
			txa, retAcc,
		}, []byte{0x11, 0x22, 0x33}, []sub{{3, protocol}, {40, protocol}}, false},
		{"xor of A and X", []RawInstruction{
			stmt(clsLD|modeIMM, 0x3c), stmt(clsLDX|modeIMM, 0xf0), ldAnc(skfAdAluXorX), retAcc,
		}, nil, []sub{{0, 0xcc}, {60, 0xcc}}, false},

		// Netlink attributes: the offset of an attribute, searched from A.
		{"nlattr top level", []RawInstruction{
			stmt(clsLD|modeIMM, 2), stmt(clsLDX|modeIMM, 7), ldAnc(skfAdNlattr), retAcc,
		}, attrs, []sub{{len(attrs), 14}, {10, 0}}, false},
		{"nlattr flag bits are ignored", []RawInstruction{
			stmt(clsLD|modeIMM, 2), stmt(clsLDX|modeIMM, 3), ldAnc(skfAdNlattr), retAcc,
		}, attrs, []sub{{len(attrs), 2}}, false},
		{"nlattr does not enter containers", []RawInstruction{
			stmt(clsLD|modeIMM, 2), stmt(clsLDX|modeIMM, 6), ldAnc(skfAdNlattr), retAcc,
		}, attrs, []sub{{len(attrs), 0}}, false},
		{"nlattr nested finds an inner attribute", []RawInstruction{
			stmt(clsLD|modeIMM, 2), stmt(clsLDX|modeIMM, 6), ldAnc(skfAdNlattrNest), retAcc,
		}, attrs, []sub{{len(attrs), 10}, {8, 0}}, false},
		{"nlattr nested stays inside the container", []RawInstruction{
			stmt(clsLD|modeIMM, 2), stmt(clsLDX|modeIMM, 9), ldAnc(skfAdNlattrNest), retAcc,
		}, attrs, []sub{{len(attrs), 0}}, false},

		// The payload offset after repeated loads is the same each time.
		{"payload offset twice", []RawInstruction{
			ldAnc(skfAdPayOffset), tax, ldAnc(skfAdPayOffset), stmt(clsALU|aluADD|srcX, 0), retAcc,
		}, udp, []sub{{len(udp), 2 * (14 + 40 + 8)}}, false},

		// Ancillary numbers: past the last one the checker refuses the load,
		// below the base the checker accepts it and the run fails.
		{"unknown ancillary number", []RawInstruction{ldAnc(68), retAcc}, nil, nil, true},
		{"just past the last ancillary number", []RawInstruction{ldAnc(64), retAcc}, nil, nil, true},
		{"below the ancillary base", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(skfAdOff-8)), stmt(clsRET|srcK, 5),
		}, nil, []sub{{4, 0}}, false},

		// Negative offsets relative to the link layer header.
		{"link layer byte", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x23)), retAcc,
		}, marker, []sub{{0x24, 0x92}, {0x23, 0}}, false},
		{"link layer half", []RawInstruction{
			stmt(clsLD|sizeH|modeABS, kneg(skfLL+0x22)), retAcc,
		}, marker, []sub{{0x24, 0x4d92}, {0x23, 0}}, false},
		{"link layer word", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(skfLL+0x20)), retAcc,
		}, marker, []sub{{0x24, 0x7f314d92}, {0x23, 0}}, false},
		{"link layer loads in a row", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x20)), stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x21)),
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x22)), stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x23)), retAcc,
		}, marker, []sub{{0x24, 0x92}, {0x23, 0}}, false},
		{"link layer indirect", []RawInstruction{
			stmt(clsLDX|modeIMM, 0x1f), stmt(clsLD|sizeB|modeIND, kneg(skfLL+1)), retAcc,
		}, marker, []sub{{0x24, 0x7f}, {0x20, 0}}, false},
		{"link layer indirect from the length", []RawInstruction{
			stmt(clsLD|modeIMM, kneg(skfLL-2)), stmt(clsLDX|sizeW|modeLEN, 0),
			stmt(clsALU|aluADD|srcX, 0), tax,
			stmt(clsLD|sizeB|modeIND, 0), retAcc,
		}, []byte{9, 8, 7, 6}, []sub{{1, 0}, {2, 9}, {3, 8}, {4, 7}}, false},
		{"link layer header length nibble", []RawInstruction{
			stmt(clsLDX|sizeB|modeMSH, kneg(skfLL+0x23)), txa, retAcc,
		}, marker, []sub{{0x24, 8}, {0x23, 0}}, false},
		{"negative offset that is no base", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(-1)), retAcc,
		}, nil, nil, true},
		{"negative word offset that is no base", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(-0x800)), retAcc,
		}, nil, nil, true},

		// Negative offsets relative to the network header (14 bytes in).
		{"network byte", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfNet+2)), retAcc,
		}, cat(zeros(ethHLen), []byte{1, 2, 0x63, 4}), []sub{{18, 0x63}, {16, 0}}, false},
		{"network indirect", []RawInstruction{
			stmt(clsLDX|modeIMM, 3), stmt(clsLD|sizeB|modeIND, kneg(skfNet)), retAcc,
		}, cat(zeros(ethHLen), []byte{1, 2, 0x63, 0x44}), []sub{{18, 0x44}, {17, 0}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := NewRaw(tc.insns)
			if tc.fail {
				if !errors.Is(err, bpf.ErrInvalidInstruction) {
					t.Fatalf("NewRaw err = %v, want bpf.ErrInvalidInstruction", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.subs {
				md := &Metadata{
					Protocol:         protocol,
					PktType:          pktType,
					Mark:             mark,
					RXHash:           rxHash,
					Queue:            queue,
					VLANTag:          vlanTCI,
					VLANPresent:      true,
					VLANProto:        0x8100,
					IfIndex:          ifIndex,
					HAType:           haType,
					NetworkOffset:    ethHLen,
					HasNetworkOffset: true,
				}
				buf := make([]byte, max(s.size, len(tc.data)))
				copy(buf, tc.data)
				got, err := vm.RunMeta(buf[:s.size], uint32(s.size), md)
				if err != nil {
					t.Fatal(err)
				}
				if got != s.want {
					t.Errorf("size %d: got %#x, want %#x", s.size, got, s.want)
				}
			}
		})
	}
}

// runMeta runs prog over pkt with md as the VM default.
func runMeta(t *testing.T, prog []RawInstruction, pkt []byte, md *Metadata) uint32 {
	t.Helper()
	vm, err := NewRaw(prog, WithMetadata(md))
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.Run(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestMetadataFields(t *testing.T) {
	md := Metadata{
		Protocol: 0x86dd, PktType: PktOutgoing, IfIndex: 7, Mark: 0xdeadbeef, Queue: 0x1234,
		HAType: 772, RXHash: 0xcafef00d, CPU: 9, VLANTag: 0xe064, VLANPresent: true,
		VLANProto: 0x88a8, PayloadOffset: 99,
	}
	for _, tc := range []struct {
		name string
		ad   uint32
		want uint32
	}{
		{"protocol", skfAdProtocol, 0x86dd},
		{"pkttype", skfAdPkttype, PktOutgoing},
		{"ifindex", skfAdIfindex, 7},
		{"mark", skfAdMark, 0xdeadbeef},
		{"queue", skfAdQueue, 0x1234},
		{"hatype", skfAdHatype, 772},
		{"rxhash", skfAdRxhash, 0xcafef00d},
		{"cpu", skfAdCPU, 9},
		{"vlan tag", skfAdVlanTag, 0xe064},
		{"vlan present", skfAdVlanTagPresent, 1},
		{"vlan tpid", skfAdVlanTPID, 0x88a8},
		{"payload offset", skfAdPayOffset, 99},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prog := []RawInstruction{ldAnc(tc.ad), retAcc}
			if got := runMeta(t, prog, nil, &md); got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
			// Without metadata every field reads zero (a zeroed skb);
			// IFINDEX and HATYPE end the program with A, which is 0 too.
			if got := runMeta(t, prog, nil, nil); got != 0 {
				t.Errorf("zero metadata: got %#x", got)
			}
		})
	}
}

func TestPktTypeMask(t *testing.T) {
	// PKT_TYPE_MAX masks the field to three bits.
	got := runMeta(t, []RawInstruction{ldAnc(skfAdPkttype), retAcc}, nil, &Metadata{PktType: 0xfd})
	if got != 5 {
		t.Errorf("got %d", got)
	}
}

func TestVLANPresent(t *testing.T) {
	prog := []RawInstruction{ldAnc(skfAdVlanTagPresent), retAcc}
	for _, tc := range []struct {
		name string
		md   Metadata
		want uint32
	}{
		{"none", Metadata{}, 0},
		{"flag only", Metadata{VLANPresent: true}, 1},
		{"tci only (vlan_all != 0)", Metadata{VLANTag: 100}, 1},
		{"tpid only (vlan_all != 0)", Metadata{VLANProto: 0x8100}, 1},
		{"tag and tpid", Metadata{VLANTag: 5, VLANProto: 0x8100}, 1},
	} {
		if got := runMeta(t, prog, nil, &tc.md); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestNoDevice checks the kernel quirk for an skb without a device: the
// converted program exits with R0, which is register A.
func TestNoDevice(t *testing.T) {
	for _, ad := range []uint32{skfAdIfindex, skfAdHatype} {
		prog := []RawInstruction{stmt(clsLD|modeIMM, 77), ldAnc(ad), stmt(clsALU|aluADD|srcK, 1), retAcc}
		if got := runMeta(t, prog, nil, &Metadata{HAType: 5}); got != 77 {
			t.Errorf("ad %d without device: got %d, want 77 (A at exit)", ad, got)
		}
		if got := runMeta(t, prog, nil, &Metadata{IfIndex: 3, HAType: 5}); got == 77 {
			t.Errorf("ad %d with device: program exited early", ad)
		}
	}
}

func TestXorX(t *testing.T) {
	prog := []RawInstruction{stmt(clsLD|modeIMM, 0xf0f0), stmt(clsLDX|modeIMM, 0xff00), ldAnc(skfAdAluXorX), retAcc}
	if got := runMeta(t, prog, nil, nil); got != 0x0ff0 {
		t.Errorf("got %#x", got)
	}
}

func TestRand(t *testing.T) {
	prog := []RawInstruction{ldAnc(skfAdRandom), retAcc}
	n := uint32(0)
	md := Metadata{Rand: func() uint32 { n++; return 1000 + n }}
	vm, err := NewRaw(prog, WithMetadata(&md))
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(1); i <= 3; i++ {
		if got, _ := vm.Run(nil); got != 1000+i {
			t.Errorf("call %d: got %d", i, got)
		}
	}
	// Default source: not constant.
	vm, _ = NewRaw(prog)
	seen := map[uint32]bool{}
	for i := 0; i < 20; i++ {
		got, _ := vm.Run(nil)
		seen[got] = true
	}
	if len(seen) < 2 {
		t.Errorf("default random source returned %d distinct values in 20 runs", len(seen))
	}
}

func TestRunMetaOverride(t *testing.T) {
	prog := []RawInstruction{ldAnc(skfAdMark), retAcc}
	vm, err := NewRaw(prog, WithMetadata(&Metadata{Mark: 1, Queue: 4}))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := vm.Run(nil); got != 1 {
		t.Errorf("Run: %d", got)
	}
	if got, _ := vm.RunMeta(nil, 0, nil); got != 1 {
		t.Errorf("RunMeta(nil): %d", got)
	}
	if got, _ := vm.RunMeta(nil, 0, &Metadata{Mark: 2}); got != 2 {
		t.Errorf("RunMeta override: %d", got)
	}
	// The override replaces the defaults wholesale.
	prog2 := []RawInstruction{ldAnc(skfAdQueue), retAcc}
	vm2, _ := NewRaw(prog2, WithMetadata(&Metadata{Queue: 4}))
	if got, _ := vm2.RunMeta(nil, 0, &Metadata{Mark: 2}); got != 0 {
		t.Errorf("fields are merged: %d", got)
	}
	// WithMetadata copies its argument.
	md := Metadata{Mark: 5}
	vm3, _ := NewRaw(prog, WithMetadata(&md))
	md.Mark = 6
	if got, _ := vm3.Run(nil); got != 5 {
		t.Errorf("metadata not copied: %d", got)
	}
}

func TestNetOffset(t *testing.T) {
	pkt := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	prog := []RawInstruction{stmt(clsLD|sizeB|modeABS, kneg(-0x100000+1)), retAcc}
	for _, tc := range []struct {
		name string
		md   *Metadata
		want uint32
	}{
		{"no network header", nil, 0},
		{"offset 0 is valid", &Metadata{HasNetworkOffset: true}, 1},
		{"offset 4", &Metadata{HasNetworkOffset: true, NetworkOffset: 4}, 5},
		{"offset ignored without flag", &Metadata{NetworkOffset: 4}, 0},
		{"beyond the packet", &Metadata{HasNetworkOffset: true, NetworkOffset: 8}, 0},
	} {
		if got := runMeta(t, prog, pkt, tc.md); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
	// SKF_LL_OFF needs no metadata; the network offset does not affect it.
	ll := []RawInstruction{stmt(clsLD|sizeB|modeABS, kneg(-0x200000+2)), retAcc}
	if got := runMeta(t, ll, pkt, &Metadata{HasNetworkOffset: true, NetworkOffset: 4}); got != 2 {
		t.Errorf("LL: got %d", got)
	}
	// Indirect loads relative to the network header.
	ind := []RawInstruction{stmt(clsLDX|modeIMM, 2), stmt(clsLD|sizeB|modeIND, kneg(-0x100000)), retAcc}
	if got := runMeta(t, ind, pkt, &Metadata{HasNetworkOffset: true, NetworkOffset: 3}); got != 5 {
		t.Errorf("IND: got %d", got)
	}
}

func TestNlattr(t *testing.T) {
	ne := binary.NativeEndian
	attr := func(b []byte, nlLen, typ uint16) []byte {
		h := make([]byte, 4)
		ne.PutUint16(h, nlLen)
		ne.PutUint16(h[2:], typ)
		return append(append(b, h...), make([]byte, 0)...)
	}
	// Stream at offset 2: type 1 (len 5, padded to 8), type 9|NESTED
	// (len 4+12, nested: type 2, type 3), type 4.
	var s []byte
	s = append(s, 0, 0)
	s = attr(s, 5, 1)
	s = append(s, 0xaa, 0, 0, 0) // payload byte + padding
	s = attr(s, 16, 9|1<<15)
	s = attr(s, 4, 2)
	s = attr(s, 8, 3)
	s = append(s, 1, 2, 3, 4)
	s = attr(s, 4, 4)
	// Offsets: type 1 at 2; type 9 at 10; nested 2 at 14, nested 3 at 18; type 4 at 26.
	find := func(nest bool, a, x uint32, pkt []byte) uint32 {
		ad := uint32(skfAdNlattr)
		if nest {
			ad = skfAdNlattrNest
		}
		prog := []RawInstruction{stmt(clsLD|modeIMM, a), stmt(clsLDX|modeIMM, x), ldAnc(ad), retAcc}
		return runMeta(t, prog, pkt, nil)
	}
	if len(s) != 30 {
		t.Fatalf("test stream is %d bytes", len(s))
	}
	for _, tc := range []struct {
		name string
		nest bool
		a, x uint32
		pkt  []byte
		want uint32
	}{
		{"first", false, 2, 1, s, 2},
		{"second, flag bits masked", false, 2, 9, s, 10},
		{"nested are not top level", false, 2, 2, s, 0},
		{"last", false, 2, 4, s, 26},
		{"missing", false, 2, 77, s, 0},
		{"start at second", false, 10, 4, s, 26},
		{"a beyond len-4", false, 27, 4, s, 0},
		{"a at len-4", false, 26, 4, s, 26},
		{"short packet", false, 0, 1, []byte{1, 2, 3}, 0},
		{"nest: inner 2", true, 10, 2, s, 14},
		{"nest: inner 3", true, 10, 3, s, 18},
		{"nest: outer-level type is not inside", true, 10, 4, s, 0},
		{"nest: container too long", true, 26, 4, s[:28], 0},
	} {
		if got := find(tc.nest, tc.a, tc.x, tc.pkt); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
	// Malformed streams end the search: len < 4, len > remaining.
	bad := attr(nil, 3, 1)
	bad = attr(bad, 4, 2)
	if got := find(false, 0, 2, bad); got != 0 {
		t.Errorf("len < NLA_HDRLEN: got %d", got)
	}
	bad = attr(nil, 100, 1)
	bad = attr(bad, 4, 2)
	if got := find(false, 0, 2, bad); got != 0 {
		t.Errorf("len > remaining: got %d", got)
	}
	// Truncated trailing attribute is not found.
	trunc := attr(nil, 4, 1)
	trunc = attr(trunc, 8, 2)
	if got := find(false, 0, 2, trunc); got != 0 {
		t.Errorf("truncated attr: got %d", got)
	}
}

// Packet builders for the payload-offset dissector.

func ether(proto uint16, payload ...[]byte) []byte {
	b := make([]byte, 14)
	b[0] = 2
	b[6] = 2
	b[11] = 1
	binary.BigEndian.PutUint16(b[12:], proto)
	for _, p := range payload {
		b = append(b, p...)
	}
	return b
}

func ipv4(ihl int, proto byte, fragOff uint16, payload ...[]byte) []byte {
	b := make([]byte, ihl*4)
	b[0] = 0x40 | byte(ihl)
	b[9] = proto
	binary.BigEndian.PutUint16(b[6:], fragOff)
	for _, p := range payload {
		b = append(b, p...)
	}
	return b
}

func ipv6(next byte, payload ...[]byte) []byte {
	b := make([]byte, 40)
	b[0] = 0x60
	b[6] = next
	for _, p := range payload {
		b = append(b, p...)
	}
	return b
}

func zeros(n int) []byte { return make([]byte, n) }

func tcp(doff int) []byte {
	b := zeros(max(doff*4, 20))
	b[12] = byte(doff) << 4
	return b
}

func TestPayloadOffset(t *testing.T) {
	prog := []RawInstruction{ldAnc(skfAdPayOffset), retAcc}
	vlanTag := func(inner uint16) []byte {
		b := make([]byte, 4)
		b[1] = 100
		binary.BigEndian.PutUint16(b[2:], inner)
		return b
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		md   *Metadata
		want uint32
	}{
		{"ipv4 tcp no options", ether(0x0800, ipv4(5, 6, 0, tcp(5))), nil, 14 + 20 + 20},
		{"ipv4 tcp options", ether(0x0800, ipv4(5, 6, 0, tcp(8))), nil, 14 + 20 + 32},
		{"ipv4 tcp data offset below 5", ether(0x0800, ipv4(5, 6, 0, tcp(2))), nil, 14 + 20 + 20},
		{"ipv4 ihl 7 udp", ether(0x0800, ipv4(7, 17, 0, zeros(8))), nil, 14 + 28 + 8},
		{"ipv4 icmp", ether(0x0800, ipv4(5, 1, 0, zeros(8))), nil, 14 + 20 + 8},
		{"ipv4 igmp", ether(0x0800, ipv4(5, 2, 0, zeros(8))), nil, 14 + 20 + 8},
		{"ipv4 udplite", ether(0x0800, ipv4(5, 136, 0, zeros(8))), nil, 14 + 20 + 8},
		{"ipv4 sctp", ether(0x0800, ipv4(5, 132, 0, zeros(12))), nil, 14 + 20 + 12},
		{"ipv4 dccp", ether(0x0800, ipv4(5, 33, 0, zeros(16))), nil, 14 + 20 + 12},
		{"ipv4 other protocol", ether(0x0800, ipv4(5, 47, 0, zeros(16))), nil, 14 + 20},
		{"ipv4 ihl < 5", ether(0x0800, []byte{0x44}, zeros(40)), nil, 0},
		{"ipv4 truncated header", ether(0x0800, ipv4(5, 6, 0)[:16]), nil, 0},
		{"ipv4 truncated tcp returns thoff", ether(0x0800, ipv4(5, 6, 0, zeros(5))), nil, 14 + 20},
		{"ipv4 first fragment", ether(0x0800, ipv4(5, 17, 0x2000, zeros(8))), nil, 14 + 20 + 8},
		{"ipv4 later fragment", ether(0x0800, ipv4(5, 17, 0x0001, zeros(8))), nil, 14 + 20},
		{"ipv6 tcp", ether(0x86dd, ipv6(6, tcp(5))), nil, 14 + 40 + 20},
		{"ipv6 udp via hop-by-hop and dst opts",
			ether(0x86dd, ipv6(0, []byte{60, 0, 0, 0, 0, 0, 0, 0}, []byte{17, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, zeros(8))),
			nil, 14 + 40 + 8 + 16 + 8},
		{"ipv6 icmpv6", ether(0x86dd, ipv6(58, zeros(8))), nil, 14 + 40 + 8},
		{"ipv6 first fragment", ether(0x86dd, ipv6(44, []byte{17, 0, 0, 1, 0, 0, 0, 0}, zeros(8))), nil, 14 + 40 + 8 + 8},
		{"ipv6 later fragment", ether(0x86dd, ipv6(44, []byte{17, 0, 0, 8, 0, 0, 0, 0}, zeros(8))), nil, 14 + 40 + 8},
		{"ipv6 truncated", ether(0x86dd, zeros(30)), nil, 0},
		{"unsupported ethertype", ether(0x0806, zeros(28)), nil, 0},
		{"short frame", zeros(10), nil, 0},
		{"in-band vlan", ether(0x8100, vlanTag(0x0800), ipv4(5, 17, 0, zeros(8))), nil, 14 + 4 + 20 + 8},
		{"in-band qinq", ether(0x88a8, vlanTag(0x8100), vlanTag(0x0800), ipv4(5, 17, 0, zeros(8))), nil, 14 + 8 + 20 + 8},
		{"truncated vlan", ether(0x8100, zeros(2)), nil, 0},
		{"network offset and protocol",
			append(zeros(6), ipv4(5, 17, 0, zeros(8))...),
			&Metadata{Protocol: 0x0800, HasNetworkOffset: true, NetworkOffset: 6}, 6 + 20 + 8},
		{"raw ip at offset 0",
			ipv4(5, 6, 0, tcp(6)),
			&Metadata{Protocol: 0x0800, HasNetworkOffset: true}, 20 + 24},
		{"hw-accelerated vlan: data starts at ip",
			ether(0x0800, ipv4(5, 17, 0, zeros(8))),
			&Metadata{Protocol: 0x0800, VLANPresent: true, VLANTag: 5, VLANProto: 0x8100}, 14 + 20 + 8},
		{"explicit value wins", ether(0x0806, zeros(28)), &Metadata{PayloadOffset: 123}, 123},
	} {
		if got := runMeta(t, prog, tc.pkt, tc.md); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestExtZeroAllocs(t *testing.T) {
	pkt := ether(0x0800, ipv4(5, 6, 0, tcp(5)))
	prog := []RawInstruction{
		ldAnc(skfAdProtocol), ldAnc(skfAdMark), ldAnc(skfAdVlanTag), ldAnc(skfAdPayOffset),
		ldAnc(skfAdRandom), stmt(clsLD|modeIMM, 14), stmt(clsLDX|modeIMM, 6), ldAnc(skfAdNlattr),
		ldAnc(skfAdNlattrNest), ldAnc(skfAdAluXorX), retAcc,
	}
	vm, err := NewRaw(prog)
	if err != nil {
		t.Fatal(err)
	}
	md := &Metadata{Protocol: 0x0800, Mark: 1}
	if n := testing.AllocsPerRun(100, func() { _, _ = vm.RunMeta(pkt, uint32(len(pkt)), md) }); n != 0 {
		t.Errorf("RunMeta allocates %v times", n)
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = vm.Run(pkt) }); n != 0 {
		t.Errorf("Run allocates %v times", n)
	}
}

// TestAncillarySizes checks that the size of an ancillary load is ignored,
// as in the kernel (convert_bpf_extensions switches on k only), which is how
// libpcap emits LDB for VLAN_TAG_PRESENT and LDH for VLAN_TAG and PKTTYPE.
func TestAncillarySizes(t *testing.T) {
	md := &Metadata{VLANTag: 0xabcd, VLANPresent: true, PktType: 4}
	for _, size := range []uint16{sizeW, sizeH, sizeB} {
		prog := []RawInstruction{stmt(clsLD|size|modeABS, 0xfffff000+skfAdVlanTag), retAcc}
		if got := runMeta(t, prog, nil, md); got != 0xabcd {
			t.Errorf("size %#x: VLAN_TAG = %#x", size, got)
		}
		prog = []RawInstruction{stmt(clsLD|size|modeABS, 0xfffff000+skfAdPkttype), retAcc}
		if got := runMeta(t, prog, nil, md); got != 4 {
			t.Errorf("size %#x: PKTTYPE = %d", size, got)
		}
	}
}
