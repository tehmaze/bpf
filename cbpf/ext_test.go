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

// TestKernelAncillary transcribes the classic-BPF cases of the kernel's
// lib/test_bpf.c (Linux v6.12, https://github.com/torvalds/linux/blob/v6.12/lib/test_bpf.c)
// that exercise ancillary data and negative (SKF_LL_OFF, SKF_NET_OFF)
// offsets. That file is the independent oracle: programs, input bytes and
// expected results below are copied from it, case by case, with the
// test's name in the table. The kernel runs each program on an skb made by
// populate_skb(), which this test reproduces with testSkbMetadata. The kernel
// zero-pads the input to MAX_DATA (128) bytes, so a sub-case of size n
// sees the first n bytes of the padded buffer.
func TestKernelAncillary(t *testing.T) {
	const (
		// Constants of lib/test_bpf.c.
		skbType     = 3
		skbMark     = 0x1234aaaa
		skbHash     = 0x1234aaab
		skbQueueMap = 123
		skbVlanTCI  = 0xffff
		skbDevIfidx = 577
		skbDevType  = 588
		ethPIP      = 0x0800
		maxData     = 128
		skfLL       = -0x200000 // SKF_LL_OFF
		skfNet      = -0x100000 // SKF_NET_OFF
		ethHLen     = 14
		skbVlanPres = 1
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
	ff := []byte{0xff, 0xff}
	// data of the LD_*_LL negative-offset family: [0x3c..0x3f] set.
	at3c := make([]byte, 0x40)
	copy(at3c[0x3c:], []byte{0x25, 0x05, 0x19, 0x82})
	icmpEcho := []byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x08, 0x00,
		0x45, 0x00, 0x00, 0x54, 0xac, 0x8b, 0x40, 0x00, 0x40,
		0x01, 0x90, 0x1b, 0x7f, 0x00, 0x00, 0x01,
	}

	type sub struct {
		size int
		want uint32
	}
	tests := []struct {
		name  string
		insns []RawInstruction
		data  []byte
		subs  []sub
		fail  bool // FLAG_EXPECTED_FAIL: the program is rejected
	}{
		{"LD_ABS_LL", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfLL)), tax,
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+1)),
			stmt(clsALU|aluADD|srcX, 0), retAcc,
		}, []byte{1, 2, 3}, []sub{{1, 0}, {2, 3}}, false},
		{"LD_IND_LL", []RawInstruction{
			stmt(clsLD|modeIMM, kneg(skfLL-1)),
			stmt(clsLDX|sizeW|modeLEN, 0),
			stmt(clsALU|aluADD|srcX, 0), tax,
			stmt(clsLD|sizeB|modeIND, 0), retAcc,
		}, []byte{1, 2, 3, 0xff}, []sub{{1, 1}, {3, 3}, {4, 0xff}}, false},
		{"LD_ABS_NET", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfNet)), tax,
			stmt(clsLD|sizeB|modeABS, kneg(skfNet+1)),
			stmt(clsALU|aluADD|srcX, 0), retAcc,
		}, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3}, []sub{{15, 0}, {16, 3}}, false},
		{"LD_IND_NET", []RawInstruction{
			stmt(clsLD|modeIMM, kneg(skfNet-15)),
			stmt(clsLDX|sizeW|modeLEN, 0),
			stmt(clsALU|aluADD|srcX, 0), tax,
			stmt(clsLD|sizeB|modeIND, 0), retAcc,
		}, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3}, []sub{{14, 0}, {15, 1}, {17, 3}}, false},
		{"LD_PKTTYPE", []RawInstruction{
			ldAnc(skfAdPkttype), jump(clsJMP|jmpJEQ|srcK, skbType, 1, 0), stmt(clsRET|srcK, 1),
			ldAnc(skfAdPkttype), jump(clsJMP|jmpJEQ|srcK, skbType, 1, 0), stmt(clsRET|srcK, 1),
			ldAnc(skfAdPkttype), jump(clsJMP|jmpJEQ|srcK, skbType, 1, 0), stmt(clsRET|srcK, 1),
			retAcc,
		}, nil, []sub{{1, 3}, {10, 3}}, false},
		{"LD_MARK", []RawInstruction{ldAnc(skfAdMark), retAcc}, nil, []sub{{1, skbMark}, {10, skbMark}}, false},
		{"LD_RXHASH", []RawInstruction{ldAnc(skfAdRxhash), retAcc}, nil, []sub{{1, skbHash}, {10, skbHash}}, false},
		{"LD_QUEUE", []RawInstruction{ldAnc(skfAdQueue), retAcc}, nil, []sub{{1, skbQueueMap}, {10, skbQueueMap}}, false},
		{"LD_PROTOCOL", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, 1), jump(clsJMP|jmpJEQ|srcK, 20, 1, 0), stmt(clsRET|srcK, 0),
			ldAnc(skfAdProtocol), tax,
			stmt(clsLD|sizeB|modeABS, 2), jump(clsJMP|jmpJEQ|srcK, 30, 1, 0), stmt(clsRET|srcK, 0),
			txa, retAcc,
		}, []byte{10, 20, 30}, []sub{{10, ethPIP}, {100, ethPIP}}, false},
		{"LD_VLAN_TAG", []RawInstruction{ldAnc(skfAdVlanTag), retAcc}, nil, []sub{{1, skbVlanTCI}, {10, skbVlanTCI}}, false},
		{"LD_VLAN_TAG_PRESENT", []RawInstruction{ldAnc(skfAdVlanTagPresent), retAcc}, nil, []sub{{1, skbVlanPres}, {10, skbVlanPres}}, false},
		{"LD_IFINDEX", []RawInstruction{ldAnc(skfAdIfindex), retAcc}, nil, []sub{{1, skbDevIfidx}, {10, skbDevIfidx}}, false},
		{"LD_HATYPE", []RawInstruction{ldAnc(skfAdHatype), retAcc}, nil, []sub{{1, skbDevType}, {10, skbDevType}}, false},
		{"LD_CPU", []RawInstruction{
			ldAnc(skfAdCPU), tax, ldAnc(skfAdCPU), stmt(clsALU|aluSUB|srcX, 0), retAcc,
		}, nil, []sub{{1, 0}, {10, 0}}, false},
		{"LD_NLATTR", []RawInstruction{
			stmt(clsLDX|modeIMM, 2), txa, stmt(clsLDX|modeIMM, 3), ldAnc(skfAdNlattr), retAcc,
		}, cat(ff, nla(4, 2), nla(4, 3)), []sub{{4, 0}, {20, 6}}, false},
		{"LD_NLATTR_NEST", func() []RawInstruction {
			p := []RawInstruction{stmt(clsLD|modeIMM, 2), stmt(clsLDX|modeIMM, 3), ldAnc(skfAdNlattrNest)}
			for i := 0; i < 7; i++ {
				p = append(p, stmt(clsLD|modeIMM, 2), ldAnc(skfAdNlattrNest))
			}
			return append(p, retAcc)
		}(), cat(ff, nla(12, 1), nla(4, 2), nla(4, 3)), []sub{{4, 0}, {20, 10}}, false},
		{"LD_PAYLOAD_OFF", []RawInstruction{
			ldAnc(skfAdPayOffset), ldAnc(skfAdPayOffset), ldAnc(skfAdPayOffset), ldAnc(skfAdPayOffset), ldAnc(skfAdPayOffset), retAcc,
		}, icmpEcho, []sub{{30, 0}, {100, 42}}, false},
		{"LD_ANC_XOR", []RawInstruction{
			stmt(clsLD|modeIMM, 10), stmt(clsLDX|modeIMM, 300), ldAnc(skfAdAluXorX), retAcc,
		}, nil, []sub{{4, 0xA ^ 300}, {20, 0xA ^ 300}}, false},
		{"check: SKF_AD_MAX", []RawInstruction{ldAnc(64), retAcc}, nil, nil, true},
		// Passes the checker, fails at run time.
		{"LD [SKF_AD_OFF-1]", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(-0x1000-1)), stmt(clsRET|srcK, 1),
		}, nil, []sub{{1, 0}}, false},

		{"LD_IND byte negative offset, out of bounds", []RawInstruction{
			stmt(clsLDX|modeIMM, 0x3e), stmt(clsLD|sizeB|modeIND, kneg(-0x3f)), retAcc,
		}, at3c, []sub{{0x3f, 0}}, false},
		{"LD_IND byte negative offset, multiple calls", []RawInstruction{
			stmt(clsLDX|modeIMM, 0x3b),
			stmt(clsLD|sizeB|modeIND, kneg(skfLL+1)), stmt(clsLD|sizeB|modeIND, kneg(skfLL+2)),
			stmt(clsLD|sizeB|modeIND, kneg(skfLL+3)), stmt(clsLD|sizeB|modeIND, kneg(skfLL+4)), retAcc,
		}, at3c, []sub{{0x40, 0x82}}, false},
		{"LD_ABS byte negative offset, rejected", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(-1)), retAcc,
		}, nil, nil, true},
		{"LD_ABS byte negative offset, in bounds", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x3f)), retAcc,
		}, at3c, []sub{{0x40, 0x82}}, false},
		{"LD_ABS byte negative offset, out of bounds", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x3f)), retAcc,
		}, at3c, []sub{{0x3f, 0}}, false},
		{"LD_ABS byte negative offset, multiple calls", []RawInstruction{
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x3c)), stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x3d)),
			stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x3e)), stmt(clsLD|sizeB|modeABS, kneg(skfLL+0x3f)), retAcc,
		}, at3c, []sub{{0x40, 0x82}}, false},
		{"LD_ABS halfword negative offset, in bounds", []RawInstruction{
			stmt(clsLD|sizeH|modeABS, kneg(skfLL+0x3e)), retAcc,
		}, at3c, []sub{{0x40, 0x1982}}, false},
		{"LD_ABS halfword negative offset, out of bounds", []RawInstruction{
			stmt(clsLD|sizeH|modeABS, kneg(skfLL+0x3e)), retAcc,
		}, at3c, []sub{{0x3f, 0}}, false},
		{"LD_ABS word negative offset, rejected", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(-1)), retAcc,
		}, nil, nil, true},
		{"LD_ABS word negative offset, in bounds", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(skfLL+0x3c)), retAcc,
		}, at3c, []sub{{0x40, 0x25051982}}, false},
		{"LD_ABS word negative offset, out of bounds", []RawInstruction{
			stmt(clsLD|sizeW|modeABS, kneg(skfLL+0x3c)), retAcc,
		}, at3c, []sub{{0x3f, 0}}, false},
		{"LDX_MSH standalone, negative offset 2", []RawInstruction{
			stmt(clsLD|modeIMM, 0xffeebbaa), stmt(clsLDX|sizeB|modeMSH, kneg(skfLL+0x3e)), txa, retAcc,
		}, at3c, []sub{{0x40, 0x24}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// populate_skb(): protocol, pkt_type, mark, hash, queue_mapping,
			// vlan_tci, vlan_proto and the device are set; the network
			// header is at min(size, ETH_HLEN).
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
			buf := make([]byte, maxData)
			copy(buf, tc.data)
			for _, s := range tc.subs {
				md := &Metadata{
					Protocol:         ethPIP,
					PktType:          skbType,
					Mark:             skbMark,
					RXHash:           skbHash,
					Queue:            skbQueueMap,
					VLANTag:          skbVlanTCI,
					VLANPresent:      skbVlanPres == 1,
					VLANProto:        ethPIP,
					IfIndex:          skbDevIfidx,
					HAType:           skbDevType,
					NetworkOffset:    min(s.size, ethHLen),
					HasNetworkOffset: true,
				}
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
