package cbpf

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/pcaptest"
	"github.com/tehmaze/bpf/internal/testenv"
)

// This file checks the Linux libpcap programs in testdata/ext.
//
// The programs were compiled by libpcap 1.10.3 on Linux with a live handle,
// so "vlan" is compiled to SKF_AD_VLAN_TAG_PRESENT/SKF_AD_VLAN_TAG checks
// (and inbound/outbound/ifindex to SKF_AD_PKTTYPE/SKF_AD_IFINDEX loads).
//
// Oracle for the vlan filters. macOS tcpdump runs the same expressions on
// the frames in their 802.1Q-TAGGED, in-band form (testdata/ext/golden).
// That is an independent implementation (Apple's libpcap 1.10.1, in-band
// path only). Linux delivers the same frame differently: the kernel (or the
// NIC) strips the OUTERMOST tag (TPID 0x8100 or 0x88a8) out of the data and
// keeps it in skb->vlan_tci/vlan_proto, so skb->len is 4 less. Inner tags
// of QinQ stay in the data. libpcap's Linux bytecode tests the metadata
// first, falls back to the in-band tag if none is present, and offsets
// every later primitive by 4 only on the in-band path, so both views must
// give the same verdict as the in-band golden. The test checks three views
// of every frame against the golden:
//
//   - stripped data + Metadata (what a Linux socket sees),
//   - tagged data, zero Metadata (the bytecode's in-band fallback),
//   - for the semantic vectors only: hand-derived expectations.
//
// The inbound/outbound/ifindex vectors and the "ip and vlan" ones have no
// external oracle (macOS libpcap 1.10.1 rejects "ip and vlan" and has no
// pkttype metadata); their expectations come from the kernel semantics and
// the libpcap code generator and are labelled "semantic".

const extDir = "testdata/ext"

func loadExtProg(t *testing.T, name string) *VM {
	t.Helper()
	f, err := os.Open(testenv.Data(t, extDir, name+".dd"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	prog, err := ParseDD(f)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := NewRaw(prog)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return vm
}

func goldenSet(t *testing.T, path string) map[int]bool {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]bool{}
	for _, s := range strings.Fields(string(text)) {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		want[n] = true
	}
	return want
}

// linuxView converts a tagged frame to the form a Linux socket delivers:
// the outermost 802.1Q/802.1ad tag moves into metadata.
func linuxView(p pcaptest.Packet) (data []byte, wire uint32, md *Metadata) {
	d := p.Data
	if len(d) >= 18 {
		if tpid := binary.BigEndian.Uint16(d[12:]); tpid == 0x8100 || tpid == 0x88a8 {
			out := append(append([]byte{}, d[:12]...), d[16:]...)
			return out, uint32(p.OrigLen - 4), &Metadata{
				Protocol:    binary.BigEndian.Uint16(d[16:]),
				VLANPresent: true,
				VLANTag:     binary.BigEndian.Uint16(d[14:]),
				VLANProto:   tpid,
			}
		}
	}
	md = &Metadata{}
	if len(d) >= 14 {
		md.Protocol = binary.BigEndian.Uint16(d[12:])
	}
	return d, uint32(p.OrigLen), md
}

func TestExtVLANOracle(t *testing.T) {
	pkts, err := pcaptest.ReadFile(testenv.Data(t, extDir, "pcap", "vlan_frames.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	goldens, _ := filepath.Glob(filepath.Join(testenv.Data(t, extDir, "golden"), "*__vlan_frames.golden"))
	if len(goldens) == 0 {
		t.Fatal("no goldens")
	}
	for _, g := range goldens {
		name := strings.TrimSuffix(filepath.Base(g), "__vlan_frames.golden")
		t.Run(name, func(t *testing.T) {
			vm := loadExtProg(t, name)
			want := goldenSet(t, g)
			for i, p := range pkts {
				data, wire, md := linuxView(p)
				got, err := vm.RunMeta(data, wire, md)
				if err != nil {
					t.Fatal(err)
				}
				if (got != 0) != want[i+1] {
					t.Errorf("frame %d, stripped+metadata: verdict %d, tcpdump matched = %v", i+1, got, want[i+1])
				}
				// In-band fallback of the same bytecode.
				got, err = vm.RunMeta(p.Data, uint32(p.OrigLen), &Metadata{})
				if err != nil {
					t.Fatal(err)
				}
				if (got != 0) != want[i+1] {
					t.Errorf("frame %d, tagged without metadata: verdict %d, tcpdump matched = %v", i+1, got, want[i+1])
				}
			}
		})
	}
}

// TestExtVLANNeedsMetadata shows that stripped data without metadata does
// not match "vlan": the bytecode needs skb metadata for stripped tags.
func TestExtVLANNeedsMetadata(t *testing.T) {
	pkts, err := pcaptest.ReadFile(testenv.Data(t, extDir, "pcap", "vlan_frames.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	vm := loadExtProg(t, "vlan")
	data, wire, md := linuxView(pkts[1]) // vlan 100 ipv4 tcp 80
	if got, _ := vm.RunMeta(data, wire, md); got == 0 {
		t.Fatal("stripped frame with metadata did not match")
	}
	if got, _ := vm.RunMeta(data, wire, &Metadata{}); got != 0 {
		t.Errorf("stripped frame without metadata matched: %d", got)
	}
	// The VM default is used when no per-run metadata is given.
	vm2, err := NewRaw(vm2prog(t), WithMetadata(md))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := vm2.RunPacket(data, wire); got == 0 {
		t.Error("WithMetadata default not applied")
	}
}

func vm2prog(t *testing.T) []RawInstruction {
	t.Helper()
	f, err := os.Open(testenv.Data(t, extDir, "vlan.dd"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	prog, err := ParseDD(f)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// TestExtSemantic holds vectors without an external oracle. Expectations
// follow from the kernel (skb->pkt_type, skb->dev->ifindex, vlan_all) and
// from the libpcap code generator (gencode.c: "inbound" is
// "pkt_type != PACKET_OUTGOING", "outbound" is "pkt_type == PACKET_OUTGOING").
func TestExtSemantic(t *testing.T) {
	ether := make([]byte, 60)
	copy(ether, []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45})

	t.Run("pkttype", func(t *testing.T) {
		for pt := uint8(0); pt < 8; pt++ {
			for _, name := range []string{"inbound", "outbound"} {
				got, err := loadExtProg(t, name).RunMeta(ether, 60, &Metadata{PktType: pt})
				if err != nil {
					t.Fatal(err)
				}
				want := (pt == PktOutgoing) == (name == "outbound")
				if (got != 0) != want {
					t.Errorf("%s with pkttype %d: verdict %d", name, pt, got)
				}
			}
		}
	})

	t.Run("ifindex", func(t *testing.T) {
		vm := loadExtProg(t, "ifindex_2")
		for _, c := range []struct {
			idx  uint32
			want bool
		}{{0, false}, {1, false}, {2, true}, {3, false}} {
			got, _ := vm.RunMeta(ether, 60, &Metadata{IfIndex: c.idx})
			if (got != 0) != c.want {
				t.Errorf("ifindex %d: verdict %d", c.idx, got)
			}
		}
	})

	// On the cooked captures libpcap reads the in-band header instead.
	t.Run("sll", func(t *testing.T) {
		for pt := 0; pt < 8; pt++ {
			hdr := make([]byte, 16+20)
			binary.BigEndian.PutUint16(hdr, uint16(pt)) // sll_pkttype
			for _, name := range []string{"inbound_sll", "outbound_sll"} {
				got, _ := loadExtProg(t, name).RunMeta(hdr, 36, nil)
				want := (pt == PktOutgoing) == (name == "outbound_sll")
				if (got != 0) != want {
					t.Errorf("%s pkttype %d: verdict %d", name, pt, got)
				}
			}
		}
	})
	t.Run("sll2", func(t *testing.T) {
		for pt := 0; pt < 8; pt++ {
			hdr := make([]byte, 20+20)
			binary.BigEndian.PutUint32(hdr[4:], uint32(pt)+1) // interface_index
			hdr[10] = byte(pt)                                // sll2_pkttype
			got, _ := loadExtProg(t, "inbound_sll2").RunMeta(hdr, 40, nil)
			if (got != 0) != (pt != PktOutgoing) {
				t.Errorf("inbound_sll2 pkttype %d: verdict %d", pt, got)
			}
			got, _ = loadExtProg(t, "ifindex_2_sll2").RunMeta(hdr, 40, nil)
			if (got != 0) != (pt == 1) {
				t.Errorf("ifindex_2_sll2 index %d: verdict %d", pt+1, got)
			}
		}
	})

	// "ip and vlan": IPv4 EtherType in the data and a tag in metadata.
	t.Run("ip_and_vlan", func(t *testing.T) {
		vm := loadExtProg(t, "ip_and_vlan")
		tag := &Metadata{VLANPresent: true, VLANTag: 100, VLANProto: 0x8100}
		for _, c := range []struct {
			name string
			md   *Metadata
			want bool
		}{{"tagged", tag, true}, {"untagged", &Metadata{}, false}} {
			got, _ := vm.RunMeta(ether, 60, c.md)
			if (got != 0) != c.want {
				t.Errorf("%s: verdict %d", c.name, got)
			}
		}
		v6 := append([]byte{}, ether...)
		v6[12], v6[13] = 0x86, 0xdd
		if got, _ := vm.RunMeta(v6, 60, tag); got != 0 {
			t.Errorf("tagged ipv6 matched: %d", got)
		}
	})
}

// TestExtProgramsHaveExtensions checks that the fixtures really contain
// ancillary loads (k = 0xfffff0xx) where libpcap is documented to emit them
// and none where it reads the in-band header instead.
func TestExtProgramsHaveExtensions(t *testing.T) {
	has := func(name string) map[uint32]bool {
		f, err := os.Open(testenv.Data(t, extDir, name+".dd"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		prog, err := ParseDD(f)
		if err != nil {
			t.Fatal(err)
		}
		m := map[uint32]bool{}
		for _, ins := range prog {
			if ins.Op&0xe7 == clsLD|modeABS && ins.K >= 0xfffff000 {
				m[ins.K] = true
			}
		}
		return m
	}
	const (
		pktType = 0xfffff004
		ifIndex = 0xfffff008
		vlanTag = 0xfffff02c
		vlanPre = 0xfffff030
	)
	for name, want := range map[string][]uint32{
		"vlan": {vlanPre}, "vlan_100": {vlanPre, vlanTag}, "vlan_0": {vlanPre, vlanTag},
		"vlan_tcp_80": {vlanPre}, "vlan_ip": {vlanPre}, "vlan_5_ip6": {vlanPre, vlanTag},
		"vlan_100_vlan_200": {vlanPre, vlanTag}, "not_vlan": {vlanPre}, "not_vlan_tcp": {vlanPre},
		"ip_and_vlan": {vlanPre}, "tcp_and_vlan_100": {vlanPre, vlanTag},
		"inbound": {pktType}, "outbound": {pktType}, "ifindex_2": {ifIndex},
	} {
		got := has(name)
		for _, k := range want {
			if !got[k] {
				t.Errorf("%s: no load of %#x", name, k)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: loads %v, want %v", name, got, want)
		}
	}
	for _, name := range []string{"inbound_sll", "outbound_sll", "inbound_sll2", "ifindex_2_sll2"} {
		if got := has(name); len(got) != 0 {
			t.Errorf("%s: unexpected ancillary loads %v", name, got)
		}
	}
}
