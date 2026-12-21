package object_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	ebpfmaps "github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/pcaptest"
)

// The values the tests give the skb context of the tc program.
const (
	npMarkIn     = 0x1234abcd
	npPriorityIn = 7

	// npCPUs is the number of CPUs of the per-CPU maps; the programs run on
	// CPU 0 and the tests sum over all of them.
	npCPUs = 4
)

// npState is the expected contents of the maps of a program: map name, then
// the key as hex of its bytes, then the value as u64. It is built by the
// reference model of this file, in Go, from the parsed frames; the VM is not
// consulted.
type npState map[string]map[string]uint64

func npIdx(i int) string { return fmt.Sprintf("%02x000000", i) }

func (s npState) set(m, k string, v uint64) {
	if s[m] == nil {
		s[m] = map[string]uint64{}
	}
	s[m][k] = v
}

func (s npState) add(m, k string, v uint64) {
	if s[m] == nil {
		s[m] = map[string]uint64{}
	}
	s[m][k] += v
}

// npExpect is what the reference model says one program does to one frame.
type npExpect struct {
	ret uint64

	// out is the packet after the run, and checked when non-nil.
	out []byte

	// mark and priority are the skb fields after the run (tc only).
	mark, priority uint32
}

// npProgram describes one fixture program for the tests.
type npProgram struct {
	object string
	name   string

	// arrays names the maps that the model fills in, with the number of
	// entries; the other maps of the object are not compared.
	arrays map[string]int

	// model sends one frame through the reference model, which updates the
	// expected state of the maps and returns the expected result. i is the
	// index of the frame in its capture.
	model func(st npState, frame []byte, i int) npExpect

	kind progs.Type
}

// TestNetprogFixtures runs the netprog fixtures over every frame of every
// capture in testdata/pcap and compares the result of each frame and the final
// contents of the maps with a model written in Go from the parsed frames. See
// testdata/netprog/README.md for what each program does.
func TestNetprogFixtures(t *testing.T) {
	pcaps, err := filepath.Glob("../../testdata/pcap/*.pcap")
	if err != nil || len(pcaps) == 0 {
		t.Fatalf("no pcaps: %v", err)
	}
	progsUnderTest := []npProgram{
		{"xdp_parse", "xdp_parse", map[string]int{"proto_count": 16, "src_count": 0}, npModelParse, progs.TypeXDP},
		{"xdp_rewrite", "xdp_ttl_diff", map[string]int{"frames": 1}, npModelTTL, progs.TypeXDP},
		{"xdp_rewrite", "xdp_ttl_manual", map[string]int{"frames": 1}, npModelTTL, progs.TypeXDP},
		{"xdp_encap", "xdp_push", map[string]int{"rcs": 4}, npModelPush, progs.TypeXDP},
		{"xdp_encap", "xdp_roundtrip", map[string]int{"rcs": 4}, npModelRoundtrip, progs.TypeXDP},
		{"xdp_tail", "xdp_tail_shrink", map[string]int{"res": 4}, npModelShrink, progs.TypeXDP},
		{"xdp_tail", "xdp_tail_grow", map[string]int{"res": 4}, npModelGrow(true), progs.TypeXDP},
		{"xdp_tail", "xdp_tail_grow_raw", map[string]int{"res": 4}, npModelGrow(false), progs.TypeXDP},
		{"tc_classify", "tc_classify", map[string]int{"class_count": 4, "seen": 8}, npModelTC, progs.TypeSchedCLS},
		{"socket_filter", "socket_filter", map[string]int{"hits": 1}, npModelSocket, progs.TypeSocketFilter},
	}
	caps := npCaptures(t, pcaps)
	for _, tt := range progsUnderTest {
		for _, c := range caps {
			name, frames := c.name, c.frames
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				coll, err := object.LoadFile("../testdata/netprog/" + tt.object + ".o")
				if err != nil {
					t.Fatal(err)
				}
				prog := coll.Program(tt.name)
				if prog == nil || prog.Err != nil {
					t.Fatalf("program %s did not load: %+v", tt.name, prog)
				}
				if prog.Type != tt.kind {
					t.Fatalf("program type %v, want %v", prog.Type, tt.kind)
				}
				ms := npMaps(t, coll)
				vm, err := ebpf.New(prog.Instructions, ebpf.WithMaps(ms...))
				if err != nil {
					t.Fatal(err)
				}
				want := npState{}
				for i, frame := range frames {
					exp := tt.model(want, frame, i)
					got, out, mark, prio := npRun(t, vm, tt.kind, frame, i)
					if got != exp.ret {
						t.Errorf("frame %d: return %d, want %d", i+1, got, exp.ret)
					}
					if exp.out != nil && !bytes.Equal(out, exp.out) {
						t.Errorf("frame %d: packet out\n got %x\nwant %x", i+1, out, exp.out)
					}
					if tt.kind == progs.TypeSchedCLS && (mark != exp.mark || prio != exp.priority) {
						t.Errorf("frame %d: mark %#x priority %d, want %#x %d", i+1, mark, prio, exp.mark, exp.priority)
					}
				}
				for mapName, entries := range tt.arrays {
					have := npDump(t, ms[npMapIndex(t, coll, mapName)])
					exp := want[mapName]
					if exp == nil {
						exp = map[string]uint64{}
					}
					// Arrays list every index, zeros included.
					for i := range entries {
						if _, ok := exp[npIdx(i)]; !ok {
							exp[npIdx(i)] = 0
						}
					}
					if !maps.Equal(have, exp) {
						t.Errorf("map %s mismatch\n got: %v\nwant: %v", mapName, npSorted(have), npSorted(exp))
					}
				}
			})
		}
	}
}

// TestNetprogTTLVariants checks that the two checksum methods of xdp_rewrite
// leave identical frames, apart from the case where the sum is zero in one's
// complement, which no frame of the captures reaches.
func TestNetprogTTLVariants(t *testing.T) {
	pcaps, _ := filepath.Glob("../../testdata/pcap/*.pcap")
	caps := npCaptures(t, pcaps)
	coll, err := object.LoadFile("../testdata/netprog/xdp_rewrite.o")
	if err != nil {
		t.Fatal(err)
	}
	vms := map[string]*ebpf.VM{}
	for _, n := range []string{"xdp_ttl_diff", "xdp_ttl_manual"} {
		vm, err := ebpf.New(coll.Program(n).Instructions, ebpf.WithMaps(npMaps(t, coll)...))
		if err != nil {
			t.Fatal(err)
		}
		vms[n] = vm
	}
	for _, c := range caps {
		for i, frame := range c.frames {
			var outs [2][]byte
			var rets [2]uint64
			for j, n := range []string{"xdp_ttl_diff", "xdp_ttl_manual"} {
				rets[j], outs[j], _, _ = npRun(t, vms[n], progs.TypeXDP, frame, i)
			}
			if rets[0] != rets[1] || !bytes.Equal(outs[0], outs[1]) {
				t.Errorf("%s frame %d: diff %d %x, manual %d %x", c.name, i+1, rets[0], outs[0], rets[1], outs[1])
			}
		}
	}
}

// npCapture is a named list of frames.
type npCapture struct {
	name   string
	frames [][]byte
}

// npCaptures reads the pcaps and adds a "synthetic" capture of frames made
// from their first frames that the captures do not have: an expiring TTL and
// hop limit, a TTL of 2, a frame with only the Ethernet header, a long frame
// and a UDP port 53 query inside an 802.1Q tag. The oracle in loadcheck
// builds the same frames.
func npCaptures(t testing.TB, pcaps []string) []npCapture {
	t.Helper()
	var caps []npCapture
	first := map[string][]byte{}
	for _, pcap := range pcaps {
		pkts, err := pcaptest.ReadFile(pcap)
		if err != nil {
			t.Fatal(err)
		}
		c := npCapture{name: strings.TrimSuffix(filepath.Base(pcap), ".pcap")}
		for _, p := range pkts {
			c.frames = append(c.frames, p.Data)
		}
		first[c.name] = c.frames[0]
		caps = append(caps, c)
	}
	tcp, udp, v6 := first["ip4_tcp"], first["ip4_udp_icmp"], first["ip6"]
	ttl1, ttl2, hop1 := bytes.Clone(tcp), bytes.Clone(tcp), bytes.Clone(v6)
	ttl1[22], ttl2[22], hop1[21] = 1, 2, 1
	long := append(bytes.Clone(tcp), bytes.Repeat([]byte{0x5a}, 1400-len(tcp))...)
	vlan := append(append(bytes.Clone(udp[:12]), 0x81, 0x00, 0x00, 0x64), udp[12:]...)
	return append(caps, npCapture{"synthetic", [][]byte{ttl1, ttl2, hop1, bytes.Clone(tcp[:14]), long, vlan}})
}

// npMaps creates the maps of the collection, per-CPU arrays included, which
// Collection.NewMaps does not make.
func npMaps(t testing.TB, c *object.Collection) []ebpfmaps.Map {
	t.Helper()
	var ms []ebpfmaps.Map
	for _, s := range c.Maps {
		switch s.Type {
		case ebpfmaps.TypeArray:
			ms = append(ms, ebpfmaps.NewArray(s.ValueSize, s.MaxEntries))
		case ebpfmaps.TypeHash:
			ms = append(ms, ebpfmaps.NewHash(s.KeySize, s.ValueSize, s.MaxEntries))
		case ebpfmaps.TypePerCPUArray:
			ms = append(ms, ebpfmaps.NewPerCPUArray(s.ValueSize, s.MaxEntries, npCPUs))
		default:
			t.Fatalf("map %s: type %v", s.Name, s.Type)
		}
	}
	return ms
}

func npMapIndex(t testing.TB, c *object.Collection, name string) int {
	t.Helper()
	for i, m := range c.Maps {
		if m.Name == name {
			return i
		}
	}
	t.Fatalf("no map %s", name)
	return -1
}

// npDump returns the contents of a map as key hex to u64. A per-CPU map is
// summed over its CPUs.
func npDump(t testing.TB, m ebpfmaps.Map) map[string]uint64 {
	t.Helper()
	out := map[string]uint64{}
	switch m := m.(type) {
	case *ebpfmaps.Array:
		for k, v := range m.All() {
			out[hex.EncodeToString(k)] = binary.LittleEndian.Uint64(v)
		}
	case *ebpfmaps.Hash:
		for k, v := range m.All() {
			out[hex.EncodeToString(k)] = binary.LittleEndian.Uint64(v)
		}
	case *ebpfmaps.PerCPUArray:
		for i := uint32(0); i < m.MaxEntries(); i++ {
			k := binary.LittleEndian.AppendUint32(nil, i)
			all := m.LookupAll(k)
			var sum uint64
			for c := 0; c < m.CPUs(); c++ {
				sum += binary.LittleEndian.Uint64(all[c*8:])
			}
			out[hex.EncodeToString(k)] = sum
		}
	default:
		t.Fatalf("cannot dump %T", m)
	}
	return out
}

func npSorted(m map[string]uint64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%d ", k, m[k])
	}
	return b.String()
}

// npRun runs one frame and returns the return value, the packet out, and the
// mark and priority of an skb.
func npRun(t testing.TB, vm *ebpf.VM, kind progs.Type, frame []byte, i int) (ret uint64, out []byte, mark, prio uint32) {
	t.Helper()
	var err error
	switch kind {
	case progs.TypeXDP:
		x := ctx.NewXDP(frame)
		ret, err = vm.RunContext(x, nil)
		out = x.Output()
	default:
		s := ctx.NewSKB(kind, frame)
		s.Mark, s.Priority = npMarkIn, npPriorityIn
		ret, err = vm.RunContext(s, nil)
		out, mark, prio = s.Data(), s.Mark, s.Priority
	}
	if err != nil {
		t.Fatalf("frame %d: %v", i+1, err)
	}
	return ret, out, mark, prio
}

// The model. It parses with encoding/binary and plain slices, the way the C
// programs are documented in the README, and knows nothing about the VM.

const (
	xdpDrop  = 1
	xdpPass  = 2
	xdpTX    = 3
	tcShot   = 2
	etIPv4   = 0x0800
	etIPv6   = 0x86dd
	etVLAN   = 0x8100
	protoTCP = 6
	protoUDP = 17
)

func be16(b []byte, off int) int { return int(binary.BigEndian.Uint16(b[off:])) }

// npL3 is the result of the common parsing of xdp_parse.
type npL3 struct {
	vlan  bool
	ipv4  bool
	ipv6  bool
	hlen  int // IPv4 header length
	l3    int
	proto int
}

// npClassify parses as xdp_parse does: Ethernet, at most one 802.1Q tag,
// then a complete IPv4 header (version 4, IHL at least 5, all IHL*4 bytes
// captured) or a complete IPv6 header (version 6).
func npClassify(f []byte) (r npL3) {
	if len(f) < 14 {
		return r
	}
	et := be16(f, 12)
	r.l3 = 14
	if et == etVLAN {
		if len(f) < 18 {
			return r
		}
		r.vlan = true
		et = be16(f, 16)
		r.l3 = 18
	}
	switch et {
	case etIPv4:
		if len(f) < r.l3+20 || f[r.l3]>>4 != 4 || f[r.l3]&0xf < 5 {
			return r
		}
		r.hlen = int(f[r.l3]&0xf) * 4
		if len(f) < r.l3+r.hlen {
			return r
		}
		r.ipv4, r.proto = true, int(f[r.l3+9])
	case etIPv6:
		if len(f) < r.l3+40 || f[r.l3]>>4 != 6 {
			return r
		}
		r.ipv6, r.proto = true, int(f[r.l3+6])
	}
	return r
}

func npModelParse(st npState, f []byte, _ int) npExpect {
	const (
		total, vlan, v4, v6, other, tcp, udp, icmp, drop = 0, 1, 2, 3, 4, 5, 6, 7, 8
	)
	bump := func(i int) { st.add("proto_count", npIdx(i), 1) }
	bump(total)
	r := npClassify(f)
	if r.vlan {
		bump(vlan)
	}
	switch {
	case r.ipv4:
		bump(v4)
		st.add("src_count", hex.EncodeToString(f[r.l3+12:r.l3+16]), 1)
	case r.ipv6:
		bump(v6)
	default:
		bump(other)
		return npExpect{ret: xdpPass}
	}
	switch r.proto {
	case protoTCP:
		bump(tcp)
	case protoUDP:
		bump(udp)
	case 1, 58:
		bump(icmp)
	}
	l4 := r.l3 + 40
	first := true
	if r.ipv4 {
		l4 = r.l3 + r.hlen
		first = be16(f, r.l3+6)&0x1fff == 0
	}
	if r.proto == protoUDP && first && len(f) >= l4+8 && be16(f, l4+2) == 53 {
		bump(drop)
		return npExpect{ret: xdpDrop}
	}
	return npExpect{ret: xdpPass}
}

// npTTL is the frame xdp_rewrite makes of f, and its verdict. The checksum
// is updated as RFC 1624 equation 3 says: HC' = ~(~HC + ~m + m').
func npTTL(f []byte) (uint64, []byte) {
	out := bytes.Clone(f)
	if len(f) < 14 {
		return xdpPass, out
	}
	switch be16(f, 12) {
	case etIPv4:
		if len(f) < 34 {
			return xdpPass, out
		}
		if f[22] <= 1 {
			return xdpDrop, out
		}
		m := uint32(f[22])<<8 | uint32(f[23])
		m2 := uint32(f[22]-1)<<8 | uint32(f[23])
		sum := uint32(^uint16(be16(f, 24))) + uint32(^uint16(m)) + m2
		for sum > 0xffff {
			sum = sum&0xffff + sum>>16
		}
		out[22]--
		binary.BigEndian.PutUint16(out[24:], ^uint16(sum))
	case etIPv6:
		if len(f) < 54 {
			return xdpPass, out
		}
		if f[21] <= 1 {
			return xdpDrop, out
		}
		out[21]--
	default:
		return xdpPass, out
	}
	copy(out[0:6], f[6:12])
	copy(out[6:12], f[0:6])
	return xdpTX, out
}

func npModelTTL(st npState, f []byte, _ int) npExpect {
	ret, out := npTTL(f)
	if ret == xdpTX {
		st.add("frames", npIdx(0), 1)
	}
	return npExpect{ret: ret, out: out}
}

func npMark(n int) uint32 { return uint32(n*3 + 1) }

func npModelPush(st npState, f []byte, _ int) npExpect {
	st.set("rcs", npIdx(3), uint64(npMark(len(f))))
	out := binary.LittleEndian.AppendUint32(nil, npMark(len(f)))
	out = append(out, 'N', 'P', 'G', '1')
	out = binary.LittleEndian.AppendUint16(out, uint16(len(f)))
	out = binary.LittleEndian.AppendUint16(out, 0x8000|uint16(len(f)&0xff))
	return npExpect{ret: xdpTX, out: append(out, f...)}
}

func npModelRoundtrip(st npState, f []byte, _ int) npExpect {
	st.set("rcs", npIdx(3), uint64(npMark(len(f))))
	out := binary.LittleEndian.AppendUint32(nil, npMark(len(f)))
	return npExpect{ret: xdpPass, out: append(out, f...)}
}

const npEINVAL = ^uint64(21) // uint64(-22)

func npModelShrink(st npState, f []byte, _ int) npExpect {
	out := f
	if len(f) > 60 {
		out = f[:60]
		st.set("res", npIdx(0), 0)
		st.set("res", npIdx(1), 60)
	}
	st.set("res", npIdx(2), npEINVAL)
	st.set("res", npIdx(3), uint64(len(out)))
	return npExpect{ret: xdpPass, out: out}
}

func npModelGrow(fill bool) func(npState, []byte, int) npExpect {
	return func(st npState, f []byte, _ int) npExpect {
		st.set("res", npIdx(0), 0)
		st.set("res", npIdx(1), uint64(len(f)+48))
		pad := make([]byte, 48)
		if fill {
			for i := range pad {
				pad[i] = 0xa5
			}
		}
		return npExpect{ret: xdpPass, out: append(bytes.Clone(f), pad...)}
	}
}

func npModelTC(st npState, f []byte, _ int) npExpect {
	// The fields the program reads for this frame, as the kernel's test run
	// sets them: ifindex 1 (loopback), no ingress ifindex, pkt_type by
	// destination address.
	st.set("seen", npIdx(0), uint64(len(f)))
	proto16 := uint64(0)
	if len(f) >= 14 {
		proto16 = uint64(binary.LittleEndian.Uint16(f[12:]))
	}
	st.set("seen", npIdx(1), proto16)
	st.set("seen", npIdx(2), npMarkIn)
	st.set("seen", npIdx(3), npPriorityIn)
	st.set("seen", npIdx(4), 1)
	st.set("seen", npIdx(5), 0)
	st.set("seen", npIdx(6), uint64(len(f)))
	pktType := uint64(3)
	switch {
	case len(f) < 6:
		pktType = 0
	case f[0]&1 != 0:
		pktType = 2
	case bytes.Equal(f[:6], make([]byte, 6)):
		pktType = 0
	}
	if len(f) < 14 {
		pktType = 0
	}
	st.set("seen", npIdx(7), pktType)

	unchanged := npExpect{ret: 0, out: f, mark: npMarkIn, priority: npPriorityIn}
	if len(f) < 14 {
		return unchanged
	}
	et := be16(f, 12)
	l3 := 14
	if et == etVLAN {
		if len(f) < 18 {
			return unchanged
		}
		et = be16(f, 16)
		l3 = 18
	}
	var proto, l4 int
	switch et {
	case etIPv4:
		if len(f) < l3+10 {
			return unchanged
		}
		proto = int(f[l3+9])
		l4 = l3 + int(f[l3]&0xf)*4
	case etIPv6:
		if len(f) < l3+7 {
			return unchanged
		}
		proto = int(f[l3+6])
		l4 = l3 + 40
	}
	class := 3
	switch proto {
	case protoTCP:
		class = 0
	case protoUDP:
		class = 1
	case 1, 58:
		class = 2
	}
	dport := 0
	if class < 2 && len(f) >= l4+4 {
		dport = be16(f, l4+2)
	}
	st.add("class_count", npIdx(class), 1)

	out := bytes.Clone(f)
	if class == 0 && et == etIPv4 {
		out[l3+1] = 0x28
	}
	exp := npExpect{
		out:      out,
		mark:     npMarkIn&0xffff0000 | uint32(proto)<<8 | uint32(class),
		priority: uint32(len(f)),
	}
	if class == 1 && dport == 53 {
		exp.ret = tcShot
	}
	return exp
}

func npModelSocket(st npState, f []byte, _ int) npExpect {
	// The socket filter sees the packet after the Ethernet header.
	var p []byte
	if len(f) > 14 {
		p = f[14:]
	}
	if len(p) == 0 {
		return npExpect{}
	}
	var hlen, proto int
	switch p[0] >> 4 {
	case 4:
		hlen = int(p[0]&0xf) * 4
		if hlen < 20 || len(p) < 10 {
			return npExpect{}
		}
		proto = int(p[9])
	case 6:
		hlen = 40
		if len(p) < 7 {
			return npExpect{}
		}
		proto = int(p[6])
	default:
		return npExpect{}
	}
	var keep int
	switch proto {
	case protoTCP:
		keep = hlen + 20
	case protoUDP, 1, 58:
		keep = hlen + 8
	default:
		return npExpect{}
	}
	keep = min(keep, len(p))
	st.add("hits", npIdx(0), 1)
	return npExpect{ret: uint64(keep)}
}
