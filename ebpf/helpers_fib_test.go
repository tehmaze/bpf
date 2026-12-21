package ebpf

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// fibParams builds a struct bpf_fib_lookup: the family, the input device
// and the destination, and the source when src is valid.
func fibParams(ifindex uint32, src, dst string) [64]byte {
	var p [64]byte
	d := netip.MustParseAddr(dst)
	p[0] = fibAFInet
	if d.Is6() {
		p[0] = fibAFInet6
	}
	binary.NativeEndian.PutUint32(p[fibOffIfindex:], ifindex)
	if src != "" {
		fibPutAddr(p[fibOffSrc:], netip.MustParseAddr(src))
	}
	fibPutAddr(p[fibOffDst:], d)
	return p
}

// fibRun runs a program that fills the struct on its stack, calls
// bpf_fib_lookup and keeps the struct as the helper left it, and returns the
// result and that struct.
func fibRun(t *testing.T, c ctx.Context, env *ctx.Env, k bpf.KernelVersion, in [64]byte, plen int32, flags uint64) (int64, [64]byte) {
	t.Helper()
	m := maps.NewArray(64, 1)
	body := []any{movX(R6, R1), st(SizeW, R10, -68, 0)}
	for i := 0; i < 64; i += 4 {
		body = append(body, st(SizeW, R10, int16(i-64), int32(binary.NativeEndian.Uint32(in[i:]))))
	}
	body = append(body,
		ctxToR1, movX(R2, R10), alu64K(ALUAdd, R2, -64), movK(R3, plen), LdImm64(R4, flags), callH(HelperFibLookup),
		movX(R7, R0),
		LdMapFD(R1, 0), movX(R2, R10), alu64K(ALUAdd, R2, -68), movX(R3, R10), alu64K(ALUAdd, R3, -64), movK(R4, 0),
		callH(HelperMapUpdateElem),
		movX(R0, R7), exit())
	vm, err := New(prog(body...), WithMaps(m), WithKernel(k))
	if err != nil {
		t.Fatal(err)
	}
	ret, err := vm.RunContext(c, env)
	if err != nil {
		t.Fatal(err)
	}
	var out [64]byte
	copy(out[:], m.Lookup(make([]byte, 4)))
	return int64(ret), out
}

func fibEnv() *ctx.Env {
	return &ctx.Env{
		Devices: []ctx.Device{
			{Ifindex: 2, MTU: 1500, HardHeaderLen: 14, MAC: [6]byte{2, 0, 0, 0, 0, 2}, Forwarding: true, Forwarding6: true,
				Addrs: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24"), netip.MustParsePrefix("fd00:1::1/64")}},
			{Ifindex: 3, MTU: 1400, HardHeaderLen: 14, MAC: [6]byte{2, 0, 0, 0, 0, 3}, Forwarding: true, Forwarding6: true,
				Addrs: []netip.Prefix{netip.MustParsePrefix("10.2.0.1/24"), netip.MustParsePrefix("192.168.9.9/24")}},
			{Ifindex: 4, MTU: 1500, HardHeaderLen: 14, MAC: [6]byte{2, 0, 0, 0, 0, 4}},
		},
		Routes: []ctx.Route{
			{Dst: netip.MustParsePrefix("10.2.0.0/24"), Ifindex: 3, Metric: 5},
			{Dst: netip.MustParsePrefix("10.9.0.0/16"), Gateway: netip.MustParseAddr("10.1.0.254"), Ifindex: 2},
			{Dst: netip.MustParsePrefix("10.9.1.0/24"), Gateway: netip.MustParseAddr("10.2.0.254"), Ifindex: 3, Src: netip.MustParseAddr("10.2.0.77")},
			{Dst: netip.MustParsePrefix("10.8.0.0/24"), Gateway: netip.MustParseAddr("10.1.0.200"), Ifindex: 2},
			{Dst: netip.MustParsePrefix("10.7.0.0/24"), Type: ctx.RouteBlackhole},
			{Dst: netip.MustParsePrefix("10.7.1.0/24"), Type: ctx.RouteUnreachable},
			{Dst: netip.MustParsePrefix("10.7.2.0/24"), Type: ctx.RouteProhibit},
			{Dst: netip.MustParsePrefix("10.7.3.0/24"), Type: ctx.RouteLocal},
			{Dst: netip.MustParsePrefix("10.6.0.0/24"), Ifindex: 3, MTU: 1000},
			{Dst: netip.MustParsePrefix("10.5.0.0/24"), Ifindex: 2, Table: 100},
			{Dst: netip.MustParsePrefix("10.5.0.0/24"), Ifindex: 3},
			{Dst: netip.MustParsePrefix("fd00:2::/64"), Ifindex: 3, Metric: 1024},
			{Dst: netip.MustParsePrefix("fd00:9::/64"), Gateway: netip.MustParseAddr("fd00:1::fe"), Ifindex: 2, Metric: 1024},
			{Dst: netip.MustParsePrefix("fd00:7::/64"), Type: ctx.RouteUnreachable},
		},
		Neighbours: []ctx.Neighbour{
			{Ifindex: 3, Addr: netip.MustParseAddr("10.2.0.5"), MAC: [6]byte{0xaa, 0, 0, 0, 0, 5}},
			{Ifindex: 2, Addr: netip.MustParseAddr("10.1.0.254"), MAC: [6]byte{0xaa, 0, 0, 0, 0, 0xfe}},
			{Ifindex: 3, Addr: netip.MustParseAddr("10.2.0.254"), MAC: [6]byte{0xaa, 0, 0, 0, 0, 0xfd}},
			{Ifindex: 3, Addr: netip.MustParseAddr("10.6.0.9"), MAC: [6]byte{0xaa, 0, 0, 0, 0, 9}},
			{Ifindex: 3, Addr: netip.MustParseAddr("10.5.0.9"), MAC: [6]byte{0xaa, 0, 0, 0, 0, 8}},
			{Ifindex: 2, Addr: netip.MustParseAddr("10.5.0.9"), MAC: [6]byte{0xaa, 0, 0, 0, 0, 7}},
			{Ifindex: 3, Addr: netip.MustParseAddr("fd00:2::5"), MAC: [6]byte{0xaa, 0, 0, 0, 0x60, 5}},
			{Ifindex: 2, Addr: netip.MustParseAddr("fd00:1::fe"), MAC: [6]byte{0xaa, 0, 0, 0, 0x60, 0xfe}},
		},
	}
}

func TestFibLookup(t *testing.T) {
	type edit func(p *[64]byte)
	setU16 := func(off int, v uint16) edit {
		return func(p *[64]byte) { binary.NativeEndian.PutUint16(p[off:], v) }
	}
	setU32 := func(off int, v uint32) edit {
		return func(p *[64]byte) { binary.NativeEndian.PutUint32(p[off:], v) }
	}
	smac := func(p *[64]byte, mac [6]byte) { copy(p[fibOffSMAC:], mac[:]) }
	dmac := func(p *[64]byte, mac [6]byte) { copy(p[fibOffDMAC:], mac[:]) }
	gw := func(p *[64]byte, a string) { fibPutAddr(p[fibOffDst:], netip.MustParseAddr(a)) }
	const (
		out  = FibLookupOutput
		skip = FibLookupSkipNeigh
		tbid = FibLookupDirect | FibLookupTBID
		isrc = FibLookupSrc
		plen = 64
	)
	for _, tc := range []struct {
		name  string
		in    [64]byte
		edits []edit
		plen  int32
		flags uint64
		want  int64
		// check adjusts the expected struct, which starts as the input.
		check func(p *[64]byte)
	}{
		{name: "direct route", in: fibParams(2, "10.1.0.1", "10.2.0.5"), plen: plen, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 5)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 5})
			binary.NativeEndian.PutUint16(p[fibOffTotLen:], 0)
		}},
		{name: "gateway route", in: fibParams(3, "", "10.9.5.5"), plen: plen, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			gw(p, "10.1.0.254")
			smac(p, [6]byte{2, 0, 0, 0, 0, 2})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 0xfe})
			binary.NativeEndian.PutUint16(p[fibOffTotLen:], 0)
		}},
		{name: "longest prefix wins", in: fibParams(2, "", "10.9.1.7"), plen: plen, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			gw(p, "10.2.0.254")
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 0xfd})
		}},
		{name: "no neighbour", in: fibParams(2, "", "10.8.0.9"), plen: plen, want: FibRetNoNeigh, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			gw(p, "10.1.0.200")
		}},
		{name: "blackhole", in: fibParams(2, "", "10.7.0.1"), plen: plen, want: FibRetBlackhole},
		{name: "unreachable", in: fibParams(2, "", "10.7.1.1"), plen: plen, want: FibRetUnreachable},
		{name: "prohibit", in: fibParams(2, "", "10.7.2.1"), plen: plen, want: FibRetProhibit},
		{name: "local route", in: fibParams(2, "", "10.7.3.1"), plen: plen, want: FibRetNotFwded},
		{name: "address of a device", in: fibParams(2, "", "10.2.0.1"), plen: plen, want: FibRetNotFwded},
		{name: "no route", in: fibParams(2, "", "172.16.0.1"), plen: plen, want: FibRetNotFwded},
		{name: "forwarding off", in: fibParams(4, "", "10.2.0.5"), plen: plen, want: FibRetFwdDisabled},
		{name: "forwarding off, output lookup", in: fibParams(4, "", "10.2.0.5"), plen: plen, flags: out, want: FibRetFwdDisabled},
		{name: "unknown input device", in: fibParams(77, "", "10.2.0.5"), plen: plen, want: -19},
		{name: "family", in: fibParams(2, "", "10.2.0.5"), edits: []edit{func(p *[64]byte) { p[0] = 17 }}, plen: plen, want: -97},
		{name: "family 0", in: fibParams(2, "", "10.2.0.5"), edits: []edit{func(p *[64]byte) { p[0] = 0 }}, plen: plen, want: -97},
		{name: "short plen", in: fibParams(2, "", "10.2.0.5"), plen: 63, want: -22},
		{name: "negative plen", in: fibParams(2, "", "10.2.0.5"), plen: -1, want: -22},
		{name: "long plen", in: fibParams(2, "", "10.2.0.5"), plen: 128, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 5)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 5})
		}},
		{name: "unknown flag", in: fibParams(2, "", "10.2.0.5"), plen: plen, flags: 1 << 6, want: -22},
		{name: "unknown flag, high bits", in: fibParams(2, "", "10.2.0.5"), plen: plen, flags: 1 << 31, want: -22},
		{name: "high bits above 32 are ignored", in: fibParams(2, "", "10.2.0.5"), plen: plen, flags: 1 << 32, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 5)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 5})
		}},
		{name: "skip neighbour", in: fibParams(2, "", "10.8.0.9"), plen: plen, flags: skip, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			gw(p, "10.1.0.200")
		}},
		{name: "source from the route", in: fibParams(2, "", "10.9.1.7"), plen: plen, flags: isrc, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			gw(p, "10.2.0.254")
			fibPutAddr(p[fibOffSrc:], netip.MustParseAddr("10.2.0.77"))
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 0xfd})
		}},
		{name: "source from the device", in: fibParams(2, "", "10.2.0.5"), plen: plen, flags: isrc, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 5)
			fibPutAddr(p[fibOffSrc:], netip.MustParseAddr("10.2.0.1"))
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 5})
		}},
		{name: "source from the device of a gateway route", in: fibParams(2, "", "10.9.0.7"), plen: plen, flags: isrc, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			gw(p, "10.1.0.254")
			fibPutAddr(p[fibOffSrc:], netip.MustParseAddr("10.1.0.1"))
			smac(p, [6]byte{2, 0, 0, 0, 0, 2})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 0xfe})
		}},
		{name: "table by id", in: fibParams(2, "", "10.5.0.9"), edits: []edit{setU32(fibOffTBID, 100)}, plen: plen, flags: tbid, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffTBID:], 0)
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			smac(p, [6]byte{2, 0, 0, 0, 0, 2})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 7})
		}},
		{name: "table 0 is main", in: fibParams(2, "", "10.5.0.9"), edits: []edit{setU32(fibOffTBID, 0)}, plen: plen, flags: tbid, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 8})
		}},
		{name: "no such table", in: fibParams(2, "", "10.5.0.9"), edits: []edit{setU32(fibOffTBID, 55)}, plen: plen, flags: tbid, want: FibRetNotFwded, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffTBID:], 0)
		}},
		{name: "table not looked at without direct", in: fibParams(2, "", "10.5.0.9"), edits: []edit{setU32(fibOffTBID, 100)}, plen: plen, flags: FibLookupTBID, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 8})
			binary.NativeEndian.PutUint32(p[fibOffTBID:], 0)
		}},
		{name: "mark flag", in: fibParams(2, "", "10.2.0.5"), edits: []edit{setU32(fibOffSMAC, 7)}, plen: plen, flags: FibLookupMark, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 5)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 5})
		}},
		{name: "length above the route mtu", in: fibParams(2, "", "10.6.0.9"), edits: []edit{setU16(fibOffTotLen, 1001)}, plen: plen, want: FibRetFragNeeded, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint16(p[fibOffTotLen:], 1000)
		}},
		{name: "length at the route mtu", in: fibParams(2, "", "10.6.0.9"), edits: []edit{setU16(fibOffTotLen, 1000)}, plen: plen, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0, 9})
			binary.NativeEndian.PutUint16(p[fibOffTotLen:], 1000)
		}},
		{name: "length above the device mtu", in: fibParams(2, "", "10.2.0.5"), edits: []edit{setU16(fibOffTotLen, 1401)}, plen: plen, want: FibRetFragNeeded, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint16(p[fibOffTotLen:], 1400)
		}},
		{name: "ipv6 direct", in: fibParams(2, "", "fd00:2::5"), plen: plen, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 3)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 1024)
			smac(p, [6]byte{2, 0, 0, 0, 0, 3})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0x60, 5})
		}},
		{name: "ipv6 gateway", in: fibParams(3, "", "fd00:9::1"), plen: plen, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 1024)
			gw(p, "fd00:1::fe")
			smac(p, [6]byte{2, 0, 0, 0, 0, 2})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0x60, 0xfe})
		}},
		{name: "ipv6 unreachable", in: fibParams(2, "", "fd00:7::1"), plen: plen, want: FibRetUnreachable},
		{name: "ipv6 link-local needs a device", in: fibParams(2, "", "fe80::1"), plen: plen, want: FibRetNotFwded},
		{name: "ipv6 forwarding off", in: fibParams(4, "", "fd00:2::5"), plen: plen, want: FibRetFwdDisabled},
		{name: "ipv6 source from the device", in: fibParams(2, "", "fd00:9::1"), plen: plen, flags: isrc, want: FibRetSuccess, check: func(p *[64]byte) {
			binary.NativeEndian.PutUint32(p[fibOffIfindex:], 2)
			binary.NativeEndian.PutUint32(p[fibOffMetric:], 1024)
			gw(p, "fd00:1::fe")
			fibPutAddr(p[fibOffSrc:], netip.MustParseAddr("fd00:1::1"))
			smac(p, [6]byte{2, 0, 0, 0, 0, 2})
			dmac(p, [6]byte{0xaa, 0, 0, 0, 0x60, 0xfe})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			for _, e := range tc.edits {
				e(&in)
			}
			want := in
			if tc.check != nil {
				tc.check(&want)
				// A tc program without tot_len gets the egress device's MTU back.
				if tc.want == FibRetSuccess && binary.NativeEndian.Uint16(in[fibOffTotLen:]) == 0 {
					dev, _ := deviceOf(fibEnv(), binary.NativeEndian.Uint32(want[fibOffIfindex:]), 0)
					binary.NativeEndian.PutUint16(want[fibOffTotLen:], uint16(dev.MTU))
				}
			}
			// An XDP program checks the MTU even without tot_len; the tc
			// run of the cases above has no length to check, so tc is the
			// one that compares bytes.
			s := tcSKB(ipFrame())
			got, p := fibRun(t, s, fibEnv(), bpf.KernelVersion{}, in, tc.plen, tc.flags)
			if got != tc.want {
				t.Fatalf("result %d, want %d", got, tc.want)
			}
			if tc.check != nil && !bytes.Equal(p[:], want[:]) {
				t.Errorf("params\n got %x\nwant %x", p, want)
			}
			if tc.check == nil && got < 0 && !bytes.Equal(p[:], in[:]) {
				t.Errorf("params changed on an error: %x", p)
			}
		})
	}
}

func TestFibLookupKernelGates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kernel bpf.KernelVersion
		flags  uint64
		want   int64
	}{
		{"plain flags, 4.19", bpf.KernelVersion{Major: 4, Minor: 19}, FibLookupDirect | FibLookupOutput, FibRetSuccess},
		{"skip_neigh, 5.10", bpf.KernelVersion{Major: 5, Minor: 10}, FibLookupSkipNeigh, -22},
		{"skip_neigh, 5.15", bpf.KernelVersion{Major: 5, Minor: 15}, FibLookupSkipNeigh, FibRetSuccess},
		{"tbid, 5.10", bpf.KernelVersion{Major: 5, Minor: 10}, FibLookupDirect | FibLookupTBID, -22},
		{"tbid, 5.15", bpf.KernelVersion{Major: 5, Minor: 15}, FibLookupDirect | FibLookupTBID, FibRetSuccess},
		{"src, 5.10", bpf.KernelVersion{Major: 5, Minor: 10}, FibLookupSrc, -22},
		{"src, 5.15", bpf.KernelVersion{Major: 5, Minor: 15}, FibLookupSrc, FibRetSuccess},
		{"mark, 6.6", bpf.KernelVersion{Major: 6, Minor: 6}, FibLookupMark, -22},
		{"mark, 6.12", bpf.KernelVersion{Major: 6, Minor: 12}, FibLookupMark, FibRetSuccess},
		{"everything, newest", bpf.KernelVersion{}, FibLookupSkipNeigh | FibLookupTBID | FibLookupSrc | FibLookupMark, FibRetSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(ipFrame())
			s.Kernel = tc.kernel
			got, _ := fibRun(t, s, fibEnv(), tc.kernel, fibParams(2, "", "10.2.0.5"), 64, tc.flags)
			if got != tc.want {
				t.Errorf("result %d, want %d", got, tc.want)
			}
		})
	}
}

func TestFibLookupMTUResultGate(t *testing.T) {
	in := fibParams(2, "", "10.2.0.5")
	binary.NativeEndian.PutUint16(in[fibOffTotLen:], 1401)
	for _, tc := range []struct {
		kernel bpf.KernelVersion
		want   uint16
	}{
		{bpf.KernelVersion{Major: 5, Minor: 10}, 1401},
		{bpf.KernelVersion{Major: 5, Minor: 15}, 1400},
		{bpf.KernelVersion{}, 1400},
	} {
		s := tcSKB(ipFrame())
		s.Kernel = tc.kernel
		got, p := fibRun(t, s, fibEnv(), tc.kernel, in, 64, 0)
		if got != FibRetFragNeeded {
			t.Fatalf("%v: result %d", tc.kernel, got)
		}
		if v := binary.NativeEndian.Uint16(p[fibOffTotLen:]); v != tc.want {
			t.Errorf("%v: mtu_result %d, want %d", tc.kernel, v, tc.want)
		}
	}
}

func TestFibLookupOutputNeedsForwarding(t *testing.T) {
	// Device 2 forwards: an output lookup works. Device 4 does not: the
	// lookup fails and the struct stays as it was.
	got, _ := fibRun(t, tcSKB(ipFrame()), fibEnv(), bpf.KernelVersion{}, fibParams(2, "", "10.2.0.5"), 64, FibLookupOutput)
	if got != FibRetSuccess {
		t.Errorf("forwarding on: %d", got)
	}
	in := fibParams(4, "", "10.2.0.5")
	got, p := fibRun(t, tcSKB(ipFrame()), fibEnv(), bpf.KernelVersion{}, in, 64, FibLookupOutput)
	if got != FibRetFwdDisabled || p != in {
		t.Errorf("forwarding off: %d, struct changed: %v", got, p != in)
	}
}

func TestFibLookupXDP(t *testing.T) {
	x := ctx.NewXDP(ipFrame())
	in := fibParams(2, "", "10.2.0.5")
	got, p := fibRun(t, x, fibEnv(), bpf.KernelVersion{}, in, 64, 0)
	if got != FibRetSuccess {
		t.Fatalf("result %d", got)
	}
	// XDP checks the MTU with or without tot_len and returns the route's.
	if mtu := binary.NativeEndian.Uint16(p[fibOffTotLen:]); mtu != 1400 {
		t.Errorf("mtu_result %d, want 1400", mtu)
	}
	if !bytes.Equal(p[fibOffDMAC:fibOffDMAC+6], []byte{0xaa, 0, 0, 0, 0, 5}) {
		t.Errorf("dmac %x", p[fibOffDMAC:fibOffDMAC+6])
	}
}

func TestFibLookupFragNeededTC(t *testing.T) {
	// A tc program without tot_len has its packet checked against the egress
	// device: 1400 bytes of MTU, 14 of link header and 4 of VLAN header.
	for _, tc := range []struct {
		n    int
		gso  uint32
		want int64
	}{
		{1400 + 14 + 4, 0, FibRetSuccess},
		{1400 + 14 + 5, 0, FibRetFragNeeded},
		{1400 + 14 + 5, 1000, FibRetSuccess},
	} {
		frame := make([]byte, tc.n)
		copy(frame, ipFrame())
		s := tcSKB(frame)
		s.GSOSize = tc.gso
		got, p := fibRun(t, s, fibEnv(), bpf.KernelVersion{}, fibParams(2, "", "10.2.0.5"), 64, 0)
		if got != tc.want {
			t.Errorf("%d bytes, gso %d: result %d, want %d", tc.n, tc.gso, got, tc.want)
		}
		if mtu := binary.NativeEndian.Uint16(p[fibOffTotLen:]); mtu != 1400 {
			t.Errorf("%d bytes: mtu_result %d, want 1400", tc.n, mtu)
		}
	}
}

func TestFibLookupWithoutRoutes(t *testing.T) {
	forwarding := &ctx.Env{Devices: []ctx.Device{{Ifindex: 1, MTU: 1500, Forwarding: true}}}
	got, _ := fibRun(t, tcSKB(ipFrame()), forwarding, bpf.KernelVersion{}, fibParams(1, "", "10.0.0.2"), 64, 0)
	if got != FibRetNotFwded {
		t.Errorf("result %d, want NOT_FWDED", got)
	}
	got, _ = fibRun(t, tcSKB(ipFrame()), nil, bpf.KernelVersion{}, fibParams(1, "", "10.0.0.2"), 64, 0)
	if got != FibRetFwdDisabled {
		t.Errorf("the loopback has no forwarding: result %d, want FWD_DISABLED", got)
	}
}

func TestRedirectNeighPeer(t *testing.T) {
	v4 := func(tail int32) []any {
		return []any{st(SizeW, R10, -20, fibAFInet), st(SizeW, R10, -16, tail), st(SizeDW, R10, -12, 0), st(SizeW, R10, -4, 0)}
	}
	run := func(t *testing.T, insns []Instruction) (uint64, *ctx.SKB) {
		t.Helper()
		s := tcSKB(ipFrame())
		return runWith(t, insns, s, nil), s
	}
	callNeigh := func(plen, flags int32, params bool) []Instruction {
		body := append([]any{}, v4(0x0a000001)...)
		body = append(body, movK(R1, 9))
		if params {
			body = append(body, movX(R2, R10), alu64K(ALUAdd, R2, -20))
		} else {
			body = append(body, movK(R2, 0))
		}
		body = append(body, movK(R3, plen), movK(R4, flags), callH(HelperRedirectNeigh), exit())
		return prog(body...)
	}
	t.Run("neigh with a next hop", func(t *testing.T) {
		ret, s := run(t, callNeigh(20, 0, true))
		if ret != tcActRedirect || s.Redirect == nil {
			t.Fatalf("ret %d, redirect %+v", ret, s.Redirect)
		}
		r := s.Redirect
		if r.Kind != ctx.RedirectNeigh || r.Ifindex != 9 || r.NexthopFamily != 2 || r.Nexthop != netip.MustParseAddr("1.0.0.10") {
			t.Errorf("redirect %+v", r)
		}
	})
	t.Run("neigh without a next hop", func(t *testing.T) {
		ret, s := run(t, callNeigh(0, 0, false))
		if ret != tcActRedirect || s.Redirect == nil || s.Redirect.Kind != ctx.RedirectNeigh || s.Redirect.Nexthop.IsValid() || s.Redirect.NexthopFamily != 0 {
			t.Fatalf("ret %d, redirect %+v", ret, s.Redirect)
		}
	})
	t.Run("neigh with a larger struct", func(t *testing.T) {
		if ret, s := run(t, callNeigh(24, 0, true)); ret != tcActRedirect || s.Redirect == nil {
			t.Fatalf("ret %d, redirect %+v", ret, s.Redirect)
		}
	})
	for _, tc := range []struct {
		name  string
		plen  int32
		flags int32
	}{
		{"neigh with flags", 20, 1},
		{"neigh with a short plen", 19, 0},
		{"neigh with plen 1", 1, 0},
		{"neigh with a negative plen", -4, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, s := run(t, callNeigh(tc.plen, tc.flags, true))
			if ret != tcActShot || s.Redirect != nil {
				t.Errorf("ret %d, redirect %+v", ret, s.Redirect)
			}
		})
	}
	callPeer := func(flags int32) []Instruction {
		return prog(movK(R1, 5), movK(R2, flags), callH(HelperRedirectPeer), exit())
	}
	t.Run("peer", func(t *testing.T) {
		ret, s := run(t, callPeer(0))
		if ret != tcActRedirect || s.Redirect == nil || s.Redirect.Kind != ctx.RedirectPeer || s.Redirect.Ifindex != 5 {
			t.Fatalf("ret %d, redirect %+v", ret, s.Redirect)
		}
	})
	t.Run("peer with flags", func(t *testing.T) {
		ret, s := run(t, callPeer(1))
		if ret != tcActShot || s.Redirect != nil {
			t.Errorf("ret %d, redirect %+v", ret, s.Redirect)
		}
	})
	for _, tc := range []struct {
		name   string
		kernel bpf.KernelVersion
		want   uint64
	}{
		{"peer flags 2 on 7.2", bpf.KernelVersion{Major: 7, Minor: 2}, tcActShot},
		{"peer flags 2 on 7.3", bpf.KernelVersion{Major: 7, Minor: 3}, tcActRedirect},
		{"peer flags 2 on the newest", bpf.KernelVersion{}, tcActRedirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcSKB(ipFrame())
			s.Kernel = tc.kernel
			ret := runWith(t, callPeer(2), s, nil)
			if ret != tc.want {
				t.Fatalf("ret %d, want %d", ret, tc.want)
			}
			if tc.want == tcActRedirect && (s.Redirect == nil || s.Redirect.Flags != 2) {
				t.Errorf("redirect %+v", s.Redirect)
			}
		})
	}
	t.Run("peer flags 3 on the newest", func(t *testing.T) {
		if ret, s := run(t, callPeer(3)); ret != tcActShot || s.Redirect != nil {
			t.Errorf("ret %d, redirect %+v", ret, s.Redirect)
		}
	})
	t.Run("not for XDP", func(t *testing.T) {
		vm, err := New(callPeer(0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(ctx.NewXDP(ipFrame()), nil); err == nil {
			t.Error("bpf_redirect_peer ran in an XDP program")
		}
	})
}
