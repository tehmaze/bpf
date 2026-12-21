package ciliumdiff

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// stepView and planView are the plan without its expectations, which hold
// functions and have no stable rendering (they are tested on their own); the
// fields are those of [Step] and [Plan] before the expectations were added, in
// the same order, so that the rendering is the one the pins were taken from.
type stepView struct {
	Name, Object, Entry string
	Frame               []byte
	Ctx                 CtxIn
	Masks               Masks
}

type planView struct {
	Name    string
	Kernel  bpf.KernelVersion
	Objects []Object
	Fills   []Fill
	Carry   []string
	Steps   []stepView
	Refused map[string][]string
	Log     func(format string, args ...any)
	Masks   Masks
}

func view(p *Plan) planView {
	v := planView{p.Name, p.Kernel, p.Objects, p.Fills, p.Carry, nil, p.Refused, p.Log, p.Masks}
	for _, st := range p.Steps {
		v.Steps = append(v.Steps, stepView{st.Name, st.Object, st.Entry, st.Frame, st.Ctx, st.Masks})
	}
	return v
}

// TestIPv4PlanUnchanged pins the IPv4 plans: the digest covers the objects,
// variables, fills, masks and every frame of the plan. The first pin was taken
// from the scenario as it was before it took a family. The digests of the
// eleven steps changed once, on purpose, when the prefilter prefix moved from
// the fixed-prefix hash map to the longest-prefix trie that the program
// looks it up in; the pod-to-pod digest did not change. A change to the cast,
// to a fill or to a packet shows up here.
func TestIPv4PlanUnchanged(t *testing.T) {
	tests := []struct {
		name string
		plan *Plan
		want string
	}{
		{"eleven steps, 6.1", ElevenSteps(Set61), "4f4e3dd4388e106e78c328a284c348eb5722ad7d0e576b5ea80ff8093f560fed"},
		{"eleven steps, 5.10", ElevenSteps(Set510), "b4915b27c0849b0262e55d02d490b0f0c97f8da6b279987e7c35170dff9cdf2e"},
		{"pod to pod", PodToPodSYN(Set61), "43bbcb346ccebc7da33d1e46d19e51769a75605cf9506a50bbe29d7d666d5cd2"},
	}
	for _, tc := range tests {
		got := fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%v", view(tc.plan))))
		if got != tc.want {
			t.Errorf("%s: digest %s, want %s", tc.name, got, tc.want)
		}
	}
}

// ipv6Header reads the addresses of an IPv6 frame.
func ipv6Header(t *testing.T, frame []byte) (src, dst netip.Addr) {
	t.Helper()
	if binary.BigEndian.Uint16(frame[12:]) != etherTypeIPv6 {
		t.Fatalf("not an IPv6 frame: % x", frame[:14])
	}
	return netip.AddrFrom16([16]byte(frame[14+8 : 14+24])), netip.AddrFrom16([16]byte(frame[14+24 : 14+40]))
}

func TestIPv6PlanStructure(t *testing.T) {
	for _, set := range []string{Set61, Set510} {
		t.Run(set, func(t *testing.T) {
			p := IPv6Steps(set)
			if len(p.Steps) != 14 {
				t.Fatalf("%d steps, want the eleven of the IPv4 plan and three of IPv6", len(p.Steps))
			}
			objects := map[string]bool{}
			for _, o := range p.Objects {
				objects[o.Name] = true
			}
			for i, st := range p.Steps {
				if !strings.HasPrefix(st.Name, fmt.Sprintf("%d ", i+1)) {
					t.Errorf("step %d is named %q", i+1, st.Name)
				}
				if !objects[st.Object] {
					t.Errorf("step %q runs in object %q, which the plan does not load", st.Name, st.Object)
				}
				src, dst := ipv6Header(t, st.Frame)
				if !src.Is6() || !dst.Is6() {
					t.Errorf("step %q: %v to %v", st.Name, src, dst)
				}
			}

			// The same steps as the IPv4 plan, in the same programs.
			v4 := ElevenSteps(set)
			for i, st := range v4.Steps {
				got := p.Steps[i]
				if got.Object != st.Object || got.Entry != st.Entry {
					t.Errorf("step %d runs %s/%s over IPv6, %s/%s over IPv4", i+1, got.Object, got.Entry, st.Object, st.Entry)
				}
				if strings.TrimLeft(got.Name, "0123456789 ") != strings.TrimLeft(st.Name, "0123456789 ") {
					t.Errorf("step %d: names differ: %q, %q", i+1, got.Name, st.Name)
				}
			}

			// Nothing of IPv4 is left in the maps and the carried state.
			for _, f := range p.Fills {
				if strings.Contains(f.Map, "lb4") || strings.Contains(f.Map, "v4") {
					t.Errorf("fill of the IPv4 map %s", f.Map)
				}
				for _, a := range append(append([]Assign{}, f.Key...), f.Value...) {
					if addr, ok := a.Value.(netip.Addr); ok && !addr.Is6() {
						t.Errorf("fill %s: %s is %v", f.Map, a.Path, addr)
					}
					if _, ok := a.Value.(BE32); ok && strings.Contains(a.Path, "address") {
						t.Errorf("fill %s: %s is a 32-bit address", f.Map, a.Path)
					}
					if a.Path == "family" && a.Value != 2 {
						t.Errorf("fill %s: family %v", f.Map, a.Value)
					}
				}
			}
			for _, c := range p.Carry {
				if !strings.Contains(c, "6") {
					t.Errorf("carried map %s", c)
				}
			}
			if len(p.Masks.Values) == 0 {
				t.Fatal("no masks for the connection tracking maps")
			}
			for _, m := range p.Masks.Values {
				if m.Reason == "" || m.Path == "" {
					t.Errorf("mask %+v lacks a path or a reason", m)
				}
				if strings.Contains(m.Map, "4") {
					t.Errorf("mask on %s", m.Map)
				}
			}
		})
	}
}

// TestIPv6PlanCast checks the addresses the plan chooses: pods and nodes in a
// unique local range, the world in the documentation range, and the blocked
// source inside the prefix of the prefilter and nothing else.
func TestIPv6PlanCast(t *testing.T) {
	c := castV6
	ula := netip.MustParsePrefix("fd00::/8")
	for name, a := range map[string]netip.Addr{"podA": c.podA, "podB": c.podB, "svc": c.svc, "remote": c.remote, "node": c.node, "remoteNode": c.remoteNode, "router": c.router} {
		if !ula.Contains(a) {
			t.Errorf("%s %v is not unique local", name, a)
		}
	}
	doc := netip.MustParsePrefix("2001:db8::/32")
	for name, a := range map[string]netip.Addr{"world": c.world, "blocked": c.blocked} {
		if !doc.Contains(a) {
			t.Errorf("%s %v is not in the documentation range", name, a)
		}
	}
	for _, c := range []cast{castV4, castV6} {
		if !c.prefix.Contains(c.blocked) || c.prefix.Contains(c.world) {
			t.Errorf("prefix %v: blocked %v, world %v", c.prefix, c.blocked, c.world)
		}
	}
}

// TestIPv6PlanFamilyNames checks the names the cast gives the maps.
func TestIPv6PlanFamilyNames(t *testing.T) {
	for _, tc := range []struct {
		c    cast
		want []string
	}{
		{castV4, []string{"cilium_lb4_services_v2", "cilium_ct4_global", "cilium_cidr_v4_dyn"}},
		{castV6, []string{"cilium_lb6_services_v2", "cilium_ct6_global", "cilium_cidr_v6_dyn"}},
	} {
		got := []string{tc.c.mapName("cilium_lb%d_services_v2"), tc.c.mapName("cilium_ct%d_global"), tc.c.prefilterFill().Map}
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("got %v, want %v", got, tc.want)
		}
	}
}

// TestStepsStateTheirExpectation: every step of both plans says what it is
// for and has a check of its path; a step without one would pass whatever it
// returned.
func TestStepsStateTheirExpectation(t *testing.T) {
	for name, p := range map[string]*Plan{"IPv4": ElevenSteps(Set61), "IPv6": IPv6Steps(Set61)} {
		for _, st := range p.Steps {
			e := st.Expect
			if e.Why == "" || e.Path == "" || e.Check == nil {
				t.Errorf("%s step %q: expectation %+v is incomplete", name, st.Name, e)
			}
			isXDP := st.Object == "xdp"
			valid := []uint32{tcOK, tcShot, tcRedirect}
			if isXDP {
				valid = []uint32{xdpDrop, xdpPass}
			}
			if !slices.Contains(valid, e.Ret) {
				t.Errorf("%s step %q: return value %d is no verdict of its program type", name, st.Name, e.Ret)
			}
		}
	}
}

func TestExpectVerify(t *testing.T) {
	r := &Result{Ret: 7}
	fail := func(*Result, Types, bool) error { return fmt.Errorf("nothing there") }
	if err := (Expect{Ret: 7, Why: "w"}).Verify(r, Types{}, false); err != nil {
		t.Errorf("matching return value: %v", err)
	}
	err := (Expect{Ret: 2, Why: "because", Path: "p", Check: fail}).Verify(r, Types{}, false)
	if err == nil || !strings.Contains(err.Error(), "return value 7, want 2 (because)") || !strings.Contains(err.Error(), "path (p): nothing there") {
		t.Errorf("both failures should be reported: %v", err)
	}
}

func TestParsePacket(t *testing.T) {
	a, b := netip.MustParseAddr("fd00:10:1::10"), netip.MustParseAddr("fd00:10:1::20")
	p, err := parsePacket(TCPv6{SrcMAC: podAMAC, DstMAC: nodeMAC, Src: a, Dst: b, SrcPort: 1, DstPort: 2, Ext: []ExtHdr{{Kind: ipv6HopByHop}, {Kind: ipv6DestOpts}}}.Frame())
	if err != nil || p.src != a || p.dst != b || p.sport != 1 || p.dport != 2 || p.proto != tcpProto || p.next != ipv6HopByHop || p.hop != 64 {
		t.Errorf("IPv6 behind two headers: %+v, %v", p, err)
	}
	a4, b4 := netip.MustParseAddr("10.0.1.10"), netip.MustParseAddr("10.0.1.20")
	p, err = parsePacket(TCPv4{SrcMAC: podAMAC, DstMAC: nodeMAC, Src: a4, Dst: b4, SrcPort: 3, DstPort: 4}.Frame())
	if err != nil || p.src != a4 || p.dst != b4 || p.sport != 3 || p.dport != 4 {
		t.Errorf("IPv4: %+v, %v", p, err)
	}
	p, err = parsePacket(NeighborSolicitation(podAMAC, a, b).Frame())
	if err != nil || p.proto != ipv6ICMPv6 || p.icmpType != icmp6NeighborSolicit || p.hop != 255 {
		t.Errorf("ICMPv6: %+v, %v", p, err)
	}
	if _, err := parsePacket([]byte{1, 2, 3}); err == nil {
		t.Error("a short frame parses")
	}
}

func TestTupleMatch(t *testing.T) {
	a4, b4 := netip.MustParseAddr("10.0.1.10"), netip.MustParseAddr("10.0.1.20")
	le := func(a netip.Addr) Leaf {
		x := a.As4()
		return Leaf{Bits: 32, Value: uint64(binary.LittleEndian.Uint32(x[:]))}
	}
	port := func(p uint16) Leaf { return Leaf{Bits: 16, Value: uint64(p>>8 | p<<8)} }
	key := map[string]Leaf{"daddr": le(a4), "saddr": le(b4), "dport": port(8080), "sport": port(40000), "nexthdr": {Value: 6}}
	for n, l := range key {
		l.Path = n
		key[n] = l
	}
	for _, tc := range []struct {
		name string
		tup  tuple
		want bool
	}{
		{"as keyed", tuple{a: a4, b: b4, pa: 8080, pb: 40000, proto: 6}, true},
		{"addresses swapped", tuple{a: b4, b: a4, pa: 40000, pb: 8080, proto: 6}, true},
		{"other port", tuple{a: a4, b: b4, pa: 8081, pb: 40000, proto: 6}, false},
		{"other address", tuple{a: a4, b: netip.MustParseAddr("10.0.1.21"), pa: 8080, pb: 40000, proto: 6}, false},
		{"other protocol", tuple{a: a4, b: b4, pa: 8080, pb: 40000, proto: 17}, false},
		{"ports ignored", tuple{a: a4, b: b4, proto: 6}, true},
	} {
		if got := tc.tup.match(key); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	v6a, v6b := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	x, y := v6a.As16(), v6b.As16()
	k6 := map[string]Leaf{"daddr.addr": {Bytes: x[:]}, "saddr.addr": {Bytes: y[:]}, "nexthdr": {Value: 58}}
	if !(tuple{a: v6b, b: v6a, proto: 58}).match(k6) || (tuple{a: v6a, b: netip.MustParseAddr("fd00::3"), proto: 58}).match(k6) {
		t.Error("IPv6 tuple")
	}
}
