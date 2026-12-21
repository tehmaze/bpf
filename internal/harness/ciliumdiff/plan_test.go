package ciliumdiff

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// TestIPv4PlanUnchanged pins the IPv4 plans: the digest covers the objects,
// variables, fills, masks and every frame of the plan as the IPv4 scenario
// built it before the scenario was made to take a family. A change to the
// cast, to a fill or to a packet shows up here.
func TestIPv4PlanUnchanged(t *testing.T) {
	tests := []struct {
		name string
		plan *Plan
		want string
	}{
		{"eleven steps, 6.1", ElevenSteps(Set61), "2a5a008d1bbefdfaf760a68621335310bc0a74d98780fd0ad4738e1e6a457302"},
		{"eleven steps, 5.10", ElevenSteps(Set510), "251680f69803611ea258aebd628508afd6dc3a90955128fb272554f6caf2b78b"},
		{"pod to pod", PodToPodSYN(Set61), "43bbcb346ccebc7da33d1e46d19e51769a75605cf9506a50bbe29d7d666d5cd2"},
	}
	for _, tc := range tests {
		got := fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%v", *tc.plan)))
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
		{castV4, []string{"cilium_lb4_services_v2", "cilium_ct4_global", "cilium_cidr_v4_fix"}},
		{castV6, []string{"cilium_lb6_services_v2", "cilium_ct6_global", "cilium_cidr_v6_fix"}},
	} {
		got := []string{tc.c.mapName("cilium_lb%d_services_v2"), tc.c.mapName("cilium_ct%d_global"), tc.c.prefilterFill().Map}
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("got %v, want %v", got, tc.want)
		}
	}
}
