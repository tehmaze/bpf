package ciliumdiff

import (
	"net"
	"net/netip"
)

// The cast of the first scenario: two pods on one node. The identities,
// endpoint ids, ifindexes and addresses are values this scenario chooses; the
// field names are those of the object's own BTF, read at run time.
const (
	podAIdentity = 10001
	podBIdentity = 10002
	podAEndpoint = 101
	podBEndpoint = 102
	podAIfindex  = 10
	podBIfindex  = 11
	tcpProto     = 6
	podBPort     = 8080
)

var (
	podAAddr = netip.MustParseAddr("10.0.1.10")
	podBAddr = netip.MustParseAddr("10.0.1.20")
	podAMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	podBMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x14}
	nodeMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
)

// endpointFill is an entry of the endpoint map for a local pod.
func endpointFill(addr netip.Addr, ifindex, id uint32, mac net.HardwareAddr, identity uint32) Fill {
	return Fill{
		Map: "cilium_lxc",
		Key: []Assign{Set("ip4", addr), Set("family", 1)},
		Value: []Assign{
			Set("ifindex", ifindex), Set("lxc_id", id), Set("sec_id", identity),
			Set("mac", macWord(mac)), Set("node_mac", macWord(nodeMAC)),
		},
	}
}

// macWord is a MAC address as the 64-bit integer an endpoint entry stores:
// the six bytes in memory order, then two zero bytes.
func macWord(mac net.HardwareAddr) uint64 {
	var w uint64
	for i, b := range mac {
		w |= uint64(b) << (8 * i)
	}
	return w
}

// ipcacheFill is an entry of the IP cache for a host address.
func ipcacheFill(addr netip.Addr, identity uint32) Fill {
	return Fill{
		Map:   "cilium_ipcache_v2",
		Key:   []Assign{Set("lpm_key.prefixlen", 64), Set("family", 1), Set("ip4", addr)},
		Value: []Assign{Set("sec_identity", identity)},
	}
}

// policyAllowFill allows an identity on TCP and a port in one direction of
// the endpoint's policy map.
func policyAllowFill(identity uint32, egress bool, port uint16) Fill {
	return Fill{
		Map: "cilium_policy",
		Key: []Assign{
			Set("lpm_key.prefixlen", 64), Set("sec_label", identity), Set("egress", egress),
			Set("protocol", tcpProto), Set("dport", BE16(port)),
		},
		Value: []Assign{},
	}
}

// PodToPodSYN is the first scenario: a TCP SYN from pod A to port 8080 of pod
// B leaves A's lxc device, where the from-container program runs. The program
// finds B in the IP cache, finds that A's egress policy allows B's identity on
// TCP 8080, and creates the connection tracking entry.
func PodToPodSYN() *Scenario {
	return &Scenario{
		Name:  "pod A to pod B, SYN, egress allowed",
		Entry: "cil_from_container",
		Frame: TCPv4{
			SrcMAC: podAMAC, DstMAC: nodeMAC, Src: podAAddr, Dst: podBAddr,
			SrcPort: 40000, DstPort: podBPort, Flags: TCPSyn,
		}.Frame(),
		Fills: []Fill{
			ipcacheFill(podAAddr, podAIdentity),
			ipcacheFill(podBAddr, podBIdentity),
			endpointFill(podAAddr, podAIfindex, podAEndpoint, podAMAC, podAIdentity),
			endpointFill(podBAddr, podBIfindex, podBEndpoint, podBMAC, podBIdentity),
			policyAllowFill(podBIdentity, true, podBPort),
			policyAllowFill(podAIdentity, false, podBPort),
		},
		// The object is pod A's: its variables describe A's endpoint and
		// the node's devices. The path needs the security label (without it
		// the source identity of the policy lookups is 0) and the interface
		// index (it is the target of the redirect to the pod); the rest keep
		// the run faithful to what the agent would set.
		Config: Config{
			{"__config_security_label", uint32(podAIdentity)},
			{"__config_endpoint_id", uint16(podAEndpoint)},
			{"__config_endpoint_ipv4", podAAddr},
			{"__config_interface_ifindex", uint32(podAIfindex)},
			{"__config_interface_mac", []byte(append(append([]byte{}, podAMAC...), 0, 0))},
			{"__config_cilium_host_ifindex", uint32(3)},
			{"__config_cilium_host_mac", []byte{0x02, 0, 0, 0, 0, 0x03, 0, 0}},
			{"__config_cilium_net_ifindex", uint32(4)},
			{"__config_cilium_net_mac", []byte{0x02, 0, 0, 0, 0, 0x04, 0, 0}},
		},
		Masks: Masks{Values: ctMasks("cilium_ct4_global", "cilium_ct_any4_global")},
		Slots: []Slot{
			{Map: "cilium_call_policy", Index: podBEndpoint, Program: "cil_lxc_policy"},
			{Map: "cilium_egresscall_policy", Index: podAEndpoint, Program: "cil_lxc_policy_egress"},
		},
	}
}

// ctMasks are the time-derived fields of the entries of the connection
// tracking maps and of the scratch copies the program keeps in its global
// data (the variables named in scratch, in section .data.aux): the lifetime
// is the expiry and the report stamps are the time of the last report, all in
// seconds of the clock of the run. The kernel's clock is its own and the
// interpreter's is fixed, so the fields are compared as distances from the
// clock of each run.
func ctMasks(names ...string) []Mask {
	const reason = "clock seconds: the kernel's and the interpreter's clocks differ, so the value is compared relative to each run's clock"
	var out []Mask
	add := func(m, prefix string) {
		for _, f := range []string{"lifetime", "last_tx_report", "last_rx_report"} {
			out = append(out, Mask{Map: m, Path: prefix + f, Reason: reason, Relative: true})
		}
	}
	for _, n := range names {
		add(n, "")
	}
	for _, scratch := range []string{"__aux_ct_create4_entry", "__aux_ct_create6_entry"} {
		add(".data.aux", scratch+".")
	}
	return out
}
