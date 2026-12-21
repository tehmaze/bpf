package ciliumdiff

import (
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/tehmaze/bpf"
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
	svcPort      = 80
	nodePort     = 30080
	nodeIfindex  = 2
	hostEndpoint = 1
	remoteID     = 10003
	tunnelVXLAN  = 1
	tunnelPort   = 8472
)

var (
	podAAddr = netip.MustParseAddr("10.0.1.10")
	podBAddr = netip.MustParseAddr("10.0.1.20")
	podAMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	podBMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x14}
	nodeMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}

	worldMAC   = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}
	svcAddr    = netip.MustParseAddr("10.96.0.10")
	remoteAddr = netip.MustParseAddr("10.0.2.30")
	nodeAddr   = netip.MustParseAddr("192.168.0.1")
	remoteNode = netip.MustParseAddr("192.168.0.2")
	worldAddr  = netip.MustParseAddr("203.0.113.5")
)

// be32 is an IPv4 address as the integer a __be32 field holds.
func be32(a netip.Addr) BE32 {
	b := a.As4()
	return BE32(binary.BigEndian.Uint32(b[:]))
}

// Flags of an lb4_service value, in its flags field. They are facts about the
// map value format: 0x02 marks a NodePort service and 0x40 a routable one.
const (
	svcFlagNodePort = 0x02
	svcFlagRoutable = 0x40
)

// serviceFill is the master entry of a service and its one backend slot.
func serviceFill(addr netip.Addr, port uint16, revNAT uint16, backendID uint32, flags uint8) []Fill {
	key := func(slot uint16) []Assign {
		return []Assign{Set("address", be32(addr)), Set("dport", BE16(port)), Set("backend_slot", slot), Set("proto", tcpProto)}
	}
	return []Fill{
		{Map: "cilium_lb4_services_v2", Key: key(0), Value: []Assign{Set("count", 1), Set("rev_nat_index", revNAT), Set("flags", flags)}},
		{Map: "cilium_lb4_services_v2", Key: key(1), Value: []Assign{Set("backend_id", backendID), Set("rev_nat_index", revNAT)}},
	}
}

// backendFill is a backend of the services: pod B.
func backendFill(id uint32, addr netip.Addr, port uint16) Fill {
	return Fill{Map: "cilium_lb4_backends_v3", Key: []Assign{Set("", id)},
		Value: []Assign{Set("address", be32(addr)), Set("port", BE16(port)), Set("proto", tcpProto)}}
}

// revNATFill is the reverse translation of a service's address.
func revNATFill(index uint16, addr netip.Addr, port uint16) Fill {
	return Fill{Map: "cilium_lb4_reverse_nat", Key: []Assign{Set("", index)},
		Value: []Assign{Set("address", be32(addr)), Set("port", BE16(port))}}
}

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

// remoteFills describe pod R behind the remote node: its IP cache entry
// names the tunnel endpoint, and the node map knows the node.
func remoteFills() []Fill {
	return []Fill{
		{
			Map: "cilium_ipcache_v2",
			Key: []Assign{Set("lpm_key.prefixlen", 64), Set("family", 1), Set("ip4", remoteAddr)},
			Value: []Assign{
				Set("sec_identity", remoteID), Set("tunnel_endpoint.ip4", remoteNode), Set("flag_has_tunnel_ep", 1),
			},
		},
		{
			Map:   "cilium_node_map_v2",
			Key:   []Assign{Set("family", 1), Set("ip4", remoteNode)},
			Value: []Assign{Set("id", 2)},
		},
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

// lxcConfig is the variables of a bpf_lxc load for a pod: the endpoint's id,
// address, interface and identity, and the node's devices. The path of a
// packet needs the security label (without it the source identity of the
// policy lookups is 0) and the interface index (it is the target of the
// redirect to the pod); the rest keep the run faithful to what the agent
// sets.
func lxcConfig(id uint16, addr netip.Addr, ifindex, identity uint32, mac net.HardwareAddr) Config {
	return Config{
		{"__config_security_label", identity},
		{"__config_endpoint_id", id},
		{"__config_endpoint_ipv4", addr},
		{"__config_interface_ifindex", ifindex},
		{"__config_interface_mac", []byte(append(append([]byte{}, mac...), 0, 0))},
		{"__config_cilium_host_ifindex", uint32(3)},
		{"__config_cilium_host_mac", []byte{0x02, 0, 0, 0, 0, 0x03, 0, 0}},
		{"__config_cilium_net_ifindex", uint32(4)},
		{"__config_cilium_net_mac", []byte{0x02, 0, 0, 0, 0, 0x04, 0, 0}},
		{"__config_tunnel_protocol", uint8(tunnelVXLAN)},
		{"__config_tunnel_port", BE16(tunnelPort)},
	}
}

// lxcObject is bpf_lxc loaded for one pod. The agent installs the policy
// programs of the endpoints in the call maps under their ids.
func lxcObject(set, name string, id uint16, addr netip.Addr, ifindex, identity uint32, mac net.HardwareAddr) Object {
	return Object{
		Name: name, File: ObjectFile("lxc", set),
		Config: lxcConfig(id, addr, ifindex, identity, mac),
		Slots: []Slot{
			{Map: "cilium_call_policy", Index: podBEndpoint, Program: "cil_lxc_policy"},
			{Map: "cilium_egresscall_policy", Index: podAEndpoint, Program: "cil_lxc_policy_egress"},
		},
	}
}

// Sets are the feature sets of the objects that the plans run over: the
// objects of Cilium are built once per set of kernel features. SetDefault is
// the one the scenarios were made for.
const (
	Set61      = "61"
	Set510     = "510"
	SetDefault = Set61
)

// ObjectFile is the file of an object of the set: kind is "lxc", "host",
// "overlay" or "xdp". The permutation is the first of the set, which has the
// tunnel, IPv4, NodePort tails and (for xdp) prefilter maps that the plan
// needs; the sets have it in the same place.
func ObjectFile(kind, set string) string { return "bpf_" + kind + "_" + set + "_1.o" }

// SetKernel returns the kernel release that a set is built for: the
// interpreter models it in a plan's Kernel. The zero value, for the sets
// that are not older, means the newest.
func SetKernel(set string) bpf.KernelVersion {
	if set == Set510 {
		return bpf.KernelVersion{Major: 5, Minor: 10}
	}
	return bpf.KernelVersion{}
}

func tcpStep(name, object, entry string, p TCPv4) Step {
	return Step{Name: name, Object: object, Entry: entry, Frame: p.Frame()}
}

// PodToPodSYN is the first plan: a TCP SYN from pod A to port 8080 of pod B
// leaves A's lxc device, where the from-container program runs. The program
// finds B in the IP cache, finds that A's egress policy allows B's identity on
// TCP 8080, and creates the connection tracking entries.
func PodToPodSYN(set string) *Plan {
	p := basePlan(set, "pod A to pod B, SYN, egress allowed")
	p.Steps = []Step{stepAtoB()}
	return p
}

func stepAtoB() Step {
	return tcpStep("1 A to B SYN (from-container A)", "lxcA", "cil_from_container", TCPv4{
		SrcMAC: podAMAC, DstMAC: nodeMAC, Src: podAAddr, Dst: podBAddr,
		SrcPort: 40000, DstPort: podBPort, Flags: TCPSyn})
}

// basePlan is the cast of the plan: the pods, their endpoints, the IP cache
// and the policy, with the connection tracking maps carried between objects.
func basePlan(set, name string) *Plan {
	return &Plan{
		Name: name, Kernel: SetKernel(set),
		Objects: []Object{
			lxcObject(set, "lxcA", podAEndpoint, podAAddr, podAIfindex, podAIdentity, podAMAC),
			lxcObject(set, "lxcB", podBEndpoint, podBAddr, podBIfindex, podBIdentity, podBMAC),
		},
		Fills: []Fill{
			ipcacheFill(podAAddr, podAIdentity),
			ipcacheFill(podBAddr, podBIdentity),
			endpointFill(podAAddr, podAIfindex, podAEndpoint, podAMAC, podAIdentity),
			endpointFill(podBAddr, podBIfindex, podBEndpoint, podBMAC, podBIdentity),
			policyAllowFill(podBIdentity, true, podBPort),
			policyAllowFill(podAIdentity, false, podBPort),
			backendFill(1, podBAddr, podBPort),
			revNATFill(1, svcAddr, svcPort),
		},
		Carry: []string{"cilium_ct4_global", "cilium_ct_any4_global"},
		Masks: Masks{Values: ctMasks("cilium_ct4_global", "cilium_ct_any4_global")},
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

// nodeConfig is what the node-wide objects need of the node's devices: the
// uplink, the host pair, the tunnel and the NodePort range.
func nodeConfig() Config {
	return Config{
		{"__config_interface_ifindex", uint32(nodeIfindex)},
		{"__config_interface_mac", []byte(append(append([]byte{}, nodeMAC...), 0, 0))},
		{"__config_direct_routing_dev_ifindex", uint32(nodeIfindex)},
		{"__config_cilium_host_ifindex", uint32(3)},
		{"__config_cilium_host_mac", []byte{0x02, 0, 0, 0, 0, 0x03, 0, 0}},
		{"__config_cilium_net_ifindex", uint32(4)},
		{"__config_cilium_net_mac", []byte{0x02, 0, 0, 0, 0, 0x04, 0, 0}},
		{"__config_tunnel_protocol", uint8(tunnelVXLAN)},
		{"__config_tunnel_port", BE16(tunnelPort)},
		{"__config_nodeport_port_min", uint16(30000)},
		{"__config_nodeport_port_max", uint16(32767)},
		{"__config_enable_conntrack_accounting", true},
	}
}

// nodePortFills expose NodePort 30080 of the node to pod B: the service on
// the node's address and the backend of pod B, which the lxc objects use
// for the ClusterIP too.
func nodePortFills() []Fill {
	f := serviceFill(nodeAddr, nodePort, 2, 1, svcFlagNodePort|svcFlagRoutable)
	f = append(f, serviceFill(netip.IPv4Unspecified(), nodePort, 2, 1, svcFlagNodePort|svcFlagRoutable)...)
	return append(f, revNATFill(2, nodeAddr, nodePort), ipcacheFill(nodeAddr, 1))
}

// ElevenSteps is the plan: the eleven steps of a pod, a service and a node
// through the objects of the datapath.
func ElevenSteps(set string) *Plan {
	p := basePlan(set, "pods, service, remote pod, node port")
	p.Fills = append(p.Fills, serviceFill(svcAddr, svcPort, 1, 1, 0)...)
	p.Fills = append(p.Fills, remoteFills()...)
	p.Fills = append(p.Fills, nodePortFills()...)
	p.Fills = append(p.Fills,
		Fill{Map: "cilium_devices", Key: []Assign{Set("", uint32(nodeIfindex))}, Value: []Assign{Set("mac.addr", []byte(nodeMAC)), Set("l3", 0)}},
		Fill{Map: "cilium_cidr_v4_fix", Key: []Assign{Set("lpm.prefixlen", 32+24), Set("addr", []byte{198, 51, 100, 0})}, Value: []Assign{Set("flags", 0)}},
	)
	p.Objects = append(p.Objects,
		Object{Name: "host", File: ObjectFile("host", set), Config: append(nodeConfig(), Var{"__config_security_label", uint32(1)}, Var{"__config_host_ep_id", uint16(hostEndpoint)})},
		Object{Name: "overlay", File: ObjectFile("overlay", set), Config: nodeConfig()},
		Object{Name: "xdp", File: ObjectFile("xdp", set), Config: append(nodeConfig(), Var{"__config_enable_xdp_prefilter", true})},
	)
	p.Fills = append(p.Fills, policyAllowFill(remoteID, true, svcPort))
	p.Steps = []Step{
		stepAtoB(),
		tcpStep("2 A to B SYN (to-container B)", "lxcB", "cil_to_container", TCPv4{
			SrcMAC: nodeMAC, DstMAC: podBMAC, Src: podAAddr, Dst: podBAddr,
			SrcPort: 40000, DstPort: podBPort, Flags: TCPSyn}),
		tcpStep("3 B to A SYN-ACK (to-container A)", "lxcA", "cil_to_container", TCPv4{
			SrcMAC: nodeMAC, DstMAC: podAMAC, Src: podBAddr, Dst: podAAddr,
			SrcPort: podBPort, DstPort: 40000, Flags: TCPSyn | TCPAck, Ack: 1}),
		tcpStep("4 A to service SYN (from-container A)", "lxcA", "cil_from_container", TCPv4{
			SrcMAC: podAMAC, DstMAC: nodeMAC, Src: podAAddr, Dst: svcAddr,
			SrcPort: 40001, DstPort: svcPort, Flags: TCPSyn}),
		tcpStep("5 B to A reply of the service (to-container A)", "lxcA", "cil_to_container", TCPv4{
			SrcMAC: nodeMAC, DstMAC: podAMAC, Src: podBAddr, Dst: podAAddr,
			SrcPort: podBPort, DstPort: 40001, Flags: TCPSyn | TCPAck, Ack: 1}),
		tcpStep("6 R to B SYN, no policy for R (to-container B)", "lxcB", "cil_to_container", TCPv4{
			SrcMAC: nodeMAC, DstMAC: podBMAC, Src: remoteAddr, Dst: podBAddr,
			SrcPort: 41000, DstPort: podBPort, Flags: TCPSyn}),
		tcpStep("7 A to R SYN, through the tunnel (from-container A)", "lxcA", "cil_from_container", TCPv4{
			SrcMAC: podAMAC, DstMAC: nodeMAC, Src: podAAddr, Dst: remoteAddr,
			SrcPort: 40002, DstPort: svcPort, Flags: TCPSyn}),
		tcpStep("8 world to node port (from-netdev host)", "host", "cil_from_netdev", TCPv4{
			SrcMAC: worldMAC, DstMAC: nodeMAC, Src: worldAddr, Dst: nodeAddr,
			SrcPort: 42000, DstPort: nodePort, Flags: TCPSyn}),
		tcpStep("9 R to B SYN decapsulated (from-overlay)", "overlay", "cil_from_overlay", TCPv4{
			SrcMAC: nodeMAC, DstMAC: nodeMAC, Src: remoteAddr, Dst: podBAddr,
			SrcPort: 41001, DstPort: podBPort, Flags: TCPSyn}),
		tcpStep("10 prefiltered source to node (xdp)", "xdp", "cil_xdp_entry", TCPv4{
			SrcMAC: worldMAC, DstMAC: nodeMAC, Src: netip.MustParseAddr("198.51.100.7"), Dst: nodeAddr,
			SrcPort: 43000, DstPort: 22, Flags: TCPSyn}),
		tcpStep("11 world to node port (xdp)", "xdp", "cil_xdp_entry", TCPv4{
			SrcMAC: worldMAC, DstMAC: nodeMAC, Src: worldAddr, Dst: nodeAddr,
			SrcPort: 42001, DstPort: nodePort, Flags: TCPSyn}),
	}
	return p
}
