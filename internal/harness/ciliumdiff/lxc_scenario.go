package ciliumdiff

import (
	"encoding/binary"
	"errors"
	"fmt"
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

// cast is the addresses of one scenario and the way its family names things
// in the object: the IPv4 and the IPv6 plans have the same cast of pods,
// service, remote pod, node and world, on addresses of their own family.
type cast struct {
	v6 bool

	podA, podB, svc, remote, node, remoteNode, world netip.Addr

	// blocked is the source of step 10, inside the prefix the XDP
	// prefilter denies; prefix is that prefix.
	blocked netip.Addr
	prefix  netip.Prefix

	// router is the address of the pod's gateway (IPv6 only).
	router netip.Addr
}

var (
	castV4 = cast{
		podA: podAAddr, podB: podBAddr, svc: svcAddr, remote: remoteAddr,
		node: nodeAddr, remoteNode: remoteNode, world: worldAddr,
		blocked: netip.MustParseAddr("198.51.100.7"), prefix: netip.MustParsePrefix("198.51.100.0/24"),
	}

	// castV6 uses a unique local range for the pods, the service and the
	// nodes, and the documentation range for the world.
	castV6 = cast{
		v6:   true,
		podA: netip.MustParseAddr("fd00:10:1::10"), podB: netip.MustParseAddr("fd00:10:1::20"),
		svc: netip.MustParseAddr("fd00:96::10"), remote: netip.MustParseAddr("fd00:10:2::30"),
		node: netip.MustParseAddr("fd00:192:168::1"), remoteNode: netip.MustParseAddr("fd00:192:168::2"),
		world:   netip.MustParseAddr("2001:db8::5"),
		blocked: netip.MustParseAddr("2001:db8:bad::7"), prefix: netip.MustParsePrefix("2001:db8:bad::/48"),
		router: netip.MustParseAddr("fd00:10:1::1"),
	}
)

// family is the value of the family field of the keys of the endpoint, IP
// cache and node maps. The IPv4 value 1 comes from the existing plan; the
// IPv6 value 2 is the one the programs put in the key of their own lookups
// when they handle an IPv6 packet, which the offline run shows in its trace.
func (c cast) family() int {
	if c.v6 {
		return 2
	}
	return 1
}

// ver is the number in the names of the family's maps: "lb4_services".
func (c cast) ver() int {
	if c.v6 {
		return 6
	}
	return 4
}

// mapName fills the family's number into a map name with one %d.
func (c cast) mapName(format string) string { return fmt.Sprintf(format, c.ver()) }

// keyAddr sets the address member of a key or value that holds it in a union
// of an IPv4 and an IPv6 member, under prefix ("" or "tunnel_endpoint.").
func (c cast) keyAddr(prefix string, a netip.Addr) Assign {
	if c.v6 {
		return Set(prefix+"ip6.addr", a)
	}
	return Set(prefix+"ip4", a)
}

// lbAddr sets an address field of the load balancer's maps: a plain __be32
// for IPv4, a struct with an addr member for IPv6.
func (c cast) lbAddr(path string, a netip.Addr) Assign {
	if c.v6 {
		return Set(path+".addr", a)
	}
	return Set(path, be32(a))
}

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
func (c cast) serviceFill(addr netip.Addr, port uint16, revNAT uint16, backendID uint32, flags uint8) []Fill {
	name := c.mapName("cilium_lb%d_services_v2")
	key := func(slot uint16) []Assign {
		return []Assign{c.lbAddr("address", addr), Set("dport", BE16(port)), Set("backend_slot", slot), Set("proto", tcpProto)}
	}
	return []Fill{
		{Map: name, Key: key(0), Value: []Assign{Set("count", 1), Set("rev_nat_index", revNAT), Set("flags", flags)}},
		{Map: name, Key: key(1), Value: []Assign{Set("backend_id", backendID), Set("rev_nat_index", revNAT)}},
	}
}

// backendFill is a backend of the services: pod B.
func (c cast) backendFill(id uint32, addr netip.Addr, port uint16) Fill {
	return Fill{Map: c.mapName("cilium_lb%d_backends_v3"), Key: []Assign{Set("", id)},
		Value: []Assign{c.lbAddr("address", addr), Set("port", BE16(port)), Set("proto", tcpProto)}}
}

// revNATFill is the reverse translation of a service's address.
func (c cast) revNATFill(index uint16, addr netip.Addr, port uint16) Fill {
	return Fill{Map: c.mapName("cilium_lb%d_reverse_nat"), Key: []Assign{Set("", index)},
		Value: []Assign{c.lbAddr("address", addr), Set("port", BE16(port))}}
}

// endpointFill is an entry of the endpoint map for a local pod.
func (c cast) endpointFill(addr netip.Addr, ifindex, id uint32, mac net.HardwareAddr, identity uint32) Fill {
	return Fill{
		Map: "cilium_lxc",
		Key: []Assign{c.keyAddr("", addr), Set("family", c.family())},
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

// ipcacheFill is an entry of the IP cache for a host address. The prefix
// length of the key counts the 32 bits of the key in front of the address
// (cluster id, padding, family) and the address bits, which is 64 for an IPv4
// host and 160 for an IPv6 host.
func (c cast) ipcacheFill(addr netip.Addr, identity uint32) Fill {
	return Fill{
		Map:   "cilium_ipcache_v2",
		Key:   []Assign{Set("lpm_key.prefixlen", 32+addr.BitLen()), Set("family", c.family()), c.keyAddr("", addr)},
		Value: []Assign{Set("sec_identity", identity)},
	}
}

// remoteFills describe pod R behind the remote node: its IP cache entry
// names the tunnel endpoint, and the node map knows the node.
func (c cast) remoteFills() []Fill {
	tunnel := []Assign{
		Set("sec_identity", remoteID), c.keyAddr("tunnel_endpoint.", c.remoteNode), Set("flag_has_tunnel_ep", 1),
	}
	if c.v6 {
		tunnel = append(tunnel, Set("flag_ipv6_tunnel_ep", 1))
	}
	return []Fill{
		{
			Map:   "cilium_ipcache_v2",
			Key:   []Assign{Set("lpm_key.prefixlen", 32+c.remote.BitLen()), Set("family", c.family()), c.keyAddr("", c.remote)},
			Value: tunnel,
		},
		{
			Map:   "cilium_node_map_v2",
			Key:   []Assign{Set("family", c.family()), c.keyAddr("", c.remoteNode)},
			Value: []Assign{Set("id", 2)},
		},
	}
}

// policyAllowFill allows an identity on TCP and a port in one direction of
// the endpoint's policy map.
func policyAllowFill(identity uint32, egress bool, port uint16) Fill {
	return policyProtoFill(identity, egress, tcpProto, port)
}

// policyProtoFill allows an identity on one IP protocol and one port in one
// direction. The prefix length 64 is a full match of the 64 bits after the
// length field (label, direction, protocol, port); the programs look up
// that length, which their traces show. ICMPv6 has no port: the program looks
// up port 0.
func policyProtoFill(identity uint32, egress bool, proto uint8, port uint16) Fill {
	return Fill{
		Map: "cilium_policy",
		Key: []Assign{
			Set("lpm_key.prefixlen", 64), Set("sec_label", identity), Set("egress", egress),
			Set("protocol", proto), Set("dport", BE16(port)),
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
func (c cast) lxcConfig(id uint16, addr netip.Addr, ifindex, identity uint32, mac net.HardwareAddr) Config {
	endpoint := Var{"__config_endpoint_ipv4", addr}
	if c.v6 {
		endpoint.Name = "__config_endpoint_ipv6"
	}
	cfg := Config{
		{"__config_security_label", identity},
		{"__config_endpoint_id", id},
		endpoint,
		{"__config_interface_ifindex", ifindex},
		{"__config_interface_mac", []byte(append(append([]byte{}, mac...), 0, 0))},
		{"__config_cilium_host_ifindex", uint32(3)},
		{"__config_cilium_host_mac", []byte{0x02, 0, 0, 0, 0, 0x03, 0, 0}},
		{"__config_cilium_net_ifindex", uint32(4)},
		{"__config_cilium_net_mac", []byte{0x02, 0, 0, 0, 0, 0x04, 0, 0}},
		{"__config_tunnel_protocol", uint8(tunnelVXLAN)},
		{"__config_tunnel_port", BE16(tunnelPort)},
	}
	if c.v6 {
		// The gateway's address, which the pod asks for with a neighbour
		// solicitation.
		cfg = append(cfg, Var{"__config_router_ipv6", c.router})
	}
	return cfg
}

// lxcObject is bpf_lxc loaded for one pod. The agent installs the policy
// programs of the endpoints in the call maps under their ids.
func (c cast) lxcObject(set, name string, id uint16, addr netip.Addr, ifindex, identity uint32, mac net.HardwareAddr) Object {
	return Object{
		Name: name, File: ObjectFile("lxc", set),
		Config: c.lxcConfig(id, addr, ifindex, identity, mac),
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

// tcpStep is a step with a TCP segment of the cast's family, without
// payload, from src to dst.
func (c cast) tcpStep(name, object, entry string, srcMAC, dstMAC net.HardwareAddr, src, dst netip.Addr, sport, dport uint16, flags byte, ack uint32) Step {
	var frame []byte
	if c.v6 {
		frame = TCPv6{SrcMAC: srcMAC, DstMAC: dstMAC, Src: src, Dst: dst, SrcPort: sport, DstPort: dport, Flags: flags, Ack: ack}.Frame()
	} else {
		frame = TCPv4{SrcMAC: srcMAC, DstMAC: dstMAC, Src: src, Dst: dst, SrcPort: sport, DstPort: dport, Flags: flags, Ack: ack}.Frame()
	}
	return Step{Name: name, Object: object, Entry: entry, Frame: frame}
}

// PodToPodSYN is the first plan: a TCP SYN from pod A to port 8080 of pod B
// leaves A's lxc device, where the from-container program runs. The program
// finds B in the IP cache, finds that A's egress policy allows B's identity on
// TCP 8080, and creates the connection tracking entries.
func PodToPodSYN(set string) *Plan {
	p := castV4.basePlan(set, "pod A to pod B, SYN, egress allowed")
	p.Steps = []Step{castV4.stepAtoB()}
	return p
}

func (c cast) stepAtoB() Step {
	return c.tcpStep("1 A to B SYN (from-container A)", "lxcA", "cil_from_container",
		podAMAC, nodeMAC, c.podA, c.podB, 40000, podBPort, TCPSyn, 0).
		expect(Expect{Ret: tcRedirect, Why: "B is a pod on this node: the packet is redirected to B's device",
			Path: "an entry for A and B", Check: ctAdded(c.mapName("cilium_ct%d_global"), tcpTuple(c.podA, c.podB, 40000, podBPort))})
}

// tcpTuple is the connection of a TCP segment between two addresses.
func tcpTuple(a, b netip.Addr, pa, pb uint16) tuple {
	return tuple{a: a, b: b, pa: pa, pb: pb, proto: tcpProto}
}

// expect returns the step with its expectation.
func (s Step) expect(e Expect) Step {
	s.Expect = e
	return s
}

// policyDenied is the drop reason that the programs count and store in cb[2]
// when no policy entry allows a packet. It is not named in the object's BTF.
// It was established with the plan's own scenario: with the policy entries of
// step 13 left out, the programs looked the packet up, found nothing, returned
// a drop and counted reason 133; with the entries in, the same packet was
// redirected and 133 was not counted.
const policyDenied = 133

// tunnelKey checks the key that the interpreter's run set for the tunnel: the
// identity of the source pod and the family of the tunnel endpoint. The
// kernel's test run does not report it.
func (c cast) tunnelKey(r *Result, _ Types, interp bool) error {
	if !interp {
		return nil
	}
	if r.Tunnel == nil {
		return errors.New("the program set no tunnel key")
	}
	if r.Tunnel.ID != podAIdentity || r.Tunnel.IPv6 != c.v6 {
		return fmt.Errorf("tunnel key id %d, IPv6 %v; want %d, %v", r.Tunnel.ID, r.Tunnel.IPv6, podAIdentity, c.v6)
	}
	return nil
}

// basePlan is the cast of the plan: the pods, their endpoints, the IP cache
// and the policy, with the connection tracking maps carried between objects.
func (c cast) basePlan(set, name string) *Plan {
	ct := []string{c.mapName("cilium_ct%d_global"), c.mapName("cilium_ct_any%d_global")}
	return &Plan{
		Name: name, Kernel: SetKernel(set),
		Objects: []Object{
			c.lxcObject(set, "lxcA", podAEndpoint, c.podA, podAIfindex, podAIdentity, podAMAC),
			c.lxcObject(set, "lxcB", podBEndpoint, c.podB, podBIfindex, podBIdentity, podBMAC),
		},
		Fills: []Fill{
			c.ipcacheFill(c.podA, podAIdentity),
			c.ipcacheFill(c.podB, podBIdentity),
			c.endpointFill(c.podA, podAIfindex, podAEndpoint, podAMAC, podAIdentity),
			c.endpointFill(c.podB, podBIfindex, podBEndpoint, podBMAC, podBIdentity),
			policyAllowFill(podBIdentity, true, podBPort),
			policyAllowFill(podAIdentity, false, podBPort),
			c.backendFill(1, c.podB, podBPort),
			c.revNATFill(1, c.svc, svcPort),
		},
		Carry: ct,
		Masks: Masks{Values: ctMasks(ct...)},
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
func (c cast) nodePortFills() []Fill {
	unspec := netip.IPv4Unspecified()
	if c.v6 {
		unspec = netip.IPv6Unspecified()
	}
	f := c.serviceFill(c.node, nodePort, 2, 1, svcFlagNodePort|svcFlagRoutable)
	f = append(f, c.serviceFill(unspec, nodePort, 2, 1, svcFlagNodePort|svcFlagRoutable)...)
	return append(f, c.revNATFill(2, c.node, nodePort), c.ipcacheFill(c.node, 1))
}

// ElevenSteps is the plan: the eleven steps of a pod, a service and a node
// through the objects of the datapath, over IPv4.
func ElevenSteps(set string) *Plan {
	return castV4.elevenSteps(set, "pods, service, remote pod, node port")
}

// elevenSteps is the plan of the cast's family.
func (c cast) elevenSteps(set, name string) *Plan {
	p := c.basePlan(set, name)
	p.Fills = append(p.Fills, c.serviceFill(c.svc, svcPort, 1, 1, 0)...)
	p.Fills = append(p.Fills, c.remoteFills()...)
	p.Fills = append(p.Fills, c.nodePortFills()...)
	p.Fills = append(p.Fills,
		Fill{Map: "cilium_devices", Key: []Assign{Set("", uint32(nodeIfindex))}, Value: []Assign{Set("mac.addr", []byte(nodeMAC)), Set("l3", 0)}},
		c.prefilterFill(),
	)
	p.Objects = append(p.Objects,
		Object{Name: "host", File: ObjectFile("host", set), Config: append(nodeConfig(), Var{"__config_security_label", uint32(1)}, Var{"__config_host_ep_id", uint16(hostEndpoint)})},
		Object{Name: "overlay", File: ObjectFile("overlay", set), Config: nodeConfig()},
		Object{Name: "xdp", File: ObjectFile("xdp", set), Config: append(nodeConfig(), Var{"__config_enable_xdp_prefilter", true})},
	)
	p.Fills = append(p.Fills, policyAllowFill(remoteID, true, svcPort))
	ct, tcp := c.mapName("cilium_ct%d_global"), tcpTuple
	p.Steps = []Step{
		c.stepAtoB(),
		c.tcpStep("2 A to B SYN (to-container B)", "lxcB", "cil_to_container",
			nodeMAC, podBMAC, c.podA, c.podB, 40000, podBPort, TCPSyn, 0).
			expect(Expect{Ret: tcOK, Why: "B's policy allows A on TCP 8080, so the packet goes into the pod",
				Path: "no policy denial is counted", Check: noMetricReason(policyDenied)}),
		c.tcpStep("3 B to A SYN-ACK (to-container A)", "lxcA", "cil_to_container",
			nodeMAC, podAMAC, c.podB, c.podA, podBPort, 40000, TCPSyn|TCPAck, 1).
			expect(Expect{Ret: tcOK, Why: "the reply of a tracked connection goes into the pod",
				Path:  "the entry of step 1 changed and none was added",
				Check: allOf(ctChanged(ct, tcp(c.podA, c.podB, 40000, podBPort)), ctNone(ct))}),
		c.tcpStep("4 A to service SYN (from-container A)", "lxcA", "cil_from_container",
			podAMAC, nodeMAC, c.podA, c.svc, 40001, svcPort, TCPSyn, 0).
			expect(Expect{Ret: tcRedirect, Why: "the service's backend is pod B on this node: the packet is translated and redirected to B's device",
				Path:  "destination B:8080 in the packet, entry for A and B",
				Check: allOf(packetIs(c.podA, c.podB, 40001, podBPort), ctAdded(ct, tcp(c.podA, c.podB, 40001, podBPort)))}),
		c.tcpStep("5 B to A reply of the service (to-container A)", "lxcA", "cil_to_container",
			nodeMAC, podAMAC, c.podB, c.podA, podBPort, 40001, TCPSyn|TCPAck, 1).
			expect(Expect{Ret: tcOK, Why: "the reply goes into the pod, with the service's address as its source",
				Path: "source svc:80 in the packet", Check: packetIs(c.svc, c.podA, svcPort, 40001)}),
		c.tcpStep("6 R to B SYN, no policy for R (to-container B)", "lxcB", "cil_to_container",
			nodeMAC, podBMAC, c.remote, c.podB, 41000, podBPort, TCPSyn, 0).
			expect(Expect{Ret: tcShot, Why: "no policy allows R's identity to B, so the packet is dropped",
				Path: "policy denial counted, in cb[2], no entry added", Check: allOf(metricDrop(policyDenied), ctNone(ct))}),
		c.tcpStep("7 A to R SYN, through the tunnel (from-container A)", "lxcA", "cil_from_container",
			podAMAC, nodeMAC, c.podA, c.remote, 40002, svcPort, TCPSyn, 0).
			expect(Expect{Ret: tcRedirect, Why: "R is behind another node: the packet is redirected to the tunnel device",
				Path:  "entry for A and R; in the interpreter the tunnel key names A's identity and the family",
				Check: allOf(ctAdded(ct, tcp(c.podA, c.remote, 40002, svcPort)), c.tunnelKey)}),
		c.tcpStep("8 world to node port (from-netdev host)", "host", "cil_from_netdev",
			worldMAC, nodeMAC, c.world, c.node, 42000, nodePort, TCPSyn, 0).
			expect(Expect{Ret: tcOK, Why: "the node port's backend is pod B on this node: the packet is translated and left to the stack to route",
				Path:  "destination B:8080 in the packet, entry for the world and B",
				Check: allOf(packetIs(c.world, c.podB, 42000, podBPort), ctAdded(ct, tcp(c.world, c.podB, 42000, podBPort)))}),
		c.tcpStep("9 R to B SYN decapsulated (from-overlay)", "overlay", "cil_from_overlay",
			nodeMAC, nodeMAC, c.remote, c.podB, 41001, podBPort, TCPSyn, 0).
			expect(Expect{Ret: tcShot, Why: "a test run cannot attach a tunnel key, so the packet has no tunnel identity and the overlay program drops it",
				Path: "a drop reason counted, equal to the one in cb[2], no entry added", Check: allOf(metricDrop(0), ctNone(ct))}),
	}
	prefiltered := c.tcpStep("10 prefiltered source to node (xdp)", "xdp", "cil_xdp_entry",
		worldMAC, nodeMAC, c.blocked, c.node, 43000, 22, TCPSyn, 0)
	nodePortXDP := c.tcpStep("11 world to node port (xdp)", "xdp", "cil_xdp_entry",
		worldMAC, nodeMAC, c.world, c.node, 42001, nodePort, TCPSyn, 0)
	p.Steps = append(p.Steps,
		prefiltered.expect(Expect{Ret: xdpDrop, Why: "the source is inside the prefix that the prefilter denies",
			Path:  "the packet is untouched and no entry was added",
			Check: allOf(packetIs(c.blocked, c.node, 43000, 22), ctNone(ct))}),
		nodePortXDP.expect(Expect{Ret: xdpPass, Why: "the node port's backend is pod B on this node, which XDP cannot deliver to: the translated packet goes to the stack",
			Path:  "destination B:8080 in the packet, behind the 8 bytes of metadata the program put in front of it",
			Check: allOf(packetIsBehind(len(nodePortXDP.Frame), c.world, c.podB, 42001, podBPort), ctAdded(ct, tcp(c.world, c.podB, 42001, podBPort)))}),
	)
	return p
}

// prefilterFill is the prefix that the XDP prefilter denies. The program
// looks the packet's source up in the dynamic map, a longest-prefix-match
// trie, with the key of a whole address (prefix length 32 or 128) and then
// in the fixed map, a hash, with the same key; the offline trace of the
// program shows both lookups and the keys. Only the trie can hold a prefix
// shorter than the address, and its keys count the prefix bits alone, so the
// fill goes there with the prefix length of the prefix.
func (c cast) prefilterFill() Fill {
	return Fill{
		Map:   c.mapName("cilium_cidr_v%d_dyn"),
		Key:   []Assign{Set("lpm.prefixlen", c.prefix.Bits()), Set("addr", c.prefix.Addr().AsSlice())},
		Value: []Assign{Set("flags", 0)},
	}
}

// IPv6Steps is the IPv6 plan: the eleven steps of [ElevenSteps] on IPv6
// addresses, then the cases that only IPv6 has, which a test run reaches: the
// pod's neighbour solicitation for its gateway, an echo request from pod A to
// pod B, and a SYN with an extension header before the TCP header.
func IPv6Steps(set string) *Plan {
	c := castV6
	p := c.elevenSteps(set, "IPv6: pods, service, remote pod, node port, neighbour discovery, echo, extension header")
	// The echo request is looked up as protocol 58, port 0: in the egress
	// policy of pod A for the identity of pod B, and then, since B is on the
	// node, in the ingress policy of pod B for the identity of A. The first
	// run showed each lookup and each denial; these two allow them.
	p.Fills = append(p.Fills,
		policyProtoFill(podBIdentity, true, ipv6ICMPv6, 0),
		policyProtoFill(podAIdentity, false, ipv6ICMPv6, 0))
	anyCT := c.mapName("cilium_ct_any%d_global")
	ct := c.mapName("cilium_ct%d_global")
	p.Steps = append(p.Steps,
		Step{Name: "12 A asks for its gateway, neighbour solicitation (from-container A)", Object: "lxcA", Entry: "cil_from_container",
			Frame: NeighborSolicitation(podAMAC, c.podA, c.router).Frame()}.
			expect(Expect{Ret: tcRedirect, Why: "the gateway's address is the node's: the program answers with an advertisement and sends it back out of the pod's device",
				Path: "the packet that came back is a neighbour advertisement from the gateway to A",
				Check: func(r *Result, _ Types, _ bool) error {
					q, err := parsePacket(r.DataOut)
					if err != nil {
						return err
					}
					if q.proto != ipv6ICMPv6 || q.icmpType != icmp6NeighborAdvert || q.src != c.router || q.dst != c.podA {
						return fmt.Errorf("packet %v to %v, protocol %d, ICMPv6 type %d", q.src, q.dst, q.proto, q.icmpType)
					}
					return nil
				}}),
		Step{Name: "13 A to B echo request (from-container A)", Object: "lxcA", Entry: "cil_from_container",
			Frame: EchoRequestV6(podAMAC, nodeMAC, c.podA, c.podB, 0x1234, 1).Frame()}.
			expect(Expect{Ret: tcRedirect, Why: "both policies allow ICMPv6 between A and B, and B is a pod on this node: the packet is redirected to B's device",
				Path:  "an entry for A and B, protocol 58, in the any-protocol map",
				Check: ctAdded(anyCT, tuple{a: c.podA, b: c.podB, pa: 0x1234, proto: ipv6ICMPv6})}),
		Step{Name: "14 A to B SYN behind a hop-by-hop header (from-container A)", Object: "lxcA", Entry: "cil_from_container",
			Frame: TCPv6{SrcMAC: podAMAC, DstMAC: nodeMAC, Src: c.podA, Dst: c.podB, SrcPort: 40003, DstPort: podBPort, Flags: TCPSyn,
				Ext: []ExtHdr{{Kind: ipv6HopByHop}}}.Frame()}.
			expect(Expect{Ret: tcRedirect, Why: "the header is skipped and the segment behind it is handled as in step 1: redirected to B's device",
				Path: "an entry for A and B with the ports behind the header; the header is still there and the hop limit went down by one",
				Check: allOf(ctAdded(ct, tcpTuple(c.podA, c.podB, 40003, podBPort)), func(r *Result, _ Types, _ bool) error {
					q, err := parsePacket(r.DataOut)
					if err != nil {
						return err
					}
					if q.next != ipv6HopByHop || q.hop != 63 || q.dst != c.podB || q.dport != podBPort {
						return fmt.Errorf("next header %d, hop limit %d, to %v:%d", q.next, q.hop, q.dst, q.dport)
					}
					return nil
				})}),
	)
	return p
}
