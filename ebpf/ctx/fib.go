package ctx

import (
	"net/netip"
	"slices"
)

// RouteType is the kind of a [Route], the kernel's RTN_* type.
type RouteType uint8

// Route types. The zero value is a unicast route.
const (
	// RouteUnicast is RTN_UNICAST: a route to a device or a gateway.
	RouteUnicast RouteType = iota

	// RouteLocal is RTN_LOCAL: the destination is on this host.
	RouteLocal

	// RouteBlackhole is RTN_BLACKHOLE: packets are dropped silently.
	RouteBlackhole

	// RouteUnreachable is RTN_UNREACHABLE: packets are dropped with
	// "host unreachable".
	RouteUnreachable

	// RouteProhibit is RTN_PROHIBIT: packets are dropped with
	// "administratively prohibited".
	RouteProhibit
)

var routeTypeNames = [...]string{"unicast", "local", "blackhole", "unreachable", "prohibit"}

// String returns the name that ip-route uses for the type.
func (t RouteType) String() string {
	if int(t) < len(routeTypeNames) {
		return routeTypeNames[t]
	}
	return "unknown"
}

// MainTable is the number of the main routing table, RT_TABLE_MAIN. A
// [Route] with Table 0 is in it.
const MainTable = 254

// Route is one entry of the routing table that bpf_fib_lookup searches, see
// [Env.Routes].
type Route struct {
	// Dst is the destination prefix. The zero Prefix is not a route; the
	// default route is 0.0.0.0/0 or ::/0.
	Dst netip.Prefix

	// Type is the kind of route. The zero value is a unicast route.
	Type RouteType

	// Gateway is the address of the next hop. The zero Addr is a direct
	// route: the destination itself is the next hop.
	Gateway netip.Addr

	// Ifindex is the egress device of a unicast route.
	Ifindex uint32

	// Src is the preferred source address of the route (ip-route's src
	// option), what a lookup with BPF_FIB_LOOKUP_SRC returns. The zero
	// Addr selects an address of the egress device.
	Src netip.Addr

	// MTU is the MTU that the route locks (ip-route's mtu lock option).
	// The kernel's lookup ignores a route MTU that is not locked, as long as
	// net.ipv4.ip_forward_use_pmtu is 0, so this is the one a lookup
	// obeys. Zero means the egress device's MTU.
	MTU uint32

	// Metric is the priority of the route: a lookup prefers the lower
	// metric among routes with equally long prefixes, and returns it in
	// rt_metric. The kernel's default is 0 for IPv4 and 1024 for IPv6.
	Metric uint32

	// Table is the routing table of the route. Zero means the main table
	// (MainTable). Only a lookup with BPF_FIB_LOOKUP_TBID looks in another
	// one.
	Table uint32
}

// Neighbour is one entry of the neighbour table, the ARP or NDP cache that
// bpf_fib_lookup reads the destination MAC address from, see
// [Env.Neighbours]. Every entry counts as valid, as a permanent one does.
type Neighbour struct {
	// Ifindex is the device the neighbour is reached through.
	Ifindex uint32

	// Addr is the neighbour's IP address, the next hop of a route.
	Addr netip.Addr

	// MAC is the neighbour's link layer address.
	MAC [6]byte
}

// table returns the table number of r.
func (r Route) table() uint32 {
	if r.Table == 0 {
		return MainTable
	}
	return r.Table
}

// HasTable reports whether any route is in table, where 0 means the main
// table, which always exists.
func (e *Env) HasTable(table uint32) bool {
	if table == 0 || table == MainTable {
		return true
	}
	return slices.ContainsFunc(e.Routes, func(r Route) bool { return r.table() == table })
}

// FindRoute returns the route for dst in table (0 for the main table): the
// longest matching prefix, and among equal prefixes the lowest metric, then
// the first in [Env.Routes]. The second result is false when no route
// matches.
func (e *Env) FindRoute(table uint32, dst netip.Addr) (Route, bool) {
	if table == 0 {
		table = MainTable
	}
	dst = dst.Unmap()
	var best Route
	found := false
	for _, r := range e.Routes {
		if r.table() != table || !r.Dst.IsValid() || r.Dst.Addr().Is4() != dst.Is4() || !r.Dst.Contains(dst) {
			continue
		}
		if !found || r.Dst.Bits() > best.Dst.Bits() || (r.Dst.Bits() == best.Dst.Bits() && r.Metric < best.Metric) {
			best, found = r, true
		}
	}
	return best, found
}

// FindNeighbour returns the neighbour with address addr on the device
// ifindex.
func (e *Env) FindNeighbour(ifindex uint32, addr netip.Addr) (Neighbour, bool) {
	addr = addr.Unmap()
	for _, n := range e.Neighbours {
		if n.Ifindex == ifindex && n.Addr.Unmap() == addr {
			return n, true
		}
	}
	return Neighbour{}, false
}
