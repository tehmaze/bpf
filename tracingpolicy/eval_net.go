package tracingpolicy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Tables of the names Tetragon accepts for Family, Protocol and State
// values and prints in events.
var (
	familyNumbers = map[string]uint64{
		"AF_UNSPEC": 0, "AF_UNIX": 1, "AF_INET": 2, "AF_AX25": 3, "AF_IPX": 4,
		"AF_APPLETALK": 5, "AF_NETROM": 6, "AF_BRIDGE": 7, "AF_ATMPVC": 8,
		"AF_X25": 9, "AF_INET6": 10, "AF_ROSE": 11, "AF_NETBEUI": 13,
		"AF_SECURITY": 14, "AF_KEY": 15, "AF_NETLINK": 16, "AF_PACKET": 17,
		"AF_ASH": 18, "AF_ECONET": 19, "AF_ATMSVC": 20, "AF_RDS": 21,
		"AF_SNA": 22, "AF_IRDA": 23, "AF_PPPOX": 24, "AF_WANPIPE": 25,
		"AF_LLC": 26, "AF_IB": 27, "AF_MPLS": 28, "AF_CAN": 29, "AF_TIPC": 30,
		"AF_BLUETOOTH": 31, "AF_IUCV": 32, "AF_RXRPC": 33, "AF_ISDN": 34,
		"AF_PHONET": 35, "AF_IEEE802154": 36, "AF_CAIF": 37, "AF_ALG": 38,
		"AF_NFC": 39, "AF_VSOCK": 40, "AF_KCM": 41, "AF_QIPCRTR": 42,
		"AF_SMC": 43, "AF_XDP": 44, "AF_MCTP": 45,
	}

	protocolNumbers = map[string]uint64{
		"IPPROTO_IP": 0, "IPPROTO_ICMP": 1, "IPPROTO_IGMP": 2, "IPPROTO_IPIP": 4,
		"IPPROTO_TCP": 6, "IPPROTO_EGP": 8, "IPPROTO_PUP": 12, "IPPROTO_UDP": 17,
		"IPPROTO_IDP": 22, "IPPROTO_TP": 29, "IPPROTO_DCCP": 33, "IPPROTO_IPV6": 41,
		"IPPROTO_RSVP": 46, "IPPROTO_GRE": 47, "IPPROTO_ESP": 50, "IPPROTO_AH": 51,
		"IPPROTO_MTP": 92, "IPPROTO_BEETPH": 94, "IPPROTO_ENCAP": 98,
		"IPPROTO_PIM": 103, "IPPROTO_COMP": 108, "IPPROTO_SCTP": 132,
		"IPPROTO_UDPLITE": 136, "IPPROTO_MPLS": 137, "IPPROTO_ETHERNET": 143,
		"IPPROTO_RAW": 255, "IPPROTO_MPTCP": 262,
	}

	stateNumbers = map[string]uint64{
		"TCP_ESTABLISHED": 1, "TCP_SYN_SENT": 2, "TCP_SYN_RECV": 3,
		"TCP_FIN_WAIT1": 4, "TCP_FIN_WAIT2": 5, "TCP_TIME_WAIT": 6,
		"TCP_CLOSE": 7, "TCP_CLOSE_WAIT": 8, "TCP_LAST_ACK": 9,
		"TCP_LISTEN": 10, "TCP_CLOSING": 11, "TCP_NEW_SYN_RECV": 12,
	}
)

// privPort is the first port that is not privileged.
const privPort = 1024

// sockPlan is a compiled filter on a socket argument.
type sockPlan struct {
	op Operator

	// ranges are the numbers of a port, protocol, family or state filter.
	ranges []numRange

	// swapped lists the ranges that were written from the high end to the
	// low end and are read the other way round.
	swapped []string

	// v4 and v6 are the networks of an address filter, with the index of
	// their value. An address is looked up by the family of the socket, so
	// an IPv4-mapped network is a v6 entry.
	v4, v6 []netEntry

	// shared says what the filter's maps are under kprobe-multi, when a
	// later hook replaced them.
	shared string

	// table is the name table of the enumerations.
	table map[string]uint64
}

type netEntry struct {
	prefix netip.Prefix
	index  int
}

func isAddrOp(op Operator) bool {
	switch op {
	case OpSAddr, OpDAddr, OpNotSAddr, OpNotDAddr:
		return true
	}

	return false
}

func isPortOp(op Operator) bool {
	switch op {
	case OpSPort, OpDPort, OpNotSPort, OpNotDPort:
		return true
	}

	return false
}

func isPortPrivOp(op Operator) bool {
	switch op {
	case OpSPortPriv, OpDPortPriv, OpNotSPortPriv, OpNotDPortPriv:
		return true
	}

	return false
}

func compileSock(op Operator, values []string) (*sockPlan, error) {
	sp := &sockPlan{op: op}

	switch {
	case isAddrOp(op):
		for i, v := range values {
			pfx, err := netip.ParsePrefix(v)
			if err != nil {
				a, aerr := netip.ParseAddr(v)
				if aerr != nil {
					return nil, fmt.Errorf("value %q is neither an address nor a CIDR", v)
				}

				pfx = netip.PrefixFrom(a, a.BitLen())
			}

			pfx = pfx.Masked()

			if pfx.Addr().Is4() {
				sp.v4 = append(sp.v4, netEntry{pfx, i})
			} else {
				sp.v6 = append(sp.v6, netEntry{pfx, i})
			}
		}
	case isPortOp(op), op == OpProtocol, op == OpFamily, op == OpState:
		switch op {
		case OpProtocol:
			sp.table = protocolNumbers
		case OpFamily:
			sp.table = familyNumbers
		case OpState:
			sp.table = stateNumbers
		}

		for _, v := range values {
			lo, hi, isRange := strings.Cut(v, ":")
			if !isRange {
				hi = lo
			}

			l, err := sp.number(lo)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", v, err)
			}

			h, err := sp.number(hi)
			if err != nil {
				return nil, fmt.Errorf("value %q: %w", v, err)
			}

			if l > h {
				// Tetragon swaps the bounds when it writes the numbers
				// of a range into the filter's map.
				l, h = h, l

				sp.swapped = append(sp.swapped, v)
			}

			sp.ranges = append(sp.ranges, numRange{l, h})
		}
	case isPortPrivOp(op):
	default:
		return nil, fmt.Errorf("operator %s does not apply to a socket argument", op)
	}

	return sp, nil
}

// number reads a name from the table or a number.
func (sp *sockPlan) number(s string) (uint64, error) {
	if n, ok := sp.table[s]; ok {
		return n, nil
	}

	return strconv.ParseUint(s, 10, 64)
}

// match applies the filter to a socket value.
func (sp *sockPlan) match(s *Sock) (bool, int, string, string) {
	ok, i, obs, note := sp.matchValue(s)

	for _, extra := range sp.notes() {
		if note != "" {
			note += "; "
		}

		note += extra
	}

	return ok, i, obs, note
}

// notes are the remarks that go with every verdict of the filter.
func (sp *sockPlan) notes() []string {
	var out []string

	if len(sp.swapped) > 0 {
		out = append(out, fmt.Sprintf("Tetragon swaps the bounds of a range written backwards: %s is read as the numbers from the low end to the high end", strings.Join(sp.swapped, ", ")))
	}

	if sp.shared != "" {
		out = append(out, sp.shared)
	}

	return out
}

func (sp *sockPlan) matchValue(s *Sock) (bool, int, string, string) {
	switch {
	case isAddrOp(sp.op):
		return sp.matchAddr(s)
	case isPortOp(sp.op):
		port := uint64(s.Sport)
		label := "sport"

		if sp.op == OpDPort || sp.op == OpNotDPort {
			port, label = uint64(s.Dport), "dport"
		}

		i := sp.find(port)
		obs := label + " " + strconv.FormatUint(port, 10)

		if sp.op == OpNotSPort || sp.op == OpNotDPort {
			return i < 0, -1, obs, ""
		}

		return i >= 0, i, obs, ""
	case isPortPrivOp(sp.op):
		port := uint64(s.Sport)
		label := "sport"

		if sp.op == OpDPortPriv || sp.op == OpNotDPortPriv {
			port, label = uint64(s.Dport), "dport"
		}

		priv := port < privPort
		obs := label + " " + strconv.FormatUint(port, 10)

		if sp.op == OpNotSPortPriv || sp.op == OpNotDPortPriv {
			return !priv, -1, obs, ""
		}

		return priv, -1, obs, ""
	default:
		var name string

		switch sp.op {
		case OpProtocol:
			name = s.Protocol
		case OpFamily:
			name = s.Family
		default:
			name = s.State
		}

		n, err := sp.number(name)
		if err != nil {
			return false, -1, strconv.Quote(name), "the value is not a known name or number"
		}

		i := sp.find(n)

		return i >= 0, i, name, ""
	}
}

func (sp *sockPlan) find(x uint64) int {
	for i, r := range sp.ranges {
		if x >= r.lo && x <= r.hi {
			return i
		}
	}

	return -1
}

func (sp *sockPlan) matchAddr(s *Sock) (bool, int, string, string) {
	addrStr, label := s.Saddr, "saddr"
	if sp.op == OpDAddr || sp.op == OpNotDAddr {
		addrStr, label = s.Daddr, "daddr"
	}

	negate := sp.op == OpNotSAddr || sp.op == OpNotDAddr
	obs := label + " " + addrStr

	a, err := netip.ParseAddr(addrStr)
	if err != nil {
		a = netip.Addr{}
	}

	// Tetragon takes the family from the socket, and says no to everything
	// that is not IPv4 or IPv6, negations included. It does not unmap an
	// IPv4-mapped address: on an IPv6 socket it is looked up in the IPv6
	// networks only.
	var mapped string

	switch s.Family {
	case "AF_INET":
		if !a.Is4() {
			return false, -1, obs, "the address does not fit the socket family"
		}
	case "AF_INET6":
		if a.Is4() {
			// The export prints a mapped address in dotted form.
			a = netip.AddrFrom16(a.As16())
		}

		if !a.Is6() {
			return false, -1, obs, "the address does not fit the socket family"
		}

		if a.Is4In6() {
			mapped = "the address is IPv4-mapped on an IPv6 socket: it is compared with the IPv6 networks only, never with the IPv4 ones"
		}
	case "":
		if !a.IsValid() {
			return false, -1, obs, "the socket has no address"
		}
	default:
		return false, -1, obs, "address filters are false for sockets that are not IPv4 or IPv6, negations included"
	}

	list := sp.v6
	if a.Is4() {
		list = sp.v4
	}

	if len(list) == 0 {
		note := "no network of this address family is listed: SAddr is false, NotSAddr true"
		if mapped != "" {
			note = mapped + "; no IPv6 network is listed: SAddr is false, NotSAddr true"
		}

		return negate, -1, obs, note
	}

	idx := -1

	for _, e := range list {
		if e.prefix.Contains(a) {
			idx = e.index

			break
		}
	}

	if negate {
		return idx < 0, -1, obs, mapped
	}

	return idx >= 0, idx, obs, mapped
}

// fmtSock formats a socket for people.
func fmtSock(s *Sock) string {
	var sb strings.Builder

	if s.Family != "" {
		sb.WriteString(s.Family)
		sb.WriteByte(' ')
	}

	fmt.Fprintf(&sb, "%s:%d -> %s:%d", s.Saddr, s.Sport, s.Daddr, s.Dport)

	if s.Protocol != "" {
		sb.WriteString(" " + s.Protocol)
	}

	if s.State != "" {
		sb.WriteString(" " + s.State)
	}

	return sb.String()
}
