package bpfpolicy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/tracingpolicy"
)

// sockOf is a socket of an exported event as the machine models it.
func sockOf(s tracingpolicy.Sock) (Sock, error) {
	out, err := SockFromNames(s.Family, s.Type, s.Protocol, s.State)
	if err != nil {
		return out, err
	}
	for _, a := range []struct {
		s string
		p *netip.Addr
	}{{s.Saddr, &out.Saddr}, {s.Daddr, &out.Daddr}} {
		if a.s == "" {
			continue
		}
		if *a.p, err = netip.ParseAddr(a.s); err != nil {
			return out, err
		}
	}
	out.Sport, out.Dport = uint16(s.Sport), uint16(s.Dport) //nolint:gosec // ports.
	return out, nil
}

// sockVariant is a socket that differs from another in what the filters
// look at.
type sockVariant struct {
	what string
	sock tracingpolicy.Sock
}

// sockVariants are sockets around the edges of the filters: other ports,
// addresses inside and outside the networks the policies list, other
// families, protocols and states.
func sockVariants(base tracingpolicy.Sock) []sockVariant {
	var out []sockVariant
	add := func(what string, f func(*tracingpolicy.Sock)) {
		s := base
		f(&s)
		if s != base {
			out = append(out, sockVariant{what, s})
		}
	}
	for _, p := range []uint32{0, 1, 22, 80, 1023, 1024, 8079, 8080, 8081, 9090, 59090, 65535} {
		add(fmt.Sprintf("dport %d", p), func(s *tracingpolicy.Sock) { s.Dport = p })
		add(fmt.Sprintf("sport %d", p), func(s *tracingpolicy.Sock) { s.Sport = p })
	}
	for _, a := range []string{
		"127.0.0.1", "127.0.0.2", "127.255.255.255", "128.0.0.1", "126.255.255.255", "10.0.0.1",
		"192.168.0.1", "192.168.255.255", "192.169.0.0", "192.167.255.255", "0.0.0.0", "255.255.255.255",
	} {
		add("daddr "+a, func(s *tracingpolicy.Sock) { s.Daddr = a })
		add("saddr "+a, func(s *tracingpolicy.Sock) { s.Saddr = a })
	}
	for _, a := range []string{"::1", "::", "2001:db8::1", "fe80::1"} {
		// An IPv6 socket has IPv6 addresses on both ends.
		add("daddr "+a, func(s *tracingpolicy.Sock) { s.Family, s.Daddr, s.Saddr = "AF_INET6", a, "::" })
		add("saddr "+a, func(s *tracingpolicy.Sock) { s.Family, s.Daddr, s.Saddr = "AF_INET6", "::", a })
		add("both "+a, func(s *tracingpolicy.Sock) { s.Family, s.Daddr, s.Saddr = "AF_INET6", a, a })
	}
	add("family AF_UNIX", func(s *tracingpolicy.Sock) { s.Family = "AF_UNIX" })
	add("family AF_UNSPEC", func(s *tracingpolicy.Sock) { s.Family = "AF_UNSPEC" })
	for _, p := range []string{"IPPROTO_UDP", "IPPROTO_SCTP", "IPPROTO_IP", "IPPROTO_MPTCP"} {
		add("protocol "+p, func(s *tracingpolicy.Sock) { s.Protocol = p })
	}
	add("type SOCK_DGRAM", func(s *tracingpolicy.Sock) { s.Type = "SOCK_DGRAM" })
	for _, st := range []string{"TCP_ESTABLISHED", "TCP_SYN_SENT", "TCP_CLOSE", "TCP_LISTEN", "TCP_TIME_WAIT", "TCP_NEW_SYN_RECV"} {
		add("state "+st, func(s *tracingpolicy.Sock) { s.State = st })
	}
	return out
}

// checkSock compares the sock argument at the start of b with the socket the
// call passed and returns what follows it. The program writes the tuple
// (source and destination address, ports, protocol and family), the address
// of the struct sock, the mark and priority, the type and the state.
func checkSock(index uint32, want tracingpolicy.Sock, b []byte) ([]byte, error) {
	const size = 64
	if len(b) < size {
		return nil, fmt.Errorf("argument %d: %d bytes for a socket", index, len(b))
	}
	s, err := sockOf(want)
	if err != nil {
		return nil, err
	}
	addr := func(raw []byte) netip.Addr {
		if s.Family == 2 {
			return netip.AddrFrom4([4]byte(raw[:4]))
		}
		return netip.AddrFrom16([16]byte(raw[:16]))
	}
	le := binary.LittleEndian
	got := Sock{
		Saddr: addr(b[0:16]), Daddr: addr(b[16:32]),
		Sport: le.Uint16(b[32:]), Dport: le.Uint16(b[34:]),
		Protocol: le.Uint16(b[36:]), Family: le.Uint16(b[38:]),
		Mark: le.Uint32(b[48:]), Priority: le.Uint32(b[52:]),
		Type: le.Uint16(b[56:]), State: b[58],
	}
	if got.Family != s.Family || got.Type != s.Type || got.Protocol != s.Protocol || got.State != s.State ||
		got.Sport != s.Sport || got.Dport != s.Dport {
		return nil, fmt.Errorf("argument %d is %+v in the event, %+v in the call", index, got, s)
	}
	if s.Family == 2 || s.Family == 10 {
		if s.Saddr.IsValid() && got.Saddr != s.Saddr || s.Daddr.IsValid() && got.Daddr != s.Daddr {
			return nil, fmt.Errorf("argument %d has the addresses %s -> %s in the event, %s -> %s in the call", index, got.Saddr, got.Daddr, s.Saddr, s.Daddr)
		}
	}
	if le.Uint64(b[40:]) == 0 {
		return nil, fmt.Errorf("argument %d has no socket address", index)
	}
	return b[size:], nil
}

// sockFilters are the filters of the socket operators with the values a
// policy gives them: networks of both families, single addresses, ports and
// ranges of them (also reversed), names and numbers of protocols, families
// and states.
var sockFilters = []struct {
	op     string
	values []string
}{
	{"SAddr", []string{"127.0.0.0/8"}},
	{"DAddr", []string{"127.0.0.0/8"}},
	{"NotSAddr", []string{"127.0.0.0/8"}},
	{"NotDAddr", []string{"127.0.0.0/8"}},
	{"DAddr", []string{"10.0.0.0/8", "192.168.0.0/16"}},
	{"DAddr", []string{"127.0.0.1"}},
	{"NotDAddr", []string{"127.0.0.1", "127.0.0.2"}},
	{"DAddr", []string{"0.0.0.0/0"}},
	{"DAddr", []string{"0.0.0.0"}},
	{"SAddr", []string{"255.255.255.255/32"}},
	{"DAddr", []string{"::1"}},
	{"NotDAddr", []string{"::1/128"}},
	{"SAddr", []string{"2001:db8::/32"}},
	{"DAddr", []string{"::/0"}},
	{"DAddr", []string{"fe80::/10", "2001:db8::/32"}},
	{"DAddr", []string{"127.0.0.0/8", "::1"}},
	{"NotSAddr", []string{"127.0.0.1", "::"}},
	{"SPort", []string{"8080"}},
	{"DPort", []string{"8080"}},
	{"NotSPort", []string{"37074"}},
	{"NotDPort", []string{"8080", "9090"}},
	{"DPort", []string{"80", "443", "8080"}},
	{"DPort", []string{"1024:65535"}},
	{"DPort", []string{"0:1023"}},
	{"NotDPort", []string{"1:1023", "8080"}},
	{"SPortPriv", nil},
	{"DPortPriv", nil},
	{"NotSPortPriv", nil},
	{"NotDPortPriv", nil},
	{"Protocol", []string{"IPPROTO_TCP"}},
	{"Protocol", []string{"17"}},
	{"Protocol", []string{"IPPROTO_TCP", "IPPROTO_UDP"}},
	{"Protocol", []string{"0:10"}},
	{"Family", []string{"AF_INET"}},
	{"Family", []string{"AF_INET6"}},
	{"Family", []string{"2", "10"}},
	{"Family", []string{"AF_UNIX", "AF_INET6"}},
	{"State", []string{"TCP_ESTABLISHED"}},
	{"State", []string{"TCP_SYN_SENT", "TCP_CLOSE"}},
	{"State", []string{"1:3"}},
}

// sockPolicy has a hook for each filter on the sock argument of tcp_connect,
// and the same for tcp_sendmsg, which also passes the size of the message.
func sockPolicy(filters ...int) string {
	var b strings.Builder
	b.WriteString(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: sock-filters
spec:
  kprobes:
`)
	for _, i := range filters {
		f := sockFilters[i]
		values := ""
		if len(f.values) > 0 {
			q := make([]string, len(f.values))
			for j, v := range f.values {
				q[j] = strconv.Quote(v)
			}
			values = "\n              values: [" + strings.Join(q, ", ") + "]"
		}
		for _, fn := range []string{"tcp_connect", "tcp_sendmsg"} {
			args := "- index: 0\n          type: sock"
			if fn == "tcp_sendmsg" {
				args += "\n        - index: 2\n          type: int"
			}
			fmt.Fprintf(&b, `    - call: %s
      syscall: false
      args:
        %s
      selectors:
        - matchArgs:
            - index: 0
              operator: %s%s
`, fn, args, f.op, values)
		}
	}
	return b.String()
}

// sockCalls are the calls of tcp_connect and tcp_sendmsg on the sockets of
// a recorded connect and around it.
func sockCalls() []scenarioCall {
	base := tracingpolicy.Sock{
		Family: "AF_INET", Type: "SOCK_STREAM", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT",
		Saddr: "127.0.0.1", Daddr: "127.0.0.1", Sport: 37074, Dport: 8080,
	}
	socks := []tracingpolicy.Sock{base}
	for _, v := range sockVariants(base) {
		socks = append(socks, v.sock)
	}
	var out []scenarioCall
	for _, s := range socks {
		out = append(out,
			scenarioCall{where: "connect " + fmt.Sprintf("%+v", s), fn: "tcp_connect", args: []rawArg{sock(s)}},
			scenarioCall{where: "sendmsg " + fmt.Sprintf("%+v", s), fn: "tcp_sendmsg", args: []rawArg{sock(s), num(0), num(100)}})
	}
	for i := range out {
		out[i].proc = tracingpolicy.Process{PID: 70, TID: 70, Binary: "/usr/bin/tvw"}
	}
	return out
}

// TestSockFilters compares the programs with the evaluator on every socket
// operator, with a hook of its own for each filter.
func TestSockFilters(t *testing.T) {
	all := make([]int, len(sockFilters))
	for i := range all {
		all[i] = i
	}
	pol := syntheticPolicy(t, sockPolicy(all...))
	machines, rank := loadMachines(t, pol, false)
	ev, err := tracingpolicy.NewEvaluatorOptions(pol, tracingpolicy.EvalOptions{NoKprobeMulti: true})
	if err != nil {
		t.Fatal(err)
	}
	hooks := pol.Hooks()
	var agree, posted int
	for _, c := range sockCalls() {
		for i, h := range hooks {
			if h.Call != c.fn {
				continue
			}
			want, got, err := compare(ev, machines[i], h, c, false, i, rank[i])
			switch {
			case err != nil:
				t.Errorf("%s: hook %d: %v", c.where, i, err)
			case want != got:
				f := sockFilters[i/2]
				t.Errorf("%s: %s %v: programs %s, evaluator %s", c.where, f.op, f.values, got, want)
			default:
				agree++
				if got.posted {
					posted++
				}
			}
		}
	}
	t.Logf("%d calls agree, %d of them posted", agree, posted)
	if posted == 0 {
		t.Error("no call is posted")
	}
}

// socketCall is a call of tcp_connect on a socket of the shape of a recorded
// connect: from 127.0.0.1:37074 to the given address and port.
func socketCall(daddr string, dport uint32) scenarioCall {
	family := "AF_INET"
	saddr := "127.0.0.1"
	if strings.Contains(daddr, ":") {
		family, saddr = "AF_INET6", daddr
	}
	s := tracingpolicy.Sock{
		Family: family, Type: "SOCK_STREAM", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT",
		Saddr: saddr, Daddr: daddr, Sport: 37074, Dport: dport,
	}
	return scenarioCall{
		where: "connect " + daddr, fn: "tcp_connect", args: []rawArg{sock(s)},
		proc: tracingpolicy.Process{PID: 70, TID: 70, Binary: "/usr/bin/tvw"},
	}
}

// programsPost runs call c at hook i of the machines and reports whether the
// programs post an event.
func programsPost(t *testing.T, pol *tracingpolicy.Policy, machines []*Machine, rank []uint32, multi bool, i int, c scenarioCall) bool {
	t.Helper()
	ev, err := tracingpolicy.NewEvaluatorOptions(pol, tracingpolicy.EvalOptions{NoKprobeMulti: !multi})
	if err != nil {
		t.Fatal(err)
	}
	_, got, err := compare(ev, machines[i], pol.Hooks()[i], c, multi, i, rank[i])
	if err != nil {
		t.Fatalf("%s: %v", c.where, err)
	}
	return got.posted
}

// filterIndex finds a filter of sockFilters.
func filterIndex(t *testing.T, op string, values ...string) int {
	t.Helper()
	for i, f := range sockFilters {
		if f.op == op && strings.Join(f.values, ",") == strings.Join(values, ",") {
			return i
		}
	}
	t.Fatalf("no filter %s %v", op, values)
	return 0
}

// TestSockMappedAddresses checks what the programs do with the IPv4-mapped
// IPv6 addresses of a dual-stack socket. The family of the socket is
// AF_INET6, so the programs look the address up in the IPv6 networks of the
// filter only: a filter with IPv4 networks alone never matches it, and the
// negations of such a filter always do. The evaluator reads the address as
// IPv4 and refuses it for the family.
func TestSockMappedAddresses(t *testing.T) {
	for _, tc := range []struct {
		op     string
		values []string
		addr   string
		post   bool
	}{
		{"DAddr", []string{"127.0.0.0/8"}, "::ffff:127.0.0.1", false},
		{"NotDAddr", []string{"127.0.0.0/8"}, "::ffff:127.0.0.1", true},
		{"NotDAddr", []string{"127.0.0.0/8"}, "::ffff:10.0.0.1", true},
		{"DAddr", []string{"::/0"}, "::ffff:127.0.0.1", true},
		{"NotDAddr", []string{"::1/128"}, "::ffff:127.0.0.1", true},
		{"DAddr", []string{"127.0.0.0/8", "::1"}, "::ffff:127.0.0.1", false},
		{"DAddr", []string{"127.0.0.0/8", "::1"}, "::1", true},
	} {
		t.Run(tc.op+" "+strings.Join(tc.values, ",")+" "+tc.addr, func(t *testing.T) {
			pol := syntheticPolicy(t, sockPolicy(filterIndex(t, tc.op, tc.values...)))
			machines, rank := loadMachines(t, pol, false)
			if got := programsPost(t, pol, machines, rank, false, 0, socketCall(tc.addr, 8080)); got != tc.post {
				t.Errorf("posted %v, want %v", got, tc.post)
			}
		})
	}
}

// TestSockReversedRange checks that a range of ports written backwards
// stands for the same numbers as the forward one, as the sensor makes the
// map of it.
func TestSockReversedRange(t *testing.T) {
	pol := syntheticPolicy(t, `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: reversed
spec:
  kprobes:
    - call: tcp_connect
      syscall: false
      args:
        - index: 0
          type: sock
      selectors:
        - matchArgs:
            - index: 0
              operator: DPort
              values: ["9090:8079"]
`)
	machines, rank := loadMachines(t, pol, false)
	for port, want := range map[uint32]bool{8078: false, 8079: true, 8080: true, 9090: true, 9091: false, 0: false} {
		if got := programsPost(t, pol, machines, rank, false, 0, socketCall("127.0.0.1", port)); got != want {
			t.Errorf("port %d: posted %v, want %v", port, got, want)
		}
	}
}

// TestSockMultiSharedMaps checks what a policy with several hooks on socket
// filters does under kprobe multi. The sensor numbers the filter maps of
// each hook from zero and loads them into the maps the hooks share, so the
// later hook replaces the map of the earlier one: both hooks filter on what
// the last one asks for. Without kprobe multi each hook has maps of its own.
func TestSockMultiSharedMaps(t *testing.T) {
	pol := syntheticPolicy(t, `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: shared
spec:
  kprobes:
    - call: tcp_connect
      syscall: false
      args:
        - index: 0
          type: sock
      selectors:
        - matchArgs:
            - index: 0
              operator: DPort
              values: ["8080"]
    - call: tcp_connect
      syscall: false
      args:
        - index: 0
          type: sock
      selectors:
        - matchArgs:
            - index: 0
              operator: DPort
              values: ["9090"]
`)
	for _, multi := range []bool{false, true} {
		machines, rank := loadMachines(t, pol, multi)
		for i, wants := range [][2]bool{{true, false}, {false, true}} {
			if multi {
				wants = [2]bool{false, true}
			}
			for j, port := range []uint32{8080, 9090} {
				if got := programsPost(t, pol, machines, rank, multi, i, socketCall("127.0.0.1", port)); got != wants[j] {
					t.Errorf("multi %v: hook %d, port %d: posted %v, want %v", multi, i, port, got, wants[j])
				}
			}
		}
	}
}
