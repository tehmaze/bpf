package tracingpolicy

import (
	"strings"
	"testing"
)

// The programs of Tetragon look an address up by the family of the socket
// and do not unmap IPv4-mapped IPv6 addresses (testdata/oracle
// sock-mapped-addr).
func TestSockMappedAddresses(t *testing.T) {
	mapped := Sock{Family: "AF_INET6", Protocol: "IPPROTO_TCP", Saddr: "::ffff:127.0.0.1", Daddr: "::ffff:127.0.0.1", Dport: 8080}
	dotted := mapped
	dotted.Saddr, dotted.Daddr = "127.0.0.1", "127.0.0.1"
	plain4 := Sock{Family: "AF_INET", Protocol: "IPPROTO_TCP", Saddr: "127.0.0.1", Daddr: "127.0.0.1", Dport: 8080}
	plain6 := Sock{Family: "AF_INET6", Protocol: "IPPROTO_TCP", Saddr: "::1", Daddr: "::1", Dport: 8080}

	for _, tt := range []struct {
		name string
		op   Operator
		vals []string
		obs  Sock
		want bool
		note string
	}{
		{"v4 network does not match a mapped address", OpDAddr, []string{"127.0.0.0/8"}, mapped, false, "IPv4-mapped"},
		{"v4 network negated matches a mapped address", OpNotDAddr, []string{"127.0.0.0/8"}, mapped, true, "IPv4-mapped"},
		{"the export prints a mapped address in dotted form", OpDAddr, []string{"127.0.0.0/8"}, dotted, false, "IPv4-mapped"},
		{"any v6 network matches a mapped address", OpDAddr, []string{"::/0"}, mapped, true, "IPv4-mapped"},
		{"a mapped network is a v6 network", OpDAddr, []string{"::ffff:127.0.0.0/104"}, mapped, true, "IPv4-mapped"},
		{"a mapped network misses a plain v6 address", OpDAddr, []string{"::ffff:127.0.0.0/104"}, plain6, false, ""},
		{"a mapped network misses an IPv4 socket", OpDAddr, []string{"::ffff:127.0.0.0/104"}, plain4, false, "no network of this address family"},
		{"saddr is mapped too", OpSAddr, []string{"127.0.0.0/8"}, mapped, false, "IPv4-mapped"},
		{"v4 network matches an IPv4 socket", OpDAddr, []string{"127.0.0.0/8"}, plain4, true, ""},
		{"v6 address matches a v6 socket", OpDAddr, []string{"127.0.0.0/8", "::1"}, plain6, true, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := oneArg(t, "sock", af(0, tt.op, tt.vals...), vSock(tt.obs))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v\n%s", got, tt.want, explainString(v))
			}

			if ex := explainString(v); !strings.Contains(ex, tt.note) {
				t.Errorf("explanation lacks %q\n%s", tt.note, ex)
			}

			if tt.note == "" && strings.Contains(explainString(v), "IPv4-mapped") {
				t.Errorf("unexpected note\n%s", explainString(v))
			}
		})
	}
}

// Tetragon swaps the bounds of a range that is written backwards
// (testdata/oracle sock-reversed-range).
func TestSockReversedRange(t *testing.T) {
	tcp := func(dport uint32) Sock {
		return Sock{Family: "AF_INET", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT", Saddr: "127.0.0.1", Daddr: "127.0.0.1", Dport: dport}
	}

	for _, tt := range []struct {
		name string
		op   Operator
		vals []string
		obs  Sock
		want bool
	}{
		{"dport below", OpDPort, []string{"9090:8079"}, tcp(8078), false},
		{"dport low end", OpDPort, []string{"9090:8079"}, tcp(8079), true},
		{"dport inside", OpDPort, []string{"9090:8079"}, tcp(8080), true},
		{"dport high end", OpDPort, []string{"9090:8079"}, tcp(9090), true},
		{"dport above", OpDPort, []string{"9090:8079"}, tcp(9091), false},
		{"notdport inside", OpNotDPort, []string{"9090:8079"}, tcp(8080), false},
		{"notdport above", OpNotDPort, []string{"9090:8079"}, tcp(9091), true},
		{"protocol", OpProtocol, []string{"17:6"}, tcp(1), true},
		{"family", OpFamily, []string{"10:2"}, tcp(1), true},
		{"state", OpState, []string{"3:1"}, tcp(1), true},
		{"state outside", OpState, []string{"12:10"}, tcp(1), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := oneArg(t, "sock", af(0, tt.op, tt.vals...), vSock(tt.obs))
			if got := v.Selector == 0; got != tt.want {
				t.Errorf("matched = %v, want %v\n%s", got, tt.want, explainString(v))
			}

			if ex := explainString(v); !strings.Contains(ex, "swaps the bounds") {
				t.Errorf("no note about the swapped range\n%s", ex)
			}
		})
	}

	v := oneArg(t, "sock", af(0, OpDPort, "8079:9090"), vSock(tcp(8080)))
	if ex := explainString(v); strings.Contains(ex, "swaps the bounds") {
		t.Errorf("note for a range in order\n%s", ex)
	}
}

// Under kprobe-multi the filter maps of the hooks are numbered from zero in
// maps they share, and the last hook that has a map with an ID decides it
// (testdata/oracle sock-multi-shared-maps).
func TestSockSharedMapsUnderKprobeMulti(t *testing.T) {
	sockArgs := []Arg{arg(0, "sock")}
	hook := func(call, port, addr string) *Hook {
		return kprobe(call, sockArgs,
			argSel(nil, af(0, OpDPort, port)),
			argSel(nil, af(0, OpDAddr, addr)))
	}

	pol := policyOf("p", hook("tcp_connect", "8080", "127.0.0.1/32"), hook("tcp_close", "9090", "127.0.0.2/32"))

	sock := func(daddr string, dport uint32) Value {
		return vSock(Sock{Family: "AF_INET", Protocol: "IPPROTO_TCP", Saddr: "127.0.0.1", Daddr: daddr, Dport: dport})
	}

	for _, tt := range []struct {
		name  string
		multi bool
		daddr string
		dport uint32
		want  bool
	}{
		{"multi: own port is replaced", true, "127.0.0.1", 8080, false},
		{"multi: own address is replaced", true, "127.0.0.2", 8080, true},
		{"multi: the later hook's port", true, "127.0.0.1", 9090, true},
		{"multi: both of the later hook", true, "127.0.0.2", 9090, true},
		{"single: own port", false, "127.0.0.3", 8080, true},
		{"single: own address", false, "127.0.0.1", 7000, true},
		{"single: the later hook's port is not its own", false, "127.0.0.3", 9090, false},
		{"single: the later hook's address is not its own", false, "127.0.0.2", 7000, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, err := NewEvaluatorOptions(pol, EvalOptions{NoKprobeMulti: !tt.multi})
			if err != nil {
				t.Fatal(err)
			}

			v, err := e.Evaluate(kev("tcp_connect", sock(tt.daddr, tt.dport)))
			if err != nil {
				t.Fatal(err)
			}

			if got := v.Posted; got != tt.want {
				t.Errorf("posted = %v, want %v\n%s", got, tt.want, explainString(v))
			}

			replaced := strings.Contains(explainString(v), "were replaced by those of spec.kprobes[1]")
			if replaced != tt.multi {
				t.Errorf("note about the replaced values = %v, want %v\n%s", replaced, tt.multi, explainString(v))
			}
		})
	}
}

// Hooks that ask for the same values lose nothing to each other, and a hook
// whose IDs nobody else takes keeps its maps.
func TestSockSharedMapsKeptWhenEqualOrAlone(t *testing.T) {
	sockArgs := []Arg{arg(0, "sock")}
	pol := policyOf("p",
		kprobe("tcp_connect", sockArgs, argSel(nil, af(0, OpDPort, "8080"))),
		kprobe("tcp_close", sockArgs, argSel(nil, af(0, OpDPort, "8080")), argSel(nil, af(0, OpDPort, "9090"))),
		kprobe("tcp_sendmsg", sockArgs, argSel(nil, af(0, OpDAddr, "127.0.0.1"))))

	e, err := NewEvaluator(pol)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		fn    string
		dport uint32
		want  bool
	}{
		{"tcp_connect", 8080, true},
		{"tcp_connect", 9090, false},
	} {
		v, err := e.Evaluate(kev(tt.fn, vSock(Sock{Family: "AF_INET", Daddr: "127.0.0.1", Dport: tt.dport})))
		if err != nil {
			t.Fatal(err)
		}

		if v.Posted != tt.want {
			t.Errorf("%s port %d: posted = %v, want %v\n%s", tt.fn, tt.dport, v.Posted, tt.want, explainString(v))
		}

		if strings.Contains(explainString(v), "were replaced") {
			t.Errorf("unexpected note\n%s", explainString(v))
		}
	}
}
