package main

import (
	"fmt"
	"strings"

	"github.com/tehmaze/bpf/ebpf/object"
)

// setting is one load-time constant of a Cilium object: the name of its
// variable without the "__config_" prefix, and its value.
type setting struct {
	name  string
	value any
}

// switchable is a constant that Cilium's verifier test turns on in some
// loads and off in others, with the value each way.
type switchable struct {
	name    string
	on, off any
}

// ciliumLoads is how the load-time constants of Cilium's verifier
// complexity test (pkg/datapath/loader, v1.20.6) set up each object: the
// constants every load sets, those it turns on one after the other,
// starting from none ("increment"), and those it tries both ways
// ("permute"). Constants it leaves alone keep the defaults in the object.
type ciliumLoads struct {
	always    []setting
	increment []switchable
	permute   []switchable
}

// ciliumNode are the constants that every Cilium program gets.
var ciliumNode = []setting{
	{"enable_bpf_host_routing", true},
	{"lb_selection_per_service", true},
	{"tracing_ip_option_type", uint8(1)},
	{"debug_lb", true},
	{"events_map_rate_limit", uint32(1000)},
	{"enable_identity_mark", true},
}

func onOff(name string) switchable { return switchable{name, true, false} }

// ciliumPrograms are the loads of each Cilium program, by the object name's
// prefix.
var ciliumPrograms = map[string]ciliumLoads{
	"bpf_lxc": {
		always: append(append([]setting(nil), ciliumNode...),
			setting{"allow_icmp_frag_needed", true}, setting{"enable_icmp_rule", true},
			setting{"enable_conntrack_accounting", true}, setting{"enable_ipv4_fragments", true},
			setting{"enable_ipv6_fragments", true}, setting{"enable_arp_responder", true},
			setting{"enable_netkit", false}),
		increment: []switchable{onOff("policy_deny_response_enabled"), onOff("hybrid_routing_enabled")},
		permute:   []switchable{onOff("enable_lrp")},
	},
	"bpf_host": {
		always: append(append([]setting(nil), ciliumNode...),
			setting{"allow_icmp_frag_needed", true}, setting{"enable_icmp_rule", true},
			setting{"enable_conntrack_accounting", true}, setting{"enable_ipv4_fragments", true},
			setting{"enable_ipv6_fragments", true}, setting{"enable_l2_announcements", true}),
		increment: []switchable{onOff("policy_deny_response_enabled"), onOff("enable_remote_node_masquerade"),
			{"eth_header_length", uint8(0), uint8(14)}, onOff("hybrid_routing_enabled")},
	},
	"bpf_overlay": {
		always: append(append([]setting(nil), ciliumNode...), setting{"enable_conntrack_accounting", true}),
	},
	"bpf_sock": {
		always: append(append([]setting(nil), ciliumNode...),
			setting{"enable_ipv4_fragments", true}, setting{"enable_ipv6_fragments", true}),
		permute: []switchable{onOff("enable_lrp")},
	},
	"bpf_wireguard": {
		always: append(append([]setting(nil), ciliumNode...), setting{"enable_conntrack_accounting", true},
			setting{"enable_ipv4_fragments", true}, setting{"enable_ipv6_fragments", true}),
	},
	"bpf_xdp": {
		always: append(append([]setting(nil), ciliumNode...), setting{"enable_conntrack_accounting", true},
			setting{"enable_ipv4_fragments", true}, setting{"enable_ipv6_fragments", true}),
		increment: []switchable{onOff("enable_xdp_prefilter")},
	},
}

// ciliumProgram returns the loads of the Cilium object base, a name such as
// "bpf_host_510_1.o".
func ciliumProgram(base string) (ciliumLoads, bool) {
	for prefix, l := range ciliumPrograms {
		if strings.HasPrefix(base, prefix+"_") {
			return l, true
		}
	}
	return ciliumLoads{}, false
}

// loads returns the constants of each load, in the test's order: for each
// way of the permuted constants, the increments from none to all.
func (l ciliumLoads) loads() [][]setting {
	var out [][]setting
	for p := range 1 << len(l.permute) {
		for inc := range len(l.increment) + 1 {
			s := append([]setting(nil), l.always...)
			for i, sw := range l.increment {
				s = append(s, sw.pick(i < inc))
			}
			for i, sw := range l.permute {
				s = append(s, sw.pick(p&(1<<i) != 0))
			}
			out = append(out, s)
		}
	}
	return out
}

func (s switchable) pick(on bool) setting {
	if on {
		return setting{s.name, s.on}
	}
	return setting{s.name, s.off}
}

// apply sets the constants on c. A constant the object lacks is an error.
func apply(c *object.Collection, s []setting) error {
	for _, x := range s {
		v, err := c.Variable("__config_" + x.name)
		if err != nil {
			return err
		}
		if err := v.Set(x.value); err != nil {
			return err
		}
	}
	return nil
}

// describe lists the constants that a load turns on or changes from what
// every load sets, for the notes.
func describe(l ciliumLoads, s []setting) string {
	var parts []string
	for _, x := range s[len(l.always):] {
		parts = append(parts, fmt.Sprintf("%s=%v", x.name, x.value))
	}
	return strings.Join(parts, ",")
}
