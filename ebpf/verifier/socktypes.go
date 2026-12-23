package verifier

import (
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// socketProgType reports whether t is one of the socket program types whose
// helpers and map use are judged only as far as the oracle shows: sk_skb,
// sk_msg, sk_reuseport, sk_lookup and sock_ops.
func socketProgType(t progs.Type) bool {
	switch t {
	case progs.TypeSKSKB, progs.TypeSKMsg, progs.TypeSKReuseport, progs.TypeSKLookup, progs.TypeSockOps:
		return true
	}
	return false
}

// socketHelpers are the helpers that a socket program type may call and
// that the verifier judges: the ones with no argument but the clock or the
// CPU, which no program type treats differently, the map operations, whose
// socket map rules socketMapUse refines, the timers, and the helpers that the oracle's
// selftests call from these types. Any other helper in these types is left
// unjudged.
var socketHelpers = map[string]bool{
	"map_lookup_elem": true, "map_update_elem": true, "map_delete_elem": true,
	"ktime_get_ns": true, "ktime_get_boot_ns": true, "ktime_get_coarse_ns": true, "jiffies64": true,
	"get_prandom_u32": true, "get_smp_processor_id": true, "get_numa_node_id": true,
	"sk_release": true,
	"timer_init": true, "timer_set_callback": true, "timer_start": true, "timer_cancel": true,
}

// socketTypeHelpers adds the helpers of one program type: bpf_sock_map_update
// and bpf_sock_hash_update change a socket map from a sock_ops program,
// bpf_sk_select_reuseport picks the socket of a reuseport program and
// bpf_sk_assign that of a packet in an sk_lookup program, and
// bpf_getsockopt, which is judged but never accepted, reads an option of the
// socket of a sock_ops program.
var socketTypeHelpers = map[progs.Type]map[string]bool{
	progs.TypeSockOps:     {"sock_map_update": true, "sock_hash_update": true, "getsockopt": true},
	progs.TypeSKReuseport: {"sk_select_reuseport": true},
	progs.TypeSKLookup:    {"sk_assign": true},
}

// socketTypeHelper returns an error wrapping [ErrNotImplemented] for a call
// of helper id in a socket program type that the verifier has no rules for.
func socketTypeHelper(t progs.Type, id int32) error {
	if !socketProgType(t) {
		return nil
	}
	name, ok := ebpf.HelperName(id)
	if ok && (socketHelpers[name] || socketTypeHelpers[t][name]) {
		return nil
	}
	return notImpl("helper %s in %v programs", helperLabel(id), t)
}

// packetWriteUnjudged reports whether a program of type t may write the
// packet directly in a way that the oracle has no verdict for: sk_skb
// programs, which the kernel lets write packet data, but which the oracle
// never did.
func packetWriteUnjudged(t progs.Type) bool { return t == progs.TypeSKSKB }

// socketMapUse judges the use of a socket map or of a map with sockets by
// the helper called name in a socket program type, as far as the oracle's
// verdicts reach, and leaves the rest unjudged:
//
//   - bpf_sock_map_update takes a sockmap, bpf_sock_hash_update a sockhash;
//   - bpf_sk_select_reuseport takes a reuseport socket array, and from Linux
//     5.10 a sockmap or a sockhash;
//   - an sk_skb program may look a socket map up, and an sk_lookup program a
//     sockmap;
//   - a sock_ops, sk_lookup or sk_reuseport program may delete from a socket
//     map, an sk_lookup and an sk_reuseport program may update one, and from
//     Linux 5.10 a sock_ops program may not.
func (w *walker) socketMapUse(helper string, m *MapSpec) error {
	if m == nil {
		return nil
	}
	t := w.p.Type
	switch helper {
	case "sock_map_update":
		if m.Type != maps.TypeSockMap {
			return notImpl("%s with a map of type %d", helper, m.Type)
		}
	case "sock_hash_update":
		if m.Type != maps.TypeSockHash {
			return notImpl("%s with a map of type %d", helper, m.Type)
		}
	case "sk_select_reuseport":
		switch m.Type {
		case maps.TypeReusePortSockArray:
		case maps.TypeSockMap, maps.TypeSockHash:
			if !w.c.since(5, 10) {
				return errf(KindHelper, "cannot pass map_type %d into func %s", m.Type, helperLabel(helperSkSelectReuseport))
			}
		default:
			return notImpl("%s with a map of type %d", helper, m.Type)
		}
	}
	if !socketProgType(t) || m.Type != maps.TypeSockMap && m.Type != maps.TypeSockHash {
		return nil
	}
	switch helper {
	case "map_lookup_elem":
		if t != progs.TypeSKSKB && (t != progs.TypeSKLookup || m.Type != maps.TypeSockMap) {
			return notImpl("lookup in a socket map from %v programs", t)
		}
	case "map_update_elem":
		switch t {
		case progs.TypeSKLookup, progs.TypeSKReuseport:
		case progs.TypeSockOps:
			if w.c.since(5, 10) {
				return errf(KindHelper, "cannot update sockmap in this context")
			}
		default:
			return notImpl("update of a socket map from %v programs", t)
		}
	case "map_delete_elem":
		switch t {
		case progs.TypeSKLookup, progs.TypeSKReuseport, progs.TypeSockOps:
		default:
			return notImpl("delete from a socket map from %v programs", t)
		}
	}
	return nil
}

// helperSkSelectReuseport is the ID of bpf_sk_select_reuseport.
const helperSkSelectReuseport = 82
