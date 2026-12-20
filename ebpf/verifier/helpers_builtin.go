package verifier

import (
	"sync"

	"github.com/tehmaze/bpf/ebpf"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/since"
)

// Short names for the tables below.
const (
	aAny    = ebpf.ArgAnything
	aMap    = ebpf.ArgConstMapPtr
	aKey    = ebpf.ArgPtrToMapKey
	aVal    = ebpf.ArgPtrToMapValue
	aMem    = ebpf.ArgPtrToMem
	aUninit = ebpf.ArgPtrToUninitMem
	aSize   = ebpf.ArgConstSize
	aSizeZ  = ebpf.ArgConstSizeOrZero
	aAlloc  = ebpf.ArgConstAllocSizeOrZero
	aCtx    = ebpf.ArgPtrToCtx
	aFunc   = ebpf.ArgPtrToFunc
	aRel    = ebpf.ArgPtrToAllocMem
)

type helperDef struct {
	name string
	args []ebpf.ArgKind
	ret  ebpf.RetKind
	gpl  bool
}

// builtinDefs holds the prototypes of the helpers the package models, from
// the documentation of include/uapi/linux/bpf.h.
var builtinDefs = []helperDef{
	{"map_lookup_elem", []ebpf.ArgKind{aMap, aKey}, ebpf.RetPtrToMapValueOrNull, false},
	{"map_update_elem", []ebpf.ArgKind{aMap, aKey, aVal, aAny}, ebpf.RetInteger, false},
	{"map_delete_elem", []ebpf.ArgKind{aMap, aKey}, ebpf.RetInteger, false},
	{"map_push_elem", []ebpf.ArgKind{aMap, aVal, aAny}, ebpf.RetInteger, false},
	{"probe_read", []ebpf.ArgKind{aUninit, aSizeZ, aAny}, ebpf.RetInteger, true},
	{"probe_read_str", []ebpf.ArgKind{aUninit, aSizeZ, aAny}, ebpf.RetInteger, true},
	{"probe_read_user", []ebpf.ArgKind{aUninit, aSizeZ, aAny}, ebpf.RetInteger, true},
	{"probe_read_kernel", []ebpf.ArgKind{aUninit, aSizeZ, aAny}, ebpf.RetInteger, true},
	{"probe_read_user_str", []ebpf.ArgKind{aUninit, aSizeZ, aAny}, ebpf.RetInteger, true},
	{"probe_read_kernel_str", []ebpf.ArgKind{aUninit, aSizeZ, aAny}, ebpf.RetInteger, true},
	{"ktime_get_ns", nil, ebpf.RetInteger, false},
	{"ktime_get_boot_ns", nil, ebpf.RetInteger, false},
	{"ktime_get_coarse_ns", nil, ebpf.RetInteger, false},
	{"jiffies64", nil, ebpf.RetInteger, false},
	{"trace_printk", []ebpf.ArgKind{aMem, aSize, aAny, aAny, aAny}, ebpf.RetInteger, true},
	{"get_prandom_u32", nil, ebpf.RetInteger, false},
	{"get_smp_processor_id", nil, ebpf.RetInteger, false},
	{"get_numa_node_id", nil, ebpf.RetInteger, false},
	{"skb_store_bytes", []ebpf.ArgKind{aCtx, aAny, aMem, aSize, aAny}, ebpf.RetInteger, false},
	{"l3_csum_replace", []ebpf.ArgKind{aCtx, aAny, aAny, aAny, aAny}, ebpf.RetInteger, false},
	{"l4_csum_replace", []ebpf.ArgKind{aCtx, aAny, aAny, aAny, aAny}, ebpf.RetInteger, false},
	{"tail_call", []ebpf.ArgKind{aCtx, aMap, aAny}, ebpf.RetVoid, false},
	{"clone_redirect", []ebpf.ArgKind{aCtx, aAny, aAny}, ebpf.RetInteger, false},
	{"get_current_pid_tgid", nil, ebpf.RetInteger, false},
	{"get_current_uid_gid", nil, ebpf.RetInteger, false},
	{"get_current_comm", []ebpf.ArgKind{aUninit, aSize}, ebpf.RetInteger, false},
	{"get_current_task", nil, ebpf.RetInteger, true},
	{"get_current_cgroup_id", nil, ebpf.RetInteger, false},
	{"get_cgroup_classid", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"skb_vlan_push", []ebpf.ArgKind{aCtx, aAny, aAny}, ebpf.RetInteger, false},
	{"skb_vlan_pop", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"skb_get_tunnel_key", []ebpf.ArgKind{aCtx, aUninit, aSize, aAny}, ebpf.RetInteger, false},
	{"skb_set_tunnel_key", []ebpf.ArgKind{aCtx, aMem, aSize, aAny}, ebpf.RetInteger, false},
	{"perf_event_read", []ebpf.ArgKind{aMap, aAny}, ebpf.RetInteger, false},
	{"perf_event_output", []ebpf.ArgKind{aCtx, aMap, aAny, aMem, aSize}, ebpf.RetInteger, true},
	{"redirect", []ebpf.ArgKind{aAny, aAny}, ebpf.RetInteger, false},
	{"redirect_map", []ebpf.ArgKind{aMap, aAny, aAny}, ebpf.RetInteger, false},
	{"get_route_realm", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"skb_load_bytes", []ebpf.ArgKind{aCtx, aAny, aUninit, aSize}, ebpf.RetInteger, false},
	{"get_stackid", []ebpf.ArgKind{aCtx, aMap, aAny}, ebpf.RetInteger, true},
	{"csum_diff", []ebpf.ArgKind{aMem, aSizeZ, aMem, aSizeZ, aAny}, ebpf.RetInteger, false},
	{"skb_change_proto", []ebpf.ArgKind{aCtx, aAny, aAny}, ebpf.RetInteger, false},
	{"skb_change_type", []ebpf.ArgKind{aCtx, aAny}, ebpf.RetInteger, false},
	{"skb_change_head", []ebpf.ArgKind{aCtx, aAny, aAny}, ebpf.RetInteger, false},
	{"skb_change_tail", []ebpf.ArgKind{aCtx, aAny, aAny}, ebpf.RetInteger, false},
	{"skb_pull_data", []ebpf.ArgKind{aCtx, aAny}, ebpf.RetInteger, false},
	{"skb_adjust_room", []ebpf.ArgKind{aCtx, aAny, aAny, aAny}, ebpf.RetInteger, false},
	{"skb_ecn_set_ce", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"get_hash_recalc", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"set_hash_invalid", []ebpf.ArgKind{aCtx}, ebpf.RetVoid, false},
	{"set_hash", []ebpf.ArgKind{aCtx, aAny}, ebpf.RetInteger, false},
	{"get_socket_cookie", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"get_socket_uid", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"xdp_adjust_head", []ebpf.ArgKind{aCtx, aAny}, ebpf.RetInteger, false},
	{"xdp_adjust_meta", []ebpf.ArgKind{aCtx, aAny}, ebpf.RetInteger, false},
	{"xdp_adjust_tail", []ebpf.ArgKind{aCtx, aAny}, ebpf.RetInteger, false},
	{"ringbuf_output", []ebpf.ArgKind{aMap, aMem, aSize, aAny}, ebpf.RetInteger, false},
	{"ringbuf_reserve", []ebpf.ArgKind{aMap, aAlloc, aAny}, ebpf.RetPtrToAllocMemOrNull, false},
	{"ringbuf_submit", []ebpf.ArgKind{aRel, aAny}, ebpf.RetVoid, false},
	{"ringbuf_discard", []ebpf.ArgKind{aRel, aAny}, ebpf.RetVoid, false},
	{"for_each_map_elem", []ebpf.ArgKind{aMap, aFunc, aAny, aAny}, ebpf.RetInteger, false},
	{"loop", []ebpf.ArgKind{aAny, aFunc, aAny, aAny}, ebpf.RetInteger, false},
}

// changesPacket names the helpers that may move or rewrite packet data,
// which makes every packet pointer stale.
var changesPacket = map[string]bool{
	"skb_store_bytes": true, "l3_csum_replace": true, "l4_csum_replace": true,
	"clone_redirect": true, "skb_vlan_push": true, "skb_vlan_pop": true,
	"skb_change_proto": true, "skb_change_head": true, "skb_change_tail": true,
	"skb_pull_data": true, "skb_adjust_room": true, "skb_ecn_set_ce": true,
	"xdp_adjust_head": true, "xdp_adjust_meta": true, "xdp_adjust_tail": true,
	"lwt_push_encap": true, "lwt_seg6_store_bytes": true, "lwt_seg6_adjust_srh": true,
	"lwt_seg6_action": true, "msg_pull_data": true, "msg_push_data": true, "msg_pop_data": true,
}

// builtinTable is the fallback prototypes by helper ID, for the helpers that
// [ebpf.HelperPrototype] does not describe yet.
type builtinTable map[int32]ebpf.HelperProto

func (t builtinTable) Helper(id int32) (ebpf.HelperProto, bool) {
	p, ok := t[id]
	return p, ok
}

var builtinHelpers = sync.OnceValue(func() builtinTable {
	t := builtinTable{}
	for _, d := range builtinDefs {
		e, ok := since.ByName(since.Helpers, d.name)
		if !ok {
			continue
		}
		p := ebpf.HelperProto{ID: int32(e.ID), Name: d.name, Ret: d.ret, GPLOnly: d.gpl}
		copy(p.Args[:], d.args)
		if d.name == "ringbuf_submit" || d.name == "ringbuf_discard" {
			p.Releases = 1
		}
		t[p.ID] = p
	}
	return t
})

// helper looks a helper prototype up: in the configured table, else in
// package ebpf, else in the fallback table.
func (c *config) helper(id int32) (ebpf.HelperProto, bool) {
	if c.helpers != nil {
		return c.helpers.Helper(id)
	}
	if p, ok := ebpf.HelperPrototype(id); ok {
		return p, true
	}
	return builtinHelpers().Helper(id)
}

// mapAllowed reports whether the helper may be given a map of type t, as the
// kernel's map and helper compatibility check decides it.
func mapAllowed(helper string, t maps.Type) bool {
	switch helper {
	case "tail_call":
		return t == maps.TypeProgArray
	case "perf_event_read", "perf_event_output":
		return t == maps.TypePerfEventArray
	case "get_stackid":
		return t == maps.TypeStackTrace
	case "ringbuf_output", "ringbuf_reserve":
		return t == maps.TypeRingBuf
	case "redirect_map":
		switch t {
		case maps.TypeDevMap, maps.TypeDevMapHash, maps.TypeCPUMap, maps.TypeXSKMap:
			return true
		}
		return false
	case "map_lookup_elem", "map_update_elem", "map_delete_elem", "map_push_elem":
		switch t {
		case maps.TypeProgArray, maps.TypePerfEventArray, maps.TypeRingBuf, maps.TypeStackTrace:
			return false
		}
	}
	return true
}
