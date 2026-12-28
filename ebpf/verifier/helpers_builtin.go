package verifier

import (
	"slices"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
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
	aMemZ   = ebpf.ArgPtrToMemOrNull
	aStr    = ebpf.ArgPtrToConstStr
	aLong   = ebpf.ArgPtrToLong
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
	{"sk_lookup_tcp", []ebpf.ArgKind{aCtx, aMem, aSize, aAny, aAny}, ebpf.RetPtrToSocketOrNull, false},
	{"sk_lookup_udp", []ebpf.ArgKind{aCtx, aMem, aSize, aAny, aAny}, ebpf.RetPtrToSocketOrNull, false},
	{"skc_lookup_tcp", []ebpf.ArgKind{aCtx, aMem, aSize, aAny, aAny}, ebpf.RetPtrToSocketOrNull, false},
	{"map_update_elem", []ebpf.ArgKind{aMap, aKey, aVal, aAny}, ebpf.RetInteger, false},
	{"map_delete_elem", []ebpf.ArgKind{aMap, aKey}, ebpf.RetInteger, false},
	{"map_push_elem", []ebpf.ArgKind{aMap, aVal, aAny}, ebpf.RetInteger, false},
	{"task_pt_regs", []ebpf.ArgKind{ebpf.ArgPtrToBTFID}, ebpf.RetPtrToBTFID, true},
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

	// Both ask whether something is in the cgroup at an index of a cgroup
	// array: the current task, or the socket of the packet.
	{"current_task_under_cgroup", []ebpf.ArgKind{aMap, aAny}, ebpf.RetInteger, false},
	{"skb_under_cgroup", []ebpf.ArgKind{aCtx, aMap, aAny}, ebpf.RetInteger, false},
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
	{"snprintf", []ebpf.ArgKind{aMemZ, aSizeZ, aStr, aMemZ, aSizeZ}, ebpf.RetInteger, true},
	{"strncmp", []ebpf.ArgKind{aMem, aSize, aStr}, ebpf.RetInteger, false},
	{"sock_map_update", []ebpf.ArgKind{aCtx, aMap, aKey, aAny}, ebpf.RetInteger, false},
	{"sock_hash_update", []ebpf.ArgKind{aCtx, aMap, aKey, aAny}, ebpf.RetInteger, false},
	{"sk_select_reuseport", []ebpf.ArgKind{aCtx, aMap, aKey, aAny}, ebpf.RetInteger, false},
	{"getsockopt", []ebpf.ArgKind{aCtx, aAny, aAny, aUninit, aSize}, ebpf.RetInteger, false},

	// The sysctl helpers of cgroup_sysctl programs: the context, a buffer
	// whose size is a known value above zero, and for get_name a flags word.
	// set_new_value reads its buffer, the others fill theirs.
	{"sysctl_get_name", []ebpf.ArgKind{aCtx, aUninit, aSize, aAny}, ebpf.RetInteger, false},
	{"sysctl_get_current_value", []ebpf.ArgKind{aCtx, aUninit, aSize}, ebpf.RetInteger, false},
	{"sysctl_get_new_value", []ebpf.ArgKind{aCtx, aUninit, aSize}, ebpf.RetInteger, false},
	{"sysctl_set_new_value", []ebpf.ArgKind{aCtx, aMem, aSize}, ebpf.RetInteger, false},

	// The helpers of syscall programs. The oracle's programs pass each of
	// them a constant size and initialised stack memory; bpf_sys_bpf takes
	// the attribute union and its size, bpf_btf_find_by_name_kind a name
	// with its length, a kind and flags.
	{"sys_bpf", []ebpf.ArgKind{aAny, aMem, aSize}, ebpf.RetInteger, false},
	{"sys_close", []ebpf.ArgKind{aAny}, ebpf.RetInteger, false},
	{"btf_find_by_name_kind", []ebpf.ArgKind{aMem, aSize, aAny, aAny}, ebpf.RetInteger, false},

	// kallsyms_lookup_name reads a name of any length and stores the
	// address through a pointer to eight bytes.
	{"kallsyms_lookup_name", []ebpf.ArgKind{aMem, aSizeZ, aAny, aLong}, ebpf.RetInteger, false},

	// strtol and strtoul read a string, take the base in the flags and
	// store the number through a pointer to eight bytes.
	{"strtol", []ebpf.ArgKind{aMem, aSize, aAny, aLong}, ebpf.RetInteger, false},
	{"strtoul", []ebpf.ArgKind{aMem, aSize, aAny, aLong}, ebpf.RetInteger, false},

	// The length and the contents of an XDP packet, which may lie in
	// several buffers. Neither moves the packet.
	{"xdp_get_buff_len", []ebpf.ArgKind{aCtx}, ebpf.RetInteger, false},
	{"xdp_load_bytes", []ebpf.ArgKind{aCtx, aAny, aUninit, aSize}, ebpf.RetInteger, false},
}

// changesPacket names the helpers that may move or rewrite packet data,
// which makes every packet pointer stale, the end pointer included.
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

// reviewedHelpers names the helpers whose prototype in package ebpf the
// verifier takes as it is: the walk has the rules their arguments and
// results need, and the oracle checked them. Package ebpf adds prototypes
// for its interpreter; a helper outside this list is judged only once the
// verifier has rules for it.
var reviewedHelpers = map[string]bool{
	"map_lookup_elem": true, "map_update_elem": true, "map_delete_elem": true, "probe_read": true,
	"ktime_get_ns": true, "trace_printk": true, "get_prandom_u32": true, "get_smp_processor_id": true,
	"skb_store_bytes": true, "tail_call": true, "get_current_pid_tgid": true, "get_current_uid_gid": true,
	"get_current_comm": true, "perf_event_output": true, "skb_load_bytes": true, "get_stackid": true,
	"csum_diff": true, "get_current_task": true, "probe_write_user": true, "xdp_adjust_head": true,
	"probe_read_str": true, "xdp_adjust_meta": true, "override_return": true, "xdp_adjust_tail": true,
	"get_stack": true, "get_current_cgroup_id": true, "sk_lookup_tcp": true, "sk_lookup_udp": true,
	"map_push_elem": true, "map_pop_elem": true, "map_peek_elem": true, "skc_lookup_tcp": true,
	"send_signal": true, "probe_read_user": true, "probe_read_kernel": true, "probe_read_user_str": true,
	"probe_read_kernel_str": true, "send_signal_thread": true, "jiffies64": true,
	"get_ns_current_pid_tgid": true, "ktime_get_boot_ns": true, "seq_write": true, "ringbuf_output": true,
	"ringbuf_reserve": true, "ringbuf_submit": true, "ringbuf_discard": true, "ringbuf_query": true,
	"copy_from_user": true, "per_cpu_ptr": true, "this_cpu_ptr": true, "task_storage_get": true,
	"task_storage_delete": true, "get_current_task_btf": true, "ima_inode_hash": true,
	"for_each_map_elem": true, "get_func_ip": true, "get_attach_cookie": true, "loop": true,
	"get_func_arg": true, "get_func_ret": true, "get_func_arg_cnt": true, "ima_file_hash": true,
	"map_lookup_percpu_elem": true,
	"csum_update":            true, "skb_load_bytes_relative": true, "sk_storage_get": true, "sk_storage_delete": true,
	"get_netns_cookie": true, "check_mtu": true, "get_retval": true, "set_retval": true, "xdp_store_bytes": true,
	"get_task_stack": true, "d_path": true, "find_vma": true, "copy_from_user_task": true,
	"fib_lookup": true, "redirect_neigh": true, "redirect_peer": true, "skb_get_tunnel_opt": true, "skb_set_tunnel_opt": true,
}

// helper looks a helper prototype up: in the configured table, else in
// package ebpf when the helper is reviewed, else in the fallback table.
func (c *config) helper(id int32) (ebpf.HelperProto, bool) {
	if c.helpers != nil {
		return c.helpers.Helper(id)
	}
	if p, ok := ebpf.HelperPrototype(id); ok && reviewedHelpers[p.Name] {
		return p, true
	}
	return builtinHelpers().Helper(id)
}

// packetHelpers tells whether a helper takes packet memory for the memory
// that it reads or fills, a map key or value included. The answer is the same
// on every kernel of the oracle and in every program type that has packet
// pointers and the helper. A helper that is missing here is one that the
// oracle never gave a packet pointer.
var packetHelpers = map[string]bool{
	"map_lookup_elem": true, "map_update_elem": true, "map_delete_elem": true, "map_push_elem": true,
	"map_lookup_percpu_elem": true, "csum_diff": true,
	"sk_lookup_tcp": true, "sk_lookup_udp": true, "skc_lookup_tcp": true,

	"map_pop_elem": false, "map_peek_elem": false, "ringbuf_output": false, "perf_event_output": false,
	"probe_read": false, "probe_read_str": false, "probe_read_user": false, "probe_read_kernel": false,
	"probe_read_user_str": false, "probe_read_kernel_str": false, "trace_printk": false,
	"get_current_comm": false, "get_ns_current_pid_tgid": false, "strtol": false, "strtoul": false,
	"skb_store_bytes": false, "skb_load_bytes": false, "skb_load_bytes_relative": false,
	"skb_get_tunnel_key": false, "skb_set_tunnel_key": false, "skb_get_tunnel_opt": false,
	"skb_set_tunnel_opt": false, "xdp_load_bytes": false, "xdp_store_bytes": false,
	"fib_lookup": false, "redirect_neigh": false, "check_mtu": false, "dynptr_read": false, "dynptr_write": false,
}

// packetArg judges a pointer to packet memory given to the helper called
// name as memory; any other pointer passes.
func packetArg(name string, r *regState) error {
	if r.Type != PtrToPacket && r.Type != PtrToPacketMeta {
		return nil
	}
	takes, known := packetHelpers[name]
	switch {
	case !known:
		return notImpl("packet memory passed to helper %s", name)
	case !takes:
		return errf(KindMemAccess, "helper access to the packet is not allowed")
	}
	return nil
}

// helperTypes lists the program types that may call a helper, for the
// helpers that only a few of them have. The oracle's kernels refuse the call
// in every other type that it tried; one that it did not try is left
// unjudged.
var helperTypes = map[string][]progs.Type{
	"fib_lookup":         {progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeXDP},
	"redirect_neigh":     {progs.TypeSchedCLS, progs.TypeSchedACT},
	"redirect_peer":      {progs.TypeSchedCLS, progs.TypeSchedACT},
	"skb_get_tunnel_opt": {progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeLWTXmit},
	"skb_set_tunnel_opt": {progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeLWTXmit},
	"sk_assign":          {progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeSKLookup},
	"xdp_get_buff_len":   {progs.TypeXDP},
	"xdp_load_bytes":     {progs.TypeXDP},
}

// helperTypeUnjudged reports whether the oracle has no verdict on a call of
// the helper called name in a program of type t that typeDeniesHelper left
// alone.
func helperTypeUnjudged(t progs.Type, name string) bool {
	types, ok := helperTypes[name]
	return ok && t != progs.TypeUnspec && !slices.Contains(types, t)
}

// helperRule restricts a helper to the program types of the kernel that has
// it. The prototype tables name no program type, so the rules cover the
// restrictions that the oracle's kernels showed.
type helperRule struct {
	// denied lists the program types that may not call the helper.
	denied []progs.Type

	// onlyFrom lists program types that may call the helper only from the
	// given kernel on.
	onlyFrom map[progs.Type]bpf.KernelVersion
}

// helperRules is keyed by helper name.
var helperRules = map[string]helperRule{
	// The coarse clock is a networking helper: the tracing program types
	// have the other clocks only.
	"ktime_get_coarse_ns": {denied: []progs.Type{
		progs.TypeKprobe, progs.TypeTracepoint, progs.TypeRawTracepoint, progs.TypePerfEvent,
	}},

	// cgroup_sock programs have the socket cookie from the 5.10 kernel on.
	"get_socket_cookie": {onlyFrom: map[progs.Type]bpf.KernelVersion{
		progs.TypeCgroupSock: {Major: 5, Minor: 10},
	}},
}

// helperAllowed reports whether a program of type t may call the helper
// called name, as far as helperRules knows.
func (c *config) helperAllowed(t progs.Type, name string) bool {
	r, ok := helperRules[name]
	if !ok {
		return true
	}
	if slices.Contains(r.denied, t) {
		return false
	}
	if from, ok := r.onlyFrom[t]; ok {
		v := c.features.Kernel()
		return v.IsZero() || v.AtLeast(from)
	}
	return true
}

// holdsValues reports the map types whose elements a program looks up, sets
// and deletes by key. The socket maps are among them, with rules of their own:
// see [config.mapHelperAllowed].
func holdsValues(t maps.Type) bool {
	switch t {
	case maps.TypeHash, maps.TypeArray, maps.TypePerCPUHash, maps.TypePerCPUArray, maps.TypeLRUHash, maps.TypeLRUPerCPUHash,
		maps.TypeLPMTrie, maps.TypeRHash, maps.TypeSockMap, maps.TypeSockHash:
		return true
	}
	return false
}

// mapAllowed reports whether the helper may be given a map of type t, as the
// kernel's map and helper compatibility check decides it.
func mapAllowed(helper string, t maps.Type) bool {
	if isCgroupStorage(t) {
		return false
	}
	// A cgroup array and the helpers that take one go with each other only.
	underCgroup := helper == "current_task_under_cgroup" || helper == "skb_under_cgroup"
	if underCgroup || t == maps.TypeCgroupArray {
		return underCgroup && t == maps.TypeCgroupArray
	}
	switch helper {
	case "tail_call":
		return t == maps.TypeProgArray
	case "sk_storage_get", "sk_storage_delete":
		return t == maps.TypeSkStorage
	case "task_storage_get", "task_storage_delete":
		return t == maps.TypeTaskStorage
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
	case "map_lookup_elem":
		switch t {
		case maps.TypeArrayOfMaps, maps.TypeHashOfMaps, maps.TypeDevMap, maps.TypeDevMapHash, maps.TypeXSKMap:
			return true
		}
		return holdsValues(t)
	case "map_update_elem", "map_delete_elem":
		return holdsValues(t)
	case "map_push_elem", "map_peek_elem":
		return t == maps.TypeQueue || t == maps.TypeStack || t == maps.TypeBloomFilter
	case "map_pop_elem":
		return t == maps.TypeQueue || t == maps.TypeStack
	case "map_lookup_percpu_elem":
		return t == maps.TypePerCPUArray || t == maps.TypePerCPUHash || t == maps.TypeLRUPerCPUHash
	}
	return true
}
