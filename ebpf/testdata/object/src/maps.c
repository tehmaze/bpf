/* maps.c: every map definition style in one object.
 * Covers a legacy struct bpf_map_def map in SEC("maps"); BTF-defined maps in
 * SEC(".maps"): array, hash with struct key and value, percpu array, LRU hash
 * and ringbuf; a prog array with initial values pointing at two tail-call
 * targets in this file; and an array of maps with an inner map template. The
 * entry program looks up, updates and submits to a ringbuf, then tail-calls. */
#include "bpf.h"

struct bpf_map_def {
	unsigned int type;
	unsigned int key_size;
	unsigned int value_size;
	unsigned int max_entries;
	unsigned int map_flags;
};

struct flow_key {
	__u32 src;
	__u32 dst;
};

struct flow_val {
	__u64 packets;
	__u64 bytes;
};

struct event {
	__u32 pid;
	__u32 value;
};

struct bpf_map_def SEC("maps") legacy_hash = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = 4,
	.value_size = 8,
	.max_entries = 16,
	.map_flags = 0,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
} percpu_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32);
	__type(key, __u32);
	__type(value, __u64);
} recent SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} events SEC(".maps");

/* Tail-call targets. They are in the prog array below. */
SEC("xdp") int tail_a(void *ctx) { return 1; }
SEC("xdp") int tail_b(void *ctx) { return 2; }

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__array(values, int(void *));
} jumps SEC(".maps") = {
	.values = {
		[0] = (void *)&tail_a,
		[1] = (void *)&tail_b,
	},
};

/* Inner map template: each slot of the outer map holds one of these. */
struct inner_map {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} inner_map1 SEC(".maps"), inner_map2 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 3);
	__type(key, __u32);
	__array(values, struct inner_map);
} outer_maps SEC(".maps") = {
	.values = {
		[0] = &inner_map1,
		[1] = &inner_map2,
	},
};

SEC("xdp")
int maps_entry(void *ctx)
{
	__u32 key = 0;
	__u64 *count;
	__u32 *percpu;
	__u32 one = 1;
	struct flow_key fk = { .src = 1, .dst = 2 };
	struct flow_val fv = { .packets = 1, .bytes = 64 };
	struct event *e;

	count = bpf_map_lookup_elem(&counters, &key);
	if (count)
		*count += 1;

	bpf_map_update_elem(&flows, &fk, &fv, BPF_ANY);
	bpf_map_update_elem(&recent, &key, &fv.bytes, BPF_ANY);

	percpu = bpf_map_lookup_elem(&percpu_counts, &one);
	if (percpu)
		*percpu += 1;

	bpf_map_lookup_elem(&legacy_hash, &key);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		e->pid = (__u32)bpf_get_current_pid_tgid();
		e->value = key;
		bpf_ringbuf_submit(e, 0);
	}

	bpf_tail_call(ctx, &jumps, 0);
	return 2;
}

/* Reads the first entry of the inner map in slot 1 of outer_maps. */
SEC("xdp")
int maps_inner(void *ctx)
{
	__u32 slot = 1, key = 0;
	void *inner;
	__u32 *val;

	inner = bpf_map_lookup_elem(&outer_maps, &slot);
	if (!inner)
		return 0;
	val = bpf_map_lookup_elem(inner, &key);
	if (!val)
		return 1;
	return *val;
}
