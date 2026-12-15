/* Fixture for internal/testelf: map-in-map with a template and with static
 * initial inner maps, and a program array with initial programs. */
#include "testelf.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} inner_a SEC(".maps"), inner_b SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, 4);
	__uint(key_size, 4);
	__array(values, typeof(inner_a));
} outer_static SEC(".maps") = {
	.values = {
		[0] = &inner_a,
		[3] = &inner_b,
	},
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_HASH);
		__uint(max_entries, 8);
		__type(key, __u32);
		__type(value, __u16);
	});
} outer_dyn SEC(".maps");

int prog_a(void *ctx);
int prog_b(void *ctx);

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 4);
	__uint(key_size, 4);
	__array(values, int(void *));
} progs SEC(".maps") = {
	.values = {
		[1] = (void *)&prog_a,
		[2] = (void *)&prog_b,
	},
};

SEC("socket")
__success __retval(11)
int prog_a(void *ctx)
{
	return 11;
}

SEC("socket")
__success __retval(22)
int prog_b(void *ctx)
{
	return 22;
}

SEC("socket")
__success __retval(22)
int tail(void *ctx)
{
	bpf_tail_call(ctx, &progs, 2);
	return 99;
}

SEC("socket")
int lookup_outer(void *ctx)
{
	__u32 key = 0;
	void *inner = bpf_map_lookup_elem(&outer_static, &key);

	if (!inner)
		inner = bpf_map_lookup_elem(&outer_dyn, &key);
	return inner != 0;
}

char _license[] SEC("license") = "GPL";
