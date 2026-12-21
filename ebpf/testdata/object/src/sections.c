/* sections.c: programs in sections whose names libbpf does not know but
 * that start with the name of one it does ("tc", "xdp"), as a loader that
 * names its own sections writes them. tc_entry tail-calls tc_tail through a
 * prog array. */
#include "bpf.h"

SEC("tc/tail")
int tc_tail(void *ctx)
{
	return 7;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, int(void *));
} tc_tails SEC(".maps") = {
	.values = {
		[0] = (void *)&tc_tail,
	},
};

SEC("tc/entry")
int tc_entry(void *ctx)
{
	bpf_tail_call(ctx, &tc_tails, 0);
	return 1;
}

SEC("xdp/entry")
int xdp_entry(void *ctx)
{
	return 2;
}
