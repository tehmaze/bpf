/* tailcall.c: a tail call into a program that calls a kfunc.
 * The program in the prog array needs the kfunc bound to be made at all, so
 * it shows whether the VMs of a prog array get the caller's options. */
#include "bpf.h"

extern __u32 bpf_fixture_add(__u32 a, __u32 b) __ksym;

SEC("xdp")
int tail_kfunc(void *ctx)
{
	return bpf_fixture_add(40, 2);
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, int(void *));
} tail_progs SEC(".maps") = {
	.values = {
		[0] = (void *)&tail_kfunc,
	},
};

/* tail_entry returns 1 when the tail call fails, so an empty slot shows. */
SEC("xdp")
int tail_entry(void *ctx)
{
	bpf_tail_call(ctx, &tail_progs, 0);
	return 1;
}
