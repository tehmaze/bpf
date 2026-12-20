/* globals.c: global data sections and subprogram linkage.
 * Covers .data (initialised global), .rodata (const int array and const string),
 * .bss (zero-initialised global), a custom .data.custom section, a static
 * noinline subprogram in .text, a global subprogram called from two XDP
 * programs, and a bpf_loop callback (function-address relocation). */
#include "bpf.h"

__u32 global_counter = 7;
const __u32 ro_table[4] = { 42, 5, 11, 17 };
const char ro_msg[] = "globals";
__u64 bss_total;
__attribute__((section(".data.custom"), used)) __u32 custom_value = 99;

static __noinline __u32 static_scale(__u32 x)
{
	return x * 3;
}

__noinline __u32 global_add(__u32 a, __u32 b)
{
	return a + b;
}

static long sum_cb(__u32 index, void *ctx)
{
	__u32 *sum = ctx;

	*sum += index;
	return 0;
}

SEC("xdp")
int globals_xdp(void *ctx)
{
	__u32 acc = global_counter;

	acc += ro_table[acc & 3];
	acc += custom_value;
	acc += static_scale(acc);
	acc = global_add(acc, 3);
	if (ro_msg[acc & 7] == 'g')
		acc += 1;

	bpf_loop(8, sum_cb, &acc, 0);

	bss_total += acc;
	global_counter = acc;
	return acc & 3;
}

SEC("xdp")
int globals_xdp_second(void *ctx)
{
	return global_add(global_counter, 1) & 1;
}
