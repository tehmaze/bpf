/* lines.c: a multi-line program for DWARF line-info tests.
 * Covers a bounded loop in the entry program, a static subprogram called from
 * inside the loop (its own .text range), and a branch whose two arms are on
 * different lines, so the line table has several entries per function. */
#include "bpf.h"

static __noinline __u32 step(__u32 x)
{
	__u32 y = x;

	y = y * 3;
	y = y ^ 5;
	return y;
}

SEC("xdp")
int lines_prog(void *ctx)
{
	__u32 acc = 0;
	__u32 i;

	for (i = 0; i < 4; i++) {
		acc += step(i);
	}

	if (acc & 1)
		acc += 7;
	else
		acc += 9;

	return acc & 1 ? 1 : 2;
}
