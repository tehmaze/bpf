#include "common.h"
static long (*helper)(int) = (void *)7;
static long (*helper3)(void *, u64, u32) = (void *)1;
volatile u64 g;
NOINLINE static u64 add3(u64 a, u64 b, u64 c) { g = a; return a + b + c; }
NOINLINE static u64 twice(u64 a) { return add3(a, a, g) + helper(3); }
SEC("socket") int call(void *ctx)
{
	long r = helper(42);
	r += helper3(ctx, 1, 2);
	r += twice(r);
	return add3(r, 1, 2);
}
SEC("tc") int other(void *ctx) { return helper(1) + twice(2); }
