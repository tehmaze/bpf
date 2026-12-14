#include "common.h"
/* Mixed memory ops, ctx loads, st/stx at all sizes, negative offsets, gotol-ish big switch. */
SEC("socket") int misc(void *ctx)
{
	u8 *p = ctx; u64 r = 0;
	r += *(u8 *)(p + 1); r += *(u16 *)(p + 2); r += *(u32 *)(p + 4); r += *(u64 *)(p + 8);
	*(u8 *)(p + 1) = 1; *(u16 *)(p + 2) = 2; *(u32 *)(p + 4) = 3; *(u64 *)(p + 8) = 4;
	*(u8 *)(p + 1) = r; *(u16 *)(p + 2) = r; *(u32 *)(p + 4) = r; *(u64 *)(p + 8) = r;
	u64 stack[4]; stack[0] = r; stack[3] = r + 1;
	asm volatile("" : : "r"(stack) : "memory");
	r += stack[1];
	return r ? (int)r : -1;
}
SEC("socket") int ldabs(void *ctx)
{
	u64 r;
	asm volatile("r6 = r1\n r0 = *(u8 *)skb[14]\n r0 = *(u16 *)skb[16]\n r0 = *(u32 *)skb[18]\n r0 = *(u8 *)skb[r6]\n r0 = *(u16 *)skb[r6]\n r0 = *(u32 *)skb[r6]\n" ::: "r0","r6");
	return 0;
}
