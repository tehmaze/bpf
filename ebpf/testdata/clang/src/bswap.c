#include "common.h"
volatile u16 g16; volatile u32 g32; volatile u64 g64;
SEC("socket") int bswap(void *ctx)
{
	u64 r = 0;
	r += __builtin_bswap16(g16);
	r += __builtin_bswap32(g32);
	r += __builtin_bswap64(g64);
	r += __builtin_bswap16(g16 + 1) ^ 3;
	return (int)r;
}
