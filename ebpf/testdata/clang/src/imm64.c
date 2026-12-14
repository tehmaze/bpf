#include "common.h"
volatile u64 g; volatile u8 b8; volatile u16 b16; volatile u32 b32;
SEC("socket") int imm64(void *ctx)
{
	g = 0x1122334455667788ULL;
	g = 0xffffffffffffffffULL;
	g = 0x8000000000000000ULL;
	g = 0x00000000ffffffffULL;
	g = 0x100000000ULL;
	b8 = 0x7f; b16 = 0x1234; b32 = 0xdeadbeef;
	u8 *p = ctx; *(volatile u16 *)(p + 4) = 0x55aa; *(volatile u64 *)(p + 8) = 77;
	return 0;
}
