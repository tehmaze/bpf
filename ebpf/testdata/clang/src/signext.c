#include "common.h"
volatile s8 p8; volatile s16 p16; volatile s32 p32; volatile u64 g;
SEC("socket") int signext(void *ctx)
{
	s64 r = 0;
	r += (s8)g; r += (s16)g; r += (s32)g;
	r += (s64)(s8)(u32)g;
	r += (s16)(u32)(g >> 3);
	r += p8; r += p16; r += p32;
	s8 *a = (s8 *)ctx; s16 *b = (s16 *)ctx; s32 *c = (s32 *)ctx;
	r += a[1]; r += b[2]; r += c[3];
	return (int)r;
}
