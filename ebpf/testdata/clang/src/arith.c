#include "common.h"
volatile u64 g64;
volatile u32 g32;
volatile s64 gs64;
volatile s32 gs32;
SEC("socket") int arith(void *ctx)
{
	u64 a = g64, b = g64 + 3;
	u32 c = g32, d = g32 + 5;
	s64 e = gs64, f = gs64 + 7;
	s32 g = gs32, h = gs32 + 9;
	u64 r = 0;
	r += a + b; r += a - b; r += a * b; r += a / b; r += a % b;
	r += a & b; r += a | b; r += a ^ b; r += a << b; r += a >> b;
	r += (u64)(e >> f);
	r += -a; r += ~b;
	r += a + 0x12345;
	r += c + d; r += c - d; r += c * d; r += c / d; r += c % d;
	r += c & d; r += c | d; r += c ^ d; r += c << d; r += c >> d;
	r += (u32)(g >> h);
	r += (u32)-c;
	return (int)r;
}
