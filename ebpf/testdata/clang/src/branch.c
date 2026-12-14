#include "common.h"
volatile u64 g64; volatile s64 gs64; volatile u32 g32; volatile s32 gs32;
SEC("socket") int branch(void *ctx)
{
	u64 a = g64, b = g64 + 1; s64 c = gs64, d = gs64 + 1;
	u32 e = g32, f = g32 + 1; s32 g = gs32, h = gs32 + 1;
	int r = 0;
	if (a == b) r += 1;
	if (a != b) r += 2;
	if (a > b) r += 3;
	if (a >= b) r += 4;
	if (a < b) r += 5;
	if (a <= b) r += 6;
	if (c > d) r += 7;
	if (c >= d) r += 8;
	if (c < d) r += 9;
	if (c <= d) r += 10;
	if (a & b) r += 11;
	if (a == 5) r += 12;
	if (a > 100) r += 13;
	if (c < -3) r += 14;
	if (c >= 17) r += 15;
	if (e == f) r += 16;
	if (e != f) r += 17;
	if (e > f) r += 18;
	if (e >= f) r += 19;
	if (e < f) r += 20;
	if (e <= f) r += 21;
	if (g > h) r += 22;
	if (g >= h) r += 23;
	if (g < h) r += 24;
	if (g <= h) r += 25;
	if (e & f) r += 26;
	if (e > 7) r += 27;
	if (g < -5) r += 28;
	return r;
}
