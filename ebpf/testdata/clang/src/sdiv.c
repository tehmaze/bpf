#include "common.h"
volatile s64 gs64; volatile s32 gs32;
SEC("socket") int sdiv(void *ctx)
{
	s64 e = gs64, f = gs64 + 7; s32 g = gs32, h = gs32 + 9;
	s64 r = 0;
	r += e / f; r += e % f;
	r += g / h; r += g % h;
	r += e / 3; r += g % 5;
	return (int)r;
}
