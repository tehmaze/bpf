#include "common.h"
volatile u32 n;
SEC("socket") int loop(void *ctx)
{
	u32 s = 0;
	for (u32 i = 0; i < n; i++) {
		if (i & 1) continue;
		s += i;
	}
	u32 j = 100;
	while (j) { s ^= j; j--; }
	for (int k = 0; k < 16; k++) s += k * n;
	return s;
}
