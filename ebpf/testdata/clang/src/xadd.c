#include "common.h"
volatile u64 g64;
/* Plain 64-bit atomic add without fetch: the only atomic available before -mcpu=v3. */
SEC("socket") int xadd(void *ctx)
{
	__sync_fetch_and_add(&g64, 1);
	__sync_fetch_and_add(&g64, 0x1234);
	return 0;
}
