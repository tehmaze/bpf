#include "common.h"
volatile u64 g64; volatile u32 g32;
SEC("socket") int atomic(void *ctx)
{
	u64 r = 0;
	__sync_fetch_and_add(&g64, 1);
	__sync_fetch_and_add(&g32, 2);
	r += __sync_fetch_and_add(&g64, 3);
	r += __sync_fetch_and_add(&g32, 4);
	r += __sync_lock_test_and_set(&g64, 5);
	r += __sync_lock_test_and_set(&g32, 6);
	r += __sync_val_compare_and_swap(&g64, 7, 8);
	r += __sync_val_compare_and_swap(&g32, 9, 10);
	r += __atomic_fetch_add(&g64, 11, __ATOMIC_SEQ_CST);
	r += __atomic_fetch_and(&g64, 12, __ATOMIC_SEQ_CST);
	r += __atomic_fetch_or(&g64, 13, __ATOMIC_SEQ_CST);
	r += __atomic_fetch_xor(&g64, 14, __ATOMIC_SEQ_CST);
	r += __atomic_fetch_and(&g32, 15, __ATOMIC_SEQ_CST);
	r += __atomic_fetch_or(&g32, 16, __ATOMIC_SEQ_CST);
	r += __atomic_fetch_xor(&g32, 17, __ATOMIC_SEQ_CST);
	r += __atomic_exchange_n(&g64, 18, __ATOMIC_SEQ_CST);
	__atomic_fetch_and(&g64, 19, __ATOMIC_SEQ_CST);
	__atomic_fetch_or(&g64, 20, __ATOMIC_SEQ_CST);
	__atomic_fetch_xor(&g64, 21, __ATOMIC_SEQ_CST);
	__atomic_fetch_and(&g32, 22, __ATOMIC_SEQ_CST);
	__atomic_fetch_or(&g32, 23, __ATOMIC_SEQ_CST);
	__atomic_fetch_xor(&g32, 24, __ATOMIC_SEQ_CST);
	return (int)r;
}
