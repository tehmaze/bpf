/* xdp_tail: bpf_xdp_adjust_tail.
 *
 * xdp_tail_shrink cuts frames longer than 60 bytes to 60, then asks to cut
 * the whole rest, which the helper refuses. xdp_tail_grow appends 48 bytes
 * and fills them with 0xa5 when the kernel allows it; xdp_tail_grow_raw
 * appends them and leaves them as they are, so the output shows what the
 * kernel puts there. All three pass the frame on.
 *
 * res[0] is the first helper result, res[1] the frame length after it,
 * res[2] the second result (shrink only), res[3] the final length. Results
 * are stored as u64, so -EINVAL reads as 2^64-22. */
#include "netprog.h"

SEC("maps") struct bpf_map_def res = {MAP_ARRAY, 4, 8, 4, 0};

INLINE void rec(u32 idx, long v)
{
	u64 *p = bpf_map_lookup_elem(&res, &idx);

	if (p)
		*p = (u64)v;
}

INLINE u32 length(struct xdp_md *ctx)
{
	return ctx->data_end - ctx->data;
}

SEC("xdp") int xdp_tail_shrink(struct xdp_md *ctx)
{
	u32 len = length(ctx);
	long rc;

	if (len > 60) {
		rc = bpf_xdp_adjust_tail(ctx, -(int)(len - 60));
		rec(0, rc);
		rec(1, length(ctx));
	}
	rc = bpf_xdp_adjust_tail(ctx, -(int)length(ctx));
	rec(2, rc);
	rec(3, length(ctx));
	return XDP_PASS;
}

SEC("xdp") int xdp_tail_grow(struct xdp_md *ctx)
{
	u32 old_len = length(ctx) & 0xfff;
	long rc;

	/* Make clang compute the length now. Left alone it keeps data_end
	 * and data in registers across the call and subtracts them after
	 * it, and the verifier refuses arithmetic on the stale data_end. */
	asm volatile("" : "+r"(old_len));
	rc = bpf_xdp_adjust_tail(ctx, 48);

	rec(0, rc);
	rec(1, length(ctx));
	if (rc == 0) {
		/* Every packet pointer loaded before the call is invalid.
		 * Without the barrier clang reuses the data pointer it loaded
		 * before the call, which the verifier then refuses. Load data
		 * and data_end again and find the new bytes from data:
		 * arithmetic on data_end is not allowed. */
		asm volatile("" ::: "memory");
		void *data = (void *)(long)ctx->data;
		void *end = (void *)(long)ctx->data_end;
		u8 *p = data + old_len;

		if ((void *)(p + 48) <= end)
			__builtin_memset(p, 0xa5, 48);
	}
	return XDP_PASS;
}

SEC("xdp") int xdp_tail_grow_raw(struct xdp_md *ctx)
{
	long rc = bpf_xdp_adjust_tail(ctx, 48);

	rec(0, rc);
	rec(1, length(ctx));
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
