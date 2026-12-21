/* xdp_encap: push an 8-byte tag in front of the frame with
 * bpf_xdp_adjust_head and stash a 4-byte mark in the metadata area with
 * bpf_xdp_adjust_meta.
 *
 * xdp_push leaves the tag and the mark in place and returns XDP_TX.
 * xdp_roundtrip pushes the tag, pops it again and reads the mark back after
 * the head moved; it returns XDP_PASS when the mark survived, else
 * XDP_ABORTED.
 *
 * rcs[0] is the result of the adjust_meta call, rcs[1] of the push, rcs[2] of
 * the pop; rcs[3] is the mark read back (xdp_roundtrip) or stored
 * (xdp_push). Results are stored as u64, so -EINVAL reads as 2^64-22. */
#include "netprog.h"

#define TAG_MAGIC 0x3147504e /* "NPG1" in memory order */

struct tag {
	u32 magic;
	u16 orig_len;
	u16 flags;
};

SEC("maps") struct bpf_map_def rcs = {MAP_ARRAY, 4, 8, 4, 0};

INLINE void rec(u32 idx, long v)
{
	u64 *p = bpf_map_lookup_elem(&rcs, &idx);

	if (p)
		*p = (u64)v;
}

INLINE u32 mark_for(u32 len)
{
	return len * 3 + 1;
}

/* stash makes room for the mark and stores it; it returns 0 or an XDP action
 * to stop with. */
INLINE int stash(struct xdp_md *ctx, u32 len)
{
	void *data, *meta;
	long rc = bpf_xdp_adjust_meta(ctx, -4);

	rec(0, rc);
	if (rc)
		return XDP_PASS;
	data = (void *)(long)ctx->data;
	meta = (void *)(long)ctx->data_meta;
	if (meta + 4 > data)
		return XDP_ABORTED;
	*(u32 *)meta = mark_for(len);
	rec(3, mark_for(len));
	return 0;
}

INLINE int push(struct xdp_md *ctx, u32 len)
{
	void *data, *end;
	struct tag *t;
	long rc = bpf_xdp_adjust_head(ctx, -(int)sizeof(*t));

	rec(1, rc);
	if (rc)
		return XDP_ABORTED;
	data = (void *)(long)ctx->data;
	end = (void *)(long)ctx->data_end;
	t = data;
	if ((void *)(t + 1) > end)
		return XDP_ABORTED;
	t->magic = TAG_MAGIC;
	t->orig_len = len;
	t->flags = 0x8000 | (len & 0xff);
	return 0;
}

SEC("xdp") int xdp_push(struct xdp_md *ctx)
{
	u32 len = ctx->data_end - ctx->data;
	int act = stash(ctx, len);

	if (act)
		return act;
	act = push(ctx, len);
	if (act)
		return act;
	return XDP_TX;
}

SEC("xdp") int xdp_roundtrip(struct xdp_md *ctx)
{
	u32 len = ctx->data_end - ctx->data;
	void *data, *meta;
	long rc;
	int act = stash(ctx, len);

	if (act)
		return act;
	act = push(ctx, len);
	if (act)
		return act;

	rc = bpf_xdp_adjust_head(ctx, sizeof(struct tag));
	rec(2, rc);
	if (rc)
		return XDP_ABORTED;
	data = (void *)(long)ctx->data;
	meta = (void *)(long)ctx->data_meta;
	if (meta + 4 > data)
		return XDP_ABORTED;
	rec(3, *(u32 *)meta);
	if (*(u32 *)meta != mark_for(len))
		return XDP_ABORTED;
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
