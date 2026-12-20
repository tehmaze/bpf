/* xdp_rewrite: swap the Ethernet addresses, decrement the IPv4 TTL or IPv6
 * hop limit and send the frame back (XDP_TX). The IPv4 header checksum is
 * updated incrementally in two ways: xdp_ttl_diff with bpf_csum_diff,
 * xdp_ttl_manual with 16-bit arithmetic. Both leave identical frames.
 *
 * Frames that are not IPv4 or IPv6 pass; an expiring TTL or hop limit (1 or
 * 0) drops the frame. A frame whose IPv4 header is not fully captured passes.
 * frames[0] counts the frames sent back. */
#include "netprog.h"

SEC("maps") struct bpf_map_def frames = {MAP_ARRAY, 4, 8, 1, 0};

INLINE void count_tx(void)
{
	u32 idx = 0;
	u64 *v = bpf_map_lookup_elem(&frames, &idx);

	if (v)
		__sync_fetch_and_add(v, 1);
}

/* fold reduces a 32-bit one's complement sum to 16 bits. */
INLINE u16 fold(u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

/* rewrite does the work of both programs; diff selects the checksum method. */
INLINE int rewrite(struct xdp_md *ctx, int diff)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	u16 proto;

	if ((void *)(eth + 1) > end)
		return XDP_PASS;
	proto = bswap16(eth->proto);

	if (proto == ETH_P_IP) {
		struct iphdr *ip = (void *)(eth + 1);
		u32 sum;

		if ((void *)(ip + 1) > end)
			return XDP_PASS;
		if (ip->ttl <= 1)
			return XDP_DROP;

		/* The word that holds ttl and protocol, before and after. The
		 * checksum is a one's complement sum, so the byte order of the
		 * words does not matter as long as it is the same throughout. */
		if (diff) {
			u32 old = 0, new = 0;

			((u8 *)&old)[0] = ip->ttl;
			((u8 *)&old)[1] = ip->protocol;
			((u8 *)&new)[0] = ip->ttl - 1;
			((u8 *)&new)[1] = ip->protocol;
			sum = bpf_csum_diff(&old, sizeof(old), &new, sizeof(new), (u16)~ip->check);
		} else {
			u16 old = *(u16 *)&ip->ttl;
			u16 new = old - 1;

			sum = (u16)~ip->check;
			sum += (u16)~old;
			sum += new;
		}
		ip->ttl--;
		ip->check = ~fold(sum);
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);

		if ((void *)(ip6 + 1) > end)
			return XDP_PASS;
		if (ip6->hop_limit <= 1)
			return XDP_DROP;
		ip6->hop_limit--;
	} else {
		return XDP_PASS;
	}

	swap_macs(eth);
	count_tx();
	return XDP_TX;
}

SEC("xdp") int xdp_ttl_diff(struct xdp_md *ctx)
{
	return rewrite(ctx, 1);
}

SEC("xdp") int xdp_ttl_manual(struct xdp_md *ctx)
{
	return rewrite(ctx, 0);
}

char _license[] SEC("license") = "GPL";
