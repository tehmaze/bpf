/* xdp_parse: parse Ethernet, one 802.1Q tag, IPv4/IPv6 and TCP/UDP with
 * bounds checks against data_end, count what it sees and drop UDP port 53.
 *
 * proto_count[] counts frames per class, src_count counts IPv4 packets per
 * source address. */
#include "netprog.h"

enum {
	C_TOTAL, /* every frame */
	C_VLAN,  /* frames with an 802.1Q tag */
	C_IPV4,  /* complete IPv4 headers */
	C_IPV6,  /* complete IPv6 headers */
	C_OTHER, /* everything else, including truncated headers */
	C_TCP,
	C_UDP,
	C_ICMP, /* ICMP or ICMPv6 */
	C_DROP, /* frames dropped by the rule */
};

SEC("maps") struct bpf_map_def proto_count = {MAP_ARRAY, 4, 8, 16, 0};
SEC("maps") struct bpf_map_def src_count = {MAP_HASH, 4, 8, 64, 0};

INLINE void bump(u32 idx)
{
	u64 *v = bpf_map_lookup_elem(&proto_count, &idx);

	if (v)
		__sync_fetch_and_add(v, 1);
}

/* l4 counts the transport protocol and applies the rule. first says that the
 * packet is not a later IPv4 fragment, so l4 really is a transport header. */
INLINE int l4(u8 proto, void *hdr, void *end, int first)
{
	if (proto == IPPROTO_TCP)
		bump(C_TCP);
	else if (proto == IPPROTO_UDP)
		bump(C_UDP);
	else if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
		bump(C_ICMP);

	if (proto == IPPROTO_UDP && first) {
		struct udphdr *udp = hdr;

		if ((void *)(udp + 1) <= end && bswap16(udp->dest) == 53) {
			bump(C_DROP);
			return XDP_DROP;
		}
	}
	return XDP_PASS;
}

SEC("xdp") int xdp_parse(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	void *l3;
	u16 proto;

	bump(C_TOTAL);
	if ((void *)(eth + 1) > end)
		goto other;
	proto = bswap16(eth->proto);
	l3 = eth + 1;

	if (proto == ETH_P_8021Q) {
		struct vlanhdr *vlan = l3;

		if ((void *)(vlan + 1) > end)
			goto other;
		bump(C_VLAN);
		proto = bswap16(vlan->encap_proto);
		l3 = vlan + 1;
	}

	if (proto == ETH_P_IP) {
		struct iphdr *ip = l3;
		u32 hlen;
		u32 src;
		u64 *n;

		if ((void *)(ip + 1) > end)
			goto other;
		if ((ip->ver_ihl >> 4) != 4 || (ip->ver_ihl & 0x0f) < 5)
			goto other;
		hlen = (ip->ver_ihl & 0x0f) << 2;
		if (l3 + hlen > end)
			goto other;
		bump(C_IPV4);

		src = ip->saddr;
		n = bpf_map_lookup_elem(&src_count, &src);
		if (n) {
			__sync_fetch_and_add(n, 1);
		} else {
			u64 one = 1;

			bpf_map_update_elem(&src_count, &src, &one, BPF_ANY);
		}
		return l4(ip->protocol, l3 + hlen, end, (bswap16(ip->frag_off) & 0x1fff) == 0);
	}

	if (proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = l3;

		if ((void *)(ip6 + 1) > end)
			goto other;
		if ((bswap16(*(u16 *)ip6) >> 12) != 6)
			goto other;
		bump(C_IPV6);
		return l4(ip6->nexthdr, ip6 + 1, end, 1);
	}

other:
	bump(C_OTHER);
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
