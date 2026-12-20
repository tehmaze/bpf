/* socket_filter: a socket filter that keeps the headers of a packet. It
 * returns the number of bytes to keep: the IP header plus the transport
 * header (20 for TCP, 8 for UDP, ICMP and ICMPv6), at most the packet
 * length; 0 for anything that is not IPv4 or IPv6 or has another transport
 * protocol. A socket filter sees the packet from the network header on, so
 * the first byte holds the IP version. hits[0] counts the packets kept. */
#include "netprog.h"

SEC("maps") struct bpf_map_def hits = {MAP_ARRAY, 4, 8, 1, 0};

SEC("socket") int socket_filter(struct __sk_buff *skb)
{
	u8 b0 = 0, proto = 0;
	u32 hlen, keep, len = skb->len;
	u32 idx = 0;
	u64 *n;

	if (bpf_skb_load_bytes(skb, 0, &b0, 1))
		return 0;
	if ((b0 >> 4) == 4) {
		hlen = (b0 & 0x0f) << 2;
		if (hlen < 20 || bpf_skb_load_bytes(skb, 9, &proto, 1))
			return 0;
	} else if ((b0 >> 4) == 6) {
		hlen = 40;
		if (bpf_skb_load_bytes(skb, 6, &proto, 1))
			return 0;
	} else {
		return 0;
	}

	if (proto == IPPROTO_TCP)
		keep = hlen + 20;
	else if (proto == IPPROTO_UDP || proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
		keep = hlen + 8;
	else
		return 0;
	if (keep > len)
		keep = len;

	n = bpf_map_lookup_elem(&hits, &idx);
	if (n)
		__sync_fetch_and_add(n, 1);
	return keep;
}

char _license[] SEC("license") = "GPL";
