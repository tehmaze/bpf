/* tc_classify: a tc classifier that reads __sk_buff fields, parses the
 * headers with bpf_skb_load_bytes, marks the packet and drops UDP port 53.
 *
 * It sets skb->mark to the old mark with its low 16 bits replaced by
 * (protocol << 8 | class) and skb->priority to the packet length. TCP over
 * IPv4 gets its TOS byte set to 0x28 with bpf_skb_store_bytes. class_count
 * (per-CPU) counts packets per class: 0 tcp, 1 udp, 2 icmp, 3 other.
 * seen[i] holds, for the last packet, the fields it read: len, protocol,
 * mark, priority, ifindex, ingress_ifindex, data_end - data, pkt_type. */
#include "netprog.h"

SEC("maps") struct bpf_map_def class_count = {MAP_PERCPU_ARRAY, 4, 8, 4, 0};
SEC("maps") struct bpf_map_def seen = {MAP_ARRAY, 4, 8, 8, 0};

INLINE void note(u32 idx, u32 v)
{
	u64 *p = bpf_map_lookup_elem(&seen, &idx);

	if (p)
		*p = v;
}

SEC("tc") int tc_classify(struct __sk_buff *skb)
{
	u16 etype = 0, dport = 0;
	u8 proto = 0, vihl = 0;
	u32 l3 = 14, l4 = 0, class = 3;
	u64 *cnt;

	note(0, skb->len);
	note(1, skb->protocol);
	note(2, skb->mark);
	note(3, skb->priority);
	note(4, skb->ifindex);
	note(5, skb->ingress_ifindex);
	note(6, skb->data_end - skb->data);
	note(7, skb->pkt_type);

	if (bpf_skb_load_bytes(skb, 12, &etype, 2))
		return TC_ACT_OK;
	etype = bswap16(etype);
	if (etype == ETH_P_8021Q) {
		if (bpf_skb_load_bytes(skb, 16, &etype, 2))
			return TC_ACT_OK;
		etype = bswap16(etype);
		l3 = 18;
	}

	if (etype == ETH_P_IP) {
		if (bpf_skb_load_bytes(skb, l3, &vihl, 1) || bpf_skb_load_bytes(skb, l3 + 9, &proto, 1))
			return TC_ACT_OK;
		l4 = l3 + ((vihl & 0x0f) << 2);
	} else if (etype == ETH_P_IPV6) {
		if (bpf_skb_load_bytes(skb, l3 + 6, &proto, 1))
			return TC_ACT_OK;
		l4 = l3 + 40;
	}

	if (proto == IPPROTO_TCP)
		class = 0;
	else if (proto == IPPROTO_UDP)
		class = 1;
	else if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
		class = 2;

	if (class < 2 && bpf_skb_load_bytes(skb, l4 + 2, &dport, 2) == 0)
		dport = bswap16(dport);

	cnt = bpf_map_lookup_elem(&class_count, &class);
	if (cnt)
		*cnt += 1;

	skb->mark = (skb->mark & 0xffff0000) | ((u32)proto << 8) | class;
	skb->priority = skb->len;

	if (class == 0 && etype == ETH_P_IP) {
		u8 tos = 0x28;

		bpf_skb_store_bytes(skb, l3 + 1, &tos, 1, 0);
	}
	if (class == 1 && dport == 53)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
