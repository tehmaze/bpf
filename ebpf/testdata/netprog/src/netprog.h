/* Definitions shared by the netprog fixtures. Written for this repository:
 * the structure layouts and numbers are facts of the Linux uapi, no kernel or
 * libbpf header is copied. Helpers use the Linux numbering. */
#ifndef NETPROG_H
#define NETPROG_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static inline __attribute__((always_inline))

/* Legacy map definition: five u32 in section "maps". */
struct bpf_map_def {
	u32 type;
	u32 key_size;
	u32 value_size;
	u32 max_entries;
	u32 map_flags;
};

#define MAP_HASH 1
#define MAP_ARRAY 2
#define MAP_PERCPU_ARRAY 6

#define BPF_ANY 0
#define BPF_NOEXIST 1

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_skb_store_bytes)(void *skb, u32 offset, const void *from, u32 len, u64 flags) = (void *)9;
static long (*bpf_skb_load_bytes)(const void *skb, u32 offset, void *to, u32 len) = (void *)26;
static s64 (*bpf_csum_diff)(const u32 *from, u32 from_size, const u32 *to, u32 to_size, u32 seed) = (void *)28;
static long (*bpf_xdp_adjust_head)(void *ctx, int delta) = (void *)44;
static long (*bpf_xdp_adjust_meta)(void *ctx, int delta) = (void *)54;
static long (*bpf_xdp_adjust_tail)(void *ctx, int delta) = (void *)65;

/* struct xdp_md */
struct xdp_md {
	u32 data;
	u32 data_end;
	u32 data_meta;
	u32 ingress_ifindex;
	u32 rx_queue_index;
};

/* struct __sk_buff, up to napi_id */
struct __sk_buff {
	u32 len;
	u32 pkt_type;
	u32 mark;
	u32 queue_mapping;
	u32 protocol;
	u32 vlan_present;
	u32 vlan_tci;
	u32 vlan_proto;
	u32 priority;
	u32 ingress_ifindex;
	u32 ifindex;
	u32 tc_index;
	u32 cb[5];
	u32 hash;
	u32 tc_classid;
	u32 data;
	u32 data_end;
	u32 napi_id;
};

enum xdp_action {
	XDP_ABORTED = 0,
	XDP_DROP = 1,
	XDP_PASS = 2,
	XDP_TX = 3,
};

#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

#define ETH_P_IP 0x0800
#define ETH_P_8021Q 0x8100
#define ETH_P_IPV6 0x86dd

#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMPV6 58

#define bswap16(x) __builtin_bswap16(x)

struct ethhdr {
	u8 dst[6];
	u8 src[6];
	u16 proto; /* big endian */
};

struct vlanhdr {
	u16 tci;
	u16 encap_proto; /* big endian */
};

struct iphdr {
	u8 ver_ihl; /* version in the high nibble, header words in the low */
	u8 tos;
	u16 tot_len;
	u16 id;
	u16 frag_off; /* flags in the top 3 bits, offset below */
	u8 ttl;
	u8 protocol;
	u16 check;
	u32 saddr;
	u32 daddr;
};

struct ipv6hdr {
	u32 ver_tc_flow; /* big endian, version in the top nibble */
	u16 payload_len;
	u8 nexthdr;
	u8 hop_limit;
	u8 saddr[16];
	u8 daddr[16];
};

struct udphdr {
	u16 source;
	u16 dest;
	u16 len;
	u16 check;
};

INLINE void swap_macs(struct ethhdr *eth)
{
	u8 tmp[6];
	int i;

#pragma unroll
	for (i = 0; i < 6; i++) {
		tmp[i] = eth->dst[i];
		eth->dst[i] = eth->src[i];
		eth->src[i] = tmp[i];
	}
}

#endif
