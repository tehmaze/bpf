/* Shared definitions for the xdp fixtures (no kernel headers).
 *
 * Entry signature: SEC("prog") int entry(unsigned char *data, unsigned long len)
 * with r1 = captured packet bytes and r2 = captured length. There is no
 * xdp_md context. Helpers use the Linux numbering.
 */
#ifndef BPF_H
#define BPF_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))

struct bpf_map_def {
    u32 type;
    u32 key_size;
    u32 value_size;
    u32 max_entries;
    u32 map_flags;
};

#define MAP_HASH 1
#define MAP_ARRAY 2
#define MAP_PROG_ARRAY 3

#define BPF_ANY 0
#define BPF_NOEXIST 1

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_tail_call)(void *ctx, void *prog_array, u32 index) = (void *)12;

#define ALWAYS_INLINE static inline __attribute__((always_inline))

/* Protocol classes shared by protocount and dispatch. */
#define CLASS_TCP 0
#define CLASS_UDP 1
#define CLASS_ICMP 2 /* ICMP (1) or ICMPv6 (58) */
#define CLASS_OTHER 3

#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define ETH_P_8021Q 0x8100
#define ETH_P_IPV6 0x86dd

/* Result of parsing L2/L3 up to the fields we need. */
struct l3 {
    u32 proto;    /* IP protocol / IPv6 next header, valid if has_proto */
    u32 has_proto;
    u32 is_ipv4;
    u32 has_src;  /* IPv4 source address fully captured */
    u32 off;      /* offset of the L3 header */
};

/* Parse Ethernet, at most one 802.1Q tag, and IPv4/IPv6.
 *
 * IPv4: the protocol byte (header offset 9) must be captured; the IHL must be
 * at least 5 (a smaller IHL is malformed and treated as non-IP). The IHL is
 * otherwise not needed since we never look past the L3 header.
 * IPv6: the next-header byte (offset 6) must be captured.
 */
ALWAYS_INLINE void parse_l3(const u8 *data, unsigned long len, struct l3 *o) {
    o->proto = 0;
    o->has_proto = 0;
    o->is_ipv4 = 0;
    o->has_src = 0;
    o->off = 0;
    if (len < ETH_HLEN) return;
    u32 off = ETH_HLEN;
    u32 etype = ((u32)data[12] << 8) | data[13];
    if (etype == ETH_P_8021Q) {
        if (len < ETH_HLEN + 4) return;
        etype = ((u32)data[16] << 8) | data[17];
        off = ETH_HLEN + 4;
    }
    o->off = off;
    if (etype == ETH_P_IP) {
        if (len < off + 1) return;
        if ((data[off] >> 4) != 4 || (data[off] & 0x0f) < 5) return;
        o->is_ipv4 = 1;
        if (len >= off + 10) {
            o->proto = data[off + 9];
            o->has_proto = 1;
        }
        /* src is bytes 12..15 of the header; require them captured. */
        o->has_src = len >= off + 16;
    } else if (etype == ETH_P_IPV6) {
        if (len >= off + 7) {
            o->proto = data[off + 6];
            o->has_proto = 1;
        }
    }
}

ALWAYS_INLINE u32 classify(const struct l3 *l) {
    if (!l->has_proto) return CLASS_OTHER;
    switch (l->proto) {
    case 6: return CLASS_TCP;
    case 17: return CLASS_UDP;
    case 1:
    case 58: return CLASS_ICMP;
    }
    return CLASS_OTHER;
}

#endif
