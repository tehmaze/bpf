#include "bpf.h"

/* Map index 0: prog array; index 1: shared counters. */
SEC("maps") struct bpf_map_def jmp = {MAP_PROG_ARRAY, 4, 4, 4, 0};
SEC("maps") struct bpf_map_def slots = {MAP_ARRAY, 4, 8, 4, 0};

ALWAYS_INLINE void bump(u32 slot) {
    u64 *v = bpf_map_lookup_elem(&slots, &slot);
    if (v) __sync_fetch_and_add(v, 1);
}

SEC("prog") int entry(unsigned char *data, unsigned long len) {
    struct l3 l;
    parse_l3(data, len, &l);
    u32 c = classify(&l);
    u32 idx = c == CLASS_TCP ? 0 : c == CLASS_UDP ? 1 : 2;
    bpf_tail_call(data, &jmp, idx);
    bump(3); /* fell through: empty prog array slot */
    return 0;
}

SEC("tcp") int tcp_prog(unsigned char *data, unsigned long len) { bump(0); return 0; }
SEC("udp") int udp_prog(unsigned char *data, unsigned long len) { bump(1); return 0; }
SEC("other") int other_prog(unsigned char *data, unsigned long len) { bump(2); return 0; }
