#include "bpf.h"

SEC("maps") struct bpf_map_def bytes_by_src = {MAP_HASH, 4, 8, 64, 0};

SEC("prog") int entry(unsigned char *data, unsigned long len) {
    struct l3 l;
    parse_l3(data, len, &l);
    if (!l.is_ipv4 || !l.has_src) return 0;
    /* Key: the source address bytes exactly as in the packet. */
    u32 key = (u32)data[l.off + 12] | ((u32)data[l.off + 13] << 8) | ((u32)data[l.off + 14] << 16) |
              ((u32)data[l.off + 15] << 24);
    u64 *v = bpf_map_lookup_elem(&bytes_by_src, &key);
    if (!v) {
        u64 zero = 0;
        bpf_map_update_elem(&bytes_by_src, &key, &zero, BPF_NOEXIST);
        v = bpf_map_lookup_elem(&bytes_by_src, &key);
        if (!v) return 0;
    }
    __sync_fetch_and_add(v, len);
    return 1;
}
