#include "bpf.h"

SEC("maps") struct bpf_map_def counts = {MAP_ARRAY, 4, 8, 4, 0};

SEC("prog") int entry(unsigned char *data, unsigned long len) {
    struct l3 l;
    parse_l3(data, len, &l);
    u32 key = classify(&l);
    u64 *v = bpf_map_lookup_elem(&counts, &key);
    if (!v) return 0;
    __sync_fetch_and_add(v, 1);
    return 1;
}
