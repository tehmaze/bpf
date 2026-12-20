/* shared_reader.c: reads the map that shared_writer.c writes. */
#include "bpf.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} shared_value SEC(".maps");

SEC("xdp")
int shared_read(void *ctx)
{
	__u32 key = 0;
	__u64 *v = bpf_map_lookup_elem(&shared_value, &key);

	return v ? *v : 1;
}
