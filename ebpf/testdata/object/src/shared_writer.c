/* shared_writer.c: writes a map that shared_reader.c declares too.
 * With the map shared between the two collections, the reader sees the
 * writer's value. */
#include "bpf.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} shared_value SEC(".maps");

SEC("xdp")
int shared_write(void *ctx)
{
	__u32 key = 0;
	__u64 v = 42;

	bpf_map_update_elem(&shared_value, &key, &v, BPF_ANY);
	return 0;
}
