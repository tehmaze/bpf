#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* Packets per IPv4 protocol number. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} packets SEC(".maps");

SEC("xdp")
int count(struct xdp_md *ctx)
{
	unsigned char *data = (void *)(long)ctx->data;
	unsigned char *end = (void *)(long)ctx->data_end;

	if (data + 34 > end) /* Ethernet and IPv4 headers */
		return XDP_PASS;

	__u32 proto = data[23];
	__u64 *n = bpf_map_lookup_elem(&packets, &proto);

	if (n)
		__sync_fetch_and_add(n, 1);

	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
