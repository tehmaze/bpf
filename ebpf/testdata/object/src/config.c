/* config.c: configuration variables that a loader sets before load, the way
 * Cilium's loader sets its __config_ variables: const volatile globals in a
 * ".rodata.config" section, of several sizes and a struct, next to a .data
 * and a .bss variable. config_sum returns a value computed from all of them,
 * so a test can set them and compare the result in the VM and the kernel.
 * cfg_events is a perf event array without max_entries, as Cilium declares
 * its event maps: the loader gives it one slot per possible CPU. */
#include "bpf.h"

struct config_mac {
	__u8 addr[6];
};

#define __config __attribute__((section(".rodata.config"), used))

volatile const __u8 cfg_enable __config = 1;
volatile const __u16 cfg_port __config = 80;
volatile const __u32 cfg_mul __config = 3;
volatile const __u64 cfg_base __config = 1000;
volatile const struct config_mac cfg_mac __config = { { 1, 2, 3, 4, 5, 6 } };

struct {
	__uint(type, 4); /* BPF_MAP_TYPE_PERF_EVENT_ARRAY */
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} cfg_events SEC(".maps");

__u32 data_add = 5;
__u32 bss_flag;

SEC("tc")
int config_sum(void *ctx)
{
	__u64 r = cfg_base;

	if (!cfg_enable)
		return 0;
	r += (__u64)cfg_port * cfg_mul;
	r += cfg_mac.addr[0] + cfg_mac.addr[5];
	r += data_add;
	if (bss_flag)
		r += 100000;
	return (int)r;
}
