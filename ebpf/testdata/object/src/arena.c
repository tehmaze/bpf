/* arena.c: global variables in an arena (__arena, address space 1). */
#include "bpf.h"

#define __arena __attribute__((address_space(1)))

/* uapi values, kept here so that bpf.h (in every fixture's debug info)
 * stays as it is. */
#define BPF_MAP_TYPE_ARENA 33
#define BPF_F_MMAPABLE (1U << 10)

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 4); /* pages */
} arena SEC(".maps");

/* 4 + 5000 bytes: two pages, so the variables start two pages before the
 * end of the four-page arena. */
int __arena arena_counter = 7;
char __arena arena_buf[5000];

SEC("xdp")
int arena_read(void *ctx)
{
	arena_buf[10] = 1;
	return arena_counter;
}
