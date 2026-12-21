/* externs_typed.c: a typed ksym, a variable of the kernel with a BTF type.
 * Kept apart from externs.c because cilium/ebpf reads only untyped ksyms, and
 * the cross-check against it needs an object it can read. */
#include "bpf.h"

/* The part of the kernel's per-CPU run queue that the program reads. */
struct rq {
	__u32 nr_running;
	__u64 clock;
};

extern const struct rq runqueues __ksym;
extern const struct rq weak_runqueues __ksym __weak;

SEC("kprobe/do_sys_openat2")
int typed_ksym_prog(void *ctx)
{
	const struct rq *rq = &runqueues;

	return rq->nr_running;
}

SEC("kprobe/do_sys_openat2")
int weak_typed_ksym_prog(void *ctx)
{
	const struct rq *rq = &weak_runqueues;

	return rq->clock;
}
