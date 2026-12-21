/* externs.c: kfunc and untyped ksym references.
 * Covers a kfunc call, a weak kfunc call, an untyped ksym (its address is the
 * value), a weak untyped ksym, and a static subprogram that calls a kfunc and
 * is used by two programs. Typed ksyms are in externs_typed.c. */
#include "bpf.h"

extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;
extern __u32 bpf_fixture_add(__u32 a, __u32 b) __ksym;
extern void bpf_fixture_optional(void) __ksym __weak;
extern void bpf_prog_active __ksym;
extern void bpf_fixture_weak_var __ksym __weak;

static __noinline __u32 add_via_kfunc(__u32 x)
{
	return bpf_fixture_add(x, 1);
}

SEC("xdp")
int kfunc_prog(void *ctx)
{
	__u32 v;

	bpf_rcu_read_lock();
	v = bpf_fixture_add(2, 3);
	bpf_rcu_read_unlock();
	return v;
}

SEC("xdp")
int weak_kfunc_prog(void *ctx)
{
	bpf_fixture_optional();
	return 1;
}

SEC("kprobe/do_sys_openat2")
int untyped_ksym_prog(void *ctx)
{
	return (__u32)(__u64)&bpf_prog_active + (__u32)(__u64)&bpf_fixture_weak_var;
}

SEC("xdp")
int shared_a(void *ctx)
{
	return add_via_kfunc(10);
}

SEC("xdp")
int shared_b(void *ctx)
{
	return add_via_kfunc(20) + (__u32)(__u64)&bpf_prog_active;
}
