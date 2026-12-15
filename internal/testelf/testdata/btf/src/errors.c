/* Fixture for internal/testelf: functions that the loader must refuse
 * (CO-RE, kfunc, ksym, global data, callbacks) next to ones it can load. */
#include "testelf.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} slot SEC(".maps");

struct task_like {
	int pid;
	int tgid;
} __attribute__((preserve_access_index));

extern int testelf_kfunc(int x) __ksym;
extern const int testelf_ksym_var __ksym __weak;
extern int LINUX_KERNEL_VERSION __kconfig;

volatile __u32 counter;
const volatile __u32 limit = 5;

static __noinline __used int bump(void)
{
	return ++counter;
}

static __noinline long callback(__u64 i, void *ctx)
{
	return 0;
}

static __naked __noinline __used void plain_sub(void)
{
	asm volatile("	\
	r0 = r1;	\
	r0 += 1;	\
	exit;		\
"	::: "r0");
}

SEC("socket")
__success __retval(1)
__naked void ok_const(void)
{
	asm volatile("	\
	r0 = 1;		\
	exit;		\
"	::: "r0");
}

SEC("socket")
__success __retval(11)
__naked void ok_sub(void)
{
	asm volatile("	\
	r1 = 10;	\
	call plain_sub;	\
	exit;		\
"	::: "r0", "r1");
}

SEC("socket")
__naked void ok_map(void)
{
	asm volatile("	\
	r1 = 0;		\
	*(u32*)(r10 - 4) = r1;	\
	r1 = %[slot] ll;\
	r2 = r10;	\
	r2 += -4;	\
	call %[bpf_map_lookup_elem];	\
	r0 = 0;		\
	exit;		\
"	:
	: __imm(bpf_map_lookup_elem),
	  __imm_addr(slot)
	: "r0", "r1", "r2");
}

SEC("socket")
int core_user(struct task_like *t)
{
	return t->tgid;
}

SEC("socket")
int kfunc_user(void *ctx)
{
	return testelf_kfunc(1);
}

SEC("socket")
int ksym_user(void *ctx)
{
	return testelf_ksym_var;
}

SEC("socket")
int kconfig_user(void *ctx)
{
	return LINUX_KERNEL_VERSION;
}

SEC("socket")
int bss_user(void *ctx)
{
	return ++counter;
}

SEC("socket")
int rodata_user(void *ctx)
{
	return limit;
}

SEC("socket")
__naked void via_data_sub(void)
{
	asm volatile("	\
	call bump;	\
	exit;		\
"	::: "r0");
}

SEC("socket")
int callback_user(void *ctx)
{
	bpf_loop(3, callback, 0, 0);
	return 0;
}

/* A jump table whose only entry is before this function: libbpf refuses it. */
SEC("socket")
__naked void jt_bad(void)
{
	asm volatile("					\
	.pushsection .jumptables,\"\",@progbits;	\
jt_bad_tab:						\
	.quad 0;					\
	.size jt_bad_tab, 8;				\
	.global jt_bad_tab;				\
	.popsection;					\
	r0 = jt_bad_tab ll;				\
	r0 = *(u64 *)(r0 + 0);				\
	.byte 0x0d, 0, 0, 0, 0, 0, 0, 0;		\
	r0 = 0;						\
	exit;						\
"	::: "r0");
}

char _license[] SEC("license") = "GPL";
