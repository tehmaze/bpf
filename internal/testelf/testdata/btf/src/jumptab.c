/* Fixture for internal/testelf: jump tables in the .jumptables section, as
 * the kernel's gotox selftests write them (clang 19 does not emit them from C
 * code). The tables are in a program that is not the first of its section and
 * in a subprogram that is not the first of .text. */
#include "testelf.h"

#define GOTOX_R0 ".byte 0x0d, 0, 0, 0, 0, 0, 0, 0;"

static __noinline __used int pad(int x)
{
	return x + 1;
}

static __naked __noinline __used void jt_sub(void)
{
	asm volatile("					\
	.pushsection .jumptables,\"\",@progbits;	\
jt_sub_tab:						\
	.quad jt_sub_l0 - .text;			\
	.quad jt_sub_l1 - .text;			\
	.quad jt_sub_l2 - .text;			\
	.size jt_sub_tab, 24;				\
	.global jt_sub_tab;				\
	.popsection;					\
	r1 <<= 3;					\
	r0 = jt_sub_tab ll;				\
	r0 += r1;					\
	r0 = *(u64 *)(r0 + 0);				\
" GOTOX_R0 "						\
jt_sub_l0:						\
	r0 = 100;					\
	exit;						\
jt_sub_l1:						\
	r0 = 200;					\
	exit;						\
jt_sub_l2:						\
	r0 = 300;					\
	exit;						\
"	::: "r0", "r1");
}

SEC("socket")
__success __retval(1)
int jt_first(void *ctx)
{
	return pad(0);
}

SEC("socket")
__success __retval(20)
__naked void jt_main(void)
{
	asm volatile("					\
	.pushsection .jumptables,\"\",@progbits;	\
jt_main_tab:						\
	.quad jt_main_l0 - socket;			\
	.quad jt_main_l1 - socket;			\
	.size jt_main_tab, 16;				\
	.global jt_main_tab;				\
	.popsection;					\
	r0 = jt_main_tab ll;				\
	r0 += 8;					\
	r0 = *(u64 *)(r0 + 0);				\
" GOTOX_R0 "						\
jt_main_l0:						\
	r0 = 10;					\
	exit;						\
jt_main_l1:						\
	r0 = 20;					\
	exit;						\
"	::: "r0");
}

SEC("socket")
__success __retval(300)
__naked void jt_call_sub(void)
{
	asm volatile("					\
	r1 = 2;						\
	call jt_sub;					\
	exit;						\
"	::: "r0", "r1");
}

char _license[] SEC("license") = "GPL";
