/* Fixture for internal/testelf: global data in .data, .rodata, .bss, their
 * suffixed variants and the string pool, read from programs and from a
 * subprogram. */
#include "testelf.h"

struct dd {
	int a;
	int b[3];
};

volatile int d_init = 7;
volatile struct dd d_arr = {1, {2, 3, 4}};
const volatile int ro_init = 5;
const volatile char ro_name[8] = "globals";
volatile int bss_val;
volatile long bss_arr[4];

volatile int extra_d SEC(".data.extra") = 9;
const volatile int extra_ro SEC(".rodata.extra") = 11;
volatile int extra_bss SEC(".bss.extra");

static __noinline __used int get_ro(void)
{
	return ro_init * 2;
}

SEC("socket")
__success __retval(16)
int use_data(void *ctx)
{
	return d_init + ro_init + bss_val + d_arr.b[2];
}

SEC("socket")
__success __retval(8)
int write_bss(void *ctx)
{
	bss_val = 3;
	bss_arr[2] = 4;
	return bss_val + bss_arr[2] + d_arr.a;
}

SEC("socket")
__success __retval(128)
int suffixed(void *ctx)
{
	return extra_d + extra_ro + extra_bss + ro_name[1];
}

SEC("socket")
__success __retval(17)
int via_sub(void *ctx)
{
	return get_ro() + d_init;
}

SEC("socket")
__success __retval(98)
int str_user(void *ctx)
{
	const char *s = "abc";

	asm volatile("" : "+r"(s));
	return s[1];
}

char _license[] SEC("license") = "GPL";
