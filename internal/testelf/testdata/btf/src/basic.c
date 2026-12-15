/* Fixture for internal/testelf: BTF maps, several naked functions per
 * section, static subprograms (nested) and decl tags. */
#include "testelf.h"

struct pair {
	__u32 a;
	__u16 b;
	__u16 c;
	__u8 d[8];
};

typedef __u8 mac_t[6];

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} arr SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u32);
	__type(value, struct pair);
} hash_typed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8);
	__uint(key_size, 12);
	__uint(value_size, 24);
} hash_sized SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 3);
	__type(key, mac_t);
	__type(value, const volatile struct pair);
} by_mac SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 2);
	__uint(key_size, 4);
	__uint(value_size, 4);
} progs SEC(".maps");

/* Subprograms in .text. */

static __naked __noinline __used void sub_inner(void)
{
	asm volatile("	\
	r0 = r1;	\
	r0 *= 3;	\
	exit;		\
"	::: "r0");
}

static __naked __noinline __used void sub_outer(void)
{
	asm volatile("	\
	r1 += 1;	\
	call sub_inner;	\
	r0 += 100;	\
	exit;		\
"	::: "r0");
}

static __naked __noinline __used void sub_double(void)
{
	asm volatile("	\
	r0 = r1;	\
	r0 += r1;	\
	exit;		\
"	::: "r0");
}

static __noinline int mix(int a, int b)
{
	return a * 3 + b;
}

/* Programs in "socket". */

SEC("socket")
__description("constant")
__success __retval(42)
__naked void sock_const(void)
{
	asm volatile("	\
	r0 = 42;	\
	exit;		\
"	::: "r0");
}

SEC("socket")
__description("one subprogram")
__success __retval(42)
__naked void sock_sub(void)
{
	asm volatile("	\
	r1 = 21;	\
	call sub_double;\
	exit;		\
"	::: "r0", "r1");
}

SEC("socket")
__description("nested subprograms")
__success __retval(118)
__naked void sock_nested(void)
{
	asm volatile("	\
	r1 = 5;		\
	call sub_outer;	\
	exit;		\
"	::: "r0", "r1");
}

SEC("socket")
__description("shared subprograms")
__success __retval(112)
__naked void sock_shared(void)
{
	asm volatile("	\
	r1 = 2;		\
	call sub_inner;	\
	r6 = r0;	\
	r1 = 1;		\
	call sub_outer;	\
	r0 += r6;	\
	exit;		\
"	::: "r0", "r1", "r6");
}

SEC("socket")
__description("map update then lookup")
__success __retval(7)
__naked void sock_map(void)
{
	asm volatile("	\
	r1 = 1;		\
	*(u32*)(r10 - 4) = r1;	\
	r1 = 7;		\
	*(u64*)(r10 - 16) = r1;	\
	r1 = %[arr] ll;	\
	r2 = r10;	\
	r2 += -4;	\
	r3 = r10;	\
	r3 += -16;	\
	r4 = 0;		\
	call %[bpf_map_update_elem];	\
	r1 = %[arr] ll;	\
	r2 = r10;	\
	r2 += -4;	\
	call %[bpf_map_lookup_elem];	\
	if r0 == 0 goto l0_%=;	\
	r0 = *(u64*)(r0 + 0);	\
l0_%=:	exit;		\
"	:
	: __imm(bpf_map_lookup_elem),
	  __imm(bpf_map_update_elem),
	  __imm_addr(arr)
	: "r0", "r1", "r2", "r3", "r4");
}

SEC("socket")
__description("compiled C with a subprogram")
__success __retval(55)
int c_mix(void *ctx)
{
	return mix(10, 20) + mix(1, 2);
}

/* Programs in "xdp" and "tc". */

SEC("xdp")
__success __retval(2)
__naked void xdp_pass(void)
{
	asm volatile("	\
	r0 = 2;		\
	exit;		\
"	::: "r0");
}

SEC("xdp")
__description("hash lookup miss")
__failure __msg("expected failure message")
__naked void xdp_hash_miss(void)
{
	asm volatile("	\
	r1 = 0;		\
	*(u64*)(r10 - 8) = r1;	\
	*(u64*)(r10 - 16) = r1;	\
	r1 = %[hash_sized] ll;	\
	r2 = r10;	\
	r2 += -16;	\
	call %[bpf_map_lookup_elem];	\
	r0 = 1;		\
	if r0 != 0 goto l0_%=;	\
	r0 = 9;		\
l0_%=:	exit;		\
"	:
	: __imm(bpf_map_lookup_elem),
	  __imm_addr(hash_sized)
	: "r0", "r1", "r2");
}

SEC("tc")
__success __retval(0)
__naked void tc_by_mac(void)
{
	asm volatile("	\
	r1 = 0;		\
	*(u64*)(r10 - 8) = r1;	\
	r1 = %[by_mac] ll;	\
	r2 = r10;	\
	r2 += -8;	\
	call %[bpf_map_lookup_elem];	\
	r1 = %[hash_typed] ll;	\
	r2 = r10;	\
	r2 += -8;	\
	call %[bpf_map_lookup_elem];	\
	r1 = %[progs] ll;	\
	r0 = 0;		\
	exit;		\
"	:
	: __imm(bpf_map_lookup_elem),
	  __imm_addr(by_mac),
	  __imm_addr(hash_typed),
	  __imm_addr(progs)
	: "r0", "r1", "r2");
}

char _license[] SEC("license") = "GPL";
