/* hidden.c: subprograms whose symbol visibility decides how they are verified.
 * A loader hands the kernel the BTF of a global or weak subprogram of hidden
 * or internal visibility as that of a static one. The same body with default
 * visibility stays global, and a global function cannot take a void pointer. */
#include "bpf.h"

#define __hidden __attribute__((visibility("hidden")))
#define __internal __attribute__((visibility("internal")))

/* BPF_FUNC_get_prandom_u32 */
static __u32 (*prandom)(void) = (void *)7;

__noinline __hidden int hidden_word(const void *p)
{
	return *(const int *)p;
}

__noinline __internal int internal_word(const void *p)
{
	return ((const int *)p)[1];
}

__noinline __weak __hidden int weak_hidden_word(const void *p)
{
	return ((const int *)p)[2];
}

__noinline int default_word(const void *p)
{
	return ((const int *)p)[3];
}

SEC("socket")
int hidden_subprogs(void *ctx)
{
	int words[4] = { prandom(), 2, 3, 4 };

	return hidden_word(words) + internal_word(words) + weak_hidden_word(words);
}

SEC("socket")
int default_subprog(void *ctx)
{
	int words[4] = { prandom(), 2, 3, 4 };

	return default_word(words);
}

char _license[] SEC("license") = "GPL";
