/*
 * resolve.c dumps libseccomp's view of system call names: for each name read
 * from stdin, it prints "arch name nr" for every architecture libseccomp
 * resolves it on. Negative results (unknown or pseudo numbers) are omitted.
 * Used only by gen.sh, inside the pinned libseccomp container.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <seccomp.h>

struct arch {
	const char *label;
	uint32_t token;
};

static const struct arch arches[] = {
	{"x86_64", SCMP_ARCH_X86_64},
	{"x32", SCMP_ARCH_X32},
	{"x86", SCMP_ARCH_X86},
	{"aarch64", SCMP_ARCH_AARCH64},
	{"arm", SCMP_ARCH_ARM},
	{"riscv64", SCMP_ARCH_RISCV64},
};

int main(void)
{
	char name[256];

	while (fgets(name, sizeof(name), stdin)) {
		size_t i;

		name[strcspn(name, "\n")] = '\0';
		if (name[0] == '\0')
			continue;
		for (i = 0; i < sizeof(arches) / sizeof(arches[0]); i++) {
			int nr = seccomp_syscall_resolve_name_arch(arches[i].token, name);

			if (nr >= 0)
				printf("%s %s %d\n", arches[i].label, name, nr);
		}
	}
	return 0;
}
