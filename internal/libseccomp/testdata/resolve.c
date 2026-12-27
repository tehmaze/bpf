/*
 * resolve RELEASE: reads lines "ARCH NAME NUMBER", where NUMBER is the kernel's
 * number of the system call on ARCH, or -1, and writes what the libseccomp it
 * is linked to does with each:
 *
 *   RELEASE arch ARCH 0|1          whether the architecture is known
 *   RELEASE ARCH NAME NR DIRECT MUX
 *
 * NR is libseccomp's resolution of NAME for ARCH. A filter for ARCH alone gets
 * one rule for NAME, added as a runtime does, with the number NAME resolves to
 * on the build host. DIRECT is 1 when the filter then refuses the call of
 * NUMBER, and MUX is 1 when it refuses NAME's call through socketcall or ipc
 * (x86 only).
 *
 * The build host must be x86_64.
 */
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The architectures and what seccomp_data.arch holds for each. */
static const struct {
	const char *name;
	uint32_t audit;
} arches[] = {
	{"x86_64", AUDIT_ARCH_X86_64}, {"x86", AUDIT_ARCH_I386},
	{"x32", AUDIT_ARCH_X86_64},    {"aarch64", AUDIT_ARCH_AARCH64},
	{"arm", AUDIT_ARCH_ARM},       {"riscv64", 0xc00000f3},
};

static struct call {
	char arch[16], name[64];
	int nr;
} calls[4096];

static void die(const char *what)
{
	fprintf(stderr, "resolve: %s\n", what);
	exit(1);
}

/* filter returns a filter for arch alone that allows everything. */
static scmp_filter_ctx filter(uint32_t arch)
{
	scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);

	if (!ctx)
		die("seccomp_init");
	if (arch != seccomp_arch_native() &&
	    (seccomp_arch_add(ctx, arch) || seccomp_arch_remove(ctx, SCMP_ARCH_NATIVE)))
		die("seccomp_arch_add");
	return ctx;
}

/* export writes the BPF program of ctx into prog and returns its length. */
static size_t export(scmp_filter_ctx ctx, struct sock_filter *prog, size_t max)
{
	FILE *f = tmpfile();
	size_t n;

	if (!f || seccomp_export_bpf(ctx, fileno(f)))
		die("seccomp_export_bpf");
	rewind(f);
	n = fread(prog, sizeof(*prog), max, f);
	if (n == 0 || n == max)
		die("export size");
	fclose(f);
	return n;
}

/* run returns what the filter returns for a call. */
static uint32_t run(const struct sock_filter *prog, size_t len, const struct seccomp_data *d)
{
	uint32_t acc = 0;
	size_t pc = 0;

	while (pc < len) {
		const struct sock_filter *i = &prog[pc++];
		int cond;

		switch (i->code) {
		case BPF_LD | BPF_W | BPF_ABS:
			if (i->k > sizeof(*d) - 4)
				die("load out of bounds");
			memcpy(&acc, (const char *)d + i->k, 4);
			continue;
		case BPF_ALU | BPF_AND | BPF_K:
			acc &= i->k;
			continue;
		case BPF_JMP | BPF_JA:
			pc += i->k;
			continue;
		case BPF_JMP | BPF_JEQ | BPF_K:
			cond = acc == i->k;
			break;
		case BPF_JMP | BPF_JGT | BPF_K:
			cond = acc > i->k;
			break;
		case BPF_JMP | BPF_JGE | BPF_K:
			cond = acc >= i->k;
			break;
		case BPF_JMP | BPF_JSET | BPF_K:
			cond = (acc & i->k) != 0;
			break;
		case BPF_RET | BPF_K:
			return i->k;
		default:
			die("unknown instruction");
		}
		pc += cond ? i->jt : i->jf;
	}
	die("filter ran off its end");
	return 0;
}

#define REFUSE SECCOMP_RET_ERRNO

/* refused reports whether prog refuses the call of nr with first argument a0. */
static int refused(const struct sock_filter *prog, size_t len, uint32_t audit, int nr, uint64_t a0)
{
	struct seccomp_data d = {.nr = nr, .arch = audit, .args = {a0}};

	return (run(prog, len, &d) & SECCOMP_RET_ACTION_FULL) == REFUSE;
}

int main(int argc, char **argv)
{
	static struct sock_filter prog[8192];
	size_t count = 0, a, i;

	if (argc != 2)
		die("usage: resolve RELEASE");
	while (count < 4096 &&
	       scanf("%15s %63s %d", calls[count].arch, calls[count].name, &calls[count].nr) == 3)
		count++;
	if (count == 0 || count == 4096)
		die("bad call list");
	if (seccomp_arch_native() != SCMP_ARCH_X86_64)
		die("the host is not x86_64");

	for (a = 0; a < sizeof(arches) / sizeof(arches[0]); a++) {
		uint32_t arch = seccomp_arch_resolve_name(arches[a].name);
		uint32_t audit = arches[a].audit;

		printf("%s arch %s %d\n", argv[1], arches[a].name, arch != 0);
		if (!arch)
			continue;
		for (i = 0; i < count; i++) {
			const struct call *c = &calls[i];
			int native, direct = 0, mux = 0;

			if (strcmp(c->arch, arches[a].name))
				continue;
			native = seccomp_syscall_resolve_name(c->name);
			if (native != __NR_SCMP_ERROR) {
				scmp_filter_ctx ctx = filter(arch);

				if (seccomp_rule_add_array(ctx, SCMP_ACT_ERRNO(1), native, 0, NULL) == 0) {
					size_t len = export(ctx, prog, sizeof(prog) / sizeof(prog[0]));
					uint64_t op;

					if (c->nr >= 0)
						direct = refused(prog, len, audit, c->nr, 0);
					/* socketcall is 102 and ipc 117 on x86. */
					for (op = 1; arch == SCMP_ARCH_X86 && op <= 24; op++) {
						if (c->nr != 102 && refused(prog, len, audit, 102, op))
							mux = 1;
						if (c->nr != 117 && refused(prog, len, audit, 117, op))
							mux = 1;
					}
				}
				seccomp_release(ctx);
			}
			printf("%s %s %s %d %d %d\n", argv[1], c->arch, c->name,
			       seccomp_syscall_resolve_name_arch(arch, c->name), direct, mux);
		}
	}
	return 0;
}
