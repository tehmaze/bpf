/*
 * gen.c: probes which actions libseccomp v2.5.5 accepts at each API level
 * (seccomp_api_set 1..6) and exports, per level, a filter of the accepted
 * subset of one fixed policy. Writes to the directory given as argv[1]:
 *   actions.tsv    level, action, init (seccomp_init), rule (seccomp_rule_add)
 *   levelN.bin     seccomp_export_bpf output (native, little endian)
 *   levelN.cases   inputs for scmp_bpf_sim: archname nr
 * gen.sh then runs scmp_bpf_sim on every case to produce levelN.golden.
 * Output is deterministic.
 */
#include <errno.h>
#include <seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct act {
	const char *name;
	uint32_t val;
};

/* The probed actions. KILL_PROCESS, LOG and NOTIFY are the ones API levels gate. */
static const struct act acts[] = {
	{"ALLOW", SCMP_ACT_ALLOW},
	{"KILL_THREAD", SCMP_ACT_KILL},
	{"KILL_PROCESS", SCMP_ACT_KILL_PROCESS},
	{"TRAP", SCMP_ACT_TRAP},
	{"ERRNO", SCMP_ACT_ERRNO(5)},
	{"TRACE", SCMP_ACT_TRACE(7)},
	{"LOG", SCMP_ACT_LOG},
	{"NOTIFY", SCMP_ACT_NOTIFY},
};
#define NACT (sizeof(acts) / sizeof(acts[0]))

/* The policy: syscall i gets action acts[i] (default ERRNO(1)), x86_64 only. */
static const char *const calls[NACT] = {"lseek", "getpid", "read", "close", "fstat", "getppid", "write", "openat"};

#define CHECK(x) do { int rc_ = (x); if (rc_ < 0) { fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #x, strerror(-rc_)); exit(1); } } while (0)

int main(int argc, char **argv)
{
	char path[512];
	FILE *tsv, *f;
	if (argc != 2) return 2;
	snprintf(path, sizeof path, "%s/actions.tsv", argv[1]);
	tsv = fopen(path, "w");
	if (!tsv) { perror(path); return 1; }
	for (unsigned level = 1; level <= 6; level++) {
		scmp_filter_ctx ctx;
		CHECK(seccomp_api_set(level));
		for (size_t i = 0; i < NACT; i++) {
			scmp_filter_ctx c = seccomp_init(acts[i].val);
			int init = c != NULL;
			int rule;
			if (c) seccomp_release(c);
			c = seccomp_init(SCMP_ACT_ERRNO(1));
			rule = seccomp_rule_add(c, acts[i].val, seccomp_syscall_resolve_name("read"), 0) == 0;
			seccomp_release(c);
			fprintf(tsv, "%u\t%s\t%s\t%s\n", level, acts[i].name, init ? "ok" : "fail", rule ? "ok" : "fail");
		}
		ctx = seccomp_init(SCMP_ACT_ERRNO(1));
		if (!ctx) return 1;
		CHECK(seccomp_arch_add(ctx, SCMP_ARCH_X86_64));
		if (seccomp_arch_native() != SCMP_ARCH_X86_64) CHECK(seccomp_arch_remove(ctx, seccomp_arch_native()));
		snprintf(path, sizeof path, "%s/level%u.cases", argv[1], level);
		f = fopen(path, "w");
		if (!f) { perror(path); return 1; }
		for (size_t i = 0; i < NACT; i++) {
			/* numbers are taken as native ones, so resolve the name natively */
			int nr = seccomp_syscall_resolve_name(calls[i]);
			if (seccomp_rule_add_exact(ctx, acts[i].val, nr, 0) != 0) {
				continue; /* the level rejects this action: policy without it */
			}
		}
		for (int nr = -1; nr <= 20; nr++) fprintf(f, "x86_64 %d\n", nr);
		fprintf(f, "x86_64 39\nx86_64 110\nx86_64 257\nx86_64 258\nx86_64 1000\nx86 0\nx86 1\naarch64 0\n");
		fclose(f);
		snprintf(path, sizeof path, "%s/level%u.bin", argv[1], level);
		f = fopen(path, "wb");
		if (!f) { perror(path); return 1; }
		CHECK(seccomp_export_bpf(ctx, fileno(f)));
		fclose(f);
		seccomp_release(ctx);
	}
	fclose(tsv);
	return 0;
}
