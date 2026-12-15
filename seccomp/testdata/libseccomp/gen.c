/*
 * gen.c: builds the seccomp policies used by the Go tests with libseccomp
 * and writes, per policy P:
 *   P.bin    raw classic BPF from seccomp_export_bpf (native, little endian)
 *   P.cases  test inputs, one per line: archname nr a0 a1 a2 a3 a4 a5
 *   P.oci.json  the same rules as an OCI runtime-spec LinuxSeccomp object
 * gen.sh then runs libseccomp's scmp_bpf_sim on every case to produce the
 * golden file. Output is deterministic: inputs come from a fixed-seed LCG.
 *
 * Every rule goes through rule1()/rules(), which hands it to libseccomp and
 * writes the JSON entry from the same arguments, so the two cannot drift.
 */
#include <errno.h>
#include <seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static FILE *cases;
static FILE *json;
static int json_first;
static uint64_t lcg = 0x5eccc0de12345678ULL;

static uint64_t rnd(void)
{
	lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
	return lcg;
}

struct arch_info {
	const char *name;
	uint32_t token;
};
static const struct arch_info A_X64 = {"x86_64", SCMP_ARCH_X86_64};
static const struct arch_info A_ARM64 = {"aarch64", SCMP_ARCH_AARCH64};
/* Architectures the policies never add: the simulator must reach the default. */
static const struct arch_info A_X86 = {"x86", SCMP_ARCH_X86};
static const struct arch_info A_ARM = {"arm", SCMP_ARCH_ARM};
/* Architectures only the multi-arch policies add. */
static const struct arch_info A_X32 = {"x32", SCMP_ARCH_X32};
static const struct arch_info A_RV64 = {"riscv64", SCMP_ARCH_RISCV64};

static const uint64_t edge[] = {
	0, 1, 2, 3, 4, 5, 7, 0x7fffffffULL, 0x80000000ULL, 0xffffffffULL,
	0x100000000ULL, 0x100000001ULL, 0xffffffff00000000ULL,
	0x8000000000000000ULL, 0x7fffffffffffffffULL, 0xffffffffffffffffULL,
};
#define NEDGE (sizeof(edge) / sizeof(edge[0]))

static void emit(const struct arch_info *a, long nr, const uint64_t args[6])
{
	fprintf(cases, "%s %ld 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx 0x%llx\n", a->name, nr,
		(unsigned long long)args[0], (unsigned long long)args[1],
		(unsigned long long)args[2], (unsigned long long)args[3],
		(unsigned long long)args[4], (unsigned long long)args[5]);
}

/* cases for one syscall: neighbours, then one argument at a time at edge values */
static void cases_for(const struct arch_info *a, const char *name, int sweep_args)
{
	int nr = seccomp_syscall_resolve_name_arch(a->token, name);
	uint64_t z[6] = {0};
	if (nr < 0)
		return;
	emit(a, nr - 1, z);
	emit(a, nr, z);
	emit(a, nr + 1, z);
	if (!sweep_args)
		return;
	for (int slot = 0; slot < 6; slot++)
		for (size_t i = 0; i < NEDGE; i++) {
			uint64_t v[6] = {0};
			v[slot] = edge[i];
			emit(a, nr, v);
		}
}

static void cases_misc(const struct arch_info *arch, int nrandom)
{
	uint64_t z[6] = {0};
	static const long odd[] = {-1, 1000, 1024, 0x7fffffffL, 0x40000000L, 0x40000000L + 1, 0x40000000L + 63, 547, 4096};
	for (size_t i = 0; i < sizeof(odd) / sizeof(odd[0]); i++)
		emit(arch, odd[i], z);
	for (int i = 0; i < nrandom; i++) {
		uint64_t v[6];
		for (int j = 0; j < 6; j++)
			v[j] = (rnd() & 1) ? edge[rnd() % NEDGE] : rnd();
		emit(arch, rnd() % 460, v);
	}
}

#define CHECK(x) do { int rc_ = (x); if (rc_ < 0) { fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #x, strerror(-rc_)); exit(1); } } while (0)

static const char *act_name(uint32_t act, unsigned *errnoRet, int *hasErrno)
{
	*hasErrno = 0;
	if (act == SCMP_ACT_ALLOW) return "SCMP_ACT_ALLOW";
	if (act == SCMP_ACT_KILL_PROCESS) return "SCMP_ACT_KILL_PROCESS";
	if (act == SCMP_ACT_KILL) return "SCMP_ACT_KILL";
	if (act == SCMP_ACT_TRAP) return "SCMP_ACT_TRAP";
	if (act == SCMP_ACT_LOG) return "SCMP_ACT_LOG";
	if ((act & 0xffff0000U) == (SCMP_ACT_ERRNO(0) & 0xffff0000U)) {
		*errnoRet = act & 0xffff; *hasErrno = 1;
		return "SCMP_ACT_ERRNO";
	}
	if ((act & 0xffff0000U) == (SCMP_ACT_TRACE(0) & 0xffff0000U)) {
		*errnoRet = act & 0xffff; *hasErrno = 1;
		return "SCMP_ACT_TRACE";
	}
	fprintf(stderr, "no OCI name for action %#x\n", act);
	exit(1);
}

static const char *op_name(int op)
{
	switch (op) {
	case SCMP_CMP_NE: return "SCMP_CMP_NE";
	case SCMP_CMP_LT: return "SCMP_CMP_LT";
	case SCMP_CMP_LE: return "SCMP_CMP_LE";
	case SCMP_CMP_EQ: return "SCMP_CMP_EQ";
	case SCMP_CMP_GE: return "SCMP_CMP_GE";
	case SCMP_CMP_GT: return "SCMP_CMP_GT";
	case SCMP_CMP_MASKED_EQ: return "SCMP_CMP_MASKED_EQ";
	}
	fprintf(stderr, "bad op %d\n", op);
	exit(1);
}

/* Opens P.cases and P.oci.json; archs lists the OCI architecture names. */
static void open_outputs(const char *dir, const char *name, uint32_t def, const char *const *archs, size_t narch)
{
	char path[512];
	unsigned e;
	int has;
	const char *dn = act_name(def, &e, &has);
	snprintf(path, sizeof path, "%s/%s.cases", dir, name);
	cases = fopen(path, "w");
	if (!cases) { perror(path); exit(1); }
	snprintf(path, sizeof path, "%s/%s.oci.json", dir, name);
	json = fopen(path, "w");
	if (!json) { perror(path); exit(1); }
	fprintf(json, "{\n  \"defaultAction\": \"%s\",\n", dn);
	if (has) fprintf(json, "  \"defaultErrnoRet\": %u,\n", e);
	fprintf(json, "  \"architectures\": [");
	for (size_t i = 0; i < narch; i++) fprintf(json, "%s\"%s\"", i ? ", " : "", archs[i]);
	fprintf(json, "],\n  \"syscalls\": [");
	json_first = 1;
}

static scmp_filter_ctx start(const char *dir, const char *name, uint32_t def, int archs_x64, int archs_arm64)
{
	scmp_filter_ctx ctx = seccomp_init(def);
	const char *archs[2];
	size_t n = 0;
	if (!ctx) { fprintf(stderr, "seccomp_init\n"); exit(1); }
	/* native is aarch64 in the build container: normalise to the requested set */
	if (archs_x64) CHECK(seccomp_arch_add(ctx, SCMP_ARCH_X86_64));
	if (!archs_arm64) CHECK(seccomp_arch_remove(ctx, SCMP_ARCH_AARCH64));
	if (archs_arm64) archs[n++] = "SCMP_ARCH_AARCH64";
	if (archs_x64) archs[n++] = "SCMP_ARCH_X86_64";
	open_outputs(dir, name, def, archs, n);
	return ctx;
}

/* Like start() for an explicit architecture list (tokens, with OCI names). */
static scmp_filter_ctx start_archs(const char *dir, const char *name, uint32_t def,
				   const uint32_t *tok, const char *const *oci, size_t n)
{
	scmp_filter_ctx ctx = seccomp_init(def);
	int native = 0;
	if (!ctx) { fprintf(stderr, "seccomp_init\n"); exit(1); }
	for (size_t i = 0; i < n; i++) {
		if (tok[i] == SCMP_ARCH_NATIVE || tok[i] == SCMP_ARCH_AARCH64) native = 1;
		else CHECK(seccomp_arch_add(ctx, tok[i]));
	}
	if (!native) CHECK(seccomp_arch_remove(ctx, SCMP_ARCH_AARCH64));
	open_outputs(dir, name, def, oci, n);
	return ctx;
}

static void finish(scmp_filter_ctx ctx, const char *dir, const char *name)
{
	char path[512];
	FILE *f;
	snprintf(path, sizeof path, "%s/%s.bin", dir, name);
	f = fopen(path, "wb");
	if (!f) { perror(path); exit(1); }
	CHECK(seccomp_export_bpf(ctx, fileno(f)));
	fclose(f);
	fclose(cases);
	fprintf(json, "\n  ]\n}\n");
	fclose(json);
	seccomp_release(ctx);
}

/* Adds one rule per name to libseccomp and one JSON entry naming them all. */
static void rules(scmp_filter_ctx ctx, const char *const *names, size_t n, uint32_t act,
		  unsigned nargs, const struct scmp_arg_cmp *c)
{
	unsigned e;
	int has;
	const char *an = act_name(act, &e, &has);
	for (size_t i = 0; i < n; i++) {
		int nr = seccomp_syscall_resolve_name(names[i]);
		if (nr < 0) { fprintf(stderr, "unknown syscall %s\n", names[i]); exit(1); }
		CHECK(seccomp_rule_add_array(ctx, act, nr, nargs, c));
	}
	fprintf(json, "%s\n    {\"names\": [", json_first ? "" : ",");
	json_first = 0;
	for (size_t i = 0; i < n; i++) fprintf(json, "%s\"%s\"", i ? ", " : "", names[i]);
	fprintf(json, "], \"action\": \"%s\"", an);
	if (has) fprintf(json, ", \"errnoRet\": %u", e);
	if (nargs) {
		fprintf(json, ", \"args\": [");
		for (unsigned i = 0; i < nargs; i++)
			fprintf(json, "%s{\"index\": %u, \"value\": %llu, \"valueTwo\": %llu, \"op\": \"%s\"}",
				i ? ", " : "", c[i].arg, (unsigned long long)c[i].datum_a,
				(unsigned long long)c[i].datum_b, op_name(c[i].op));
		fprintf(json, "]");
	}
	fprintf(json, "}");
}

#define RULE(ctx, act, name, ...) do { \
	const char *n_[] = {name}; \
	struct scmp_arg_cmp c_[] = {__VA_ARGS__}; \
	rules(ctx, n_, 1, act, sizeof c_ / sizeof c_[0], c_); \
} while (0)
#define RULE0(ctx, act, name) do { const char *n_[] = {name}; rules(ctx, n_, 1, act, 0, NULL); } while (0)

static void allow(scmp_filter_ctx ctx, const char *const *names, size_t n, uint32_t act)
{
	rules(ctx, names, n, act, 0, NULL);
}

static const char *const docker_calls[] = {
	"read", "write", "close", "fstat", "lseek", "mmap", "mprotect", "munmap", "brk",
	"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "ioctl", "pread64", "pwrite64",
	"readv", "writev", "sched_yield", "mremap", "madvise", "dup", "dup3", "nanosleep",
	"getpid", "socket", "connect", "accept", "sendto", "recvfrom", "bind", "listen",
	"getsockname", "getpeername", "setsockopt", "getsockopt", "clone", "execve", "exit",
	"wait4", "kill", "uname", "fcntl", "flock", "fsync", "getcwd", "chdir", "openat",
	"getdents64", "clock_gettime", "futex", "exit_group", "epoll_ctl", "epoll_pwait",
	"set_tid_address", "sigaltstack", "getrandom", "prctl", "getuid", "geteuid", "getgid",
	"getegid", "gettid", "umask", "set_robust_list", "rseq", "pipe2", "eventfd2",
};
#define NDOCKER (sizeof(docker_calls) / sizeof(docker_calls[0]))

/* 1. Docker-default-like allowlist, errno EPERM by default, aarch64 only. */
static void docker_default(const char *dir)
{
	scmp_filter_ctx ctx = start(dir, "docker_default", SCMP_ACT_ERRNO(EPERM), 0, 1);
	allow(ctx, docker_calls, NDOCKER, SCMP_ACT_ALLOW);
	/* a couple of conditionally allowed calls, as in the Docker profile */
	RULE(ctx, SCMP_ACT_ALLOW, "personality", SCMP_A0(SCMP_CMP_EQ, 0x0));
	RULE(ctx, SCMP_ACT_ALLOW, "personality", SCMP_A0(SCMP_CMP_EQ, 0x8));
	RULE(ctx, SCMP_ACT_ALLOW, "personality", SCMP_A0(SCMP_CMP_EQ, 0xffffffff));
	for (size_t i = 0; i < NDOCKER; i++) cases_for(&A_ARM64, docker_calls[i], 0);
	cases_for(&A_ARM64, "personality", 1);
	cases_misc(&A_ARM64, 120);
	cases_misc(&A_X64, 20);
	cases_misc(&A_ARM, 10);
	finish(ctx, dir, "docker_default");
}

static const char *const deny_calls[] = {
	"ptrace", "mount", "umount2", "reboot", "kexec_load", "init_module", "delete_module",
	"swapon", "swapoff", "perf_event_open", "bpf", "unshare", "setns", "keyctl",
	"add_key", "request_key", "pivot_root", "acct", "settimeofday",
};
#define NDENY (sizeof(deny_calls) / sizeof(deny_calls[0]))

/* 2. Denylist: allow by default, kill the process on dangerous calls, x86_64 only. */
static void denylist(const char *dir)
{
	scmp_filter_ctx ctx = start(dir, "denylist", SCMP_ACT_ALLOW, 1, 0);
	allow(ctx, deny_calls, NDENY, SCMP_ACT_KILL_PROCESS);
	RULE0(ctx, SCMP_ACT_KILL, "chroot");
	for (size_t i = 0; i < NDENY; i++) cases_for(&A_X64, deny_calls[i], 0);
	cases_for(&A_X64, "chroot", 0);
	cases_for(&A_X64, "read", 0);
	cases_for(&A_X64, "write", 0);
	cases_misc(&A_X64, 150);
	cases_misc(&A_ARM64, 20);
	finish(ctx, dir, "denylist");
}

/* 3. Argument filtering on aarch64 and x86_64: 32- and 64-bit comparisons. */
static void argfilter(const char *dir)
{
	scmp_filter_ctx ctx = start(dir, "argfilter", SCMP_ACT_ERRNO(EACCES), 1, 1);
	/* socket(domain, ...) only for AF_UNIX (1) and AF_INET (2) */
	RULE(ctx, SCMP_ACT_ALLOW, "socket", SCMP_A0(SCMP_CMP_EQ, 1));
	RULE(ctx, SCMP_ACT_ALLOW, "socket", SCMP_A0(SCMP_CMP_EQ, 2));
	/* mmap with PROT_EXEC (4) clear: masked equality on arg2 */
	RULE(ctx, SCMP_ACT_ALLOW, "mmap", SCMP_A2(SCMP_CMP_MASKED_EQ, 4, 0));
	/* write: count below 4 GiB allowed (64-bit compare), huge counts trapped */
	RULE(ctx, SCMP_ACT_ALLOW, "write", SCMP_A2(SCMP_CMP_LT, 0x100000000ULL));
	RULE(ctx, SCMP_ACT_ERRNO(EFBIG), "write", SCMP_A2(SCMP_CMP_GE, 0x100000000ULL));
	/* lseek: offset (arg1) > 0x7fffffff and != -1; whence (arg2) <= 2 */
	RULE(ctx, SCMP_ACT_ALLOW, "lseek", SCMP_A1(SCMP_CMP_GT, 0x7fffffffULL), SCMP_A2(SCMP_CMP_LE, 2));
	/* ioctl: request (arg1) masked with a 64-bit mask, and exact 64-bit match */
	RULE(ctx, SCMP_ACT_ALLOW, "ioctl", SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffff00000000ULL, 0x100000000ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "ioctl", SCMP_A1(SCMP_CMP_EQ, 0x5401));
	/* fcntl: cmd != 0 and arg2 > 1 */
	RULE(ctx, SCMP_ACT_ALLOW, "fcntl", SCMP_A1(SCMP_CMP_NE, 0), SCMP_A2(SCMP_CMP_GT, 1));
	/* getpid unconditionally */
	RULE0(ctx, SCMP_ACT_ALLOW, "getpid");
	static const char *const names[] = {"socket", "mmap", "write", "lseek", "ioctl", "fcntl", "getpid", "read"};
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		cases_for(&A_ARM64, names[i], 1);
		cases_for(&A_X64, names[i], 1);
	}
	cases_misc(&A_ARM64, 60);
	cases_misc(&A_X64, 60);
	finish(ctx, dir, "argfilter");
}

static const char *const multi_calls[] = {
	"read", "write", "close", "mmap", "munmap", "brk", "exit", "exit_group", "futex",
	"getpid", "openat", "clock_gettime", "epoll_pwait", "rt_sigreturn", "nanosleep",
};
#define NMULTI (sizeof(multi_calls) / sizeof(multi_calls[0]))

/* 4. Multi-arch allowlist; other architectures and x32 numbers are killed. */
static void multiarch(const char *dir)
{
	scmp_filter_ctx ctx = start(dir, "multiarch", SCMP_ACT_KILL_PROCESS, 1, 1);
	allow(ctx, multi_calls, NMULTI, SCMP_ACT_ALLOW);
	RULE(ctx, SCMP_ACT_ALLOW, "socket", SCMP_A0(SCMP_CMP_EQ, 1));
	for (size_t i = 0; i < NMULTI; i++) {
		cases_for(&A_X64, multi_calls[i], 0);
		cases_for(&A_ARM64, multi_calls[i], 0);
	}
	cases_for(&A_X64, "socket", 1);
	cases_for(&A_ARM64, "socket", 1);
	cases_misc(&A_X64, 60);
	cases_misc(&A_ARM64, 60);
	cases_misc(&A_X86, 20);
	cases_misc(&A_ARM, 20);
	finish(ctx, dir, "multiarch");
}

/* 5. One policy covering every action the simulator can print. */
static void actions(const char *dir)
{
	scmp_filter_ctx ctx = start(dir, "actions", SCMP_ACT_ALLOW, 1, 1);
	static const struct { const char *name; uint32_t act; } r[] = {
		{"getpid", SCMP_ACT_ERRNO(ENOSYS)}, {"getuid", SCMP_ACT_ERRNO(13)},
		{"getgid", SCMP_ACT_ERRNO(4000)}, {"geteuid", SCMP_ACT_TRAP},
		{"getegid", SCMP_ACT_LOG}, {"gettid", SCMP_ACT_TRACE(1234)},
		{"getppid", SCMP_ACT_TRACE(0xffff)}, {"umask", SCMP_ACT_KILL},
		{"sync", SCMP_ACT_KILL_PROCESS}, {"setsid", SCMP_ACT_ERRNO(EPERM)},
	};
	for (size_t i = 0; i < sizeof(r) / sizeof(r[0]); i++) {
		const char *n_[] = {r[i].name};
		rules(ctx, n_, 1, r[i].act, 0, NULL);
		cases_for(&A_X64, r[i].name, 0);
		cases_for(&A_ARM64, r[i].name, 0);
	}
	cases_misc(&A_X64, 100);
	cases_misc(&A_ARM64, 100);
	finish(ctx, dir, "actions");
}

/* 6. Binary-tree optimised allowlist, so the program is a search, not a chain. */
static void optimized(const char *dir)
{
	scmp_filter_ctx ctx = start(dir, "optimized", SCMP_ACT_ERRNO(EPERM), 1, 1);
	CHECK(seccomp_attr_set(ctx, SCMP_FLTATR_CTL_OPTIMIZE, 2));
	allow(ctx, docker_calls, NDOCKER, SCMP_ACT_ALLOW);
	allow(ctx, deny_calls, NDENY, SCMP_ACT_KILL_PROCESS);
	for (size_t i = 0; i < NDOCKER; i++) {
		cases_for(&A_X64, docker_calls[i], 0);
		cases_for(&A_ARM64, docker_calls[i], 0);
	}
	for (size_t i = 0; i < NDENY; i++) {
		cases_for(&A_X64, deny_calls[i], 0);
		cases_for(&A_ARM64, deny_calls[i], 0);
	}
	cases_misc(&A_X64, 100);
	cases_misc(&A_ARM64, 100);
	cases_misc(&A_X86, 10);
	finish(ctx, dir, "optimized");
}


/* case helpers for the new policies */
static void emit_args(const struct arch_info *a, long nr, int slot, uint64_t v)
{
	uint64_t z[6] = {0};
	z[slot] = v;
	emit(a, nr, z);
}

/* around one 64-bit threshold: neighbours of each half, and every half pairing */
static void cases_around(const struct arch_info *a, const char *name, int slot, uint64_t v)
{
	int nr = seccomp_syscall_resolve_name_arch(a->token, name);
	uint32_t hi = v >> 32, lo = (uint32_t)v;
	const uint32_t his[] = {hi - 1, hi, hi + 1, 0, 0xffffffffu};
	const uint32_t los[] = {0, 1, lo - 1, lo, lo + 1, 0x7fffffffu, 0x80000000u, 0xffffffffu};
	if (nr < 0)
		return;
	for (size_t i = 0; i < sizeof his / sizeof his[0]; i++)
		for (size_t j = 0; j < sizeof los / sizeof los[0]; j++)
			emit_args(a, nr, slot, ((uint64_t)his[i] << 32) | los[j]);
	emit_args(a, nr, slot, v - 1);
	emit_args(a, nr, slot, v);
	emit_args(a, nr, slot, v + 1);
}

static const char *const multi5_allow[] = {
	"read", "write", "close", "getpid", "gettid", "clock_gettime", "futex", "exit_group",
	"openat", "mmap", "brk", "socket", "shmat", "shmget", "msgget", "semget", "getppid",
};
#define NMULTI5 (sizeof(multi5_allow) / sizeof(multi5_allow[0]))
static const char *const multi5_kill[] = {"ptrace", "mount", "reboot"};

/*
 * 7. Six architectures at once, with default ERRNO(EPERM). The same syscall
 * has a different number on most of them (getpid is 39, 172, 20, 20, 172 on
 * x86_64, aarch64, x86, arm, riscv64, and 0x40000027 on x32), mmap is mmap2
 * on x86 and arm, and libseccomp rewrites socket and SysV IPC rules on x86
 * to cover both the direct calls and the socketcall/ipc multiplexers.
 */
static void multi5(const char *dir)
{
	static const uint32_t tok[] = {SCMP_ARCH_X86_64, SCMP_ARCH_X32, SCMP_ARCH_X86, SCMP_ARCH_AARCH64, SCMP_ARCH_ARM, SCMP_ARCH_RISCV64};
	static const char *const oci[] = {"SCMP_ARCH_X86_64", "SCMP_ARCH_X32", "SCMP_ARCH_X86", "SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM", "SCMP_ARCH_RISCV64"};
	const struct arch_info *all[] = {&A_X64, &A_X32, &A_X86, &A_ARM64, &A_ARM, &A_RV64};
	scmp_filter_ctx ctx = start_archs(dir, "multi5", SCMP_ACT_ERRNO(EPERM), tok, oci, 6);
	allow(ctx, multi5_allow, NMULTI5, SCMP_ACT_ALLOW);
	allow(ctx, multi5_kill, 3, SCMP_ACT_KILL_PROCESS);
	RULE0(ctx, SCMP_ACT_ERRNO(ENOSYS), "getuid");
	RULE0(ctx, SCMP_ACT_TRAP, "getgid");
	RULE0(ctx, SCMP_ACT_LOG, "geteuid");
	RULE0(ctx, SCMP_ACT_TRACE(7), "getegid");
	RULE(ctx, SCMP_ACT_ALLOW, "personality", SCMP_A0(SCMP_CMP_EQ, 8));
	RULE(ctx, SCMP_ACT_ALLOW, "mprotect", SCMP_A2(SCMP_CMP_MASKED_EQ, 4, 0));
	RULE(ctx, SCMP_ACT_ALLOW, "ioctl", SCMP_A1(SCMP_CMP_EQ, 0x5401));
	for (size_t k = 0; k < sizeof all / sizeof all[0]; k++) {
		const struct arch_info *a = all[k];
		for (size_t i = 0; i < NMULTI5; i++) cases_for(a, multi5_allow[i], 0);
		for (size_t i = 0; i < 3; i++) cases_for(a, multi5_kill[i], 0);
		cases_for(a, "getuid", 0);
		cases_for(a, "getgid", 0);
		cases_for(a, "geteuid", 0);
		cases_for(a, "getegid", 0);
		cases_for(a, "personality", 1);
		cases_for(a, "mprotect", 1);
		cases_for(a, "ioctl", 1);
		cases_around(a, "ioctl", 1, 0x5401);
		cases_around(a, "personality", 0, 8);
		cases_around(a, "mprotect", 2, 4);
		cases_misc(a, 40);
	}
	/* x32 numbers on the x86_64 audit arch, and numbers that must not be x32 */
	{
		uint64_t z[6] = {0};
		static const long x32[] = {0x40000000L, 0x40000000L + 1, 0x40000000L + 39, 0x40000000L + 202, 0x7fffffffL, -0x80000000L, -2L, -1L};
		for (size_t i = 0; i < sizeof x32 / sizeof x32[0]; i++) {
			emit(&A_X64, x32[i], z);
			emit(&A_X32, x32[i], z);
		}
	}
	/* x86 multiplexers: socketcall (102) with args[0] = SYS_SOCKET and others,
	 * ipc (117) with args[0] = SHMAT, SHMGET, MSGGET, SEMGET and others,
	 * with and without the IPC version bits in the upper half */
	{
		static const uint64_t sc[] = {0, 1, 2, 3, 4, 8, 0x10001, 0x100000001ULL, 0xffffffff, 0x8000000000000001ULL};
		static const uint64_t ipc[] = {0, 1, 13, 21, 22, 23, 2, 3, 24, 0x10015, 0x100000015ULL, 0xffffffff};
		for (size_t i = 0; i < sizeof sc / sizeof sc[0]; i++) {
			emit_args(&A_X86, 102, 0, sc[i]);
			emit_args(&A_ARM, 102, 0, sc[i]);
		}
		for (size_t i = 0; i < sizeof ipc / sizeof ipc[0]; i++) {
			emit_args(&A_X86, 117, 0, ipc[i]);
			emit_args(&A_ARM, 117, 0, ipc[i]);
		}
	}
	finish(ctx, dir, "multi5");
}

/* 8. Every comparison operator on 64-bit arguments whose halves both matter. */
static void args64(const char *dir)
{
	static const uint32_t tok[] = {SCMP_ARCH_X86_64, SCMP_ARCH_AARCH64, SCMP_ARCH_RISCV64};
	static const char *const oci[] = {"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64", "SCMP_ARCH_RISCV64"};
	const struct arch_info *all[] = {&A_X64, &A_ARM64, &A_RV64};
	scmp_filter_ctx ctx = start_archs(dir, "args64", SCMP_ACT_ERRNO(EPERM), tok, oci, 3);
	struct { const char *name; int slot; uint64_t v; } th[] = {
		{"lseek", 1, 0x100000000ULL},          /* NE */
		{"pread64", 3, 0x123456789abcdef0ULL}, /* LT */
		{"pwrite64", 3, 0x123456789abcdef0ULL}, /* LE */
		{"fallocate", 2, 0xdeadbeef00000001ULL}, /* EQ */
		{"ftruncate", 1, 0xffffffff00000000ULL}, /* GE */
		{"truncate", 1, 0xffffffffULL},        /* GT */
		{"mprotect", 0, 0x1234000056780000ULL}, /* MASKED_EQ, both halves */
		{"madvise", 1, 0x7fffffffffffffffULL}, /* GT, with a second argument */
		{"dup3", 1, 0},                        /* MASKED_EQ on the high half only */
		{"dup3", 2, 0x80000ULL},               /* MASKED_EQ on the low half only */
		{"ioctl", 1, 0xffffffff00005401ULL},   /* two EQ rules on one call */
		{"ioctl", 1, 0x5401ULL},
		{"fsync", 0, 0x8000000000000000ULL},   /* LT with the sign bit */
		{"fdatasync", 0, 0x80000000ULL},       /* GE across the 32-bit boundary */
		{"syncfs", 0, 0xffffffffffffffffULL},  /* NE of all ones */
	};
	RULE(ctx, SCMP_ACT_ALLOW, "lseek", SCMP_A1(SCMP_CMP_NE, 0x100000000ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "pread64", SCMP_A3(SCMP_CMP_LT, 0x123456789abcdef0ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "pwrite64", SCMP_A3(SCMP_CMP_LE, 0x123456789abcdef0ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "fallocate", SCMP_A2(SCMP_CMP_EQ, 0xdeadbeef00000001ULL));
	RULE(ctx, SCMP_ACT_ERRNO(EFBIG), "ftruncate", SCMP_A1(SCMP_CMP_GE, 0xffffffff00000000ULL));
	RULE(ctx, SCMP_ACT_KILL_PROCESS, "truncate", SCMP_A1(SCMP_CMP_GT, 0xffffffffULL));
	RULE(ctx, SCMP_ACT_ALLOW, "mprotect", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffff0000ffff0000ULL, 0x1234000056780000ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "madvise", SCMP_A1(SCMP_CMP_GT, 0x7fffffffffffffffULL), SCMP_A2(SCMP_CMP_NE, 0xffffffffffffffffULL));
	RULE(ctx, SCMP_ACT_ALLOW, "dup3", SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffff00000000ULL, 0), SCMP_A2(SCMP_CMP_MASKED_EQ, 0xffffffffULL, 0x80000ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "ioctl", SCMP_A1(SCMP_CMP_EQ, 0xffffffff00005401ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "ioctl", SCMP_A1(SCMP_CMP_EQ, 0x5401ULL));
	RULE(ctx, SCMP_ACT_TRAP, "fsync", SCMP_A0(SCMP_CMP_LT, 0x8000000000000000ULL));
	RULE(ctx, SCMP_ACT_LOG, "fdatasync", SCMP_A0(SCMP_CMP_GE, 0x80000000ULL));
	RULE(ctx, SCMP_ACT_ERRNO(EBADF), "syncfs", SCMP_A0(SCMP_CMP_NE, 0xffffffffffffffffULL));
	for (size_t k = 0; k < sizeof all / sizeof all[0]; k++) {
		const struct arch_info *a = all[k];
		for (size_t i = 0; i < sizeof th / sizeof th[0]; i++) {
			cases_around(a, th[i].name, th[i].slot, th[i].v);
			cases_for(a, th[i].name, 0);
		}
		/* madvise: the second condition on its own */
		cases_around(a, "madvise", 2, 0xffffffffffffffffULL);
		cases_misc(a, 40);
	}
	finish(ctx, dir, "args64");
}

/* 9. Rule values with high bits on 32-bit ABIs (libseccomp keeps the low word),
 * and masked datums with bits outside the mask (libseccomp drops them). */
static void narrow32(const char *dir)
{
	static const uint32_t tok[] = {SCMP_ARCH_X86, SCMP_ARCH_ARM, SCMP_ARCH_X32};
	static const char *const oci[] = {"SCMP_ARCH_X86", "SCMP_ARCH_ARM", "SCMP_ARCH_X32"};
	const struct arch_info *all[] = {&A_X86, &A_ARM, &A_X32};
	scmp_filter_ctx ctx = start_archs(dir, "narrow32", SCMP_ACT_ERRNO(EPERM), tok, oci, 3);
	struct { const char *name; int slot; uint64_t v; } th[] = {
		{"lseek", 1, 0x100000005ULL},           /* EQ */
		{"pread64", 3, 0x100000000ULL},         /* GT */
		{"pwrite64", 3, 0x1fffffffeULL},        /* LT */
		{"ftruncate", 1, 0x180000000ULL},       /* GE */
		{"truncate", 1, 0x1ffffffffULL},        /* LE */
		{"syncfs", 0, 0x700000003ULL},          /* NE */
		{"mprotect", 0, 0x1234000056780011ULL}, /* MASKED_EQ, datum bits outside the mask */
		{"dup3", 1, 0x13},                      /* MASKED_EQ 0xf == 0x13 */
		{"fsync", 0, 1},                        /* MASKED_EQ with an empty low mask */
		{"fdatasync", 0, 0x5},                  /* MASKED_EQ with an empty high mask */
	};
	RULE(ctx, SCMP_ACT_ALLOW, "lseek", SCMP_A1(SCMP_CMP_EQ, 0x100000005ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "pread64", SCMP_A3(SCMP_CMP_GT, 0x100000000ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "pwrite64", SCMP_A3(SCMP_CMP_LT, 0x1fffffffeULL));
	RULE(ctx, SCMP_ACT_ERRNO(EFBIG), "ftruncate", SCMP_A1(SCMP_CMP_GE, 0x180000000ULL));
	RULE(ctx, SCMP_ACT_KILL_PROCESS, "truncate", SCMP_A1(SCMP_CMP_LE, 0x1ffffffffULL));
	RULE(ctx, SCMP_ACT_ERRNO(EBADF), "syncfs", SCMP_A0(SCMP_CMP_NE, 0x700000003ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "mprotect", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffff0000ffff00ffULL, 0x1234000056780011ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "dup3", SCMP_A1(SCMP_CMP_MASKED_EQ, 0xf, 0x13));
	RULE(ctx, SCMP_ACT_ALLOW, "fsync", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffffffff00000000ULL, 1));
	RULE(ctx, SCMP_ACT_ALLOW, "fdatasync", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffffffffULL, 0x105));
	for (size_t k = 0; k < sizeof all / sizeof all[0]; k++) {
		const struct arch_info *a = all[k];
		for (size_t i = 0; i < sizeof th / sizeof th[0]; i++) {
			cases_around(a, th[i].name, th[i].slot, th[i].v);
			cases_for(a, th[i].name, 0);
		}
		cases_around(a, "dup3", 1, 0x3);
		cases_around(a, "dup3", 1, 0xf3);
		cases_around(a, "fsync", 0, 0x100000000ULL);
		cases_around(a, "fdatasync", 0, 0x100000105ULL);
		cases_misc(a, 40);
	}
	finish(ctx, dir, "narrow32");
}

/* 10. Masked datums with bits outside the mask and empty half masks, on
 * 64-bit ABIs (libseccomp keeps datum & mask and skips a half with no mask). */
static void mask64(const char *dir)
{
	static const uint32_t tok[] = {SCMP_ARCH_X86_64, SCMP_ARCH_AARCH64};
	static const char *const oci[] = {"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"};
	const struct arch_info *all[] = {&A_X64, &A_ARM64};
	scmp_filter_ctx ctx = start_archs(dir, "mask64", SCMP_ACT_ERRNO(EPERM), tok, oci, 2);
	RULE(ctx, SCMP_ACT_ALLOW, "mprotect", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffff0000ffff00ffULL, 0x1234000056780011ULL));
	RULE(ctx, SCMP_ACT_ALLOW, "dup3", SCMP_A1(SCMP_CMP_MASKED_EQ, 0xf, 0x13));
	RULE(ctx, SCMP_ACT_ALLOW, "fsync", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffffffff00000000ULL, 1));
	RULE(ctx, SCMP_ACT_ALLOW, "fdatasync", SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffffffffULL, 0x105));
	for (size_t k = 0; k < sizeof all / sizeof all[0]; k++) {
		const struct arch_info *a = all[k];
		cases_around(a, "mprotect", 0, 0x1234000056780011ULL);
		cases_around(a, "dup3", 1, 0x13);
		cases_around(a, "dup3", 1, 0x3);
		cases_around(a, "dup3", 1, 0xf3);
		cases_around(a, "fsync", 0, 0x100000000ULL);
		cases_around(a, "fsync", 0, 1);
		cases_around(a, "fdatasync", 0, 0x105);
		cases_around(a, "fdatasync", 0, 0x100000105ULL);
		cases_for(a, "mprotect", 0);
		cases_misc(a, 40);
	}
	finish(ctx, dir, "mask64");
}

int main(int argc, char **argv)
{
	if (argc != 2) { fprintf(stderr, "usage: gen outdir\n"); return 2; }
	docker_default(argv[1]);
	denylist(argv[1]);
	argfilter(argv[1]);
	multiarch(argv[1]);
	actions(argv[1]);
	optimized(argv[1]);
	multi5(argv[1]);
	args64(argv[1]);
	narrow32(argv[1]);
	mask64(argv[1]);
	return 0;
}
