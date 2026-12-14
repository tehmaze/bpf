/*
 * gen.c: builds the seccomp policies used by the Go tests with libseccomp
 * and writes, per policy P:
 *   P.bin    raw classic BPF from seccomp_export_bpf (native, little endian)
 *   P.cases  test inputs, one per line: archname nr a0 a1 a2 a3 a4 a5
 * gen.sh then runs libseccomp's scmp_bpf_sim on every case to produce the
 * golden file. Output is deterministic: inputs come from a fixed-seed LCG.
 */
#include <errno.h>
#include <seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static FILE *cases;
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

static scmp_filter_ctx start(const char *dir, const char *name, uint32_t def, int archs_x64, int archs_arm64)
{
	char path[512];
	scmp_filter_ctx ctx = seccomp_init(def);
	if (!ctx) { fprintf(stderr, "seccomp_init\n"); exit(1); }
	/* native is aarch64 in the build container: normalise to the requested set */
	if (archs_x64) CHECK(seccomp_arch_add(ctx, SCMP_ARCH_X86_64));
	if (!archs_arm64) CHECK(seccomp_arch_remove(ctx, SCMP_ARCH_AARCH64));
	snprintf(path, sizeof path, "%s/%s.cases", dir, name);
	cases = fopen(path, "w");
	if (!cases) { perror(path); exit(1); }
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
	seccomp_release(ctx);
}

static void allow(scmp_filter_ctx ctx, const char *const *names, size_t n, uint32_t act)
{
	for (size_t i = 0; i < n; i++) {
		int nr = seccomp_syscall_resolve_name(names[i]);
		if (nr < 0) { fprintf(stderr, "unknown syscall %s\n", names[i]); exit(1); }
		CHECK(seccomp_rule_add(ctx, act, nr, 0));
	}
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
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(personality), 1, SCMP_A0(SCMP_CMP_EQ, 0x0)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(personality), 1, SCMP_A0(SCMP_CMP_EQ, 0x8)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(personality), 1, SCMP_A0(SCMP_CMP_EQ, 0xffffffff)));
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
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_KILL, SCMP_SYS(chroot), 0));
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
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_EQ, 1)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_EQ, 2)));
	/* mmap with PROT_EXEC (4) clear: masked equality on arg2 */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(mmap), 1, SCMP_A2(SCMP_CMP_MASKED_EQ, 4, 0)));
	/* write: count below 4 GiB allowed (64-bit compare), huge counts trapped */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 1, SCMP_A2(SCMP_CMP_LT, 0x100000000ULL)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EFBIG), SCMP_SYS(write), 1, SCMP_A2(SCMP_CMP_GE, 0x100000000ULL)));
	/* lseek: offset (arg1) > 0x7fffffff and != -1; whence (arg2) <= 2 */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(lseek), 2,
			       SCMP_A1(SCMP_CMP_GT, 0x7fffffffULL), SCMP_A2(SCMP_CMP_LE, 2)));
	/* ioctl: request (arg1) masked with a 64-bit mask, and exact 64-bit match */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1,
			       SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffff00000000ULL, 0x100000000ULL)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1, SCMP_A1(SCMP_CMP_EQ, 0x5401)));
	/* fcntl: cmd != 0 and arg2 > 1 */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(fcntl), 2,
			       SCMP_A1(SCMP_CMP_NE, 0), SCMP_A2(SCMP_CMP_GT, 1)));
	/* getpid unconditionally */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(getpid), 0));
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
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1, SCMP_A0(SCMP_CMP_EQ, 1)));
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
		CHECK(seccomp_rule_add(ctx, r[i].act, seccomp_syscall_resolve_name(r[i].name), 0));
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

int main(int argc, char **argv)
{
	if (argc != 2) { fprintf(stderr, "usage: gen outdir\n"); return 2; }
	docker_default(argv[1]);
	denylist(argv[1]);
	argfilter(argv[1]);
	multiarch(argv[1]);
	actions(argv[1]);
	optimized(argv[1]);
	return 0;
}
