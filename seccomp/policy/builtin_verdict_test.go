package policy

import (
	"fmt"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// The verdict tests (layer 1 of the builtin filter tests) prove, in pure Go
// and on every architecture, that each built-in group denies exactly its
// members and that the argument rules of the shipped baselines cut where
// they should. They need no kernel, no container and no data file besides
// groups.yaml. The real-command tests (layer 3) are in grouptests_test.go.

// verdictMaxNR is the highest plain number the verdict tests try, on top of
// every number of the architecture's table. It is above the tables of all
// supported architectures except the private calls of ARM, which come from
// the table.
const verdictMaxNR = 1100

// verdictCounts adds up what TestGroupVerdicts checked, for the log.
type verdictCounts struct {
	groups, pairs, checked, denied int
}

// denyOnly compiles a policy that denies the members of one group with EPERM
// and allows everything else, for every architecture.
func denyOnly(t *testing.T, group string) *Compiled {
	t.Helper()

	return compileText(t, fmt.Sprintf(`  defaultAction: Allow
  rules:
    - name: deny
      syscalls: ["@%s"]
      action: Errno
      argError: EPERM
`, group), Target{})
}

// verdictNumbers returns the numbers to evaluate on an architecture: every
// plain number up to verdictMaxNR and every number of its table, with the x32
// bit on the x32 numbers that lack it.
func verdictNumbers(a seccomp.Arch) []int32 {
	set := map[int32]bool{}

	for nr := range int32(verdictMaxNR) {
		set[nr] = true
	}

	for _, nr := range a.Syscalls() {
		set[nr] = true
	}

	out := make([]int32, 0, len(set))

	for nr := range set {
		if a == seccomp.ArchX32 && nr&seccomp.X32SyscallBit == 0 {
			continue
		}

		out = append(out, nr)
	}

	if a == seccomp.ArchX32 {
		for nr := range int32(verdictMaxNR) {
			out = append(out, nr|seccomp.X32SyscallBit)
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// namesByNumber maps the numbers of an architecture to every name that has
// the number (some calls have aliases).
func namesByNumber(a seccomp.Arch) map[int32][]string {
	m := map[int32][]string{}

	for name, nr := range a.Syscalls() {
		m[nr] = append(m[nr], name)
	}

	return m
}

func TestGroupVerdicts(t *testing.T) {
	var total verdictCounts

	for _, g := range BuiltinGroups() {
		t.Run(g.Name, func(t *testing.T) {
			members, err := Expand(g.Name)
			if err != nil {
				t.Fatal(err)
			}

			c := denyOnly(t, g.Name)
			want := seccomp.ActErrno(1)

			if len(c.Arches) != len(seccomp.Arches()) {
				t.Fatalf("%d architectures compiled, want %d", len(c.Arches), len(seccomp.Arches()))
			}

			total.groups++

			for _, a := range c.Arches {
				names := namesByNumber(a)
				seen := 0

				for _, nr := range verdictNumbers(a) {
					denied := false

					for _, n := range names[nr] {
						if slices.Contains(members, n) {
							denied = true
							seen++
						}
					}

					got := c.Policy.Evaluate(a, &seccomp.Data{NR: nr})
					total.checked++

					switch {
					case denied && got != want:
						t.Errorf("%s: %v (%d) is a member of @%s: got %v, want %v", a, names[nr], nr, g.Name, got, want)
					case !denied && got != seccomp.ActAllow:
						t.Errorf("%s: %v (%d) is not a member of @%s: got %v, want allow", a, names[nr], nr, g.Name, got)
					}

					if denied {
						total.denied++
					}
				}

				// A member that the architecture lacks is skipped; one it has
				// must have been seen.
				have := 0

				for _, n := range members {
					if _, ok := a.Syscall(n); ok {
						have++
					}
				}

				if seen < have {
					t.Errorf("%s: %d of the %d members were not reached", a, have-seen, have)
				}

				total.pairs++
			}
		})
	}

	t.Logf("%d groups x %d architectures: %d (group, architecture) pairs, %d verdicts checked, %d of them denials",
		total.groups, len(seccomp.Arches()), total.pairs, total.checked, total.denied)
}

// argCase is one call of an argument test and the verdict it must get.
type argCase struct {
	name string
	args [6]uint64
	want seccomp.Action

	// wide cases need 64-bit registers: they are skipped on the 32-bit ABIs
	// (arm, x32), whose conditions look at the low half only; there the case
	// is checked with narrow as the verdict.
	wide   bool
	narrow seccomp.Action
}

// wideABI says whether a calls have 64-bit argument registers that the
// filter compares in full.
func wideABI(a seccomp.Arch) bool {
	switch a {
	case seccomp.ArchX86_64, seccomp.ArchAARCH64, seccomp.ArchRISCV64:
		return true
	}

	return false
}

func TestInternetFacingDaemonArgs(t *testing.T) {
	c := compileCase(t, "", "internet-facing-daemon", Target{})

	const (
		afUnix, afInet, afInet6, afNetlink, afPacket, afAlg = 1, 2, 10, 16, 17, 38

		sigchld = 17
		upper   = uint64(1) << 32
	)

	eperm := seccomp.ActErrno(1)
	eafnosupport := seccomp.ActErrno(97)
	allow := seccomp.ActAllow

	type tableCase struct {
		call  string
		arch  func(seccomp.Arch) bool
		cases []argCase
	}

	// socket(2) is conditional on x86_64, x32, aarch64, arm and riscv64; the
	// i386 filter cannot see the family.
	hasSocketRule := func(a seccomp.Arch) bool { return a != seccomp.ArchI386 }
	every := func(seccomp.Arch) bool { return true }

	cloneFlags := []argCase{
		{name: "plain fork", args: [6]uint64{sigchld}, want: allow},
		{name: "no flags", want: allow},
		{name: "thread flags", args: [6]uint64{0x3d0f00}, want: allow},
		{name: "upper bit only", args: [6]uint64{upper}, want: allow},
		{name: "fork with new mount namespace", args: [6]uint64{sigchld | 0x00020000}, want: eperm},
		{name: "new cgroup namespace", args: [6]uint64{0x02000000}, want: eperm},
		{name: "new uts namespace", args: [6]uint64{0x04000000}, want: eperm},
		{name: "new ipc namespace", args: [6]uint64{0x08000000}, want: eperm},
		{name: "new user namespace", args: [6]uint64{0x10000000}, want: eperm},
		{name: "new pid namespace", args: [6]uint64{0x20000000}, want: eperm},
		{name: "new net namespace", args: [6]uint64{0x40000000}, want: eperm},
		{name: "new time namespace", args: [6]uint64{0x00000080}, want: eperm},
		{name: "new namespace with upper bits", args: [6]uint64{0x00020000 | upper}, want: eperm},
	}

	tables := []tableCase{
		{
			call: "socket", arch: hasSocketRule,
			cases: []argCase{
				{name: "AF_UNIX", args: [6]uint64{afUnix}, want: allow},
				{name: "AF_INET", args: [6]uint64{afInet}, want: allow},
				{name: "AF_INET6", args: [6]uint64{afInet6}, want: allow},
				{name: "AF_NETLINK", args: [6]uint64{afNetlink}, want: allow},
				{name: "AF_PACKET", args: [6]uint64{afPacket}, want: eafnosupport},
				{name: "AF_ALG", args: [6]uint64{afAlg}, want: eafnosupport},
				{name: "family 0", want: eafnosupport},
				{name: "family -1", args: [6]uint64{0xffffffff}, want: eafnosupport},
				// A deny rule on an int must not be bypassed through the
				// upper half of the register: the rule compares 64 bits.
				{name: "AF_INET with upper bits", args: [6]uint64{afInet | upper}, want: eafnosupport, wide: true, narrow: allow},
				{name: "AF_PACKET with upper bits", args: [6]uint64{afPacket | upper}, want: eafnosupport},
				{name: "AF_UNIX with all upper bits", args: [6]uint64{afUnix | 0xffffffff00000000}, want: eafnosupport, wide: true, narrow: allow},
			},
		},
		{call: "clone", arch: every, cases: cloneFlags},
		{call: "unshare", arch: every, cases: cloneFlags},
		{
			call: "personality", arch: every,
			cases: []argCase{
				{name: "PER_LINUX", want: allow},
				{name: "PER_LINUX32", args: [6]uint64{0x0008}, want: eperm},
				{name: "PER_BSD", args: [6]uint64{0x0006}, want: eperm},
				{name: "ADDR_NO_RANDOMIZE", args: [6]uint64{0x0040000}, want: eperm},
				{name: "query", args: [6]uint64{0xffffffff}, want: eperm},
				{name: "PER_LINUX with an upper bit", args: [6]uint64{upper}, want: eperm, wide: true, narrow: allow},
			},
		},
		{call: "clone3", arch: every, cases: []argCase{{name: "any", args: [6]uint64{0x1000, 88}, want: seccomp.ActErrno(38)}}},
	}

	checked := 0

	for _, tab := range tables {
		for _, a := range c.Arches {
			nr, ok := a.Syscall(tab.call)
			if !ok || !tab.arch(a) {
				continue
			}

			for _, tc := range tab.cases {
				want := tc.want
				if tc.wide && !wideABI(a) {
					want = tc.narrow
				}

				got := c.Policy.Evaluate(a, &seccomp.Data{NR: nr, Args: tc.args})
				checked++

				if got != want {
					t.Errorf("%s %s(%s) = %v, want %v", a, tab.call, tc.name, got, want)
				}
			}
		}
	}

	// On i386 the socket family is not visible, so the filter lets every
	// family through socketcall; the baseline says so by leaving i386 out.
	if nr, ok := seccomp.ArchI386.Syscall("socketcall"); ok {
		if got := c.Policy.Evaluate(seccomp.ArchI386, &seccomp.Data{NR: nr, Args: [6]uint64{1}}); got != allow {
			t.Errorf("i386 socketcall = %v, want allow", got)
		}

		checked++
	}

	t.Logf("%d argument verdicts checked", checked)
}

// groupAnchors are calls that every group must deny, written down here and not
// read from groups.yaml: TestGroupVerdicts takes its expectations from the
// data file, so a call dropped from a group would drop out of both sides. An
// anchor is a call the group exists for, and it must be denied.
var groupAnchors = map[string][]string{
	"accounting": {"acct"}, "admin-host": {"sethostname"}, "aio": {"io_submit"}, "bpf": {"bpf"},
	"chown": {"fchownat"}, "chroot": {"chroot"}, "clock-set": {"settimeofday", "clock_settime"},
	"copy": {"splice", "copy_file_range"}, "cpu-emulation": {"modify_ldt"}, "cwd": {"chdir", "getcwd"},
	"debug": {"ptrace", "process_vm_readv"}, "epoll": {"epoll_ctl"}, "eventfd": {"eventfd2", "timerfd_create"},
	"exec": {"execve", "execveat"}, "fd": {"close", "dup3", "pipe2"}, "fs-attr": {"fchmodat", "umask"},
	"fs-create": {"mkdirat", "unlinkat"}, "futex": {"futex"}, "handle": {"open_by_handle_at"},
	"identity": {"getuid", "capget"}, "io-uring": {"io_uring_setup"}, "ioctl": {"ioctl"},
	"ipc-posix-mq": {"mq_open"}, "ipc-sysv": {"shmget", "msgsnd"}, "keyring": {"keyctl", "add_key"},
	"landlock": {"landlock_create_ruleset"}, "memfd": {"memfd_create"}, "memory": {"mmap", "mprotect"},
	"module": {"init_module", "finit_module"}, "mount": {"mount", "umount2", "pivot_root"},
	"namespace": {"unshare", "setns"}, "notify": {"inotify_init1", "fanotify_init"}, "numa": {"mbind"},
	"obsolete": {"uselib", "nfsservctl"}, "open": {"openat", "openat2"}, "personality": {"personality"},
	"poll": {"ppoll"}, "process": {"clone", "exit_group", "prctl"}, "raw-io": {"ioperm"},
	"random": {"getrandom"}, "read": {"read", "pread64"}, "reboot": {"reboot", "kexec_load"},
	"rlimit": {"prlimit64"}, "sched": {"sched_setaffinity"}, "seccomp": {"seccomp"},
	"setid": {"setuid", "setresgid"}, "signal": {"rt_sigaction"}, "socket": {"socket", "connect"},
	"stat": {"newfstatat", "statx"}, "swap": {"swapon", "swapoff"}, "sync": {"fsync"},
	"sysinfo": {"uname", "sysinfo"}, "time": {"clock_gettime"}, "userfaultfd": {"userfaultfd"},
	"write": {"write", "ftruncate"}, "xattr": {"setxattr"},
}

// TestGroupAnchors fails when a group loses a call it is for, or when the
// anchor table misses a group.
func TestGroupAnchors(t *testing.T) {
	for _, g := range BuiltinGroups() {
		anchors, ok := groupAnchors[g.Name]
		if !ok {
			t.Errorf("@%s has no anchors in groupAnchors", g.Name)

			continue
		}

		t.Run(g.Name, func(t *testing.T) {
			c := denyOnly(t, g.Name)
			found := false

			for _, name := range anchors {
				for _, a := range c.Arches {
					nr, ok := a.Syscall(name)
					if !ok {
						continue
					}

					found = true

					if got := c.Policy.Evaluate(a, &seccomp.Data{NR: nr}); got != seccomp.ActErrno(1) {
						t.Errorf("%s: %s is not denied by @%s: %v", a, name, g.Name, got)
					}
				}
			}

			if !found {
				t.Errorf("no anchor of @%s exists on any architecture", g.Name)
			}
		})
	}
}
