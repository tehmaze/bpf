//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// The seccomp compiler optimizes its programs and has two layouts of the
// syscall number search. These tests install every variant of a set of
// policies in a child process of the VM, make the same harmless calls under
// each and check that the kernel gives every variant the same answers, and
// the errno the policy says where it says one.

// optCalls are harmless calls: bad descriptors, null pointers and zero
// lengths, so that whatever a filter lets through fails or does nothing.
// vary lists the argument positions that may take any value.
var optCalls = []struct {
	name string
	args [6]uint64
	vary []int
}{
	{"read", [6]uint64{^uint64(0), 0, 0}, []int{2}},
	{"write", [6]uint64{^uint64(0), 0, 0}, []int{2}},
	{"close", [6]uint64{^uint64(0)}, nil},
	{"fstat", [6]uint64{^uint64(0), 0}, nil},
	{"lseek", [6]uint64{^uint64(0), 0, 0}, []int{1, 2}},
	{"getpid", [6]uint64{}, nil},
	{"getppid", [6]uint64{}, nil},
	{"gettid", [6]uint64{}, nil},
	{"getuid", [6]uint64{}, nil},
	{"getgid", [6]uint64{}, nil},
	{"geteuid", [6]uint64{}, nil},
	{"getegid", [6]uint64{}, nil},
	{"umask", [6]uint64{0o22}, []int{0}},
	{"dup", [6]uint64{^uint64(0)}, nil},
	{"fcntl", [6]uint64{^uint64(0), 0, 0}, []int{1, 2}},
	{"ioctl", [6]uint64{^uint64(0), 0, 0}, []int{1, 2}},
	{"socket", [6]uint64{1, 1, 0}, []int{0, 1, 2}},
	{"mmap", [6]uint64{0, 0, 0, 0, ^uint64(0), 0}, []int{0, 2, 3}},
	{"mprotect", [6]uint64{0, 0, 0}, []int{2}},
	{"futex", [6]uint64{0, 0, 0, 0, 0, 0}, []int{1, 2}},
	{"personality", [6]uint64{0xffffffff}, []int{0}},
	{"openat", [6]uint64{^uint64(0), 0, 0, 0}, []int{2, 3}},
	{"epoll_wait", [6]uint64{^uint64(0), 0, 0, 0}, nil},
	{"epoll_pwait", [6]uint64{^uint64(0), 0, 0, 0, 0, 0}, nil},
	{"clock_gettime", [6]uint64{0, 0}, nil},
	{"bogus", [6]uint64{}, nil}, // nr 1000, below
}

// optValues are the values the varied arguments take.
var optValues = []uint64{0, 1, 2, 3, 4, 8, 0x5401, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32, 1<<32 | 1, 0xffffffff00000000, 0xffffffff00000001, ^uint64(0)}

// callsFor lists the calls for p compiled with opts on arch a whose verdict
// lets the child live: allow, errno, log and trace (without a tracer, ENOSYS).
func callsFor(t *testing.T, p *seccomp.Policy, opts seccomp.CompileOptions, a seccomp.Arch) []sysCall {
	t.Helper()
	var out []sysCall
	add := func(nr int32, args [6]uint64) {
		d := seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: args}
		act, err := p.EvaluateWith(a, &d, opts)
		if err != nil {
			t.Fatal(err)
		}
		switch act.Kind() {
		case seccomp.ActAllow, seccomp.ActErrnoBase, seccomp.ActLog, seccomp.ActTraceBase:
			out = append(out, sysCall{uint64(uint32(nr)), args})
		}
	}
	for _, c := range optCalls {
		nr, ok := a.Syscall(c.name)
		if c.name == "bogus" {
			nr, ok = 1000, true
		}
		if !ok {
			continue
		}
		add(nr, c.args)
		for _, i := range c.vary {
			for _, v := range optValues {
				args := c.args
				args[i] = v
				add(nr, args)
			}
		}
	}
	return out
}

// TestOracleSeccompOptimizer loads the fixture policies, Docker's default
// profile and the builtins compiled with and without the optimizer, in both
// layouts, and checks the kernel's answers to the calls of callsFor.
func TestOracleSeccompOptimizer(t *testing.T) {
	needSeccomp(t)
	arch := nativeArch(t)

	type named struct {
		name string
		p    *seccomp.Policy
		opts seccomp.CompileOptions
	}
	var pols []named
	files, _ := filepath.Glob(repoPath("seccomp", "testdata", "libseccomp", "*.oci.json"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := seccomp.ParseOCI(data)
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, named{strings.TrimSuffix(filepath.Base(f), ".oci.json"), p, seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp}})
	}
	// make loadcheck copies Docker's profile into the guest; a runner that
	// leaves it out skips the profile.
	if docker, err := os.ReadFile(repoPath("seccomp", "testdata", "docker-default.json")); err == nil {
		dp, err := seccomp.ParseDocker(docker, seccomp.DockerOptions{Arch: arch, Caps: seccomp.DockerDefaultCapabilities()})
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, named{"docker-default", dp, seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp, UnknownSyscalls: seccomp.UnknownSyscallsErrno}})
	} else {
		t.Logf("no Docker profile: %v", err)
	}
	for _, b := range policy.Builtins() {
		f, err := policy.Builtin(b)
		if err != nil {
			t.Fatal(err)
		}
		c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{arch.String()}})
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, named{"builtin:" + b, c.Policy, c.Options})
	}

	for _, pol := range pols {
		t.Run(pol.name, func(t *testing.T) {
			calls := callsFor(t, pol.p, pol.opts, arch)
			var want []syscall.Errno
			for _, v := range []struct {
				name   string
				layout seccomp.Layout
				noOpt  bool
			}{{"tree", seccomp.LayoutTree, true}, {"tree+opt", seccomp.LayoutTree, false}, {"compact", seccomp.LayoutCompact, true}, {"compact+opt", seccomp.LayoutCompact, false}} {
				o := pol.opts
				o.ByteOrder, o.Layout, o.NoOptimize = binary.NativeEndian, v.layout, v.noOpt
				prog, err := pol.p.CompileWith(o)
				if err != nil {
					t.Fatalf("%s: %v", v.name, err)
				}
				rec, res := loadSeccompRecord(t, "seccomp-optimizer", "seccomp-optimizer:"+pol.name+":"+v.name, prog, 0)
				rec.Expected = loadcheck.VerdictPresent
				rec.Detail += " (" + strconv.Itoa(len(prog)) + " instructions)"
				if record(t, rec) {
					t.Fatalf("%s: %d instructions rejected by kernel %v: %v", v.name, len(prog), runningKernel(), res.Errno)
				}
				got := errnosUnderFilters(t, [][]cbpf.RawInstruction{prog}, calls)
				if want == nil {
					want = got
					// Where the policy returns an errno, the kernel must.
					// EvaluateWith applies the compile options, such as the
					// ENOSYS that UnknownSyscallsErrno gives numbers above
					// the newest system call the policy knows.
					for i, c := range calls {
						d := seccomp.Data{NR: int32(uint32(c.nr)), Arch: arch.AuditArch(), Args: c.args}
						act, err := pol.p.EvaluateWith(arch, &d, pol.opts)
						if err != nil {
							t.Fatal(err)
						}
						if act.Kind() == seccomp.ActErrnoBase && got[i] != syscall.Errno(act.Data()) {
							t.Errorf("%s: nr %d args %#x: errno %d, policy says %v", v.name, c.nr, c.args, got[i], act)
						}
					}
					continue
				}
				for i := range calls {
					if got[i] != want[i] {
						t.Errorf("%s: nr %d args %#x: errno %d, unoptimized tree %d", v.name, calls[i].nr, calls[i].args, got[i], want[i])
					}
				}
			}
			t.Logf("%d calls agree in all four variants", len(calls))
		})
	}
}
