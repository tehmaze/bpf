//go:build linux

package loadcheck

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// sysctlFile is a harmless sysctl that the tests read and write: a string
// (kernel/domainname) or a vector of integers (net/ipv4/ip_local_port_range).
// The test restores the value when it ends.
type sysctlFile struct {
	path   string // below /proc/sys, with slashes
	write  string // a value that the file takes
	before []byte
}

func newSysctlFile(t *testing.T, path, write string) *sysctlFile {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/" + path)
	if err != nil {
		t.Skipf("cannot read /proc/sys/%s: %v", path, err)
	}
	f := &sysctlFile{path: path, write: write, before: b}
	t.Cleanup(func() { _ = os.WriteFile("/proc/sys/"+path, b, 0) })
	return f
}

// contents reads the file from the start.
func (f *sysctlFile) contents(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/" + f.path)
	if err != nil {
		t.Fatalf("reading %s: %v", f.path, err)
	}
	return string(b)
}

// restore puts the original value back.
func (f *sysctlFile) restore(t *testing.T) {
	t.Helper()
	if err := os.WriteFile("/proc/sys/"+f.path, f.before, 0); err != nil {
		t.Logf("restoring %s: %v", f.path, err)
	}
}

// sysctlRun is one access to a sysctl file: a pread at pos, or a pwrite of
// data at pos.
type sysctlRun struct {
	write bool
	pos   int64
	data  string
}

// do makes the access.
func (f *sysctlFile) do(r sysctlRun) error {
	flags := unix.O_RDONLY
	if r.write {
		flags = unix.O_WRONLY
	}
	fd, err := unix.Open("/proc/sys/"+f.path, flags|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if r.write {
		_, err = unix.Pwrite(fd, []byte(r.data), r.pos)
		return err
	}
	_, err = unix.Pread(fd, make([]byte, 256), r.pos)
	return err
}

// sysctlOutcome is what the interpreter's context holds after an access, and
// what the call returned.
type sysctlOutcome struct {
	ctx *ctx.Sysctl
	err error
}

// compareSysctl loads the program and makes each access with the program
// attached, only for the access: the value that the context shows as
// current and the final check read the file with no hook. After each access
// it compares the kernel's record and verdict with the interpreter's run on
// the context that the access implies.
func compareSysctl(t *testing.T, cg *sockCgroup, f *sysctlFile, p *cgProg, name string, runs []sysctlRun) []sysctlOutcome {
	t.Helper()
	ld := loadCgroupProg(t, p, name, progs.TypeCgroupSysctl, progs.AttachCgroupSysctl)
	var out []sysctlOutcome
	for _, r := range runs {
		kind := "read"
		if r.write {
			kind = "write"
		}
		what := f.path + " " + kind
		cur := []byte(f.contents(t))
		ld.clear(t)
		cg.attachNow(t, ld.prog, progs.AttachCgroupSysctl)
		err := f.do(r)
		cg.detachNow(t, progs.AttachCgroupSysctl)
		rec := ld.value(t)

		c := &ctx.Sysctl{Write: r.write, FilePos: uint32(r.pos), Name: f.path, Current: cur}
		if r.write {
			c.New = []byte(r.data)
		}
		model, ret, merr := ld.model(c, &ctx.Env{})
		if merr != nil {
			t.Fatalf("%s: interpreter: %v", what, merr)
		}
		ld.compare(t, what, rec, model)
		verdict, _ := ctx.CgroupVerdict(ret, 0)
		switch {
		case verdict == 0 && err != nil && !errors.Is(err, syscall.EINVAL):
			t.Errorf("%s: the interpreter allows, the call failed: %v", what, err)
		case verdict != 0 && !errors.Is(err, syscall.Errno(-verdict)):
			t.Errorf("%s: the interpreter denies with %d, the call: %s", what, verdict, describe(err))
		}
		out = append(out, sysctlOutcome{c, err})
	}
	return out
}

// TestOracleSysctl attaches cgroup sysctl programs and reads and writes
// /proc/sys/kernel/domainname and /proc/sys/net/ipv4/ip_local_port_range
// through them. The helper program calls every sysctl helper at its edges
// (the full and the base name, buffers too small, a flag the helper does not
// know, the current and the new value, set before and after get); a second
// program replaces the new value and moves file_pos, a third refuses the
// access, a fourth tries the largest values that bpf_sysctl_set_new_value
// takes. The record of the kernel (every helper result and buffer) must equal
// the interpreter's on the context that the access implies, and so must the
// verdict.
func TestOracleSysctl(t *testing.T) {
	k := needCgroupHook(t, "cgroup_sysctl", helperSysctlGetName, helperSysctlGetCurrentValue, helperSysctlGetNewValue, helperSysctlSetNewValue)
	// The kernel drops the replacement of bpf_sysctl_set_new_value on 6.19.12
	// and 7.0.13, as measured: the file keeps what the caller wrote. A patch
	// series on the bpf list, "bpf: fix sysctl new-value handling in
	// __cgroup_bpf_run_filter_sysctl", addresses the dropped replacement. The
	// interpreter applies the replacement, so on these releases the result
	// is logged and not asserted.
	dropsReplacement := k.Major == 6 && k.Minor == 19 || k.Major == 7 && k.Minor == 0
	cg := newSockCgroup(t)
	dom := newSysctlFile(t, "kernel/domainname", "loadcheck\n")
	ports := newSysctlFile(t, "net/ipv4/ip_local_port_range", "40000\t50000\n")

	t.Run("helpers", func(t *testing.T) {
		for _, f := range []*sysctlFile{dom, ports} {
			runs := []sysctlRun{{}, {pos: 3}, {write: true, data: f.write}}
			if f == dom {
				runs = append(runs, sysctlRun{write: true, data: "x"})
			}
			compareSysctl(t, cg, f, cgSysctlHelpers(), "sysctl_helpers", runs)
			f.restore(t)
		}
	})

	t.Run("override", func(t *testing.T) {
		const via = "viaBPF\n"
		out := compareSysctl(t, cg, dom, cgSysctlOverride(via, 0), "sysctl_override", []sysctlRun{{write: true, data: "orig\n"}})
		if out[0].err != nil {
			t.Fatalf("the write failed: %v", out[0].err)
		}
		got, replaced := out[0].ctx.NewValue()
		if !replaced {
			t.Fatal("the interpreter did not replace the value")
		}
		want, have := strings.TrimRight(string(got), "\n\x00"), strings.TrimRight(dom.contents(t), "\n")
		if dropsReplacement {
			t.Logf("kernel %v: after the write the file holds %q, the interpreter's new value is %q", k, have, want)
		} else if want != have {
			t.Errorf("after the write the file holds %q, the interpreter's new value is %q", have, want)
		}
		dom.restore(t)
	})

	t.Run("file_pos", func(t *testing.T) {
		// The user writes at 4 and the program moves the write to 0. The
		// interpreter has no file, so the file is checked against the
		// expected text.
		out := compareSysctl(t, cg, dom, cgSysctlOverride("ZZ", 0), "sysctl_file_pos", []sysctlRun{{write: true, pos: 4, data: "abcdef\n"}})
		t.Logf("pwrite at 4, the program sets file_pos to %d and the new value to %q: call %s, file holds %q",
			out[0].ctx.FilePos, "ZZ", describe(out[0].err), dom.contents(t))
		if got := dom.contents(t); !dropsReplacement && got != "ZZ\n" {
			t.Errorf("the file holds %q, want %q", got, "ZZ\n")
		}
		dom.restore(t)
	})

	t.Run("deny", func(t *testing.T) {
		out := compareSysctl(t, cg, dom, cgSysctlDeny(), "sysctl_deny", []sysctlRun{{}, {write: true, data: dom.write}})
		for i, o := range out {
			if !errors.Is(o.err, syscall.EPERM) {
				t.Errorf("access %d: error %s, want EPERM", i, describe(o.err))
			}
		}
		if got := dom.contents(t); got != string(dom.before) {
			t.Errorf("a refused write changed the file to %q", got)
		}
	})

	t.Run("big set", func(t *testing.T) {
		// 4095 is the longest value that set_new_value takes and 4096 gives
		// -E2BIG. The sysctl refuses a value that long (EINVAL), so only the
		// helper results are compared.
		compareSysctl(t, cg, ports, cgSysctlBigSet(4096, 4095, 1), "sysctl_bigset", []sysctlRun{{write: true, data: ports.write}})
		ports.restore(t)
	})
}

// TestOracleSysctlStrtox runs bpf_strtol and bpf_strtoul on the inputs of
// strtoxCases from a sysctl program (the program type the kernel's
// documentation names for them) and compares each result and the number
// stored with the interpreter's. The number is a marker before the call, so a
// kernel that leaves it alone on an error shows.
func TestOracleSysctlStrtox(t *testing.T) {
	needCgroupHook(t, "cgroup_sysctl", helperStrtol, helperStrtoul)
	cg := newSockCgroup(t)
	dom := newSysctlFile(t, "kernel/domainname", "loadcheck\n")
	compareSysctl(t, cg, dom, cgStrtox(), "sysctl_strtox", []sysctlRun{{}})
}

// TestOracleStrtoxProgramTypes loads a program that calls bpf_strtol in each
// cgroup program type and logs which types the kernel lets call it. The
// interpreter does not tell the types apart and the documentation names
// sysctl programs only; the log answers it for the kernels of the sweep.
func TestOracleStrtoxProgramTypes(t *testing.T) {
	needCgroupHook(t, "cgroup_sysctl", helperStrtol)
	for _, tc := range []struct {
		name string
		typ  progs.Type
		at   progs.AttachType
	}{
		{"cgroup_sysctl", progs.TypeCgroupSysctl, progs.AttachCgroupSysctl},
		{"cgroup_device", progs.TypeCgroupDevice, progs.AttachCgroupDevice},
		{"cgroup_sockopt/get", progs.TypeCgroupSockopt, progs.AttachCgroupGetsockopt},
		{"cgroup_sockopt/set", progs.TypeCgroupSockopt, progs.AttachCgroupSetsockopt},
		{"cgroup_sock_addr/connect4", progs.TypeCgroupSockAddr, progs.AttachCgroupInet4Connect},
		{"cgroup_sock/create", progs.TypeCgroupSock, progs.AttachCgroupInetSockCreate},
		{"cgroup_skb/ingress", progs.TypeCgroupSKB, progs.AttachCgroupInetIngress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prog, res, err := LoadProgram(cgStrtoxProbe().spec("strtol_probe", tc.typ, tc.at), WithLogLevel(1))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if prog == nil {
				t.Logf("kernel %v: %s programs cannot call bpf_strtol: %v: %s", res.Kernel, tc.name, res.Errno, lastLogLine(res.Log))
				return
			}
			_ = prog.Close()
			t.Logf("kernel %v: %s programs can call bpf_strtol", res.Kernel, tc.name)
		})
	}
}
