package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	osexec "os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
)

// The checks of the real machine run in the virtual machines of the harness
// (make -C internal/harness check-vm), where the kernel is known: they read
// files and make calls that fail before they act, and one child installs a
// filter that allows everything.

const (
	vmEnv = "BPF_SECCOMP_CHECK_VM"

	// vmProfileEnv names the distribution kernel profile the guest boots,
	// empty for a mainline kernel.
	vmProfileEnv = "BPF_SECCOMP_CHECK_PROFILE"

	filteredChildEnv = "BPF_SECCOMP_CHECK_FILTERED_CHILD"
)

func init() {
	if os.Getenv(filteredChildEnv) == "1" {
		os.Exit(filteredChild())
	}
}

// filteredChild installs a filter that allows every call on all its threads,
// says so and waits for its standard input to close.
func filteredChild() int {
	runtime.LockOSThread()

	const (
		prSetNoNewPrivs = 38
		setModeFilter   = 1
		flagTsync       = 1
		retAllow        = 0x7fff0000
		bpfRetK         = 0x06
	)

	arch, _ := thisHost().arch()
	nr, _ := arch.Syscall("seccomp")
	insns := []syscall.SockFilter{{Code: bpfRetK, K: retAllow}}
	prog := syscall.SockFprog{Len: 1, Filter: &insns[0]}

	if _, _, e := syscall.Syscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return 2
	}

	if _, _, e := syscall.Syscall(uintptr(nr), setModeFilter, flagTsync, uintptr(unsafe.Pointer(&prog))); e != 0 {
		return 3
	}

	_, _ = os.Stdout.WriteString("filtered\n")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')

	return 0
}

func TestVMHost(t *testing.T) {
	if os.Getenv(vmEnv) != "1" {
		t.Skip("set " + vmEnv + "=1 in a virtual machine of the harness")
	}

	h := thisHost()
	native, ok := h.arch()

	if !ok {
		t.Fatalf("machine %q", h.machine)
	}

	var set *kernel.Set

	if name := os.Getenv(vmProfileEnv); name != "" {
		var err error
		if set, err = kernel.Profile(name); err != nil {
			t.Fatal(err)
		}

		if set.Release() != h.release() {
			t.Fatalf("the guest runs %s, the profile %s is %s", h.release(), name, set.Release())
		}
	} else {
		v, err := bpf.ParseKernelVersion(h.release())
		if err != nil {
			t.Fatal(err)
		}

		// The recorded profile of the series knows what the configuration
		// of the pinned kernel leaves out.
		if set, err = kernel.Profile(fmt.Sprintf("mainline-%d.%d", v.Major, v.Minor)); err != nil {
			t.Fatal(err)
		}
	}

	t.Logf("kernel %s, set %s", h.release(), set.Name())

	// kallsyms is the second source: hide the events to read it.
	noEvents := *h
	noEvents.readDir = func(dir string) ([]string, error) {
		return nil, &fs.PathError{Op: "open", Path: dir, Err: fs.ErrNotExist}
	}

	sources := []struct {
		name string
		h    *host
	}{{"tracefs", h}, {"kallsyms", &noEvents}}

	for _, src := range sources {
		t.Run("syscalls/"+src.name, func(t *testing.T) { vmSyscalls(t, src.h, src.name, native, set) })
	}

	t.Run("actions", func(t *testing.T) { vmActions(t, h, set) })
	t.Run("flags", func(t *testing.T) { vmFlags(t, h, set) })
	t.Run("filter", vmFilter)

	t.Run("command", func(t *testing.T) {
		var out, errs bytes.Buffer

		code := run([]string{"check", "-builtin", "internet-facing-daemon", "-libseccomp", "2.5.2"}, nil, &out, &errs)
		t.Logf("exit %d\n%s%s", code, out.String(), errs.String())

		found := strings.Contains(out.String(), kindUnknownSyscall)
		if found != (len(vmUnnamed(native, set)) > 0) || strings.Contains(out.String(), kindAction) {
			t.Error("unexpected finding")
		}
	})
}

// vmUnnamed are the calls of native that the kernel of set has and the
// compiler cannot name, sorted.
func vmUnnamed(native seccomp.Arch, set *kernel.Set) []string {
	var out []string

	for _, c := range since.Syscalls(sinceArches[native]) {
		if _, named := native.Syscall(c.Name); !named && set.Syscall(native.String(), c.Name) == kernel.Present {
			out = append(out, c.Name)
		}
	}

	slices.Sort(out)

	return out
}

func vmSyscalls(t *testing.T, h *host, source string, native seccomp.Arch, set *kernel.Set) {
	calls, known, from, err := h.kernelCalls(native)
	if err != nil || from != source {
		t.Fatalf("read from %q: %v", from, err)
	}

	// Exactly the calls that the kernel has and the compiler cannot name.
	unnamed := vmUnnamed(native, set)
	unknown, newer := unknownCalls(calls, known)
	t.Logf("kernel calls the compiler cannot name: %v", unknown)

	if !slices.Equal(unknown, unnamed) || !slices.Equal(newer, unnamed) {
		t.Errorf("among %d calls: found %v (newer %v), want %v", len(calls), unknown, newer, unnamed)
	}

	table := since.Syscalls(sinceArches[native])
	newest := slices.DeleteFunc(slices.Clone(table), func(c since.Syscall) bool { return c.Never || c.Entry == "" })
	slices.SortStableFunc(newest, func(a, b since.Syscall) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}

		return int(b.Nr - a.Nr)
	})

	present := slices.DeleteFunc(slices.Clone(newest), func(c since.Syscall) bool {
		return set.Syscall(native.String(), c.Name) != kernel.Present
	})

	// The newest five calls of the tables, then the newest five that this
	// kernel has: without them in the tables, the check finds exactly those
	// the kernel has.
	for _, dropped := range [][]since.Syscall{newest[:5], present[:5]} {
		names := map[string]bool{}

		want := slices.Clone(unnamed)

		for _, c := range dropped {
			names[c.Name] = true

			if set.Syscall(native.String(), c.Name) == kernel.Present {
				want = append(want, strings.TrimPrefix(c.Entry, "sys_"))
			}
		}

		slices.Sort(want)
		want = slices.Compact(want)

		truncated := *h
		truncated.calls = func(a since.Arch) []since.Syscall {
			return slices.DeleteFunc(slices.Clone(since.Syscalls(a)), func(c since.Syscall) bool { return names[c.Name] })
		}

		calls, known, _, err := truncated.kernelCalls(native)
		if err != nil {
			t.Fatal(err)
		}

		got, _ := unknownCalls(calls, known)
		t.Logf("without %d calls of the tables: found %v", len(dropped), got)

		if !slices.Equal(got, want) {
			t.Errorf("found %v, want %v", got, want)
		}
	}
}

func vmActions(t *testing.T, h *host, set *kernel.Set) {
	data, err := h.readFile(actionsAvailPath)
	if err != nil {
		t.Fatal(err)
	}

	avail := strings.Fields(string(data))
	t.Logf("actions_avail: %v", avail)

	for a, name := range actionNames {
		want := set.SeccompAction(kernel.SeccompAction(a.Kind())) == kernel.Present
		if got := slices.Contains(avail, name); got != want {
			t.Errorf("%s: listed %v, the set says %v", name, got, want)
		}
	}

	for _, n := range avail {
		found := false

		for _, known := range actionNames {
			found = found || n == known
		}

		if !found {
			t.Errorf("action %s has no name here", n)
		}
	}
}

func vmFlags(t *testing.T, h *host, set *kernel.Set) {
	for name, f := range filterFlags {
		errno := h.probeFlag(f.value | f.with)
		want := syscall.EFAULT

		if set.SeccompFlag(uint32(f.value)) == kernel.Absent {
			want = syscall.EINVAL
		}

		t.Logf("%s: %v", name, errno)

		if errno != want {
			t.Errorf("%s: %v, want %v", name, errno, want)
		}
	}

	if errno := h.probeFlag(1 << 30); errno != syscall.EINVAL {
		t.Errorf("unknown flag: %v", errno)
	}
}

func vmFilter(t *testing.T) {
	cmd := osexec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), filteredChildEnv+"=1")
	cmd.Stderr = os.Stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	defer func() {
		_ = stdin.Close()

		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()

	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "filtered\n" {
		t.Fatalf("child said %q: %v", line, err)
	}

	for _, tt := range []struct {
		pid  int
		want string
	}{
		{cmd.Process.Pid, "runs under 1 filter"},
		{os.Getpid(), "no filter in force"},
	} {
		var out, errs bytes.Buffer

		run([]string{"check", "-pid", strconv.Itoa(tt.pid)}, nil, &out, &errs)
		t.Logf("%s%s", out.String(), errs.String())

		if !strings.Contains(out.String(), tt.want) {
			t.Errorf("-pid: %q lacks %q", out.String(), tt.want)
		}
	}
}
