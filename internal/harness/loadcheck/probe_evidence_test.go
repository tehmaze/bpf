package loadcheck

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

func TestClassifyAction(t *testing.T) {
	enum := func(name string) since.Enum {
		e, ok := since.ByName(since.SeccompActions, name)
		if !ok {
			t.Fatalf("no action %s", name)
		}
		return e
	}
	const list = "kill_process kill_thread trap errno trace log allow\n"
	query := func(e syscall.Errno) map[uint32]syscall.Errno {
		m := map[uint32]syscall.Errno{}
		for _, a := range since.SeccompActions {
			m[uint32(a.ID)] = e
		}
		return m
	}
	cases := []struct {
		name   string
		action string
		ev     actionEvidence
		want   kernel.State
	}{
		{"listed", "log", actionEvidence{List: list, Listed: true}, kernel.Present},
		{"not listed", "user_notif", actionEvidence{List: list, Listed: true}, kernel.Absent},
		{"query ok", "user_notif", actionEvidence{Query: query(0)}, kernel.Present},
		{"query not supported", "user_notif", actionEvidence{Query: query(syscall.EOPNOTSUPP)}, kernel.Absent},
		{"before the query, original action", "errno", actionEvidence{Query: query(syscall.EINVAL)}, kernel.Present},
		{"before the query, newer action", "log", actionEvidence{Query: query(syscall.EINVAL)}, kernel.Absent},
		{"no seccomp(2)", "allow", actionEvidence{Query: query(syscall.ENOSYS)}, kernel.Unknown},
		{"nothing asked", "allow", actionEvidence{}, kernel.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, _, why := classifyAction(enum(c.action), c.ev)
			if got != c.want {
				t.Errorf("%s: %v (%s), want %v", c.action, got, why, c.want)
			}
		})
	}
}

func TestClassifyFlag(t *testing.T) {
	ok := flagObs{Loaded: true}
	einval := flagObs{Errno: syscall.EINVAL}
	cases := []struct {
		name    string
		obs     flagObs
		control flagObs
		dep     kernel.State
		want    kernel.State
	}{
		{"loads", ok, ok, kernel.Present, kernel.Present},
		{"refused", einval, ok, kernel.Present, kernel.Absent},
		{"refused, the control too", einval, einval, kernel.Present, kernel.Unknown},
		{"other errno", flagObs{Errno: syscall.EPERM}, ok, kernel.Present, kernel.Unknown},
		{"needs a flag that is absent", einval, ok, kernel.Absent, kernel.Absent},
		{"needs a flag nobody knows", einval, ok, kernel.Unknown, kernel.Unknown},
		{"the child failed", flagObs{Failed: "no child"}, ok, kernel.Present, kernel.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, why := classifyFlag(c.obs, c.control, c.dep); got != c.want {
				t.Errorf("%v (%s), want %v", got, why, c.want)
			}
		})
	}
}

func TestClassifyNotify(t *testing.T) {
	full := notifyEvidence{Child: true, Send: syscall.ENOENT, SendControl: syscall.ENOENT, AddFD: syscall.ENOENT}
	noContinue := notifyEvidence{Child: true, Send: syscall.EINVAL, SendControl: syscall.ENOENT, AddFD: syscall.EINVAL}
	preListener := notifyEvidence{SizesErrno: syscall.EINVAL}
	odd := notifyEvidence{Child: true, Send: syscall.ENOENT, SendControl: syscall.EPERM, AddFD: syscall.ENOTTY}
	cases := []struct {
		name string
		n    kernel.SeccompNotify
		ev   notifyEvidence
		want kernel.State
	}{
		{"sizes", kernel.NotifySizes, full, kernel.Present},
		{"continue", kernel.NotifyContinue, full, kernel.Present},
		{"addfd", kernel.NotifyAddFD, full, kernel.Present},
		{"no continue flag", kernel.NotifyContinue, noContinue, kernel.Absent},
		{"no addfd", kernel.NotifyAddFD, noContinue, kernel.Absent},
		{"no sizes", kernel.NotifySizes, preListener, kernel.Absent},
		{"no listener, no continue", kernel.NotifyContinue, preListener, kernel.Absent},
		{"no listener, no addfd", kernel.NotifyAddFD, preListener, kernel.Absent},
		{"the control fails", kernel.NotifyContinue, odd, kernel.Unknown},
		{"unknown ioctl", kernel.NotifyAddFD, odd, kernel.Absent},
		{"the child failed", kernel.NotifyAddFD, notifyEvidence{Failed: "no child"}, kernel.Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, _, why := classifyNotify(c.n, c.ev); got != c.want {
				t.Errorf("%v (%s), want %v", got, why, c.want)
			}
		})
	}
}

func TestClassifySyscall(t *testing.T) {
	read, _ := since.LookupSyscall(since.ArchX86_64, "read")
	stat, _ := since.LookupSyscall(since.ArchX86_64, "stat") // sys_newstat
	uselib, _ := since.LookupSyscall(since.ArchX86_64, "uselib")
	ev := syscallEvidence{
		Events:     map[string]bool{"read": true, "newstat": true},
		EventsPath: "/t",
		Symbols:    map[string]symKind{"__x64_sys_read": symStrong, "__x64_sys_newstat": symWeak},
		Exec: map[string]execOutcome{
			"read":   {Errno: syscall.EBADF},
			"stat":   {Errno: syscall.ENOSYS},
			"uselib": {Skipped: true},
		},
	}
	cases := []struct {
		name   string
		method SyscallMethod
		call   since.Syscall
		ev     syscallEvidence
		want   kernel.State
	}{
		{"tracefs, entry point name", SyscallTracefs, stat, ev, kernel.Present},
		{"tracefs, no event", SyscallTracefs, uselib, ev, kernel.Absent},
		{"tracefs missing", SyscallTracefs, read, syscallEvidence{}, kernel.Unknown},
		{"kallsyms, function", SyscallKallsyms, read, ev, kernel.Present},
		{"kallsyms, weak stub", SyscallKallsyms, stat, ev, kernel.Absent},
		{"kallsyms, no symbol", SyscallKallsyms, uselib, ev, kernel.Unknown},
		{"kallsyms missing", SyscallKallsyms, read, syscallEvidence{}, kernel.Unknown},
		{"execute, an errno", SyscallExecute, read, ev, kernel.Present},
		{"execute, ENOSYS", SyscallExecute, stat, ev, kernel.Absent},
		{"execute, skipped, falls back on tracefs", SyscallExecute, uselib, ev, kernel.Absent},
		{"execute, did not run", SyscallExecute, read, syscallEvidence{}, kernel.Unknown},
		{"execute, did not return", SyscallExecute, read, syscallEvidence{Exec: map[string]execOutcome{"read": {NoReturn: true}}}, kernel.Present},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, why := classifySyscall(c.method, since.ArchX86_64, c.call, c.ev); got != c.want {
				t.Errorf("%v (%s), want %v", got, why, c.want)
			}
		})
	}
}

func TestParseKallsyms(t *testing.T) {
	const table = `0000000000000000 T __x64_sys_read
0000000000000000 t __x64_sys_open
0000000000000000 W __x64_sys_memfd_secret
0000000000000000 T __x64_sys_futex_waitv
0000000000000000 W __x64_sys_futex_waitv
0000000000000000 T do_other
0000000000000000 T __x64_sys_modsym	[mod]
`
	syms, err := parseKallsyms(strings.NewReader(table), since.ArchX86_64)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]symKind{
		"__x64_sys_read": symStrong, "__x64_sys_open": symStrong,
		"__x64_sys_memfd_secret": symWeak, "__x64_sys_futex_waitv": symStrong,
	}
	if len(syms) != len(want) {
		t.Errorf("got %v, want %v", syms, want)
	}
	for k, v := range want {
		if syms[k] != v {
			t.Errorf("%s: %v, want %v", k, syms[k], v)
		}
	}
	if _, err := parseKallsyms(strings.NewReader(""), since.ArchX86_64); err == nil {
		t.Error("an empty table is not an error")
	}
	if _, err := parseKallsyms(strings.NewReader("0 T other\n"), since.ArchX86_64); err == nil {
		t.Error("a table without system calls is not an error")
	}
}

func TestSyscallMethodString(t *testing.T) {
	for m, want := range map[SyscallMethod]string{SyscallTracefs: "tracefs", SyscallKallsyms: "kallsyms", SyscallExecute: "execute", 9: "SyscallMethod(9)"} {
		if got := m.String(); got != want {
			t.Errorf("%d: %q, want %q", m, got, want)
		}
	}
}

func TestCheckDisposable(t *testing.T) {
	for v, ok := range map[string]bool{"": false, "0": false, "true": false, "1": true} {
		t.Setenv(disposableEnv, v)
		if got := checkDisposable() == nil; got != ok {
			t.Errorf("%s=%q: allowed %v, want %v", disposableEnv, v, got, ok)
		}
	}
}

// readLines reads a recording of names, one per line.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// TestProbeSeccompReplay replays the recordings of testdata/probe-seccomp,
// the evidence of the oldest, a middle and the newest kernel of the matrix,
// through the classifiers, offline: the actions, the tracefs events and the
// kallsyms entry points must classify as they did on the kernel, and the
// actions as the mainline tables of the series say.
func TestProbeSeccompReplay(t *testing.T) {
	if os.Getenv("LOADCHECK_ROOT") != "" {
		t.Skip("the recordings are not mounted in the guest: the replay runs on the host")
	}
	dirs, _ := filepath.Glob(filepath.Join("testdata", "probe-seccomp", "*"))
	var replayed int
	for _, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		series := filepath.Base(dir)
		t.Run(series, func(t *testing.T) {
			v, err := bpf.ParseKernelVersion(series)
			if err != nil {
				t.Fatal(err)
			}
			recorded := map[string]string{}
			for _, l := range readLines(t, filepath.Join(dir, "seccomp.txt")) {
				f := strings.Fields(l)
				recorded[f[0]] = f[1]
			}
			raw, err := os.ReadFile(filepath.Join(dir, "actions_avail.txt"))
			if err != nil {
				t.Fatal(err)
			}
			mainline := kernel.Mainline(v)
			ev := actionEvidence{List: string(raw), Listed: true}
			for _, e := range since.SeccompActions {
				st, _, why := classifyAction(e, ev)
				if st.String() != recorded["seccompAction:"+e.Name] {
					t.Errorf("action %s: %v (%s), recorded %s", e.Name, st, why, recorded["seccompAction:"+e.Name])
				}
				if m := mainline.SeccompAction(kernel.SeccompAction(e.ID)); m != st {
					t.Errorf("action %s: %v, mainline %v says %v", e.Name, st, series, m)
				}
				replayed++
			}
			for _, e := range since.SeccompFlags {
				if m := mainline.SeccompFlag(uint32(e.ID)); m.String() != recorded["seccompFlag:"+e.Name] {
					t.Errorf("flag %s: recorded %s, mainline %v says %v", e.Name, recorded["seccompFlag:"+e.Name], series, m)
				}
			}
			for n, first := range map[kernel.SeccompNotify]bpf.KernelVersion{
				kernel.NotifySizes: {Major: 5, Minor: 0}, kernel.NotifyContinue: {Major: 5, Minor: 5}, kernel.NotifyAddFD: {Major: 5, Minor: 9},
			} {
				want := kernel.Absent
				if v.AtLeast(first) {
					want = kernel.Present
				}
				if got := recorded["seccompNotify:"+n.String()]; got != want.String() {
					t.Errorf("notify %v: recorded %s, want %v on %v", n, got, want, series)
				}
			}

			arch := since.ArchX86_64
			events := map[string]bool{}
			for _, n := range readLines(t, filepath.Join(dir, "tracefs_events.txt")) {
				events[strings.TrimPrefix(n, "sys_enter_")] = true
			}
			syms := map[string]symKind{}
			for _, n := range readLines(t, filepath.Join(dir, "kallsyms_strong.txt")) {
				syms[n] = symStrong
			}
			for _, n := range readLines(t, filepath.Join(dir, "kallsyms_weak.txt")) {
				syms[n] = symWeak
			}
			for method, file := range map[SyscallMethod]string{SyscallTracefs: "syscalls_tracefs.txt", SyscallKallsyms: "syscalls_kallsyms.txt"} {
				want := map[string]string{}
				for _, l := range readLines(t, filepath.Join(dir, file)) {
					f := strings.Fields(l)
					want[f[0]] = f[1]
				}
				ev := syscallEvidence{Events: events, EventsPath: "tracefs", Symbols: syms}
				for _, c := range since.Syscalls(arch) {
					st, why := classifySyscall(method, arch, c, ev)
					if got := want["syscall:x86_64:"+c.Name]; st.String() != got {
						t.Errorf("%v %s: %v (%s), recorded %s", method, c.Name, st, why, got)
					}
					replayed++
				}
			}
		})
	}
	if replayed == 0 {
		t.Fatal("no recordings in testdata/probe-seccomp: run testdata/probe-seccomp/gen.sh")
	}
}

// TestClassifySyscallARM64Personality has the call whose function on arm64 is
// not the one that the system call table names.
func TestClassifySyscallARM64Personality(t *testing.T) {
	call := since.Syscall{Name: "personality", Nr: 92, Entry: "sys_personality"}
	for _, c := range []struct {
		name   string
		method SyscallMethod
		arch   since.Arch
		ev     syscallEvidence
		want   kernel.State
	}{
		{"tracefs", SyscallTracefs, since.ArchAARCH64, syscallEvidence{Events: map[string]bool{"arm64_personality": true}}, kernel.Present},
		{"kallsyms", SyscallKallsyms, since.ArchAARCH64, syscallEvidence{Symbols: map[string]symKind{"__arm64_sys_arm64_personality": symStrong}}, kernel.Present},
		{"x86_64", SyscallTracefs, since.ArchX86_64, syscallEvidence{Events: map[string]bool{"arm64_personality": true}}, kernel.Absent},
	} {
		if got, why := classifySyscall(c.method, c.arch, call, c.ev); got != c.want {
			t.Errorf("%s: %v (%s), want %v", c.name, got, why, c.want)
		}
	}
}
