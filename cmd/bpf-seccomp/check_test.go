package main

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/internal/testenv"
)

func fixture(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(testenv.Data(t, "testdata", "check", name))
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

// fakeMachine is what a fake host answers from.
type fakeMachine struct {
	files  map[string]string
	dirs   map[string][]string
	links  map[string]string
	errnos map[uintptr]syscall.Errno
}

// linuxHost is an x86_64 host with the files of m.
func linuxHost(m *fakeMachine) *host {
	return &host{
		os:      "linux",
		machine: "x86_64",
		readFile: func(path string) ([]byte, error) {
			if s, ok := m.files[path]; ok {
				return []byte(s), nil
			}

			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		},
		readDir: func(dir string) ([]string, error) {
			if names, ok := m.dirs[dir]; ok {
				return names, nil
			}

			return nil, &fs.PathError{Op: "open", Path: dir, Err: fs.ErrPermission}
		},
		evalSymlinks: func(path string) (string, error) {
			if to, ok := m.links[path]; ok {
				return to, nil
			}

			return "", fs.ErrNotExist
		},
		probeFlag: func(flags uintptr) syscall.Errno {
			if e, ok := m.errnos[flags]; ok {
				return e
			}

			return syscall.EFAULT
		},
		calls: since.Syscalls,
	}
}

// plainMachine has nothing that the tables do not know.
func plainMachine(t *testing.T) *fakeMachine {
	return &fakeMachine{
		files: map[string]string{
			"/proc/sys/kernel/osrelease": "6.12.0-test\n",
			actionsAvailPath:             "kill_process kill_thread trap errno user_notif trace log allow\n",
		},
		dirs: map[string][]string{tracefsDirs[0]: {"sys_enter_read", "sys_enter_newstat", "sys_enter_mseal"}},
	}
}

func checkWith(t *testing.T, h *host, stdin string, args ...string) (code int, out, errs string) {
	t.Helper()

	old := checkedHost
	checkedHost = func() *host { return h }

	defer func() { checkedHost = old }()

	return exec(t, stdin, append([]string{"check"}, args...)...)
}

func TestParseEvents(t *testing.T) {
	got := parseEvents(strings.Fields(fixture(t, "events.txt")))
	want := []string{"read", "newstat", "mseal", "frob_widget"}

	if !slices.Equal(got, want) {
		t.Errorf("parseEvents = %v, want %v", got, want)
	}
}

func TestUnknownCallsFromKallsyms(t *testing.T) {
	for _, tt := range []struct {
		machine, file string
		want          []string
	}{
		{"x86_64", "kallsyms-x86_64.txt", []string{"compat_only_not_listed", "frob_widget"}},
		{"aarch64", "kallsyms-aarch64.txt", []string{"frob_widget"}},
	} {
		h := linuxHost(&fakeMachine{files: map[string]string{kallsymsPath: fixture(t, tt.file)}})
		h.machine = tt.machine

		native, _ := h.arch()

		calls, known, source, err := h.kernelCalls(native)
		if err != nil || source != "kallsyms" {
			t.Fatalf("%s: %s %v", tt.machine, source, err)
		}

		got, _ := unknownCalls(calls, known)

		// The wrappers of another ABI do not count.
		want := slices.DeleteFunc(slices.Clone(tt.want), func(n string) bool { return n == "compat_only_not_listed" })

		if !slices.Equal(got, want) {
			t.Errorf("%s: unknown %v, want %v", tt.machine, got, want)
		}
	}
}

// The calls of Linux 6.13 are in the tables of package since and not in those
// of the compiler, so no policy can name them.
func TestCallsNewerThanCompiler(t *testing.T) {
	h := linuxHost(&fakeMachine{files: map[string]string{kallsymsPath: fixture(t, "kallsyms-xattrat.txt")}})
	want := []string{"getxattrat", "listxattrat", "removexattrat", "setxattrat"}

	r := &report{}
	h.checkSyscalls(r, &checkInput{})

	if len(r.Findings) != 1 || !slices.Equal(r.Findings[0].Syscalls, want) {
		t.Fatalf("findings %+v", r.Findings)
	}

	if msg := "4 system calls newer than the tables of the compiler (Linux v6.12) (kallsyms)"; !strings.Contains(r.Findings[0].Message, msg) {
		t.Errorf("%q lacks %q", r.Findings[0].Message, msg)
	}
}

// Every call that package since has at the release of the compiler's tables is
// one the compiler can name: otherwise check would report it on every kernel.
func TestCompilerTables(t *testing.T) {
	head, err := os.ReadFile(testenv.Data(t, "..", "..", "seccomp", "zsyscalls_x86_64.go"))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(head), "// Source: Linux "+compilerTables+" ") {
		t.Errorf("the tables of the compiler are not of Linux %s", compilerTables)
	}

	release, err := bpf.ParseKernelVersion(strings.TrimPrefix(compilerTables, "v"))
	if err != nil {
		t.Fatal(err)
	}

	for native, a := range sinceArches {
		for _, c := range since.Syscalls(a) {
			_, named := native.Syscall(c.Name)
			if !named && !c.Never && c.Entry != "" && release.AtLeast(c.Since) {
				t.Errorf("%s: %s of Linux %s is not in the tables of the compiler", native, c.Name, c.Since)
			}
		}
	}
}

func TestKernelCallsUnreadable(t *testing.T) {
	h := linuxHost(&fakeMachine{files: map[string]string{kallsymsPath: "0000000000000000 T vfs_read\n"}})

	if _, _, _, err := h.kernelCalls(1); err == nil {
		t.Error("no error")
	}

	native, _ := h.arch()
	_, _, _, err := h.kernelCalls(native)

	if err == nil || !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "no __x64_sys_ symbols among 1") {
		t.Errorf("error %v", err)
	}

	// 32-bit arm has no wrappers to find in kallsyms.
	h.machine = "armv7l"
	native, _ = h.arch()

	if _, _, _, err := h.kernelCalls(native); err == nil || !strings.Contains(err.Error(), "does not tell system calls apart") {
		t.Errorf("arm: %v", err)
	}
}

func TestParseStatus(t *testing.T) {
	for _, tt := range []struct {
		file          string
		mode, filters int
	}{
		{"status-filter.txt", 2, 3},
		{"status-none.txt", 0, 0},
		{"status-old.txt", 2, -1},
		{"status-strict.txt", 1, 0},
		{"status-nofield.txt", -1, -1},
	} {
		if mode, filters := parseStatus([]byte(fixture(t, tt.file))); mode != tt.mode || filters != tt.filters {
			t.Errorf("%s: %d %d, want %d %d", tt.file, mode, filters, tt.mode, tt.filters)
		}
	}
}

func TestCheckPID(t *testing.T) {
	for _, tt := range []struct {
		file, want string
		code       int
	}{
		{"status-filter.txt", "filter-in-force info: process 42 runs under 3 filters", exitOK},
		{"status-none.txt", "filter-in-force error: process 42: no filter in force", exitError},
		{"status-old.txt", "filter-in-force info: process 42 runs under a filter; the kernel does not report how many", exitOK},
		{"status-strict.txt", "filter-in-force warning: process 42 is in strict mode", exitError},
		{"status-nofield.txt", "filter-in-force warning: process 42: the kernel does not report", exitError},
	} {
		m := plainMachine(t)
		m.files["/proc/42/status"] = fixture(t, tt.file)

		code, out, errs := checkWith(t, linuxHost(m), "", "-pid", "42")
		if code != tt.code || !strings.Contains(out, tt.want) {
			t.Errorf("%s: %d %q %q", tt.file, code, out, errs)
		}
	}

	if code, _, errs := checkWith(t, linuxHost(plainMachine(t)), "", "-pid", "7"); code != exitUsage || !strings.Contains(errs, "no process 7") {
		t.Errorf("missing process: %d %q", code, errs)
	}

	if code, _, _ := checkWith(t, linuxHost(plainMachine(t)), "", "-pid", "0"); code != exitUsage {
		t.Errorf("-pid 0: %d", code)
	}
}

const denyMseal = `apiVersion: seccomp.maze.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: deny
spec:
  defaultAction: Allow
  rules:
    - syscalls: [mseal]
      action: Errno
      argError: EPERM
`

const allowMseal = `apiVersion: seccomp.maze.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: allow
spec:
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read, mseal]
      action: Allow
`

func TestCheckLibseccomp(t *testing.T) {
	h := func() *host { return linuxHost(plainMachine(t)) }

	code, out, _ := checkWith(t, h(), denyMseal, "-libseccomp", "2.5.2", "-arch", "x86_64", "-")
	if code != exitError || !strings.Contains(out, "libseccomp-drops error: libseccomp 2.5.2 cannot resolve mseal (x86_64): the deny rule is skipped and the call stays allowed") {
		t.Errorf("2.5.2 deny: %d %q", code, out)
	}

	if code, out, _ := checkWith(t, h(), denyMseal, "-libseccomp", "2.5.6", "-"); code != exitOK || strings.Contains(out, kindDrops) {
		t.Errorf("2.5.6 deny: %d %q", code, out)
	}

	code, out, _ = checkWith(t, h(), allowMseal, "-libseccomp", "2.5.2", "-arch", "x86_64", "-")
	if code != exitError || !strings.Contains(out, "libseccomp-drops warning: libseccomp 2.5.2 cannot resolve mseal (x86_64): the allow rule is skipped and the call is denied") {
		t.Errorf("2.5.2 allow: %d %q", code, out)
	}

	// The version of the profile, and the one installed.
	code, out, _ = checkWith(t, h(), denyMseal, "-profile", "rhel-9.4", "-")
	if !strings.Contains(out, "libseccomp 2.5.2-2.el9 from -profile") {
		t.Errorf("profile: %d %q", code, out)
	}

	m := plainMachine(t)
	m.links = map[string]string{"/usr/lib64/libseccomp.so.2": "/usr/lib64/libseccomp.so.2.5.2"}

	code, out, _ = checkWith(t, linuxHost(m), denyMseal, "-arch", "x86_64", "-")
	if code != exitError || !strings.Contains(out, "libseccomp 2.5.2 from this machine") {
		t.Errorf("installed: %d %q", code, out)
	}

	code, out, _ = checkWith(t, h(), denyMseal, "-")
	if code != exitOK || !strings.Contains(out, "libseccomp-unknown info") {
		t.Errorf("unknown: %d %q", code, out)
	}

	if code, _, errs := checkWith(t, h(), denyMseal, "-libseccomp", "1.0", "-"); code != exitUsage || !strings.Contains(errs, "-libseccomp") {
		t.Errorf("bad version: %d %q", code, errs)
	}
}

func TestCheckProfiles(t *testing.T) {
	oci := `{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64"],
		"flags":["SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV","SECCOMP_FILTER_FLAG_LOG"],
		"syscalls":[{"names":["mseal"],"action":"SCMP_ACT_ERRNO","errnoRet":5000},
		{"names":["read"],"action":"SCMP_ACT_NOTIFY"}]}`

	m := plainMachine(t)
	m.files[actionsAvailPath] = fixture(t, "actions_avail.txt")
	// WAIT_KILLABLE_RECV is probed together with NEW_LISTENER.
	m.errnos = map[uintptr]syscall.Errno{1<<5 | 1<<3: syscall.EINVAL}

	code, out, errs := checkWith(t, linuxHost(m), oci, "-libseccomp", "2.5.2", "-")

	for _, want := range []string{
		"libseccomp-drops error: libseccomp 2.5.2 cannot resolve mseal (x86_64)",
		"action-unavailable error: the kernel does not have the action user_notif",
		"flag-unavailable error: the kernel does not accept SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV",
		"errno-clamped warning: errno 5000 is above 4095: the kernel returns 4095 instead",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("OCI output lacks %q: %d %q %q", want, code, out, errs)
		}
	}

	if strings.Contains(out, "FLAG_LOG") || code != exitError {
		t.Errorf("OCI: %d %q", code, out)
	}

	docker := `{"defaultAction":"SCMP_ACT_ERRNO","archMap":[{"architecture":"SCMP_ARCH_X86_64","subArchitectures":["SCMP_ARCH_X86"]}],
		"syscalls":[{"names":["read","mseal"],"action":"SCMP_ACT_ALLOW"},
		{"names":["cachestat"],"action":"SCMP_ACT_ALLOW","includes":{"caps":["CAP_SYS_ADMIN"]}}]}`

	code, out, errs = checkWith(t, linuxHost(plainMachine(t)), docker, "-libseccomp", "2.5.2", "-")
	if code != exitError || !strings.Contains(out, "cannot resolve mseal (x86_64, x86)") || strings.Contains(out, "cachestat") {
		t.Errorf("Docker: %d %q %q", code, out, errs)
	}

	if code, _, errs := checkWith(t, linuxHost(plainMachine(t)), oci, "-name", "x", "-"); code != exitUsage || !strings.Contains(errs, "-name") {
		t.Errorf("-name with JSON: %d %q", code, errs)
	}

	if code, _, errs := checkWith(t, linuxHost(plainMachine(t)), `{"defaultAction":"NOPE"}`, "-"); code != exitUsage || !strings.Contains(errs, "NOPE") {
		t.Errorf("bad profile: %d %q", code, errs)
	}
}

func TestCheckUnknownSyscalls(t *testing.T) {
	m := plainMachine(t)
	m.dirs[tracefsDirs[0]] = strings.Fields(fixture(t, "events.txt"))

	for _, tt := range []struct {
		policy, want string
		code         int
	}{
		{denyMseal, "kernel-syscall-unknown error: the kernel has 1 system call that the tables of the compiler (Linux v6.12) do not have (tracefs): frob_widget; the policy allows by default, so they pass unfiltered", exitError},
		{allowMseal, "kernel-syscall-unknown info:", exitOK},
		{"", "kernel-syscall-unknown info:", exitOK},
	} {
		args := []string{}
		if tt.policy != "" {
			args = []string{"-libseccomp", "2.5.6", "-"}
		}

		code, out, errs := checkWith(t, linuxHost(m), tt.policy, args...)
		if code != tt.code || !strings.Contains(out, tt.want) {
			t.Errorf("%d %q %q, want %q", code, out, errs, tt.want)
		}
	}

	// Without the newest calls in the tables, those the kernel has are
	// found.
	h := linuxHost(plainMachine(t))
	h.calls = func(a since.Arch) []since.Syscall {
		return slices.DeleteFunc(slices.Clone(since.Syscalls(a)), func(c since.Syscall) bool { return c.Name == "mseal" || c.Name == "fchmod" })
	}

	if _, out, _ := checkWith(t, h, ""); !strings.Contains(out, "do not have (tracefs): mseal;") {
		t.Errorf("truncated tables: %q", out)
	}

	// Nothing to read at all.
	code, out, errs := checkWith(t, linuxHost(&fakeMachine{}), "")
	if code != exitUsage || !strings.Contains(out, "kernel-syscalls-unreadable warning") || !strings.Contains(errs, "nothing could be checked") {
		t.Errorf("unreadable: %d %q %q", code, out, errs)
	}
}

func TestCheckNotLinux(t *testing.T) {
	h := linuxHost(&fakeMachine{})
	h.os, h.machine = "darwin", "arm64"

	code, out, errs := checkWith(t, h, denyMseal, "-pid", "1", "-")
	if code != exitUsage || strings.Count(out, "check-unavailable info") != 3 || !strings.Contains(errs, "nothing could be checked") {
		t.Errorf("nothing to check: %d %q %q", code, out, errs)
	}

	code, out, _ = checkWith(t, h, denyMseal, "-libseccomp", "2.5.2", "-arch", "x86_64", "-")
	if code != exitError || !strings.Contains(out, kindDrops) {
		t.Errorf("libseccomp: %d %q", code, out)
	}
}

func TestCheckUsage(t *testing.T) {
	h := linuxHost(plainMachine(t))

	for _, args := range [][]string{
		{"-format", "xml"},
		{"-arch", "vax"},
		{"-profile", "nope"},
		{"a.yaml", "b.yaml"},
		{"/does/not/exist.yaml"},
		{"-builtin", "nope"},
	} {
		if code, out, errs := checkWith(t, h, "", args...); code != exitUsage || out != "" || errs == "" {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}

	if code, _, errs := checkWith(t, h, bad, "-"); code != exitError || !strings.Contains(errs, "SP1010") {
		t.Errorf("policy with errors: %d %q", code, errs)
	}
}

func TestCheckJSON(t *testing.T) {
	m := plainMachine(t)
	m.dirs[tracefsDirs[0]] = strings.Fields(fixture(t, "events.txt"))
	m.files["/proc/42/status"] = fixture(t, "status-filter.txt")
	m.links = map[string]string{"/usr/lib/x86_64-linux-gnu/libseccomp.so.2": "/usr/lib/x86_64-linux-gnu/libseccomp.so.2.5.2"}

	code, out, errs := checkWith(t, linuxHost(m), denyMseal, "-format", "json", "-pid", "42", "-arch", "x86_64", "-")
	if code != exitError || errs != "" {
		t.Fatalf("%d %q", code, errs)
	}

	want := fixture(t, "report.json")
	if *update {
		if err := os.WriteFile("testdata/check/report.json", []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if out != want {
		t.Errorf("JSON differs from testdata/check/report.json:\n%s", out)
	}

	// An empty list, not null.
	_, out, _ = checkWith(t, linuxHost(plainMachine(t)), "", "-format", "json")
	if !strings.Contains(out, `"findings": []`) {
		t.Errorf("no findings: %s", out)
	}
}

func TestThisHost(t *testing.T) {
	h := thisHost()

	if h.os == "linux" {
		if _, ok := h.arch(); !ok && h.machine == "" {
			t.Error("no machine")
		}
	}

	// A flag no kernel has is refused before a filter is read; where
	// seccomp(2) is not there, the errno says something else.
	if errno := h.probeFlag(1 << 30); errno == 0 || errors.Is(errno, syscall.EFAULT) {
		t.Errorf("probe of an unknown flag: %v", errno)
	}
}
