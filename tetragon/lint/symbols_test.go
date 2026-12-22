package lint

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/kernel/symbols"
	"github.com/tehmaze/bpf/tetragon"
)

const (
	twice    = "which Tetragon refuses when it attaches kprobes with kprobe-multi"
	noCaller = "64-bit programs on arm64 have no system call that runs "
)

func parse(t *testing.T, spec string) []*tetragon.Policy {
	t.Helper()

	return parseRelease(t, spec, "")
}

func parseRelease(t *testing.T, spec string, rel tetragon.Release) []*tetragon.Policy {
	t.Helper()

	ps, err := tetragon.Parse([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: p\nspec:\n"+spec), tetragon.ParseOptions{File: "p", Release: rel, AllowUnsupported: true})
	if err != nil {
		t.Fatal(err)
	}

	return ps
}

func loadProfile(t *testing.T, name string) *symbols.Profile {
	t.Helper()

	p, err := symbols.Load(name)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

// with returns the messages of the findings that contain sub.
func with(fs []Finding, sub string) []Finding {
	return slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool { return !strings.Contains(f.Message, sub) })
}

func TestLintSameFunction(t *testing.T) {
	const (
		openat   = "  - {call: sys_openat, syscall: true}\n"
		dup3     = "  - {call: sys_dup3, syscall: true}\n"
		override = "  - {call: sys_dup3, syscall: true, selectors: [{matchActions: [{action: Override, argError: -1}]}]}\n"
	)

	x86, arm := loadProfile(t, "oracle-9-uek8"), loadProfile(t, "oracle-9-uek8-arm64")
	multiX86, noMultiARM := mainline(t, "oracle-9-uek8"), mainline(t, "oracle-9-uek8-arm64")
	multiARM := mainline(t, "mainline-6.18-arm64")

	tests := []struct {
		name string
		spec string
		kern *symbols.Profile
		feat *kernel.Set
		opts LintOptions
		want string // a part of the only finding, empty for none
		unkn bool
	}{
		{name: "one each", spec: "  kprobes:\n" + openat + dup3, kern: x86, feat: multiX86},
		{
			name: "two hooks", spec: "  kprobes:\n" + openat + dup3 + openat, kern: x86, feat: multiX86,
			want: "spec.kprobes[0] and spec.kprobes[2] both name the function __x64_sys_openat,",
		},
		{
			name: "three hooks are one finding", spec: "  kprobes:\n" + openat + openat + openat, kern: x86, feat: multiX86,
			want: "spec.kprobes[0] and spec.kprobes[1] both name",
		},
		{
			name: "call and return probe", spec: "  kprobes:\n" + openat + "  - {call: sys_openat, syscall: true, return: true, returnArg: {index: 0, type: int}}\n",
			kern: x86, feat: multiX86, want: "__x64_sys_openat",
		},
		{
			name: "full name and short name", spec: "  kprobes:\n" + openat + "  - {call: __x64_sys_openat, syscall: false}\n",
			kern: x86, feat: multiX86, want: "__x64_sys_openat",
		},
		{
			name: "hook and list", spec: "  lists:\n  - {name: l, type: syscalls, values: [sys_dup3, sys_openat]}\n  kprobes:\n" + openat + "  - {call: \"list:l\"}\n",
			kern: x86, feat: multiX86, want: "spec.kprobes[0] and spec.kprobes[1] both name the function __x64_sys_openat,",
		},
		{
			name: "twice in a list", spec: "  lists:\n  - {name: l, type: syscalls, values: [sys_dup3, x64/sys_dup3]}\n  kprobes:\n  - {call: \"list:l\"}\n",
			kern: x86, feat: multiX86, want: "spec.kprobes[0] names twice the function __x64_sys_dup3,",
		},
		{
			name: "two ABIs", spec: "  lists:\n  - {name: l, type: syscalls, values: [x64/sys_dup3, i386/sys_dup3]}\n  kprobes:\n  - {call: \"list:l\"}\n",
			kern: x86, feat: multiX86,
		},
		{
			name: "ignored where the kernel lacks it", spec: "  kprobes:\n  - {call: nosuch, syscall: false, ignore: {callNotFound: true}}\n  - {call: nosuch, syscall: false, ignore: {callNotFound: true}}\n",
			kern: x86, feat: multiX86,
		},
		{name: "attached one by one", spec: "  kprobes:\n" + openat + openat, kern: x86, feat: multiX86, opts: LintOptions{NoKprobeMulti: true}},
		{
			name: "policy option", spec: "  options:\n  - {name: disable-kprobe-multi, value: \"true\"}\n  kprobes:\n" + openat + openat,
			kern: x86, feat: multiX86,
		},
		{name: "unknown features", spec: "  kprobes:\n" + openat + openat, kern: x86, feat: kernel.NewBuilder("empty").Set(), want: "cannot tell whether the kernel has kprobe-multi", unkn: true},
		{name: "arm64 without kprobe-multi", spec: "  kprobes:\n" + openat + openat, kern: arm, feat: noMultiARM},
		{name: "arm64 with kprobe-multi", spec: "  kprobes:\n" + openat + openat, kern: arm, feat: multiARM, want: "__arm64_sys_openat"},
		{name: "arm64 with kprobe-multi and an Override", spec: "  kprobes:\n" + openat + openat + override, kern: arm, feat: multiARM},
		{name: "arm64 with kprobe-multi and enforcers", spec: "  enforcers:\n  - {calls: [sys_dup3]}\n  kprobes:\n" + openat + openat, kern: arm, feat: multiARM},
		{name: "arm64 with x86_64 features", spec: "  kprobes:\n" + openat + openat, kern: arm, feat: multiX86, want: "cannot tell whether the kernel has kprobe-multi", unkn: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := with(Lint(parse(t, tt.spec), tt.kern, tt.feat, tt.opts), twice)

			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %v, want no finding", got)
				}

				return
			}

			if len(got) != 1 || !strings.Contains(got[0].Message, tt.want) || got[0].Unknown != tt.unkn || (got[0].Severity == SeverityWarning) != tt.unkn {
				t.Fatalf("got %+v, want one finding with %q, unknown %v", got, tt.want, tt.unkn)
			}
		})
	}
}

func TestLintNoCallerOnARM64(t *testing.T) {
	arm := loadProfile(t, "oracle-9-uek8-arm64")
	feat := mainline(t, "oracle-9-uek8-arm64")

	noTracepoints := *arm
	noTracepoints.Tracepoints = nil

	hook := func(names ...string) string {
		var sb strings.Builder

		sb.WriteString("  kprobes:\n")

		for _, n := range names {
			sb.WriteString("  - {call: " + n + ", syscall: true}\n")
		}

		return sb.String()
	}

	tests := []struct {
		name string
		spec string
		kern *symbols.Profile
		want []string
	}{
		{name: "open", spec: hook("sys_open"), kern: arm, want: []string{"sys_open; they use sys_openat"}},
		{name: "unlink", spec: hook("sys_unlink"), kern: arm, want: []string{"sys_unlink; they use sys_unlinkat"}},
		{name: "no replacement", spec: hook("sys_alarm"), kern: arm, want: []string{"sys_alarm"}},
		{name: "called by arm64 programs", spec: hook("sys_openat", "sys_newfstatat", "sys_getpid", "sys_arm64_personality"), kern: arm},
		{name: "personality has another function", spec: hook("sys_personality"), kern: arm, want: []string{"sys_personality; they use sys_arm64_personality"}},
		{name: "the policy hooks both", spec: hook("sys_open", "sys_openat"), kern: arm},
		{name: "full name", spec: "  kprobes:\n  - {call: __arm64_sys_open, syscall: false}\n", kern: arm, want: []string{"sys_open;"}},
		{
			name: "list", spec: "  lists:\n  - {name: l, type: syscalls, values: [sys_unlink, arm64/sys_link, arm32/sys_open]}\n  kprobes:\n  - {call: \"list:l\"}\n",
			kern: arm, want: []string{"sys_unlink;", "sys_link;"},
		},
		{name: "x86_64", spec: hook("sys_open"), kern: loadProfile(t, "oracle-9-uek8")},
		{name: "no tracepoints", spec: hook("sys_open", "sys_openat2", "sys_alarm"), kern: &noTracepoints, want: []string{"sys_open;"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := with(Lint(parse(t, tt.spec), tt.kern, feat, LintOptions{}), noCaller)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %q", got, tt.want)
			}

			for i, w := range tt.want {
				if got[i].Severity != SeverityWarning || !got[i].Unknown || !strings.Contains(got[i].Message, noCaller+w) {
					t.Errorf("finding %d is %+v, want an unknown with %q", i, got[i], w)
				}
			}
		})
	}
}

// TestARM64Instead checks the table against a recorded kernel: it has every
// function, and 64-bit programs run the second of a pair and not the first.
func TestARM64Instead(t *testing.T) {
	l := linter{kern: loadProfile(t, "oracle-9-uek8-arm64")}

	for fn, instead := range arm64Instead {
		if !l.kern.HasFunction("__arm64_" + fn) {
			t.Errorf("the kernel has no %s", fn)
		}

		if l.arm64Calls(fn) {
			t.Errorf("64-bit programs run %s", fn)
		}

		if !l.kern.HasFunction("__arm64_"+instead) || !l.arm64Calls(instead) {
			t.Errorf("64-bit programs do not run %s, the replacement of %s", instead, fn)
		}
	}
}

// TestOracleARM64HooksRun checks that the policies recorded on arm64 hook
// system calls that arm64 programs make. A recording of one that does not is
// silent, and agrees with everything.
func TestOracleARM64HooksRun(t *testing.T) {
	files, err := filepath.Glob("../testdata/oracle-arm64/v*/*/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(files) == 0 {
		t.Fatal("no arm64 cases")
	}

	arm := loadProfile(t, "oracle-9-uek8-arm64")

	set := kernel.NewBuilder("arm64")
	set.SetArch("aarch64")
	set.SetProgramAttachType(progs.TypeKprobe, progs.AttachTraceKprobeMulti, kernel.Absent)

	for _, f := range files {
		ps, err := tetragon.ParseFile(f, tetragon.ParseOptions{})
		if err != nil {
			t.Error(err)

			continue
		}

		for _, fd := range with(Lint(ps, arm, set.Set(), LintOptions{}), noCaller) {
			t.Errorf("%s: %s: %s", f, fd.Hook, fd.Message)
		}
	}
}
