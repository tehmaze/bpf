package lint

import (
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/kernel/symbols"
	"github.com/tehmaze/bpf/tetragon"
)

func readSynthetic(t *testing.T) *symbols.Profile {
	t.Helper()

	f, err := os.Open("testdata/synthetic.json.gz")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()

	p, err := symbols.ReadProfile(f)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func policy(t *testing.T, file string) []*tetragon.Policy {
	t.Helper()

	data, err := os.ReadFile("testdata/" + file + ".yaml")
	if err != nil {
		t.Fatal(err)
	}

	ps, err := tetragon.Parse(data, tetragon.ParseOptions{File: file})
	if err != nil {
		t.Fatal(err)
	}

	return ps
}

func mainline(t *testing.T, name string) *kernel.Set {
	t.Helper()

	s, err := kernel.Profile(name)
	if err != nil {
		t.Fatal(err)
	}

	return s
}

// helperSet is a set that has the named helper in the given state and every
// program and attach type the hooks of the test policies need, so that only
// that helper matters.
func helperSet(id int32, st kernel.State) *kernel.Set {
	b := kernel.NewBuilder("test")
	b.SetHelper(id, st)
	b.SetProgramType(progs.TypeKprobe, kernel.Present)
	b.SetProgramType(progs.TypeTracepoint, kernel.Present)
	b.SetProgramType(progs.TypeRawTracepoint, kernel.Present)
	b.SetProgramType(progs.TypeLSM, kernel.Present)
	b.SetProgramAttachType(progs.TypeKprobe, progs.AttachTraceKprobeMulti, kernel.Present)
	b.SetProgramAttachType(progs.TypeLSM, progs.AttachLSMMAC, kernel.Present)

	return b.Set()
}

func TestLint(t *testing.T) {
	kern := readSynthetic(t)
	mp := func(m *symbols.Profile, f func(*symbols.Profile)) *symbols.Profile {
		c := *m
		f(&c)

		return &c
	}

	withLSM := mp(kern, func(p *symbols.Profile) {
		p.Functions = []string{"bpf_lsm_file_open", "bpf_lsm_task_alloc", "security_file_open"}
	})

	lsmSet := func(f func(b *kernel.Builder)) *kernel.Set {
		b := kernel.NewBuilder("lsm")
		b.SetProgramType(progs.TypeLSM, kernel.Present)
		b.SetProgramAttachType(progs.TypeLSM, progs.AttachLSMMAC, kernel.Present)
		b.SetHelper(ebpf.HelperSendSignal, kernel.Present)
		f(b)

		return b.Set()
	}

	new612 := mainline(t, "mainline-6.12")
	uek8 := mainline(t, "oracle-9-uek8")

	// The feature profiles are all of x86_64 kernels.
	const otherArch = "warning: cannot tell: the features are those of a kernel for x86_64"

	stream9 := mainline(t, "centos-stream-9")
	old419 := mainline(t, "mainline-4.19")

	tests := []struct {
		name   string
		policy string
		kern   *symbols.Profile
		feat   *kernel.Set
		opts   LintOptions
		want   []string // "severity: message substring"
	}{
		{name: "all ok", policy: "ok", kern: kern, feat: new612},
		{name: "all ok with nil features", policy: "ok", kern: kern},
		{
			name: "missing kprobe symbol", policy: "missing-kprobe", kern: kern, feat: new612,
			want: []string{`error: function "no_such_function" not in this kernel`},
		},
		{
			name: "callNotFound downgrades to a warning", policy: "ignore-missing", kern: kern, feat: new612,
			want: []string{`warning: function "no_such_function"`},
		},
		{name: "syscall resolved through the x64 wrapper", policy: "syscall-wrapper", kern: kern, feat: new612},
		{
			name: "syscall resolved through the arm64 wrapper", policy: "syscall-wrapper", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Arch = "arm64"; p.Functions = []string{"__arm64_sys_write"} }),
			want: []string{otherArch},
		},
		{
			name: "syscall resolved through __se_", policy: "syscall-wrapper", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Arch = "riscv64"; p.Functions = []string{"__se_sys_write"} }),
			want: []string{otherArch},
		},
		{
			name: "syscall resolved by the bare name", policy: "syscall-wrapper", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Functions = []string{"sys_write"} }),
		},
		{
			name: "arm64 wrapper is not tried on x86_64", policy: "syscall-wrapper", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Functions = []string{"__arm64_sys_write"} }),
			want: []string{`error: function "sys_write" not in this kernel`},
		},
		{
			name: "syscall missing", policy: "syscall-missing", kern: kern, feat: new612,
			want: []string{`error: function "sys_nosuchcall" not in this kernel`},
		},
		{
			name: "missing tracepoint", policy: "missing-tracepoint", kern: kern, feat: new612,
			want: []string{"error: tracepoint sched:no_such_event not in this kernel"},
		},
		{
			name: "missing raw tracepoint is a warning", policy: "raw-missing", kern: kern, feat: new612,
			want: []string{"warning: raw tracepoint sched:no_such_event"},
		},
		{name: "override target on the list", policy: "override-ok", kern: kern, feat: uek8},
		{
			name: "override on a syscall without the kernel configuration", policy: "override-ok", kern: kern, feat: new612,
			want: []string{"warning: cannot tell: Override on a system call needs a kernel built with CONFIG_BPF_KPROBE_OVERRIDE"},
		},
		{
			name: "override on a syscall without BPF_KPROBE_OVERRIDE", policy: "override-ok", kern: kern, feat: stream9,
			want: []string{"error: Override on a system call needs bpf_override_return, but the kernel is built without CONFIG_BPF_KPROBE_OVERRIDE"},
		},
		{name: "override on a security function", policy: "override-security", kern: kern, feat: new612},
		{name: "override on a security function without BPF_KPROBE_OVERRIDE", policy: "override-security", kern: kern, feat: stream9},
		{name: "override on a security function with nil features", policy: "override-security", kern: kern},
		{
			name: "override on a security function without fmod_ret", policy: "override-security", kern: kern,
			feat: mainline(t, "mainline-5.4"), opts: LintOptions{NoKprobeMulti: true},
			want: []string{"error: Override on a function that is not a system call needs fmod_ret programs"},
		},
		{
			name: "override on a security function of an older arm64 kernel", policy: "override-security", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Arch, p.Release = "arm64", "6.1.0" }),
			want: []string{otherArch, "warning: cannot tell: Override on a function that is not a system call needs fmod_ret programs"},
		},
		{
			name: "override on a security function of an arm64 kernel without a release", policy: "override-security", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Arch, p.Release = "arm64", "" }),
			want: []string{otherArch, "warning: cannot tell: Override on a function that is not a system call needs fmod_ret programs"},
		},
		{
			name: "override on a security function of an arm64 kernel", policy: "override-security", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Arch, p.Release = "arm64", "6.12.0-204.92.4.2.el9uek.aarch64" }),
			want: []string{otherArch},
		},
		{
			name: "override target not on the list", policy: "override-not-injectable", kern: kern, feat: uek8,
			want: []string{`error: Override target "sys_write" is not on the kernel's error-injection list`},
		},
		{
			name: "kprobe on a blacklisted function", policy: "ok", feat: new612,
			kern: mp(kern, func(p *symbols.Profile) { p.Blacklist = []string{"security_file_open"} }),
			want: []string{`error: function "security_file_open" is on the kernel's kprobe blacklist and cannot be probed`},
		},
		{
			name: "override without the helper", policy: "override-ok", kern: kern,
			feat: helperSet(ebpf.HelperOverrideReturn, kernel.Absent),
			want: []string{"error: Override needs bpf_override_return"},
		},
		{
			name: "override with an unknown helper", policy: "override-ok", kern: kern,
			feat: helperSet(ebpf.HelperOverrideReturn, kernel.Unknown),
			want: []string{"warning: cannot tell: Override needs bpf_override_return"},
		},
		{
			name: "sigkill without send_signal", policy: "sigkill", kern: kern,
			feat: helperSet(ebpf.HelperSendSignal, kernel.Absent),
			want: []string{"error: Sigkill/Signal needs bpf_send_signal"},
		},
		{
			name: "sigkill with an unknown helper", policy: "sigkill", kern: kern,
			feat: helperSet(ebpf.HelperSendSignal, kernel.Unknown),
			want: []string{"warning: cannot tell: Sigkill/Signal needs bpf_send_signal"},
		},
		{
			// mainline-4.19 has send_signal absent and no kprobe-multi.
			name: "sigkill on 4.19", policy: "sigkill", kern: kern, feat: old419,
			want: []string{"error: kernel has no kprobe-multi attach", "error: Sigkill/Signal needs bpf_send_signal"},
		},
		{
			name: "kprobe-multi absent", policy: "ok", kern: kern, feat: old419,
			want: []string{"error: kernel has no kprobe-multi attach"},
		},
		{
			name: "kprobe-multi absent but not used", policy: "ok", kern: kern, feat: old419,
			opts: LintOptions{NoKprobeMulti: true},
		},
		{
			name: "kprobe-multi present", policy: "ok", kern: kern, feat: new612,
		},
		{
			name: "kprobe-multi unknown", policy: "ok", kern: kern, feat: kernel.NewBuilder("empty").Set(),
			want: []string{
				"warning: cannot tell: kernel has no kprobe-multi attach",
				"warning: cannot tell: kernel has no tracepoint programs",
			},
		},
		{
			name: "no kprobe programs", policy: "ok", kern: kern, opts: LintOptions{NoKprobeMulti: true},
			feat: func() *kernel.Set {
				b := kernel.NewBuilder("nokprobe")
				b.SetProgramType(progs.TypeKprobe, kernel.Absent)
				b.SetProgramType(progs.TypeTracepoint, kernel.Present)

				return b.Set()
			}(),
			want: []string{"error: kernel has no kprobe programs"},
		},
		{
			name: "raw tracepoint programs absent", policy: "raw-missing", kern: kern,
			feat: func() *kernel.Set {
				b := kernel.NewBuilder("noraw")
				b.SetProgramType(progs.TypeTracepoint, kernel.Present)
				b.SetProgramType(progs.TypeRawTracepoint, kernel.Absent)

				return b.Set()
			}(),
			want: []string{"warning: raw tracepoint", "error: kernel has no raw tracepoint programs"},
		},
		{name: "lsm hook ok", policy: "lsm-ok", kern: withLSM, feat: new612},
		{name: "lsm hook with nil features", policy: "lsm-ok", kern: withLSM},
		{
			name: "lsm override needs no bpf_override_return", policy: "lsm-ok", kern: withLSM,
			feat: helperSet(ebpf.HelperOverrideReturn, kernel.Absent),
		},
		{
			name: "lsm hook missing", policy: "lsm-missing", kern: withLSM, feat: new612,
			want: []string{`error: LSM hook "no_such_hook" not in this kernel (no bpf_lsm_no_such_hook function)`},
		},
		{
			name: "lsm hook with a profile that has no bpf_lsm functions", policy: "lsm-ok", kern: kern, feat: new612,
			want: []string{`warning: cannot tell: the kernel profile lists no bpf_lsm_ functions`},
		},
		{
			name: "lsm programs absent", policy: "lsm-ok", kern: withLSM, feat: old419,
			want: []string{"error: kernel has no LSM programs"},
		},
		{
			name: "lsm programs unknown", policy: "lsm-ok", kern: withLSM, feat: kernel.NewBuilder("empty").Set(),
			want: []string{"warning: cannot tell: kernel has no LSM programs"},
		},
		{
			name: "lsm attach absent", policy: "lsm-ok", kern: withLSM,
			feat: lsmSet(func(b *kernel.Builder) { b.SetProgramAttachType(progs.TypeLSM, progs.AttachLSMMAC, kernel.Absent) }),
			want: []string{"error: kernel has no BPF LSM attach"},
		},
		{
			name: "lsm attach unknown", policy: "lsm-ok", kern: withLSM,
			feat: lsmSet(func(b *kernel.Builder) { b.SetProgramAttachType(progs.TypeLSM, progs.AttachLSMMAC, kernel.Unknown) }),
			want: []string{"warning: cannot tell: kernel has no BPF LSM attach"},
		},
		{
			name: "lsm built without BPF_LSM", policy: "lsm-ok", kern: withLSM,
			feat: lsmSet(func(b *kernel.Builder) { b.SetConfig("BPF_LSM", "n") }),
			want: []string{"error: kernel is built without CONFIG_BPF_LSM"},
		},
		{
			name: "lsm built with BPF_LSM", policy: "lsm-ok", kern: withLSM,
			feat: lsmSet(func(b *kernel.Builder) { b.SetConfig("BPF_LSM", "y") }),
		},
		{
			name: "lsm sigkill without send_signal", policy: "lsm-sigkill", kern: withLSM,
			feat: lsmSet(func(b *kernel.Builder) { b.SetHelper(ebpf.HelperSendSignal, kernel.Absent) }),
			want: []string{"error: Sigkill/Signal needs bpf_send_signal"},
		},
		{name: "uprobe ok", policy: "uprobe-ok", kern: kern, feat: new612},
		{name: "uprobe with nil features", policy: "uprobe-ok", kern: kern},
		{
			name: "uprobe programs absent", policy: "uprobe-ok", kern: kern,
			feat: lsmSet(func(b *kernel.Builder) { b.SetProgramType(progs.TypeKprobe, kernel.Absent) }),
			want: []string{"error: kernel has no kprobe programs, which uprobes load as"},
		},
		{
			name: "uprobe programs unknown", policy: "uprobe-ok", kern: kern, feat: kernel.NewBuilder("empty").Set(),
			want: []string{"warning: cannot tell: kernel has no kprobe programs"},
		},
		{
			name: "uprobe built without UPROBE_EVENTS", policy: "uprobe-ok", kern: kern,
			feat: lsmSet(func(b *kernel.Builder) {
				b.SetProgramType(progs.TypeKprobe, kernel.Present)
				b.SetConfig("UPROBE_EVENTS", "n")
			}),
			want: []string{"error: kernel is built without CONFIG_UPROBE_EVENTS"},
		},
		{
			name: "uprobe built with UPROBE_EVENTS", policy: "uprobe-ok", kern: kern,
			feat: lsmSet(func(b *kernel.Builder) {
				b.SetProgramType(progs.TypeKprobe, kernel.Present)
				b.SetConfig("UPROBE_EVENTS", "y")
			}),
		},
		{
			name: "uprobe override before 6.18", policy: "uprobe-override", kern: kern,
			feat: kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 17}),
			want: []string{"error: Override on a uprobe needs the kernel's uprobe register-write support"},
		},
		{
			name: "uprobe override from 6.18", policy: "uprobe-override", kern: kern,
			feat: kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 18}),
		},
		{
			name: "uprobe override with unknown support", policy: "uprobe-override", kern: kern,
			feat: lsmSet(func(b *kernel.Builder) { b.SetProgramType(progs.TypeKprobe, kernel.Present) }),
			want: []string{"warning: kernel's uprobe register-write support is unknown"},
		},
		{
			name: "uprobe override needs no bpf_override_return", policy: "uprobe-override", kern: kern,
			feat: lsmSet(func(b *kernel.Builder) {
				b.SetProgramType(progs.TypeKprobe, kernel.Present)
				b.SetFeature(kernel.FeatureUprobeRegsWrite, kernel.Present)
				b.SetHelper(ebpf.HelperOverrideReturn, kernel.Absent)
			}),
		},
		{
			name: "uprobe sigkill without send_signal", policy: "uprobe-sigkill", kern: kern,
			feat: lsmSet(func(b *kernel.Builder) {
				b.SetProgramType(progs.TypeKprobe, kernel.Present)
				b.SetHelper(ebpf.HelperSendSignal, kernel.Absent)
			}),
			want: []string{"error: Sigkill/Signal needs bpf_send_signal"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Lint(policy(t, tc.policy), tc.kern, tc.feat, tc.opts)

			var lines []string

			for _, f := range got {
				if f.Policy != tc.policy {
					t.Errorf("finding names policy %q, want %q", f.Policy, tc.policy)
				}

				lines = append(lines, f.Severity.String()+": "+f.Message)
			}

			if len(lines) != len(tc.want) {
				t.Fatalf("findings = %q, want %d matching %q", lines, len(tc.want), tc.want)
			}

			for i, w := range tc.want {
				if !strings.Contains(lines[i], w) {
					t.Errorf("finding %d = %q, want it to contain %q", i, lines[i], w)
				}
			}
		})
	}
}

func TestLintHookLabels(t *testing.T) {
	kern := readSynthetic(t)

	got := Lint(policy(t, "missing-kprobe"), kern, nil, LintOptions{})
	if len(got) != 1 || got[0].Hook != "kprobe no_such_function" {
		t.Errorf("kprobe finding = %+v", got)
	}

	got = Lint(policy(t, "missing-tracepoint"), kern, nil, LintOptions{})
	if len(got) != 1 || got[0].Hook != "tracepoint sched/no_such_event" {
		t.Errorf("tracepoint finding = %+v", got)
	}

	got = Lint(policy(t, "uprobe-ok"), kern, func() *kernel.Set {
		b := kernel.NewBuilder("nokprobe")
		b.SetProgramType(progs.TypeKprobe, kernel.Absent)

		return b.Set()
	}(), LintOptions{})
	if len(got) != 1 || got[0].Hook != "uprobe /bin/bash" {
		t.Errorf("uprobe finding = %+v", got)
	}

	got = Lint(policy(t, "lsm-missing"), mpLSM(kern), nil, LintOptions{})
	if len(got) != 1 || got[0].Hook != "lsm no_such_hook" {
		t.Errorf("lsm finding = %+v", got)
	}

	got = Lint(policy(t, "override-ok"), kern, helperSet(ebpf.HelperOverrideReturn, kernel.Absent), LintOptions{})
	if len(got) != 1 || got[0].Hook != "" || got[0].Severity != SeverityError {
		t.Errorf("policy-wide finding = %+v", got)
	}
}

func TestLintListedFunctions(t *testing.T) {
	data := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: listed
spec:
  lists:
    - name: calls
      type: syscalls
      values: [sys_write, sys_nosuchcall]
  kprobes:
    - call: "list:calls"
`

	ps, err := tetragon.Parse([]byte(data), tetragon.ParseOptions{File: "listed"})
	if err != nil {
		t.Fatal(err)
	}

	got := Lint(ps, readSynthetic(t), nil, LintOptions{})
	if len(got) != 1 || got[0].Severity != SeverityError || !strings.Contains(got[0].Message, "sys_nosuchcall") {
		t.Errorf("findings = %+v, want one error about sys_nosuchcall", got)
	}
}

func mpLSM(m *symbols.Profile) *symbols.Profile {
	c := *m
	c.Functions = []string{"bpf_lsm_file_open"}

	return &c
}
