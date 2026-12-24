package lint

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/tetragon"
)

// TestLintRegisters has the cases that a v1.8.0 agent on Linux 6.18 arm64
// accepted or refused, and the x86_64 counterparts.
func TestLintRegisters(t *testing.T) {
	x86, arm := "oracle-9-uek8", "oracle-9-uek8-arm64"

	override := func(regs ...string) string {
		return "{action: Override, argRegs: [\"" + strings.Join(regs, "\", \"") + "\"]}"
	}

	tests := []struct {
		name    string
		kern    string
		release tetragon.Release
		action  string
		want    []string
	}{
		{name: "arm64 x and w", kern: arm, action: override("w0=11", "pc=%x30")},
		{name: "arm64 sp and x31", kern: arm, action: override("x0=11", "x31=%sp", "x29=%x29", "pc=%x30")},
		{name: "arm64 offsets", kern: arm, action: override("w0=11", "x29=(%sp)", "pc=8(%sp)", "sp=16%sp", "x1 = 0x8 ( %sp )")},
		{name: "arm64 expression", kern: arm, action: override("x0=cel(arg0 % 2)")},
		{name: "arm64 default", kern: arm, action: "{action: Override, argError: 7}"},
		{name: "rax on arm64", kern: arm, action: override("rax=11", "pc=%x30"), want: []string{"rax is a register of x86_64, and this kernel is for arm64"}},
		{name: "rsp as a source on arm64", kern: arm, action: override("x0=11", "pc=(%rsp)"), want: []string{"rsp is a register of x86_64"}},
		{name: "lr on arm64", kern: arm, action: override("x0=11", "pc=%lr"), want: []string{"no register lr on arm64"}},
		{name: "w31 on arm64", kern: arm, action: override("w31=1"), want: []string{"no register w31 on arm64"}},
		{name: "suffix on arm64", kern: arm, action: override("w0junk=11"), want: []string{"no register w0junk on arm64"}},
		{name: "suffix on arm64 with v1.7.1", kern: arm, release: "v1.7.1", action: override("w0junk=11")},
		{name: "rax on arm64 with v1.7.1", kern: arm, release: "v1.7.1", action: override("rax=11"), want: []string{"rax is a register of x86_64"}},
		{name: "x86_64", kern: x86, action: override("rax=11", "rbp=(%rsp)", "rip=8(%rsp)", "rsp=8%rsp", "r8d=1", "dil=2")},
		{name: "arm64 names on x86_64", kern: x86, action: override("x0=11", "pc=%x30"), want: []string{"x0 is a register", "pc is a register", "x30 is a register"}},
		{name: "last argument on arm64", kern: arm, action: "{action: Set, argIndex: 7, argValue: 1}"},
		{name: "argument past the last on arm64", kern: arm, action: "{action: Set, argIndex: 8, argValue: 1}", want: []string{"argIndex 8 is out of range: on arm64 the arguments 0 to 7"}},
		{name: "argument past the last with v1.7.1", kern: arm, release: "v1.7.1", action: "{action: Set, argIndex: 8, argValue: 1}"},
		{name: "last argument on x86_64", kern: x86, action: "{action: Set, argIndex: 5, argValue: 1}"},
		{name: "argument past the last on x86_64", kern: x86, action: "{action: Set, argIndex: 6, argValue: 1}", want: []string{"argIndex 6 is out of range: on x86_64 the arguments 0 to 5"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ps := parseRelease(t, uprobeSpec(tt.action), tt.release)

			got := Lint(ps, loadProfile(t, tt.kern), nil, LintOptions{})
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %q", got, tt.want)
			}

			for i, w := range tt.want {
				if got[i].Severity != SeverityError || !strings.Contains(got[i].Message, w) {
					t.Errorf("finding %d is %+v, want an error with %q", i, got[i], w)
				}
			}
		})
	}
}

func uprobeSpec(action string) string {
	return "  uprobes:\n  - path: /bin/bash\n    symbols: [readline]\n    selectors:\n    - matchActions:\n      - " + action + "\n"
}

// TestLintUprobeSetKernel: v1.8.0 refuses a Set on a uprobe on Linux 6.12, and
// v1.7.1 loads it.
func TestLintUprobeSetKernel(t *testing.T) {
	b := kernel.NewBuilder("arm64")
	b.SetArch("aarch64")
	b.SetProgramType(progs.TypeKprobe, kernel.Present)
	b.SetFeature(kernel.FeatureUprobeRegsWrite, kernel.Absent)

	arm, feat := loadProfile(t, "oracle-9-uek8-arm64"), b.Set()
	spec := uprobeSpec("{action: Set, argIndex: 0, argValue: 1}")

	if got := Lint(parseRelease(t, spec, "v1.8.0"), arm, feat, LintOptions{}); len(got) != 1 || !strings.Contains(got[0].Message, "Set on a uprobe needs the kernel's uprobe register-write support") {
		t.Errorf("v1.8.0: got %v", got)
	}

	if got := Lint(parseRelease(t, spec, "v1.7.1"), arm, feat, LintOptions{}); len(got) != 0 {
		t.Errorf("v1.7.1: got %v", got)
	}
}

// TestOracleRegisters lints the recorded policies that write registers, which
// the agent loaded. One of them writes every 64-bit register that Tetragon
// knows on x86_64.
func TestOracleRegisters(t *testing.T) {
	for set, kern := range map[string]string{"oracle": "oracle-9-uek8", "oracle-arm64": "oracle-9-uek8-arm64"} {
		var files []string

		for _, name := range []string{"uprobe-override-*", "uprobe-set"} {
			m, err := filepath.Glob(filepath.Join("../testdata", set, "v*", name, "policy.yaml"))
			if err != nil {
				t.Fatal(err)
			}

			files = append(files, m...)
		}

		if len(files) < 4 {
			t.Fatalf("%s: got %d cases", set, len(files))
		}

		for _, f := range files {
			rel := tetragon.Release(filepath.Base(filepath.Dir(filepath.Dir(f))))

			ps, err := tetragon.ParseFile(f, tetragon.ParseOptions{Release: rel})
			if err != nil {
				t.Fatal(err)
			}

			if got := Lint(ps, loadProfile(t, kern), nil, LintOptions{}); len(got) != 0 {
				t.Errorf("%s: got %v, want nothing", f, got)
			}
		}
	}
}
