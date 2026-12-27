package seccomp

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// fakeKernel is a Features that answers from its maps, and other for the rest.
type fakeKernel struct {
	actions map[Action]FeatureState
	calls   map[string]FeatureState
	other   FeatureState
}

func (fakeKernel) Name() string { return "fake-1.0" }

func (f fakeKernel) Action(a Action) FeatureState {
	if s, ok := f.actions[a.Kind()]; ok {
		return s
	}
	return f.other
}

func (f fakeKernel) Syscall(_ Arch, name string) FeatureState {
	if s, ok := f.calls[name]; ok {
		return s
	}
	return f.other
}

// verdict compiles p with opts, runs the filter on the x86_64 call nr and
// checks that EvaluateWith agrees.
func verdict(t *testing.T, p *Policy, opts CompileOptions, nr int32) Action {
	t.Helper()
	opts.ByteOrder = binary.LittleEndian
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	d := &Data{NR: nr, Arch: ArchX86_64.AuditArch()}
	got := runProg(t, prog, binary.LittleEndian, d)
	want, err := p.EvaluateWith(ArchX86_64, d, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("nr %d: filter returns %v, EvaluateWith %v", nr, got, want)
	}
	return got
}

func TestFeaturesActions(t *testing.T) {
	p := &Policy{
		DefaultAction: ActLog,
		Arches:        []Arch{ArchX86_64},
		Rules:         []Rule{{Syscall: "read", Action: ActAllow}},
	}
	absent := fakeKernel{actions: map[Action]FeatureState{ActLog: FeatureAbsent}, other: FeaturePresent}

	_, err := p.CompileWith(CompileOptions{Features: absent})
	if !errors.Is(err, ErrActionUnsupported) || !strings.Contains(err.Error(), "default action LOG is not available on fake-1.0") {
		t.Errorf("absent action: %v", err)
	}

	down := CompileOptions{Features: absent, ActionFallback: FallbackDowngrade}
	if got := verdict(t, p, down, 1); got != ActKillThread {
		t.Errorf("downgraded default = %v, want kill thread", got)
	}

	absent.actions[ActKillThread] = FeatureAbsent
	if _, err := p.CompileWith(CompileOptions{Features: absent, ActionFallback: FallbackDowngrade}); !errors.Is(err, ErrActionUnsupported) {
		t.Errorf("replacement absent too: %v", err)
	}

	unknown := fakeKernel{actions: map[Action]FeatureState{
		ActKillThread: FeaturePresent, ActAllow: FeaturePresent, ActLog: FeatureUnknown,
	}}
	if got := verdict(t, p, CompileOptions{Features: unknown}, 1); got != ActLog {
		t.Errorf("unknown action = %v, want log", got)
	}
	if _, err := p.CompileWith(CompileOptions{Features: unknown, StrictFeatures: true}); !errors.Is(err, ErrActionUnsupported) {
		t.Errorf("unknown action under strict: %v", err)
	}
}

func TestFeaturesSyscalls(t *testing.T) {
	const writeNR, cachestatNR = 1, 451

	p := &Policy{
		DefaultAction: ActErrno(1),
		Arches:        []Arch{ArchX86_64},
		Rules: []Rule{
			{Syscall: "write", Action: ActAllow},
			{Syscall: "cachestat", Action: ActAllow},
		},
	}
	custom, err := NewSyscallTable(map[Arch]map[string]int32{ArchX86_64: {"write": writeNR, "cachestat": cachestatNR}})
	if err != nil {
		t.Fatal(err)
	}

	kernelWith := func(s FeatureState) fakeKernel {
		return fakeKernel{calls: map[string]FeatureState{"cachestat": s}, other: FeaturePresent}
	}
	for _, tc := range []struct {
		name   string
		state  FeatureState
		strict bool
		table  *SyscallTable
		want   Action
	}{
		{name: "present", state: FeaturePresent, want: ActAllow},
		{name: "absent", state: FeatureAbsent, want: ActErrno(38)},
		{name: "unknown", state: FeatureUnknown, want: ActAllow},
		{name: "unknown strict", state: FeatureUnknown, strict: true, want: ActErrno(38)},
		{name: "absent, custom table", state: FeatureAbsent, table: custom, want: ActAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := CompileOptions{
				Features:        kernelWith(tc.state),
				StrictFeatures:  tc.strict,
				Syscalls:        tc.table,
				UnknownSyscalls: UnknownSyscallsErrno,
			}
			if got := verdict(t, p, opts, cachestatNR); got != tc.want {
				t.Errorf("cachestat = %v, want %v", got, tc.want)
			}
		})
	}

	_, rep, err := p.CompileReport(CompileOptions{Features: kernelWith(FeatureAbsent), UnknownSyscalls: UnknownSyscallsErrno})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Stubbed) != 1 || rep.Stubbed[0].Syscall != "cachestat" {
		t.Errorf("stubbed = %v, want cachestat", rep.Stubbed)
	}
}

func TestFeaturesExcludeKernel(t *testing.T) {
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}}
	opts := CompileOptions{Features: fakeKernel{other: FeaturePresent}, Kernel: bpf.KernelVersion{Major: 6, Minor: 1}}

	_, compileErr := p.CompileWith(opts)
	_, evalErr := p.EvaluateWith(ArchX86_64, &Data{}, opts)
	_, _, reportErr := p.CompileReport(opts)
	_, evaluatorErr := p.Evaluator(opts)

	for name, err := range map[string]error{
		"CompileWith": compileErr, "EvaluateWith": evalErr, "CompileReport": reportErr, "Evaluator": evaluatorErr,
	} {
		if err == nil || !strings.Contains(err.Error(), "exclude each other") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
