package bpfpolicy

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// oldHelpers replaces what 5.4 does not have: the helpers that read one address
// space by the ones that read both, the boot clock by the monotonic one, and the
// calls of kernel functions, which are weak, by a zero.
func oldHelpers(_ string, insns []ebpf.Instruction) ([]ebpf.Instruction, error) {
	const call = 0x85 // BPF_JMP | BPF_CALL
	const ktimeGetNS, ktimeGetBootNS = 5, 125
	old := map[int32]int32{
		ebpf.HelperProbeReadUser:      ebpf.HelperProbeRead,
		ebpf.HelperProbeReadKernel:    ebpf.HelperProbeRead,
		ebpf.HelperProbeReadUserStr:   ebpf.HelperProbeReadStr,
		ebpf.HelperProbeReadKernelStr: ebpf.HelperProbeReadStr,
		ktimeGetBootNS:                ktimeGetNS,
	}
	for i, in := range insns {
		if in.Op != call {
			continue
		}
		switch in.Src {
		case 0:
			if id, ok := old[in.Imm]; ok {
				insns[i].Imm = id
			}
		case 2: // BPF_PSEUDO_KFUNC_CALL
			insns[i] = ebpf.Mov64Imm(ebpf.R0, 0)
		}
	}
	return insns, nil
}

// TestOverrideKernel checks that a machine for a kernel without fmod_ret loads,
// and does not override a function that is not a system call.
func TestOverrideKernel(t *testing.T) {
	tetragonobj.Require(t)
	dir := filepath.Join(corpus, "override-errno")
	enc, err := Encode(parse(t, dir).Hooks()[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kernel bpf.KernelVersion
		btf    string
		fmod   bool
	}{
		{bpf.KernelVersion{Major: 5, Minor: 4}, "5.4", false},
		{bpf.KernelVersion{Major: 5, Minor: 5}, "6.12", true},
		{bpf.KernelVersion{}, "6.12", true},
	} {
		t.Run(tc.kernel.String(), func(t *testing.T) {
			m, err := NewMachine(filepath.Join(tetragonobj.Dir(t), "bpf_generic_kprobe_v53.o"), kernelbtf.Spec(t, tc.btf),
				WithKernel(tc.kernel), WithInstructions(oldHelpers), WithHooks(enc))
			if err != nil {
				t.Fatal(err)
			}
			if got := m.overFmod != nil; got != tc.fmod {
				t.Errorf("fmod_ret program loaded: %v, want %v", got, tc.fmod)
			}
			if err := m.LoadAt(0, enc); err != nil {
				t.Fatal(err)
			}
			out, err := m.Run(Call{
				Process: Process{PID: 100, TGID: 100, Binary: "/usr/bin/tvw", Comm: "tvw"},
				Args:    []Arg{{File: &File{Path: "/tmp/ov-eperm", Mode: 0o100644}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !out.Posted {
				t.Error("the call posts no event")
			}
			var want []int64
			if tc.fmod {
				want = []int64{-1}
			}
			if !slices.Equal(out.Overrides, want) {
				t.Errorf("overrides %v, want %v", out.Overrides, want)
			}
		})
	}
}

// TestTimeNamespace checks that a process runs on a kernel without time
// namespaces, but not in one.
func TestTimeNamespace(t *testing.T) {
	tetragonobj.Require(t)
	enc, err := Encode(parse(t, filepath.Join(corpus, "override-errno")).Hooks()[0])
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMachine(filepath.Join(tetragonobj.Dir(t), "bpf_generic_kprobe_v53.o"), kernelbtf.Spec(t, "5.4"),
		WithKernel(bpf.KernelVersion{Major: 5, Minor: 4}), WithInstructions(oldHelpers), WithHooks(enc))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoadAt(0, enc); err != nil {
		t.Fatal(err)
	}
	c := Call{
		Process: Process{PID: 100, TGID: 100, Binary: "/usr/bin/tvw", Comm: "tvw", Namespaces: map[string]uint32{"uts": 1}},
		Args:    []Arg{{File: &File{Path: "/tmp/ov-eperm", Mode: 0o100644}}},
	}
	if _, err := m.Run(c); err != nil {
		t.Errorf("a new uts namespace: %v", err)
	}
	c.Process.Namespaces = map[string]uint32{"time": 1}
	if _, err := m.Run(c); err == nil {
		t.Error("a new time namespace gives no error")
	}
}
