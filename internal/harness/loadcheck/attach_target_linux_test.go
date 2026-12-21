//go:build linux

package loadcheck

import (
	"errors"
	"os"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

// TestVmlinuxAttachID loads a program that returns 0 into each kind of
// section whose target VmlinuxAttachID resolves, with the id it gives, and
// checks that a target the kernel does not have is reported as such.
func TestVmlinuxAttachID(t *testing.T) {
	needDisposableMaps(t)
	if _, _, err := VmlinuxAttachID("fentry/bpf_fentry_test1"); errors.Is(err, os.ErrNotExist) {
		t.Skipf("the kernel has no vmlinux BTF: %v", err)
	}
	kv, _ := RunningKernel()
	ret0 := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	for _, tt := range []struct {
		sec    string
		typ    ProgType
		attach uint32
		since  bpf.KernelVersion
	}{
		{"fentry/bpf_fentry_test1", ProgTracing, attachTraceFentry, bpf.KernelVersion{Major: 5, Minor: 5}},
		{"?fexit/bpf_fentry_test1", ProgTracing, attachTraceFexit, bpf.KernelVersion{Major: 5, Minor: 5}},
		{"tp_btf/sys_enter", ProgTracing, 23, bpf.KernelVersion{Major: 5, Minor: 5}},
		{"lsm/file_open", ProgLSM, 27, bpf.KernelVersion{Major: 5, Minor: 7}},
		{"iter/bpf_map", ProgTracing, 28, bpf.KernelVersion{Major: 5, Minor: 8}},
	} {
		t.Run(tt.sec, func(t *testing.T) {
			id, ok, err := VmlinuxAttachID(tt.sec)
			if errors.Is(err, ErrNoAttachTarget) && !kv.AtLeast(tt.since) {
				t.Skipf("Linux %v has no target: %v", kv, err)
			}
			if !ok || err != nil || id == 0 {
				t.Fatalf("VmlinuxAttachID = %d, %v, %v", id, ok, err)
			}
			if !kv.AtLeast(tt.since) {
				t.Skipf("the program type is in Linux %v, this is %v", tt.since, kv)
			}
			spec := ProgramSpec{Type: tt.typ, AttachType: tt.attach, AttachBTFID: id, Name: "target", Instructions: ret0}
			res, err := LoadEBPF(spec)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Loaded {
				t.Errorf("refused with %v: %s", res.Errno, res.Log)
			}
		})
	}
	for _, sec := range []string{"fentry/no_such_function_here", "lsm/no_such_hook", "tp_btf/no_such_tracepoint", "iter/no_such_iter"} {
		if _, ok, err := VmlinuxAttachID(sec); !ok || !errors.Is(err, ErrNoAttachTarget) {
			t.Errorf("%s: %v, %v; want ErrNoAttachTarget", sec, ok, err)
		}
	}
	for _, sec := range []string{"freplace/f", "struct_ops/x", "fentry", "kprobe/x"} {
		if id, ok, err := VmlinuxAttachID(sec); ok || err != nil || id != 0 {
			t.Errorf("%s: %d, %v, %v; want no target", sec, id, ok, err)
		}
	}
}
