//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Expected attach types of tracing programs (enum bpf_attach_type).
const (
	attachTraceFentry = 24
	attachTraceFexit  = 25
)

// needAttach skips unless the kernel can load a tracing program that targets
// fn, and returns the BTF id of fn.
func needAttach(t *testing.T, fn string) uint32 {
	t.Helper()
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 5}) {
		t.Skipf("fentry and fexit programs are in Linux 5.5, this is %v", kv)
	}
	id, err := VmlinuxFuncID(fn)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("the kernel has no vmlinux BTF: %v", err)
	}
	if err != nil {
		t.Fatalf("VmlinuxFuncID(%q): %v", fn, err)
	}
	if id == 0 {
		t.Fatalf("VmlinuxFuncID(%q) = 0", fn)
	}
	return id
}

// attachSpec is a tracing program that stores the 64-bit context slot ctxIdx
// in the first word of the 16-byte value of an array map.
func attachSpec(attach, btfID uint32, ctxIdx int16) ProgramSpec {
	return ProgramSpec{
		Type:        ProgTracing,
		AttachType:  attach,
		AttachBTFID: btfID,
		Name:        "attach_oracle",
		Maps:        []MapSpec{{Name: "out", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}},
		Instructions: []ebpf.Instruction{
			ebpf.LdxDW(ebpf.R6, ebpf.R1, ctxIdx*8),
			ebpf.LdMapValue(ebpf.R7, 0, 0),
			ebpf.StxDW(ebpf.R7, ebpf.R6, 0),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		},
	}
}

// attachRun loads spec, attaches it, runs BPF_PROG_TEST_RUN, which makes the
// kernel call its bpf_fentry_test functions, and returns the first word of
// the map value.
func attachRun(t *testing.T, spec ProgramSpec) uint64 {
	t.Helper()
	p, res, err := LoadProgram(spec)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("load refused with %v:\n%s", res.Errno, res.Log)
	}
	t.Cleanup(func() { _ = p.Close() })
	link, err := p.AttachTracing()
	if err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.Errno(524)) || errors.Is(err, syscall.EINVAL) {
			t.Skipf("this kernel cannot attach the program: %v", err)
		}
		t.Fatalf("attach: %v", err)
	}
	t.Cleanup(func() { _ = link.Close() })
	if _, err := p.TestRunWith(TestRunOptions{}); err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) {
			t.Skipf("this kernel cannot test-run a tracing program (Linux 5.10): %v", err)
		}
		t.Fatalf("test run: %v", err)
	}
	km := &kmap{fd: p.maps[0], keySize: 4, valueSize: 16}
	v, errno := km.lookup(make([]byte, 4), 16)
	if errno != 0 {
		t.Fatalf("lookup: %v", errno)
	}
	return binary.NativeEndian.Uint64(v)
}

// TestOracleAttachFentry attaches an fentry program to bpf_fentry_test1(int a)
// and lets BPF_PROG_TEST_RUN call it with a = 1: the program sees the
// argument in ctx[0].
func TestOracleAttachFentry(t *testing.T) {
	id := needAttach(t, "bpf_fentry_test1")
	if got := attachRun(t, attachSpec(attachTraceFentry, id, 0)); got != 1 {
		t.Errorf("ctx[0] = %d, want 1", got)
	}
}

// TestOracleAttachFexit attaches an fexit program to bpf_fentry_test2(int a,
// u64 b), which the test run calls with (2, 3): ctx[2] is the return value,
// a+b. The context of that function is three words, so a load of ctx[3] is
// refused with EACCES.
func TestOracleAttachFexit(t *testing.T) {
	id := needAttach(t, "bpf_fentry_test2")
	t.Run("return value", func(t *testing.T) {
		if got := attachRun(t, attachSpec(attachTraceFexit, id, 2)); got != 5 {
			t.Errorf("ctx[2] = %d, want 5", got)
		}
	})
	t.Run("past the context", func(t *testing.T) {
		p, res, err := LoadProgram(attachSpec(attachTraceFexit, id, 3))
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if p != nil {
			_ = p.Close()
			t.Fatal("the verifier accepted a load of ctx[3]")
		}
		if res.Errno != syscall.EACCES {
			t.Errorf("errno = %v, want EACCES; log:\n%s", res.Errno, res.Log)
		}
		if res.Log == "" {
			t.Error("the verifier left no log")
		}
	})
}
