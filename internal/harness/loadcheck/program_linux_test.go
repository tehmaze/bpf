//go:build linux

package loadcheck_test

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// skipUnlessTestRun skips when the kernel cannot run programs of the type,
// which says nothing about the package.
func skipUnlessTestRun(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		t.Skipf("BPF_PROG_TEST_RUN is not available for this program here: %v", err)
	}
}

func TestProgramTestRun(t *testing.T) {
	needEBPF(t)
	prog, res, err := loadcheck.LoadProgram(loadcheck.ProgramSpec{
		Type:         loadcheck.ProgSchedCLS,
		Name:         "answer",
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 42), ebpf.Exit()},
	})
	if err != nil || !res.Loaded {
		t.Fatalf("loaded %v: %v\n%s", res.Loaded, err, res.Log)
	}
	defer func() { _ = prog.Close() }()
	got, err := prog.TestRun(make([]byte, 64), 1)
	skipUnlessTestRun(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if got != 42 {
		t.Errorf("retval = %d, want 42", got)
	}
	if err := prog.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := prog.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := prog.TestRun(nil, 1); err == nil {
		t.Error("TestRun on a closed program succeeded")
	}
}

// A rejected program is no Program; the error stays nil.
func TestLoadProgramRejected(t *testing.T) {
	needEBPF(t)
	prog, res, err := loadcheck.LoadProgram(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSocketFilter, Instructions: []ebpf.Instruction{ebpf.Exit()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if prog != nil || res.Loaded || res.Errno == 0 {
		t.Errorf("prog %v, loaded %v, errno %v", prog, res.Loaded, res.Errno)
	}
}

// The program returns the first word of the value at key 0 of its map, which
// the test sets through UpdateMap.
func TestProgramUpdateMap(t *testing.T) {
	needEBPF(t)
	r0, r1, r2, r10 := ebpf.R0, ebpf.R1, ebpf.R2, ebpf.R10
	prog, res, err := loadcheck.LoadProgram(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSchedCLS,
		Maps: []loadcheck.MapSpec{{Name: "seeded", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
		Instructions: []ebpf.Instruction{
			ebpf.StW(r10, -4, 0),
			ebpf.LdMapFD(r1, 0),
			ebpf.Mov64Reg(r2, r10),
			ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(1), // bpf_map_lookup_elem
			ebpf.JeqImm(r0, 0, 1),
			ebpf.LdxW(r0, r0, 0),
			ebpf.Exit(),
		},
	})
	if err != nil || !res.Loaded {
		t.Fatalf("loaded %v: %v\n%s", res.Loaded, err, res.Log)
	}
	defer func() { _ = prog.Close() }()
	val := make([]byte, 8)
	binary.NativeEndian.PutUint32(val, 7)
	if err := prog.UpdateMap(0, make([]byte, 4), val); err != nil {
		t.Fatal(err)
	}
	if err := prog.UpdateMap(1, make([]byte, 4), val); err == nil {
		t.Error("UpdateMap of a missing map succeeded")
	}
	got, err := prog.TestRun(make([]byte, 64), 1)
	skipUnlessTestRun(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if got != 7 {
		t.Errorf("retval = %d, want 7", got)
	}
}

func TestMapCreateError(t *testing.T) {
	needEBPF(t)
	// A hash map without a key is refused by every kernel.
	_, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type:         loadcheck.ProgSocketFilter,
		Maps:         []loadcheck.MapSpec{{Type: maps.TypeHash, ValueSize: 4, MaxEntries: 1}},
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	})
	var me *loadcheck.MapError
	if !errors.As(err, &me) {
		t.Fatalf("error %v is not a MapError", err)
	}
	if me.Index != 0 || me.Errno != syscall.EINVAL || !errors.Is(err, syscall.EINVAL) {
		t.Errorf("MapError = %+v", me)
	}
}

func TestProgramFlagsRefused(t *testing.T) {
	needEBPF(t)
	res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type: loadcheck.ProgSocketFilter, Flags: 1 << 30,
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Loaded || res.Errno != syscall.EINVAL {
		t.Errorf("an unknown flag: loaded %v, errno %v", res.Loaded, res.Errno)
	}
}
