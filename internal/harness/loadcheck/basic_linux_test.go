//go:build linux

package loadcheck_test

import (
	"errors"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func ret0() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
}

func TestAvailable(t *testing.T) {
	err := loadcheck.Available()
	t.Logf("Available() = %v", err)
	if err != nil && !errors.Is(err, loadcheck.ErrEBPFUnavailable) && !errors.Is(err, loadcheck.ErrSeccompUnavailable) {
		t.Errorf("Available() = %v, which wraps neither sentinel", err)
	}
}

func TestLoadEBPFAccept(t *testing.T) {
	needEBPF(t)
	res, err := load(t, "", loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: ret0()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Loaded || res.Errno != 0 {
		t.Fatalf("trivial program rejected: errno %v\n%s", res.Errno, res.Log)
	}
	if res.Kernel.IsZero() || res.Release == "" {
		t.Errorf("kernel not reported: %v %q", res.Kernel, res.Release)
	}
	if len(res.Errors) != 0 {
		t.Errorf("errors on a loaded program: %v", res.Errors)
	}
}

func TestLoadEBPFReject(t *testing.T) {
	needEBPF(t)
	cases := []struct {
		name  string
		prog  []ebpf.Instruction
		errno []syscall.Errno
		msg   *regexp.Regexp // the verifier's complaint, in any known wording
		pc    int            // expected PC of the error, -1 when the kernel does not say
	}{
		{
			name:  "write to r10",
			prog:  []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R10, 0), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
			errno: []syscall.Errno{syscall.EACCES},
			msg:   regexp.MustCompile(`frame pointer is read only`),
			pc:    0,
		},
		{
			name:  "read of uninitialised r0",
			prog:  []ebpf.Instruction{ebpf.Exit()},
			errno: []syscall.Errno{syscall.EACCES},
			msg:   regexp.MustCompile(`R0 !read_ok`),
			pc:    0,
		},
		{
			name:  "unreachable code",
			prog:  []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(), ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit()},
			errno: []syscall.Errno{syscall.EINVAL},
			msg:   regexp.MustCompile(`unreachable insn 2`),
			pc:    2,
		},
		{
			name:  "jump out of range",
			prog:  []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.JA(5), ebpf.Exit()},
			errno: []syscall.Errno{syscall.EINVAL},
			msg:   regexp.MustCompile(`jump out of range from insn 1 to 7`),
			pc:    1,
		},
		{
			name:  "no exit",
			prog:  []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0)},
			errno: []syscall.Errno{syscall.EINVAL},
			msg:   regexp.MustCompile(`last insn is not an exit or jmp`),
			pc:    -1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := load(t, "", loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: tc.prog})
			if err != nil {
				t.Fatal(err)
			}
			if res.Loaded {
				t.Fatal("the kernel accepted the program")
			}
			okErrno := false
			for _, e := range tc.errno {
				okErrno = okErrno || res.Errno == e
			}
			if !okErrno {
				t.Errorf("errno = %v, want one of %v", res.Errno, tc.errno)
			}
			if !tc.msg.MatchString(res.Log) {
				t.Errorf("log does not match %v:\n%s", tc.msg, res.Log)
			}
			if len(res.Errors) == 0 {
				t.Fatalf("no errors parsed from the log:\n%s", res.Log)
			}
			var found bool
			for _, e := range res.Errors {
				if tc.msg.MatchString(e.Message) && e.PC == tc.pc {
					found = true
				}
			}
			if !found {
				t.Errorf("no parsed error matches %v at PC %d: %v\n%s", tc.msg, tc.pc, res.Errors, res.Log)
			}
		})
	}
}

func TestLoadEBPFLogLevels(t *testing.T) {
	needEBPF(t)
	spec := loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: []ebpf.Instruction{ebpf.Exit()}}
	r1, err := load(t, "1", spec, loadcheck.WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := load(t, "2", spec, loadcheck.WithLogLevel(2))
	if err != nil {
		t.Fatal(err)
	}
	r0, err := loadcheck.LoadEBPF(spec, loadcheck.WithLogLevel(0))
	if err != nil {
		t.Fatal(err)
	}
	if r1.Loaded || r2.Loaded || r0.Loaded {
		t.Fatal("the kernel accepted exit with r0 unset")
	}
	if r0.Log != "" || len(r0.Errors) != 0 {
		t.Errorf("level 0 returned a log: %q", r0.Log)
	}
	if len(r1.Errors) == 0 || len(r2.Errors) == 0 {
		t.Errorf("no errors parsed: level 1 %v, level 2 %v", r1.Errors, r2.Errors)
	}
	if len(r2.Log) < len(r1.Log) {
		t.Errorf("level 2 log (%d bytes) is shorter than level 1 (%d bytes)", len(r2.Log), len(r1.Log))
	}
}

// A tiny log buffer overflows (ENOSPC) and must be grown.
func TestLoadEBPFLogGrows(t *testing.T) {
	needEBPF(t)
	var prog []ebpf.Instruction
	prog = append(prog, ebpf.Mov64Imm(ebpf.R0, 0))
	for range 50 {
		prog = append(prog, ebpf.Add64Imm(ebpf.R0, 1))
	}
	// The error comes late, after a long log: a kernel that cannot fit it
	// answers ENOSPC (older kernels EINVAL for a buffer below 128 bytes).
	prog = append(prog, ebpf.Mov64Imm(ebpf.R10, 0), ebpf.Exit())
	res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{Type: loadcheck.ProgSocketFilter, Instructions: prog},
		loadcheck.WithLogLevel(2), loadcheck.WithLogBuffer(1, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if res.Loaded {
		t.Fatal("a write to r10 was accepted")
	}
	if len(res.Log) <= 128 {
		t.Errorf("log of %d bytes was not grown", len(res.Log))
	}
	dumpLog(t, "", res.Log)
	if !strings.Contains(res.Log, "frame pointer is read only") {
		t.Errorf("the log is cut short, the error is missing:\n%s", res.Log)
	}
	if res.Errno == syscall.ENOSPC {
		t.Errorf("errno is ENOSPC, the buffer was not grown enough")
	}
}

func TestLoadEBPFMaps(t *testing.T) {
	needEBPF(t)
	prog := []ebpf.Instruction{ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	spec := loadcheck.ProgramSpec{
		Type:         loadcheck.ProgSocketFilter,
		Instructions: prog,
		Maps:         []loadcheck.MapSpec{{Type: 2, KeySize: 4, ValueSize: 8, MaxEntries: 4}},
	}
	res, err := loadcheck.LoadEBPF(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Loaded {
		t.Fatalf("map load rejected: %v\n%s", res.Errno, res.Log)
	}
	if prog[0].Imm != 0 {
		t.Errorf("the caller's program was patched: imm %d", prog[0].Imm)
	}
	spec.Maps = nil
	if _, err := loadcheck.LoadEBPF(spec); err == nil {
		t.Error("a map index without maps was not reported")
	}
}

func TestLoadSocketFilterBasic(t *testing.T) {
	ok, err := loadcheck.LoadSocketFilter([]cbpf.RawInstruction{{Op: 0x06, K: 0xffff}})
	if err != nil {
		t.Fatal(err)
	}
	if !ok.Loaded || ok.Kernel.IsZero() {
		t.Errorf("accept-all filter: %+v", ok)
	}
	for name, prog := range map[string][]cbpf.RawInstruction{
		"empty":       nil,
		"no return":   {{Op: 0x00, K: 1}},
		"jump beyond": {{Op: 0x05, K: 9}, {Op: 0x06}},
	} {
		res, err := loadcheck.LoadSocketFilter(prog)
		if err != nil {
			t.Fatal(err)
		}
		if res.Loaded || res.Errno != syscall.EINVAL {
			t.Errorf("%s: loaded=%v errno=%v, want EINVAL", name, res.Loaded, res.Errno)
		}
		if res.Log != "" {
			t.Errorf("%s: classic programs have no log", name)
		}
	}
}
