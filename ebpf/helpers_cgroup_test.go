package ebpf

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// sysctlCall returns a program that calls a sysctl helper with the first n
// bytes of the value of map 0 as the buffer and returns the result. Only
// bpf_sysctl_get_name reads flags.
func sysctlCall(id int32, n int32, flags int32) []Instruction {
	return prog(
		ldMapValue(R2, 0, 0),
		movK(R3, n),
		movK(R4, flags),
		callH(id),
		exit(),
	)
}

// runSysctl runs insns on s with a 32-byte scratch buffer in map 0 that
// starts as 0xaa bytes, and returns r0 and the buffer.
func runSysctl(t *testing.T, s *ctx.Sysctl, insns []Instruction) (uint64, []byte) {
	t.Helper()
	buf := maps.NewArray(32, 1)
	for i := range buf.Get(0) {
		buf.Get(0)[i] = 0xaa
	}
	return runWith(t, insns, s, nil, buf), append([]byte(nil), buf.Get(0)...)
}

// wantBuf is a 32-byte buffer that starts with prefix and continues with rest.
func wantBuf(prefix string, rest byte) []byte {
	b := bytes.Repeat([]byte{rest}, 32)
	copy(b, prefix)
	return b
}

// The access and device type bits of access_type (BPF_DEVCG_*).
const (
	devAccRead  uint32 = 1 << 1
	devAccWrite uint32 = 1 << 2
	devChar     uint32 = 1 << 1
	devBlock    uint32 = 1 << 0
)

func TestSysctlGetName(t *testing.T) {
	const full, base = "net/ipv4/tcp_mem", "tcp_mem"
	for _, tc := range []struct {
		name  string
		sysct string
		n     int32
		flags int32
		want  uint64
		buf   []byte
	}{
		{"full name", full, 32, 0, uint64(len(full)), wantBuf(full, 0)},
		{"base name", full, 32, SysctlBaseName, uint64(len(base)), wantBuf(base, 0)},
		{"no slash", "domainname", 32, SysctlBaseName, 10, wantBuf("domainname", 0)},
		{"exact fit leaves no room for the NUL", base, int32(len(base)), 0, negE(e2BIG), wantBuf("tcp_me\x00", 0xaa)},
		{"one byte more fits", base, int32(len(base)) + 1, 0, uint64(len(base)), wantBuf(base+"\x00", 0xaa)},
		{"truncated", full, 8, 0, negE(e2BIG), wantBuf("net/ipv\x00", 0xaa)},
		{"one byte buffer holds the NUL", full, 1, 0, negE(e2BIG), wantBuf("\x00", 0xaa)},
		{"empty buffer", full, 0, 0, negE(e2BIG), wantBuf("", 0xaa)},
		{"unknown flag is ignored", full, 32, 2, uint64(len(full)), wantBuf(full, 0)},
		{"base flag with another", full, 32, 3, uint64(len(base)), wantBuf(base, 0)},
		{"unknown flag with a short buffer", full, 16, 2, negE(e2BIG), wantBuf("net/ipv4/tcp_me\x00", 0xaa)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &ctx.Sysctl{Name: tc.sysct}
			got, buf := runSysctl(t, s, sysctlCall(HelperSysctlGetName, tc.n, tc.flags))
			if got != tc.want {
				t.Errorf("returned %#x, want %#x", got, tc.want)
			}
			if !bytes.Equal(buf, tc.buf) {
				t.Errorf("buffer = %q, want %q", buf, tc.buf)
			}
		})
	}
}

func TestSysctlGetCurrentValue(t *testing.T) {
	for _, tc := range []struct {
		name string
		cur  string
		n    int32
		want uint64
		buf  []byte
	}{
		{"value with newline", "32768\t60999\n", 32, 12, wantBuf("32768\t60999\n", 0)},
		{"exact fit is truncated", "abc\n", 4, negE(e2BIG), wantBuf("abc\x00", 0xaa)},
		{"truncated", "abcdefgh\n", 4, negE(e2BIG), wantBuf("abc\x00", 0xaa)},
		{"empty buffer", "abc\n", 0, negE(e2BIG), wantBuf("", 0xaa)},
		{"unavailable", "", 8, negE(eINVAL), wantBuf(string(make([]byte, 8)), 0xaa)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &ctx.Sysctl{Current: []byte(tc.cur), FilePos: 3}
			got, buf := runSysctl(t, s, sysctlCall(HelperSysctlGetCurrentValue, tc.n, 0))
			if got != tc.want {
				t.Errorf("returned %#x, want %#x", got, tc.want)
			}
			if !bytes.Equal(buf, tc.buf) {
				t.Errorf("buffer = %q, want %q", buf, tc.buf)
			}
		})
	}
}

func TestSysctlNewValue(t *testing.T) {
	get := sysctlCall(HelperSysctlGetNewValue, 16, 0)
	t.Run("read gives -EINVAL and clears the buffer", func(t *testing.T) {
		got, buf := runSysctl(t, &ctx.Sysctl{New: []byte("1\n")}, get)
		if got != negE(eINVAL) || !bytes.Equal(buf[:16], make([]byte, 16)) || buf[16] != 0xaa {
			t.Errorf("returned %#x, buffer %q", got, buf)
		}
	})
	t.Run("write returns what user space wrote", func(t *testing.T) {
		s := &ctx.Sysctl{Write: true, New: []byte("42\n")}
		got, buf := runSysctl(t, s, get)
		if got != 3 || string(buf[:4]) != "42\n\x00" {
			t.Errorf("returned %d, buffer %q", got, buf)
		}
		if v, replaced := s.NewValue(); replaced || string(v) != "42\n" {
			t.Errorf("NewValue = %q, %v", v, replaced)
		}
	})
	t.Run("set is seen by get and by the host", func(t *testing.T) {
		s := &ctx.Sysctl{Write: true, New: []byte("42\n")}
		insns := prog(
			putStr(-8, "7\n\x00"[:2]),
			movX(R2, R10),
			alu64K(ALUAdd, R2, -8),
			movK(R3, 2),
			callH(HelperSysctlSetNewValue),
			movX(R6, R0),
			ldMapValue(R2, 0, 0),
			movK(R3, 16),
			callH(HelperSysctlGetNewValue),
			alu64K(ALULsh, R0, 8),
			alu64X(ALUOr, R0, R6),
			exit(),
		)
		got, buf := runSysctl(t, s, insns)
		// The low byte is set's result (0), the next one get's length (2).
		if got != 2<<8 || string(buf[:3]) != "7\n\x00" {
			t.Errorf("returned %#x, buffer %q", got, buf)
		}
		if v, replaced := s.NewValue(); !replaced || string(v) != "7\n" {
			t.Errorf("NewValue = %q, %v", v, replaced)
		}
		if string(s.New) != "42\n" {
			t.Errorf("New = %q, the caller's value must stay", s.New)
		}
	})
	t.Run("set on a read", func(t *testing.T) {
		s := &ctx.Sysctl{}
		got, _ := runSysctl(t, s, sysctlCall(HelperSysctlSetNewValue, 2, 0))
		if got != negE(eINVAL) {
			t.Errorf("returned %#x, want -EINVAL", got)
		}
		if _, replaced := s.NewValue(); replaced {
			t.Error("a read has a replaced value")
		}
	})
	t.Run("set keeps NULs in the middle", func(t *testing.T) {
		s := &ctx.Sysctl{Write: true, New: []byte("1")}
		got, _ := runSysctl(t, s, sysctlCall(HelperSysctlSetNewValue, 5, 0))
		if v, replaced := s.NewValue(); got != 0 || !replaced || !bytes.Equal(v, bytes.Repeat([]byte{0xaa}, 5)) {
			t.Errorf("returned %#x, NewValue = %q, %v", got, v, replaced)
		}
	})
	t.Run("set too long", func(t *testing.T) {
		big := maps.NewArray(8192, 1)
		s := &ctx.Sysctl{Write: true, New: []byte("1")}
		for n, want := range map[int32]uint64{4095: 0, 4096: negE(e2BIG)} {
			insns := prog(ldMapValue(R2, 0, 0), movK(R3, n), callH(HelperSysctlSetNewValue), exit())
			if got := runWith(t, insns, s, nil, big); got != want {
				t.Errorf("buf_len %d returned %#x, want %#x", n, got, want)
			}
		}
	})
}

func TestSysctlHelpersNeedTheContext(t *testing.T) {
	for _, id := range []int32{HelperSysctlGetName, HelperSysctlGetCurrentValue, HelperSysctlGetNewValue, HelperSysctlSetNewValue} {
		vm, err := New(sysctlCall(id, 8, 0), WithMaps(maps.NewArray(32, 1)))
		if err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]ctx.Context{
			"device":  &ctx.CgroupDevice{},
			"sockopt": mustSockopt(t, progs.AttachCgroupSetsockopt, 0, 0, nil),
		} {
			if _, err := vm.RunContext(c, nil); !errors.Is(err, bpf.ErrInvalidProgram) {
				t.Errorf("helper %d in a %s program: error = %v", id, name, err)
			}
		}
	}
}

func TestSysctlPrototypes(t *testing.T) {
	for id, name := range map[int32]string{
		HelperSysctlGetName: "sysctl_get_name", HelperSysctlGetCurrentValue: "sysctl_get_current_value",
		HelperSysctlGetNewValue: "sysctl_get_new_value", HelperSysctlSetNewValue: "sysctl_set_new_value",
	} {
		p, ok := HelperPrototype(id)
		if !ok || p.Name != name || p.Args[0] != ArgPtrToCtx || p.Args[2] != ArgConstSize {
			t.Errorf("prototype of %d = %+v, %v", id, p, ok)
		}
		if n, ok := HelperName(id); !ok || n != name {
			t.Errorf("HelperName(%d) = %q, %v", id, n, ok)
		}
		if v, ok := HelperSince(id); !ok || v.Major != 5 || v.Minor != 2 {
			t.Errorf("HelperSince(%d) = %v, %v", id, v, ok)
		}
	}
}

// TestSysctlProgram runs a program the way a policy would: it reads the
// current value of a sysctl, parses the number and refuses a write that
// raises it.
func TestSysctlProgram(t *testing.T) {
	insns := prog(
		// current value into the stack
		movX(R6, R1),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -32),
		movK(R3, 16),
		callH(HelperSysctlGetCurrentValue),
		// strtol(buf, 16, 0, &cur) with cur at fp-8
		movX(R1, R10),
		alu64K(ALUAdd, R1, -32),
		movK(R2, 16),
		movK(R3, 0),
		movX(R4, R10),
		alu64K(ALUAdd, R4, -8),
		callH(HelperStrtol),
		ldx(SizeDW, R7, R10, -8),
		// new value into the stack, parsed the same way
		movX(R1, R6),
		movX(R2, R10),
		alu64K(ALUAdd, R2, -32),
		movK(R3, 16),
		callH(HelperSysctlGetNewValue),
		movX(R1, R10),
		alu64K(ALUAdd, R1, -32),
		movK(R2, 16),
		movK(R3, 0),
		movX(R4, R10),
		alu64K(ALUAdd, R4, -16),
		callH(HelperStrtol),
		ldx(SizeDW, R8, R10, -16),
		movK(R0, 1),
		jmpX(JumpSLE, R8, R7, 1),
		movK(R0, 0),
		exit(),
	)
	for _, tc := range []struct {
		cur, new string
		want     uint64
	}{
		{"100\n", "50\n", 1},
		{"100\n", "100\n", 1},
		{"100\n", "0x65\n", 0},
		{"100\n", " -3\n", 1},
		{"0x10\n", "17", 0},
	} {
		s := &ctx.Sysctl{Write: true, Current: []byte(tc.cur), New: []byte(tc.new)}
		vm, err := New(insns)
		if err != nil {
			t.Fatal(err)
		}
		got, err := vm.RunContext(s, nil)
		if err != nil || got != tc.want {
			t.Errorf("current %q, new %q: returned %d, %v, want %d", tc.cur, tc.new, got, err, tc.want)
		}
	}
}

func TestSysctlFilePos(t *testing.T) {
	s := &ctx.Sysctl{Write: true, FilePos: 7}
	insns := prog(
		ldx(SizeW, R6, R1, 0), // write
		ldx(SizeW, R7, R1, 4), // file_pos
		movX(R0, R7),
		alu64K(ALULsh, R0, 8),
		alu64X(ALUOr, R0, R6),
		st(SizeW, R1, 4, 0),
		exit(),
	)
	if got := runWith(t, insns, s, nil); got != 7<<8|1 {
		t.Errorf("returned %#x, want write=1 file_pos=7", got)
	}
	if s.FilePos != 0 {
		t.Errorf("FilePos = %d, the program set it to 0", s.FilePos)
	}
}

func TestSysctlContextRefusals(t *testing.T) {
	for name, insns := range map[string][]Instruction{
		"store to write":       prog(st(SizeW, R1, 0, 1), movK(R0, 1), exit()),
		"load past the struct": prog(ldx(SizeW, R0, R1, 8), exit()),
		"8-byte load":          prog(ldx(SizeDW, R0, R1, 0), exit()),
		"narrow store":         prog(st(SizeH, R1, 4, 1), movK(R0, 1), exit()),
	} {
		vm, err := New(insns)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(&ctx.Sysctl{}, nil); !errors.Is(err, ctx.ErrAccess) {
			t.Errorf("%s: error = %v, want ctx.ErrAccess", name, err)
		}
	}
}

func TestCgroupDevice(t *testing.T) {
	// The program allows the null and zero devices for reading and refuses
	// everything else. Return access<<16|type in the high bits for the
	// test by reading the fields apart.
	insns := prog(
		ldx(SizeH, R2, R1, 2), // access
		ldx(SizeH, R3, R1, 0), // device type
		ldx(SizeW, R4, R1, 4), // major
		ldx(SizeW, R5, R1, 8), // minor
		movK(R0, 0),
		jmpK(JumpNE, R3, int32(devChar), 5),
		jmpK(JumpNE, R4, 1, 4),
		jmpK(JumpNE, R2, int32(devAccRead), 3),
		jmpK(JumpGT, R5, 5, 2),
		jmpK(JumpLT, R5, 3, 1),
		movK(R0, 1),
		exit(),
	)
	for _, tc := range []struct {
		name string
		d    ctx.CgroupDevice
		want uint64
	}{
		{"read null", ctx.CgroupDevice{AccessType: devAccRead<<16 | devChar, Major: 1, Minor: 3}, 1},
		{"read zero", ctx.CgroupDevice{AccessType: devAccRead<<16 | devChar, Major: 1, Minor: 5}, 1},
		{"read random", ctx.CgroupDevice{AccessType: devAccRead<<16 | devChar, Major: 1, Minor: 8}, 0},
		{"write null", ctx.CgroupDevice{AccessType: devAccWrite<<16 | devChar, Major: 1, Minor: 3}, 0},
		{"block device", ctx.CgroupDevice{AccessType: devAccRead<<16 | devBlock, Major: 1, Minor: 3}, 0},
		{"another major", ctx.CgroupDevice{AccessType: devAccRead<<16 | devChar, Major: 4, Minor: 3}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.d
			if got := runWith(t, insns, &d, nil); got != tc.want {
				t.Errorf("returned %d, want %d", got, tc.want)
			}
			if d != tc.d {
				t.Errorf("the program changed the context: %+v", d)
			}
		})
	}
	t.Run("whole word", func(t *testing.T) {
		d := &ctx.CgroupDevice{AccessType: 0x00060002, Major: 8, Minor: 16}
		got := runWith(t, prog(ldx(SizeW, R0, R1, 0), exit()), d, nil)
		if got != 0x00060002 {
			t.Errorf("access_type = %#x", got)
		}
	})
	t.Run("stores are refused", func(t *testing.T) {
		vm, err := New(prog(st(SizeW, R1, 8, 1), movK(R0, 1), exit()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(&ctx.CgroupDevice{}, nil); !errors.Is(err, ctx.ErrAccess) {
			t.Errorf("error = %v, want ctx.ErrAccess", err)
		}
	})
}

func mustSockopt(t *testing.T, at progs.AttachType, level, optname int32, val []byte) *ctx.Sockopt {
	t.Helper()
	s, err := ctx.NewSockopt(at, nil, level, optname, val)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// optvalProg reads the first four bytes of the value, returning 0 when the
// program may not read them, and writes 0x01 to the first byte.
func optvalProg() []Instruction {
	return prog(
		ldx(SizeDW, R2, R1, 8),
		ldx(SizeDW, R3, R1, 16),
		movX(R4, R2),
		alu64K(ALUAdd, R4, 4),
		movK(R0, 0),
		jmpX(JumpGT, R4, R3, 3),
		ldx(SizeW, R0, R2, 0),
		st(SizeB, R2, 0, 1),
		jmpK(JumpEQ, R0, -1, -1),
		exit(),
	)
}

func TestSockoptOptval(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   progs.AttachType
		val  []byte
		want uint64
		left []byte // the first bytes of the value after the run
	}{
		{"four bytes", progs.AttachCgroupSetsockopt, []byte{9, 8, 7, 6}, 0x06070809, []byte{1, 8, 7, 6}},
		{"longer", progs.AttachCgroupSetsockopt, []byte{9, 8, 7, 6, 5}, 0x06070809, []byte{1, 8, 7, 6, 5}},
		{"short value is padded at setsockopt", progs.AttachCgroupSetsockopt, []byte{9, 8, 7}, 0x00070809, []byte{1, 8, 7, 0}},
		{"empty is padded at setsockopt", progs.AttachCgroupSetsockopt, nil, 0, []byte{1, 0, 0, 0}},
		{"too short to read at getsockopt", progs.AttachCgroupGetsockopt, []byte{9, 8, 7}, 0, []byte{9, 8, 7}},
		{"empty at getsockopt", progs.AttachCgroupGetsockopt, nil, 0, []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mustSockopt(t, tc.at, 1, 2, tc.val)
			if got := runWith(t, optvalProg(), s, nil); got != tc.want {
				t.Errorf("returned %#x, want %#x", got, tc.want)
			}
			if !bytes.HasPrefix(s.Optval(), tc.left) {
				t.Errorf("Optval = %v, want it to start with %v", s.Optval(), tc.left)
			}
		})
	}
}

func TestSockoptFields(t *testing.T) {
	for _, at := range []progs.AttachType{progs.AttachCgroupSetsockopt, progs.AttachCgroupGetsockopt} {
		t.Run(at.String(), func(t *testing.T) {
			s := mustSockopt(t, at, 6, 13, []byte{1, 2, 3, 4})
			// Return level<<32|optname<<16|optlen, then lower optlen.
			insns := prog(
				ldx(SizeW, R2, R1, 24),
				ldx(SizeW, R3, R1, 28),
				ldx(SizeW, R4, R1, 32),
				alu64K(ALULsh, R2, 32),
				alu64K(ALULsh, R3, 16),
				movX(R0, R2),
				alu64X(ALUOr, R0, R3),
				alu64X(ALUOr, R0, R4),
				st(SizeW, R1, 32, 2),
				exit(),
			)
			if got := runWith(t, insns, s, nil); got != 6<<32|13<<16|4 {
				t.Errorf("returned %#x", got)
			}
			if s.Optlen != 2 || s.Level != 6 || s.Optname != 13 {
				t.Errorf("fields = %d, %d, %d", s.Level, s.Optname, s.Optlen)
			}
		})
	}
	t.Run("setsockopt rewrites level and optname", func(t *testing.T) {
		s := mustSockopt(t, progs.AttachCgroupSetsockopt, 6, 13, nil)
		runWith(t, prog(st(SizeW, R1, 24, 1), st(SizeW, R1, 28, 36), st(SizeW, R1, 32, -1), movK(R0, 1), exit()), s, nil)
		if s.Level != 1 || s.Optname != 36 || s.Optlen != -1 {
			t.Errorf("fields = %d, %d, %d", s.Level, s.Optname, s.Optlen)
		}
	})
	t.Run("getsockopt level is read-only", func(t *testing.T) {
		vm, err := New(prog(st(SizeW, R1, 24, 1), movK(R0, 1), exit()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(mustSockopt(t, progs.AttachCgroupGetsockopt, 6, 13, nil), nil); !errors.Is(err, ctx.ErrAccess) {
			t.Errorf("error = %v, want ctx.ErrAccess", err)
		}
	})
	t.Run("setsockopt has no retval", func(t *testing.T) {
		vm, err := New(prog(ldx(SizeW, R0, R1, 36), exit()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vm.RunContext(mustSockopt(t, progs.AttachCgroupSetsockopt, 6, 13, nil), nil); !errors.Is(err, ctx.ErrAccess) {
			t.Errorf("error = %v, want ctx.ErrAccess", err)
		}
	})
}

func TestSockoptRetval(t *testing.T) {
	t.Run("field and helpers are one value", func(t *testing.T) {
		s := mustSockopt(t, progs.AttachCgroupGetsockopt, 1, 2, nil)
		s.Retval = -92
		env := &ctx.Env{Retval: 5}
		insns := prog(
			callH(HelperGetRetval),
			movX(R6, R0),
			movK(R1, -13),
			callH(HelperSetRetval),
			movX(R0, R6),
			exit(),
		)
		if got := runWith(t, insns, s, env); got != negE(92) {
			t.Fatalf("bpf_get_retval returned %#x, want the field's -92", got)
		}
		if s.Retval != -13 {
			t.Errorf("Retval = %d, want the value bpf_set_retval stored", s.Retval)
		}
		if env.Retval != 5 {
			t.Errorf("Env.Retval = %d, the getsockopt context has its own", env.Retval)
		}
	})
	t.Run("get_retval sees the field", func(t *testing.T) {
		s := mustSockopt(t, progs.AttachCgroupGetsockopt, 1, 2, nil)
		s.Retval = -92
		insns := prog(
			movX(R6, R1),
			st(SizeW, R6, 36, -1),
			callH(HelperGetRetval),
			exit(),
		)
		if got := runWith(t, insns, s, nil); got != negE(1) {
			t.Errorf("returned %#x, want -1", got)
		}
	})
	t.Run("setsockopt uses Env.Retval", func(t *testing.T) {
		s := mustSockopt(t, progs.AttachCgroupSetsockopt, 1, 2, nil)
		env := &ctx.Env{}
		runWith(t, prog(movK(R1, -1), callH(HelperSetRetval), movK(R0, 0), exit()), s, env)
		if env.Retval != -1 || s.Retval != 0 {
			t.Errorf("Env.Retval = %d, Retval = %d", env.Retval, s.Retval)
		}
	})
}

func TestSockoptCgroupVerdict(t *testing.T) {
	s := mustSockopt(t, progs.AttachCgroupGetsockopt, 1, 2, nil)
	s.Retval = -92
	// Return 0 and set -ENOPROTOOPT through the field.
	runWith(t, prog(st(SizeW, R1, 36, -92), movK(R0, 0), exit()), s, nil)
	if errno, _ := ctx.CgroupVerdict(0, s.Retval); errno != -92 {
		t.Errorf("verdict = %d, want the retval the program left", errno)
	}
	if errno, _ := ctx.CgroupVerdict(0, 0); errno != -1 {
		t.Errorf("verdict = %d, want -EPERM", errno)
	}
	if errno, _ := ctx.CgroupVerdict(1, 0); errno != 0 {
		t.Errorf("verdict = %d, want 0", errno)
	}
}

func TestSockoptPageCap(t *testing.T) {
	val := make([]byte, 5000)
	for i := range val {
		val[i] = byte(i)
	}
	s := mustSockopt(t, progs.AttachCgroupSetsockopt, 1, 2, val)
	// Return optval_end - optval and optlen's difference from it.
	insns := prog(
		ldx(SizeDW, R2, R1, 8),
		ldx(SizeDW, R3, R1, 16),
		alu64X(ALUSub, R3, R2),
		ldx(SizeW, R4, R1, 32),
		alu64K(ALULsh, R4, 32),
		movX(R0, R3),
		alu64X(ALUOr, R0, R4),
		exit(),
	)
	if got := runWith(t, insns, s, nil); got != 5000<<32|4096 {
		t.Errorf("returned %#x, want optlen 5000 and a 4096-byte buffer", got)
	}
	if len(s.Optval()) != 4096 || s.Optval()[4095] != 0xff {
		t.Errorf("Optval has %d bytes", len(s.Optval()))
	}
	// A write at the last visible byte lands, one past it is out of bounds.
	s = mustSockopt(t, progs.AttachCgroupSetsockopt, 1, 2, val)
	runWith(t, prog(ldx(SizeDW, R2, R1, 8), st(SizeB, R2, 4095, 0x55), movK(R0, 1), exit()), s, nil)
	if s.Optval()[4095] != 0x55 {
		t.Errorf("last byte = %#x", s.Optval()[4095])
	}
	vm, err := New(prog(ldx(SizeDW, R2, R1, 8), st(SizeB, R2, 4096, 0x55), movK(R0, 1), exit()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(mustSockopt(t, progs.AttachCgroupSetsockopt, 1, 2, val), nil); err == nil {
		t.Error("a store past the page succeeded")
	}
}

func TestSockoptSocket(t *testing.T) {
	sk := &ctx.Socket{Family: ctx.AFInet6, Type: ctx.SockDgram, Protocol: ctx.ProtoUDP, Cookie: 77}
	s, err := ctx.NewSockopt(progs.AttachCgroupSetsockopt, sk, 1, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	// sk->family is at offset 4 and sk->protocol at 12 of struct bpf_sock.
	insns := prog(
		ldx(SizeDW, R2, R1, 0),
		ldx(SizeW, R3, R2, 4),
		ldx(SizeW, R4, R2, 12),
		alu64K(ALULsh, R3, 8),
		movX(R0, R4),
		alu64X(ALUOr, R0, R3),
		exit(),
	)
	if got := runWith(t, insns, s, nil); got != uint64(ctx.AFInet6)<<8|uint64(ctx.ProtoUDP) {
		t.Errorf("returned %#x", got)
	}
	insns = prog(callH(HelperGetSocketCookie), exit())
	if got := runWith(t, insns, s, nil); got != 77 {
		t.Errorf("bpf_get_socket_cookie = %d", got)
	}
	if s.Socket() != sk {
		t.Error("Socket is not the socket given")
	}
	if _, err := ctx.NewSockopt(progs.AttachCgroupInet4Bind, nil, 1, 2, nil); !errors.Is(err, ctx.ErrAttachType) {
		t.Errorf("error = %v, want ErrAttachType", err)
	}
}

// TestStrtoxPerRelease checks what a failed bpf_strtol leaves in *res and
// which contexts may call it, per the release given to WithKernel.
func TestStrtoxPerRelease(t *testing.T) {
	insns := prog(
		st(SizeDW, R10, -8, 0x5a5a5a5a),
		st(SizeB, R10, -16, 'x'),
		movX(R1, R10),
		alu64K(ALUAdd, R1, -16),
		movK(R2, 1),
		movK(R3, 10),
		movX(R4, R10),
		alu64K(ALUAdd, R4, -8),
		callH(HelperStrtol),
		ldx(SizeDW, R0, R10, -8),
		exit(),
	)
	kv := func(maj, min uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: maj, Minor: min} }
	for _, tc := range []struct {
		name    string
		k       bpf.KernelVersion
		c       ctx.Context
		want    uint64
		refused bool
	}{
		{"5.4 sysctl", kv(5, 4), &ctx.Sysctl{}, 0x5a5a5a5a, false},
		{"5.15 sysctl", kv(5, 15), &ctx.Sysctl{}, 0x5a5a5a5a, false},
		{"6.1 sysctl", kv(6, 1), &ctx.Sysctl{}, 0, false},
		{"newest sysctl", bpf.KernelVersion{}, &ctx.Sysctl{}, 0, false},
		{"5.15 device", kv(5, 15), &ctx.CgroupDevice{}, 0, true},
		{"6.1 device", kv(6, 1), &ctx.CgroupDevice{}, 0, false},
		{"newest device", bpf.KernelVersion{}, &ctx.CgroupDevice{}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []Option
			if !tc.k.IsZero() {
				opts = append(opts, WithKernel(tc.k))
			}
			vm, err := New(insns, opts...)
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.RunContext(tc.c, &ctx.Env{})
			if tc.refused {
				if !errors.Is(err, bpf.ErrInvalidProgram) {
					t.Fatalf("got %v, want ErrInvalidProgram", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %#x, %v, want %#x", got, err, tc.want)
			}
		})
	}
}
