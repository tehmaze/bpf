//go:build linux

package loadcheck

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// The oracle tests of the string helpers run raw tracepoint programs, which
// the kernel can test-run from 5.10 and which see the base helpers that
// bpf_strncmp (5.17) and bpf_snprintf (5.13) belong to. The read-only
// strings (the format, the strings and addresses that arguments point to)
// live in a frozen array map, as .rodata does; the program copies the buffer
// it formatted into a second map, and returns the helper's result.

const (
	hsRdonlyProg = 1 << 7 // BPF_F_RDONLY_PROG
	hsRoSize     = 1024
	hsOutSize    = 128

	hsFmtOff  = 0   // the format, or s1 of bpf_strncmp
	hsS2Off   = 64  // s2 of bpf_strncmp
	hsDataOff = 128 // strings and addresses that arguments point to
)

// hsKernelSupports skips the test when the running kernel predates helper id.
func hsKernelSupports(t *testing.T, id int32) bpf.KernelVersion {
	t.Helper()
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if since, ok := ebpf.HelperSince(id); ok && !k.AtLeast(since) {
		name, _ := ebpf.HelperName(id)
		t.Skipf("bpf_%s is in Linux %v, this is %v", name, since, k)
	}
	return k
}

// hsOutcome is what a program returned and left in the output map.
type hsOutcome struct {
	ret uint32
	out []byte
}

// hsKernelRun loads insns as a raw tracepoint program with the rodata and
// output maps and test-runs it. A program that the verifier rejects is
// reported as rejected with the end of the log; the test skips on a kernel
// that does not know the helper or cannot test-run the program.
func hsKernelRun(t *testing.T, insns []ebpf.Instruction, ro []byte) (o hsOutcome, rejected string) {
	t.Helper()
	return hsKernelRunOr(t, insns, ro, nil)
}

// hsKernelRunOr is hsKernelRun with another way to run the program, for a
// kernel whose BPF_PROG_TEST_RUN does not take raw tracepoint programs. The
// outcome then has the output map only.
func hsKernelRunOr(t *testing.T, insns []ebpf.Instruction, ro []byte, run func(*testing.T, *Program)) (o hsOutcome, rejected string) {
	t.Helper()
	// BPF_F_RDONLY_PROG and BPF_MAP_FREEZE are from Linux 5.2; before it the
	// map is plain, which the programs cannot tell apart (those that load
	// a value of it directly need 5.2 too and are rejected below).
	flags, freeze := uint32(hsRdonlyProg), true
	if k, _ := RunningKernel(); !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2}) {
		flags, freeze = 0, false
	}
	specs := []MapSpec{
		{Name: "rodata", Type: maps.TypeArray, KeySize: 4, ValueSize: hsRoSize, MaxEntries: 1, Flags: flags, Init: ro, Freeze: freeze},
		{Name: "out", Type: maps.TypeArray, KeySize: 4, ValueSize: hsOutSize, MaxEntries: 1},
	}
	prog, res, err := LoadProgram(ProgramSpec{Type: ProgRawTracepoint, Name: "hstr", Instructions: insns, Maps: specs})
	if err != nil {
		t.Fatalf("creating the maps: %v", err)
	}
	if !res.Loaded {
		if regexp.MustCompile(`unknown func|invalid func|cannot use helper`).MatchString(res.Log) {
			t.Skipf("the kernel does not offer the helper here: %s", lastLogLine(res.Log))
		}
		return o, lastLogLine(res.Log)
	}
	t.Cleanup(func() { _ = prog.Close() })
	ret, err := prog.TestRunWith(TestRunOptions{})
	if run != nil && errors.Is(err, syscall.Errno(524)) {
		run(t, prog)
		ret, err = 0, nil
	}
	if err != nil {
		skipStackTestRun(t, err)
		t.Fatalf("kernel test run: %v", err)
	}
	m := &kmap{fd: prog.maps[1], keySize: 4, valueSize: hsOutSize}
	out, errno := m.lookup(make([]byte, 4), hsOutSize)
	if errno != 0 {
		t.Fatalf("reading the output map: %v", errno)
	}
	return hsOutcome{ret: ret, out: out}, ""
}

// hsOurRun runs insns in the interpreter with the same maps.
func hsOurRun(t *testing.T, insns []ebpf.Instruction, ro []byte) hsOutcome {
	t.Helper()
	rom := maps.NewArray(hsRoSize, 1)
	if err := rom.Set(0, ro); err != nil {
		t.Fatal(err)
	}
	outm := maps.NewArray(hsOutSize, 1)
	vm, err := ebpf.New(insns, ebpf.WithMaps(rom, outm))
	if err != nil {
		t.Fatalf("the interpreter rejected the program: %v", err)
	}
	ret, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{})
	if err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	return hsOutcome{ret: uint32(ret), out: append([]byte(nil), outm.Get(0)...)}
}

// hsCompare runs insns in both worlds and reports a difference. A program
// that the kernel rejects (the verifier checks the format string of
// bpf_snprintf at load time) is only required to give a negative result in
// the interpreter. With compareOut false only the return value counts.
func hsCompare(t *testing.T, insns []ebpf.Instruction, ro []byte, compareOut bool) (kern, ours hsOutcome, loaded bool) {
	t.Helper()
	ours = hsOurRun(t, insns, ro)
	kern, rejected := hsKernelRun(t, insns, ro)
	if rejected != "" {
		t.Logf("the kernel rejects the program at load: %s", rejected)
		if int32(ours.ret) >= 0 {
			t.Errorf("the kernel rejects the program but the interpreter returns %d", int32(ours.ret))
		}
		return kern, ours, false
	}
	if kern.ret != ours.ret {
		t.Errorf("return value: kernel %d (%#x), interpreter %d (%#x)", int32(kern.ret), kern.ret, int32(ours.ret), ours.ret)
	}
	if compareOut && !bytes.Equal(kern.out, ours.out) {
		t.Errorf("output: kernel %q, interpreter %q", kern.out[:96], ours.out[:96])
	}
	return kern, ours, true
}

func hsRodata(parts map[int][]byte) []byte {
	ro := make([]byte, hsRoSize)
	for off, b := range parts {
		copy(ro[off:], b)
	}
	return ro
}

// hsStrncmpProg calls bpf_strncmp(rodata+0, size, rodata+64).
func hsStrncmpProg(size int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.LdMapValue(ebpf.R1, 0, hsFmtOff),
		ebpf.Mov64Imm(ebpf.R2, size),
		ebpf.LdMapValue(ebpf.R3, 0, hsS2Off),
		ebpf.CallImm(ebpf.HelperStrncmp),
		ebpf.Exit(),
	}
}

// TestOracleHelperStrncmp compares bpf_strncmp, including the value it
// returns for a difference (-1/1 or the difference of the bytes) and the
// treatment of bytes above 0x7f.
//
// Run with: go test ./loadcheck -run TestOracleHelperStrncmp
func TestOracleHelperStrncmp(t *testing.T) {
	hsKernelSupports(t, ebpf.HelperStrncmp)
	for _, tc := range []struct {
		s1   string
		size int32
		s2   string
	}{
		{"abc", 4, "abc"}, {"abc", 3, "abc"}, {"abc", 60, "abc"},
		{"abc", 4, "abd"}, {"abd", 4, "abc"}, {"ab", 4, "abc"}, {"abc", 4, "ab"},
		{"abc", 2, "abd"}, {"abc", 3, "abd"}, {"", 1, ""}, {"", 1, "a"}, {"a", 1, ""},
		{"abc", 1, "axyz"}, {"\xff", 1, "a"}, {"a", 1, "\xff"}, {"\x80", 1, "\x7f"},
		{"a", 1, "z"}, {"z", 1, "a"}, {"A", 1, "a"}, {"abcdef", 3, "abcxyz"},
		{"abcdefghijklmnopqrstuvwxyz0123456789", 40, "abcdefghijklmnopqrstuvwxyz0123456789"},
		{"abcdefghijklmnopqrstuvwxyz0123456789", 36, "abcdefghijklmnopqrstuvwxyz012345678:"},
	} {
		t.Run(fmt.Sprintf("%q_%d_%q", tc.s1, tc.size, tc.s2), func(t *testing.T) {
			ro := hsRodata(map[int][]byte{hsFmtOff: append([]byte(tc.s1), 0), hsS2Off: append([]byte(tc.s2), 0)})
			hsCompare(t, hsStrncmpProg(tc.size), ro, false)
		})
	}
}

// hsSnprintfCase is one call of bpf_snprintf.
type hsSnprintfCase struct {
	name string
	fmt  string
	size int32

	// args are int and uint64 values, and strings and byte slices that are
	// placed in the read-only map and passed by address.
	args []any

	// dataLen replaces the size of the argument array when not 0.
	dataLen int32

	// nullStr and nullData pass NULL for the output and the data.
	nullStr, nullData bool

	// hashed marks a format whose output is a pointer that the kernel
	// hashes with a boot-time key (plain %p, %pK): only the return value and
	// the shape of the output (16 hex digits, then the rest of the format) are
	// compared.
	hashed bool
}

// hsSnprintfProg builds the program and the read-only contents of c: a
// 96-byte buffer filled with 0xaa at fp-224, 16 words of arguments at
// fp-128.
func hsSnprintfProg(t *testing.T, c hsSnprintfCase) ([]ebpf.Instruction, []byte) {
	t.Helper()
	parts := map[int][]byte{hsFmtOff: append([]byte(c.fmt), 0)}
	if len(c.fmt) >= hsDataOff {
		t.Fatalf("format of %d bytes", len(c.fmt))
	}
	off := hsDataOff
	p := []ebpf.Instruction{ebpf.LdImm64(ebpf.R1, 0xaaaaaaaaaaaaaaaa)}
	for i := range 12 {
		p = append(p, ebpf.StxDW(ebpf.R10, ebpf.R1, int16(-224+8*i)))
	}
	for i := range 16 {
		p = append(p, ebpf.StDW(ebpf.R10, int16(-128+8*i), 0))
	}
	for i, a := range c.args {
		switch v := a.(type) {
		case string:
			parts[off] = append([]byte(v), 0)
			p = append(p, ebpf.LdMapValue(ebpf.R1, 0, uint32(off)))
			off += len(v) + 1
		case []byte:
			parts[off] = v
			p = append(p, ebpf.LdMapValue(ebpf.R1, 0, uint32(off)))
			off += len(v)
		case int:
			p = append(p, ebpf.LdImm64(ebpf.R1, uint64(int64(v))))
		case uint64:
			p = append(p, ebpf.LdImm64(ebpf.R1, v))
		default:
			t.Fatalf("argument %d is a %T", i, a)
		}
		p = append(p, ebpf.StxDW(ebpf.R10, ebpf.R1, int16(-128+8*i)))
	}
	dataLen := int32(8 * len(c.args))
	if c.dataLen != 0 {
		dataLen = c.dataLen
	}
	p = append(p,
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -224),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -128),
	)
	if c.nullStr {
		p = append(p, ebpf.Mov64Imm(ebpf.R1, 0))
	}
	if c.nullData {
		p = append(p, ebpf.Mov64Imm(ebpf.R4, 0))
	}
	p = append(p,
		ebpf.Mov64Imm(ebpf.R2, c.size),
		ebpf.LdMapValue(ebpf.R3, 0, hsFmtOff),
		ebpf.Mov64Imm(ebpf.R5, dataLen),
		ebpf.CallImm(ebpf.HelperSnprintf),
		ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.LdMapValue(ebpf.R9, 1, 0),
	)
	for i := range 12 {
		p = append(p, ebpf.LdxDW(ebpf.R8, ebpf.R10, int16(-224+8*i)), ebpf.StxDW(ebpf.R9, ebpf.R8, int16(8*i)))
	}
	p = append(p, ebpf.Mov64Reg(ebpf.R0, ebpf.R6), ebpf.Exit())
	return p, hsRodata(parts)
}

// hsKptrRestricted reports whether the kernel hides pointers from %pK.
func hsKptrRestricted() bool {
	b, err := os.ReadFile("/proc/sys/kernel/kptr_restrict")
	return err == nil && strings.TrimSpace(string(b)) == "2"
}

// TestOracleHelperSnprintf compares bpf_snprintf for the conversions, the
// flags and modifiers that the kernel accepts or refuses, the truncation
// rules and the argument counts: return value and buffer. Where the kernel
// rejects the format when it loads the program, the interpreter must fail
// with a negative errno.
//
// Run with: go test ./loadcheck -run TestOracleHelperSnprintf
func TestOracleHelperSnprintf(t *testing.T) {
	hsKernelSupports(t, ebpf.HelperSnprintf)
	ip6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	ip6b := []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55}
	cases := []hsSnprintfCase{
		{name: "plain text", fmt: "hello", size: 16},
		{name: "empty format", fmt: "", size: 8},
		{name: "percent", fmt: "100%%", size: 16},
		{name: "percent with an argument", fmt: "%%", size: 16, args: []any{1}},
		{name: "d negative", fmt: "%d", size: 16, args: []any{-5}},
		{name: "d is 32 bits", fmt: "%d", size: 16, args: []any{uint64(1 << 40)}},
		{name: "d min int", fmt: "%d", size: 16, args: []any{uint64(0x80000000)}},
		{name: "ld", fmt: "%ld", size: 32, args: []any{uint64(1 << 40)}},
		{name: "lld", fmt: "%lld", size: 32, args: []any{-1}},
		{name: "lli", fmt: "%lli", size: 32, args: []any{-1}},
		{name: "i", fmt: "%i", size: 16, args: []any{42}},
		{name: "u", fmt: "%u", size: 16, args: []any{uint64(0xffffffff)}},
		{name: "u is 32 bits", fmt: "%u", size: 16, args: []any{-1}},
		{name: "lu max", fmt: "%lu", size: 32, args: []any{^uint64(0)}},
		{name: "llu max", fmt: "%llu", size: 32, args: []any{^uint64(0)}},
		{name: "zu", fmt: "%zu", size: 16, args: []any{7}},
		{name: "zd", fmt: "%zd", size: 16, args: []any{-7}},
		{name: "x", fmt: "%x", size: 16, args: []any{255}},
		{name: "X", fmt: "%X", size: 16, args: []any{0xabc}},
		{name: "lx", fmt: "%lx", size: 32, args: []any{^uint64(0)}},
		{name: "llx", fmt: "%llx", size: 32, args: []any{^uint64(0)}},
		{name: "x is 32 bits", fmt: "%x", size: 16, args: []any{-1}},
		{name: "hhd", fmt: "%hhd", size: 16, args: []any{0x1ff}},
		{name: "hd", fmt: "%hd", size: 16, args: []any{0x18000}},
		{name: "hhx", fmt: "%hhx", size: 16, args: []any{0x1ff}},
		{name: "hu", fmt: "%hu", size: 16, args: []any{0x1ffff}},
		{name: "hhu", fmt: "%hhu", size: 16, args: []any{0x1ff}},
		{name: "o", fmt: "%o", size: 16, args: []any{8}},
		{name: "b", fmt: "%b", size: 16, args: []any{5}},
		{name: "width", fmt: "%5d|", size: 16, args: []any{-42}},
		{name: "left", fmt: "%-5d|", size: 16, args: []any{7}},
		{name: "zero pad", fmt: "%05d", size: 16, args: []any{-42}},
		{name: "zero pad hex", fmt: "%08x", size: 16, args: []any{255}},
		{name: "left beats zero", fmt: "%-05d|", size: 16, args: []any{7}},
		{name: "plus", fmt: "%+d", size: 16, args: []any{5}},
		{name: "space", fmt: "% d", size: 16, args: []any{5}},
		{name: "plus on unsigned", fmt: "%+u", size: 16, args: []any{5}},
		{name: "alternate form", fmt: "%#x", size: 16, args: []any{255}},
		{name: "wide width", fmt: "%20d|", size: 40, args: []any{1}},
		{name: "precision", fmt: "%.3d", size: 16, args: []any{5}},
		{name: "width and precision", fmt: "%8.3d", size: 16, args: []any{5}},
		{name: "star width", fmt: "%*d", size: 16, args: []any{1}},
		{name: "c", fmt: "%c", size: 16, args: []any{int('A')}},
		{name: "c width", fmt: "%3c|", size: 16, args: []any{int('A')}},
		{name: "c left", fmt: "%-3c|", size: 16, args: []any{int('A')}},
		{name: "c zero", fmt: "%c", size: 16, args: []any{0}},
		{name: "s", fmt: "<%s>", size: 16, args: []any{"abc"}},
		{name: "s width", fmt: "%5s|%-5s|", size: 32, args: []any{"ab", "cd"}},
		{name: "s zero flag", fmt: "%05s", size: 16, args: []any{"ab"}},
		{name: "s precision", fmt: "%.1s", size: 16, args: []any{"ab"}},
		{name: "s null", fmt: "[%s]", size: 16, args: []any{uint64(0)}},
		{name: "s wild", fmt: "[%s]", size: 16, args: []any{uint64(0xdead0000)}},
		{name: "s empty", fmt: "[%s]", size: 16, args: []any{""}},
		{name: "s long", fmt: "%s", size: 96, args: []any{strings.Repeat("x", 80)}},
		{name: "pks", fmt: "%pks", size: 16, args: []any{"kern"}},
		{name: "pks null", fmt: "[%pks]", size: 16, args: []any{uint64(0)}},
		{name: "pus null", fmt: "[%pus]", size: 16, args: []any{uint64(0)}},
		{name: "several", fmt: "%d-%s-%x", size: 32, args: []any{1, "b", 0xc}},
		{name: "px", fmt: "%px", size: 32, args: []any{0x1234}},
		{name: "px null", fmt: "%px", size: 32, args: []any{0}},
		{name: "px width", fmt: "%20px|", size: 40, args: []any{0x1234}},
		{name: "pK", fmt: "%pK", size: 32, args: []any{0x1234}, hashed: true},
		{name: "p", fmt: "%p|", size: 32, args: []any{0xab}, hashed: true},
		{name: "pS", fmt: "%pS", size: 32, args: []any{0x1000}},
		{name: "ps", fmt: "%ps", size: 32, args: []any{0x1000}},
		{name: "pB", fmt: "%pB", size: 32, args: []any{0x1000}},
		{name: "pI4", fmt: "%pI4", size: 32, args: []any{[]byte{10, 0, 0, 1}}},
		{name: "pi4", fmt: "%pi4", size: 32, args: []any{[]byte{10, 0, 0, 1}}},
		{name: "pI4 large", fmt: "%pI4", size: 32, args: []any{[]byte{255, 254, 100, 7}}},
		{name: "pI4 null", fmt: "%pI4", size: 32, args: []any{uint64(0)}},
		{name: "pI6", fmt: "%pI6", size: 64, args: []any{ip6}},
		{name: "pi6", fmt: "%pi6", size: 64, args: []any{ip6}},
		{name: "pI6c", fmt: "%pI6c", size: 64, args: []any{ip6}},
		{name: "pI6c link local", fmt: "%pI6c", size: 64, args: []any{ip6b}},
		{name: "pI6 null", fmt: "%pI6", size: 64, args: []any{uint64(0)}},
		{name: "pI5", fmt: "%pI5", size: 16, args: []any{1}},
		{name: "pZ", fmt: "%pZ", size: 16, args: []any{1}},
		{name: "truncation", fmt: "abcdef", size: 4},
		{name: "size 1", fmt: "abc", size: 1},
		{name: "exact fit", fmt: "abc", size: 4},
		{name: "one short", fmt: "abc", size: 3},
		{name: "truncated number", fmt: "%d", size: 3, args: []any{12345}},
		{name: "size 0", fmt: "abc", size: 0},
		{name: "null str, size 0", fmt: "abc", size: 0, nullStr: true},
		{name: "null str with a conversion", fmt: "%d", size: 0, args: []any{12345}, nullStr: true},
		{name: "null data", fmt: "abc", size: 16, nullData: true},
		{name: "null str and data", fmt: "abc", size: 0, nullStr: true, nullData: true},
		{name: "null data with a conversion", fmt: "%d", size: 16, nullData: true},
		{name: "size 0 with conversion", fmt: "%d", size: 0, args: []any{12345}},
		{name: "no argument", fmt: "%d", size: 16},
		{name: "too many arguments", fmt: "x", size: 16, args: []any{1}},
		{name: "too few arguments", fmt: "%d %d", size: 16, args: []any{1}},
		{name: "trailing percent", fmt: "abc%", size: 16},
		{name: "modifier on s", fmt: "%ls", size: 16, args: []any{"a"}},
		{name: "float", fmt: "%f", size: 16, args: []any{1}},
		{name: "tab and newline", fmt: "a\tb\nc", size: 16},
		{name: "control byte", fmt: "a\x01b", size: 16},
		{name: "non-ASCII byte", fmt: "a\xffb", size: 16},
		{name: "data_len not a multiple of 8", fmt: "%d", size: 16, args: []any{1}, dataLen: 4},
		{name: "data_len 12", fmt: "%d", size: 16, args: []any{1, 2}, dataLen: 12},
		{name: "data_len 96", fmt: "x", size: 16, dataLen: 96},
		{name: "data_len 104", fmt: "x", size: 16, dataLen: 104},
		{name: "data_len 8 for no conversion", fmt: "x", size: 16, dataLen: 8},
		{name: "twelve arguments", fmt: strings.Repeat("%d", 12), size: 32, args: []any{1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2}},
		{name: "thirteen conversions", fmt: strings.Repeat("%d", 13), size: 32, args: []any{1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2}},
		{name: "twelve conversions, fewer arguments", fmt: strings.Repeat("%d", 12), size: 32, args: []any{1, 2, 3}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.fmt == "%pK" && hsKptrRestricted() {
				t.Skip("kptr_restrict is 2: the kernel prints zeros for the K extension")
			}
			insns, ro := hsSnprintfProg(t, c)
			if c.name == "non-ASCII byte" {
				// Observed: 5.15 and 6.19 refuse bytes above 0x7f in the
				// format at load; 6.1 to 6.18 and 7.0 to 7.3 copy them, and
				// the interpreter follows those.
				if _, rejected := hsKernelRun(t, insns, ro); rejected != "" {
					t.Logf("this kernel refuses the format at load; the interpreter copies the byte")
					return
				}
			}
			kern, ours, loaded := hsCompare(t, insns, ro, !c.hashed)
			if c.hashed && loaded {
				shape := regexp.MustCompile(`^[0-9a-f]{16}\|?\x00`)
				for who, o := range map[string]hsOutcome{"kernel": kern, "interpreter": ours} {
					if !shape.Match(o.out) {
						t.Errorf("%s output %q is not 16 hex digits", who, o.out[:20])
					}
				}
			}
		})
	}
}

// hsStrtoxProg calls the helper with a 16-byte initialised buffer at fp-16,
// a constant length, the flags and a result slot at fp-24.
func hsStrtoxProg(id int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.StDW(ebpf.R10, -16, 0x31),
		ebpf.StDW(ebpf.R10, -8, 0),
		ebpf.StDW(ebpf.R10, -24, 0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -16),
		ebpf.Mov64Imm(ebpf.R2, 8),
		ebpf.Mov64Imm(ebpf.R3, 10),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -24),
		ebpf.CallImm(id),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
}

// hsStrtoxBaseSince is the kernel from which bpf_strtol and bpf_strtoul are
// base helpers that every program type may call. Before it only
// cgroup_sysctl programs (Linux 5.2) have them. This is observed, not taken
// from a table: the verifier refuses them in sched_cls on 5.15 and older and
// offers them on every pinned kernel from 6.1 to 7.3.
var hsStrtoxBaseSince = bpf.KernelVersion{Major: 6, Minor: 1}

// TestOracleHelperStrtoxVerifier checks where bpf_strtol and bpf_strtoul are
// offered: to cgroup_sysctl programs from Linux 5.2, to sched_cls programs
// only from [hsStrtoxBaseSince].
//
// Run with: go test ./loadcheck -run TestOracleHelperStrtoxVerifier
func TestOracleHelperStrtoxVerifier(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	refused := regexp.MustCompile(`cannot use helper|unknown func|invalid func`)
	for _, h := range []struct {
		id   int32
		name string
	}{{ebpf.HelperStrtol, "strtol"}, {ebpf.HelperStrtoul, "strtoul"}} {
		since, _ := ebpf.HelperSince(h.id)
		if !k.AtLeast(since) {
			t.Logf("bpf_%s is in Linux %v, this is %v", h.name, since, k)
			continue
		}
		t.Run(h.name+"/cgroup_sysctl", func(t *testing.T) {
			res, err := LoadEBPF(ProgramSpec{Type: ProgCgroupSysctl, Name: "hstrtox", Instructions: hsStrtoxProg(h.id)})
			if err != nil {
				t.Skipf("load: %v", err)
			}
			switch {
			case res.Loaded:
			case refused.MatchString(res.Log):
				t.Errorf("the verifier does not offer bpf_%s to cgroup_sysctl programs: %s", h.name, lastLogLine(res.Log))
			default:
				t.Skipf("the kernel rejected the program for another reason: %s", lastLogLine(res.Log))
			}
		})
		t.Run(h.name+"/sched_cls", func(t *testing.T) {
			res, err := LoadEBPF(ProgramSpec{Type: ProgSchedCLS, Name: "hstrtox", Instructions: hsStrtoxProg(h.id)})
			if err != nil {
				t.Skipf("load: %v", err)
			}
			switch {
			case k.AtLeast(hsStrtoxBaseSince) && !res.Loaded:
				t.Errorf("the verifier does not offer bpf_%s to sched_cls programs on %v: %s", h.name, k, lastLogLine(res.Log))
			case !k.AtLeast(hsStrtoxBaseSince) && res.Loaded:
				t.Errorf("the verifier offers bpf_%s to sched_cls programs on %v", h.name, k)
			case !res.Loaded && !refused.MatchString(res.Log):
				t.Errorf("rejected for another reason: %s", lastLogLine(res.Log))
			}
		})
	}
}

// hsStrtoxRunProg calls the helper on rodata+0 with a constant length and
// flags, a result slot at fp-8 preset to 0x5a5a..., copies the slot to the
// output map and returns the helper's result.
func hsStrtoxRunProg(id, length, flags int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.LdImm64(ebpf.R1, 0x5a5a5a5a5a5a5a5a),
		ebpf.StxDW(ebpf.R10, ebpf.R1, -8),
		ebpf.LdMapValue(ebpf.R1, 0, 0),
		ebpf.Mov64Imm(ebpf.R2, length),
		ebpf.Mov64Imm(ebpf.R3, flags),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -8),
		ebpf.CallImm(id),
		ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.LdMapValue(ebpf.R9, 1, 0),
		ebpf.LdxDW(ebpf.R8, ebpf.R10, -8), ebpf.StxDW(ebpf.R9, ebpf.R8, 0),
		ebpf.Mov64Reg(ebpf.R0, ebpf.R6),
		ebpf.Exit(),
	}
}

// TestOracleHelperStrtoxRun compares what bpf_strtol and bpf_strtoul return
// and store in *res, over bases, signs, white space, prefixes, overflow,
// missing digits, a cut length and bad flags. They are base helpers from
// [hsStrtoxBaseSince], so a raw tracepoint test run can call them.
//
// Run with: go test ./loadcheck -run TestOracleHelperStrtoxRun
func TestOracleHelperStrtoxRun(t *testing.T) {
	needDisposableMaps(t)
	if k, _ := RunningKernel(); !k.AtLeast(hsStrtoxBaseSince) {
		t.Skipf("bpf_strtol is not callable from raw tracepoint programs before Linux %v, this is %v", hsStrtoxBaseSince, k)
	}
	cases := []struct {
		in     string
		length int32 // 0: len(in)+1
		flags  int32
	}{
		{"123", 0, 10}, {"42abc", 0, 10}, {"99", 0, 0}, {"  \t\n7", 0, 10}, {"\v\f\r5", 0, 10},
		{"-15", 0, 10}, {" -15", 0, 10}, {"- 15", 0, 10}, {"--1", 0, 10}, {"+5", 0, 10}, {"-", 0, 10},
		{"abc", 0, 10}, {"", 1, 10}, {"   ", 0, 10},
		{"ff", 0, 16}, {"0xFF", 0, 16}, {"0Xff", 0, 16}, {"0xg", 0, 16}, {"0x", 0, 16}, {"-0x10", 0, 16},
		{"0x1f", 0, 0}, {"017", 0, 0}, {"0", 0, 0}, {"0x", 0, 0}, {"078", 0, 0}, {"08", 0, 0}, {"-017", 0, 0},
		{"17", 0, 8}, {"9", 0, 8}, {"0x10", 0, 8}, {"1f", 0, 10}, {"0x10", 0, 10},
		{"12345", 3, 10}, {"12345", 1, 10}, {"12345", 5, 10}, {"0x1f", 3, 16}, {"0x1f", 2, 16}, {"- 1", 1, 10},
		{"18446744073709551615", 0, 10}, {"18446744073709551616", 0, 10},
		{"9223372036854775807", 0, 10}, {"9223372036854775808", 0, 10},
		{"-9223372036854775808", 0, 10}, {"-9223372036854775809", 0, 10},
		{"0xffffffffffffffff", 0, 16}, {"0x10000000000000000", 0, 16}, {"99999999999999999999999999", 0, 10},
		{"1", 0, 2}, {"1", 0, 3}, {"1", 0, 36}, {"1", 0, 0x20 | 10}, {"1", 0, 1 << 20}, {"1", 0, -1},
		{"1", -1, 10},
	}
	for _, h := range []struct {
		id   int32
		name string
	}{{ebpf.HelperStrtol, "strtol"}, {ebpf.HelperStrtoul, "strtoul"}} {
		for _, c := range cases {
			length := c.length
			switch length {
			case 0:
				length = int32(len(c.in)) + 1
			case -1:
				length = 0
			}
			t.Run(fmt.Sprintf("%s/%q_len%d_flags%#x", h.name, c.in, length, uint32(c.flags)), func(t *testing.T) {
				ro := hsRodata(map[int][]byte{0: append([]byte(c.in), 0)})
				ours := hsOurRun(t, hsStrtoxRunProg(h.id, length, c.flags), ro)
				kern, rejected := hsKernelRun(t, hsStrtoxRunProg(h.id, length, c.flags), ro)
				if rejected != "" {
					t.Logf("the kernel rejects the program at load: %s", rejected)
					if int32(ours.ret) >= 0 {
						t.Errorf("the kernel rejects the program but the interpreter returns %d", int32(ours.ret))
					}
					return
				}
				if kern.ret != ours.ret {
					t.Errorf("return value: kernel %d, interpreter %d", int32(kern.ret), int32(ours.ret))
				}
				if !bytes.Equal(kern.out[:8], ours.out[:8]) {
					t.Errorf("*res: kernel %x, interpreter %x", kern.out[:8], ours.out[:8])
				}
			})
		}
	}
}
