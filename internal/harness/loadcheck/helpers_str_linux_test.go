//go:build linux

package loadcheck

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"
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
	hsRdonlyProg = 1 << 3 // BPF_F_RDONLY_PROG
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
	specs := []MapSpec{
		{Name: "rodata", Type: maps.TypeArray, KeySize: 4, ValueSize: hsRoSize, MaxEntries: 1, Flags: hsRdonlyProg, Init: ro, Freeze: true},
		{Name: "out", Type: maps.TypeArray, KeySize: 4, ValueSize: hsOutSize, MaxEntries: 1},
	}
	prog, res, err := LoadProgram(ProgramSpec{Type: ProgRawTracepoint, Name: "hstr", Instructions: insns, Maps: specs})
	if err != nil {
		t.Skipf("the kernel cannot create the maps: %v", err)
	}
	if !res.Loaded {
		if regexp.MustCompile(`unknown func|invalid func|cannot use helper`).MatchString(res.Log) {
			t.Skipf("the kernel does not offer the helper here: %s", lastLogLine(res.Log))
		}
		return o, lastLogLine(res.Log)
	}
	t.Cleanup(func() { _ = prog.Close() })
	ret, err := prog.TestRunWith(TestRunOptions{})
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
func hsCompare(t *testing.T, insns []ebpf.Instruction, ro []byte, compareOut bool) {
	t.Helper()
	ours := hsOurRun(t, insns, ro)
	kern, rejected := hsKernelRun(t, insns, ro)
	if rejected != "" {
		t.Logf("the kernel rejects the program at load: %s", rejected)
		if int32(ours.ret) >= 0 {
			t.Errorf("the kernel rejects the program but the interpreter returns %d", int32(ours.ret))
		}
		return
	}
	if kern.ret != ours.ret {
		t.Errorf("return value: kernel %d (%#x), interpreter %d (%#x)", int32(kern.ret), kern.ret, int32(ours.ret), ours.ret)
	}
	if compareOut && !bytes.Equal(kern.out, ours.out) {
		t.Errorf("output: kernel %q, interpreter %q", kern.out[:96], ours.out[:96])
	}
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

	// retOnly compares the return value only, for output the kernel does
	// not make reproducible (the hashed plain %p).
	retOnly bool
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
		{name: "pK", fmt: "%pK", size: 32, args: []any{0x1234}},
		{name: "p", fmt: "%p|", size: 32, args: []any{0xab}, retOnly: true},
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
			hsCompare(t, insns, ro, !c.retOnly)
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

// TestOracleHelperStrtoxVerifier checks where bpf_strtol and bpf_strtoul are
// offered: the verifier accepts them in a cgroup_sysctl program (Linux 5.2)
// and refuses them in a sched_cls program. A test run cannot run a sysctl
// program, so what they return is not checked here.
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
			if res.Loaded {
				t.Errorf("the verifier offers bpf_%s to sched_cls programs", h.name)
			} else if !refused.MatchString(res.Log) {
				t.Errorf("rejected for another reason: %s", lastLogLine(res.Log))
			}
		})
	}
}
