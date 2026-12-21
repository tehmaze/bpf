package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// Layout of the fixtures: the read-only map holds the strings that a program
// passes by pointer, each at a fixed offset, and the output map receives
// what the program wants to report.
const (
	strFmtOff  = 0
	strDataOff = 128 // the strings that arguments point to
	strRoSize  = 1024
	strOutSize = 128
)

// strProg runs the instructions built by body with map 0 (read-only
// strings, filled from ro at the given offsets) and map 1 (output). It
// returns r0 and the output map's value.
func strRun(t *testing.T, ro map[int][]byte, body []Instruction) (uint64, []byte) {
	t.Helper()
	rom := maps.NewArray(strRoSize, 1)
	buf := make([]byte, strRoSize)
	for off, b := range ro {
		copy(buf[off:], b)
	}
	if err := rom.Set(0, buf); err != nil {
		t.Fatal(err)
	}
	outm := maps.NewArray(strOutSize, 1)
	vm, err := New(append(body, Exit()), WithMaps(rom, outm))
	if err != nil {
		t.Fatal(err)
	}
	r0, err := vm.Run(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r0, append([]byte(nil), outm.Get(0)...)
}

// copyToOut copies n 8-byte words from fp+off to the output map.
func copyToOut(off int16, words int) []Instruction {
	p := []Instruction{LdMapValue(R9, 1, 0)}
	for i := range words {
		p = append(p, LdxDW(R8, R10, off+int16(8*i)), StxDW(R9, R8, int16(8*i)))
	}
	return p
}

type snprintfCase struct {
	name string
	fmt  string
	size int32
	args []any // uint64 and int values, strings and []byte, which are passed by pointer

	// dataLen overrides the size of the argument array when not 0.
	dataLen int32
	want    int64
	out     string // the output up to and including the NUL; "" with size 0
}

// snprintfRun calls bpf_snprintf with a 96-byte 0xAA buffer and returns the
// result and the buffer.
func snprintfRun(t *testing.T, tc snprintfCase) (int64, []byte) {
	t.Helper()
	ro := map[int][]byte{strFmtOff: append([]byte(tc.fmt), 0)}
	off := strDataOff
	p := []Instruction{}
	p = append(p, LdImm64(R1, 0xaaaaaaaaaaaaaaaa))
	for i := range 12 {
		p = append(p, StxDW(R10, R1, int16(-192+8*i)))
	}
	for i, a := range tc.args {
		switch v := a.(type) {
		case string:
			ro[off] = append([]byte(v), 0)
			p = append(p, LdMapValue(R1, 0, uint32(off)))
			off += len(v) + 1
		case []byte:
			ro[off] = v
			p = append(p, LdMapValue(R1, 0, uint32(off)))
			off += len(v)
		case int:
			p = append(p, LdImm64(R1, uint64(int64(v))))
		case uint64:
			p = append(p, LdImm64(R1, v))
		default:
			t.Fatalf("argument %d: %T", i, a)
		}
		p = append(p, StxDW(R10, R1, int16(-96+8*i)))
	}
	dataLen := int32(8 * len(tc.args))
	if tc.dataLen != 0 {
		dataLen = tc.dataLen
	}
	p = append(p,
		Mov64Reg(R1, R10), Add64Imm(R1, -192),
		Mov64Imm(R2, tc.size),
		LdMapValue(R3, 0, strFmtOff),
		Mov64Reg(R4, R10), Add64Imm(R4, -96),
		Mov64Imm(R5, dataLen),
		CallImm(HelperSnprintf),
		Mov64Reg(R6, R0),
	)
	p = append(p, copyToOut(-192, 12)...)
	p = append(p, Mov64Reg(R0, R6))
	r0, out := strRun(t, ro, p)
	return int64(r0), out
}

func TestSnprintf(t *testing.T) {
	ip6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	const (
		einval = -22
		e2big  = -7
	)
	tests := []snprintfCase{
		{name: "plain text", fmt: "hello", size: 16, want: 6, out: "hello\x00"},
		{name: "empty format", fmt: "", size: 8, want: 1, out: "\x00"},
		{name: "percent", fmt: "100%%", size: 16, want: 5, out: "100%\x00"},
		{name: "d negative", fmt: "%d", size: 16, args: []any{-5}, want: 3, out: "-5\x00"},
		{name: "d is 32 bits", fmt: "%d", size: 16, args: []any{uint64(1 << 40)}, want: 2, out: "0\x00"},
		{name: "d truncates to int32", fmt: "%d", size: 16, args: []any{uint64(0x80000000)}, want: 12, out: "-2147483648\x00"},
		{name: "ld is 64 bits", fmt: "%ld", size: 32, args: []any{uint64(1 << 40)}, want: 14, out: "1099511627776\x00"},
		{name: "lld", fmt: "%lld", size: 32, args: []any{-1}, want: 3, out: "-1\x00"},
		{name: "i", fmt: "%i", size: 16, args: []any{42}, want: 3, out: "42\x00"},
		{name: "u", fmt: "%u", size: 16, args: []any{uint64(0xffffffff)}, want: 11, out: "4294967295\x00"},
		{name: "lu max", fmt: "%lu", size: 32, args: []any{^uint64(0)}, want: 21, out: "18446744073709551615\x00"},
		{name: "z is refused", fmt: "%zu", size: 16, args: []any{7}, want: einval},
		{name: "x", fmt: "%x", size: 16, args: []any{255}, want: 3, out: "ff\x00"},
		{name: "X", fmt: "%X", size: 16, args: []any{0xabc}, want: 4, out: "ABC\x00"},
		{name: "llx", fmt: "%llx", size: 32, args: []any{^uint64(0)}, want: 17, out: "ffffffffffffffff\x00"},
		{name: "x is 32 bits", fmt: "%x", size: 16, args: []any{-1}, want: 9, out: "ffffffff\x00"},
		{name: "hhd is refused", fmt: "%hhd", size: 16, args: []any{0x1ff}, want: einval},
		{name: "hd is refused", fmt: "%hd", size: 16, args: []any{0x18000}, want: einval},
		{name: "hhx is refused", fmt: "%hhx", size: 16, args: []any{0x1ff}, want: einval},
		{name: "hu is refused", fmt: "%hu", size: 16, args: []any{0x1ffff}, want: einval},
		{name: "width", fmt: "%5d|", size: 16, args: []any{-42}, want: 7, out: "  -42|\x00"},
		{name: "left", fmt: "%-5d|", size: 16, args: []any{7}, want: 7, out: "7    |\x00"},
		{name: "zero pad", fmt: "%05d", size: 16, args: []any{-42}, want: 6, out: "-0042\x00"},
		{name: "zero pad hex", fmt: "%08x", size: 16, args: []any{255}, want: 9, out: "000000ff\x00"},
		{name: "left beats zero", fmt: "%-05d|", size: 16, args: []any{7}, want: 7, out: "7    |\x00"},
		{name: "plus", fmt: "%+d", size: 16, args: []any{5}, want: 3, out: "+5\x00"},
		{name: "space", fmt: "% d", size: 16, args: []any{5}, want: 3, out: " 5\x00"},
		{name: "plus on unsigned", fmt: "%+u", size: 16, args: []any{5}, want: 2, out: "5\x00"},
		{name: "c", fmt: "%c", size: 16, args: []any{int('A')}, want: 2, out: "A\x00"},
		{name: "c width", fmt: "%3c|", size: 16, args: []any{int('A')}, want: 5, out: "  A|\x00"},
		{name: "s", fmt: "<%s>", size: 16, args: []any{"abc"}, want: 6, out: "<abc>\x00"},
		{name: "s width", fmt: "%5s|%-5s|", size: 32, args: []any{"ab", "cd"}, want: 13, out: "   ab|cd   |\x00"},
		{name: "s zero flag pads with spaces", fmt: "%05s", size: 16, args: []any{"ab"}, want: 6, out: "   ab\x00"},
		{name: "s bad pointer is empty", fmt: "[%s]", size: 16, args: []any{uint64(0)}, want: 3, out: "[]\x00"},
		{name: "s wild pointer is empty", fmt: "[%s]", size: 16, args: []any{uint64(0xdead0000)}, want: 3, out: "[]\x00"},
		{name: "pks", fmt: "%pks", size: 16, args: []any{"kern"}, want: 5, out: "kern\x00"},
		{name: "pus unreadable", fmt: "[%pus]", size: 16, args: []any{"user"}, want: 3, out: "[]\x00"},
		{name: "several", fmt: "%d-%s-%x", size: 32, args: []any{1, "b", 0xc}, want: 6, out: "1-b-c\x00"},
		{name: "px", fmt: "%px", size: 32, args: []any{0x1234}, want: 17, out: "0000000000001234\x00"},
		{name: "pK", fmt: "%pK", size: 32, args: []any{0x1234}, want: 17, out: "0000000000001234\x00"},
		{name: "p prints like px", fmt: "%p|", size: 32, args: []any{0xab}, want: 18, out: "00000000000000ab|\x00"},
		{name: "pS", fmt: "%pS", size: 32, args: []any{0x1000}, want: 7, out: "0x1000\x00"},
		{name: "ps", fmt: "%ps", size: 32, args: []any{0x1000}, want: 7, out: "0x1000\x00"},
		{name: "pB", fmt: "%pB", size: 32, args: []any{0x1000}, want: 7, out: "0x1000\x00"},
		{name: "pI4", fmt: "%pI4", size: 32, args: []any{[]byte{10, 0, 0, 1}}, want: 9, out: "10.0.0.1\x00"},
		{name: "pi4", fmt: "%pi4", size: 32, args: []any{[]byte{10, 0, 0, 1}}, want: 16, out: "010.000.000.001\x00"},
		{name: "pI6", fmt: "%pI6", size: 64, args: []any{ip6}, want: 40, out: "2001:0db8:0000:0000:0000:0000:0000:0001\x00"},
		{name: "pi6", fmt: "%pi6", size: 64, args: []any{ip6}, want: 33, out: "20010db8000000000000000000000001\x00"},
		{name: "pI6c is not compressed", fmt: "%pI6c", size: 64, args: []any{ip6}, want: 40, out: "2001:0db8:0000:0000:0000:0000:0000:0001\x00"},
		{name: "ip address unreadable is zeros", fmt: "%pI4", size: 32, args: []any{uint64(0)}, want: 8, out: "0.0.0.0\x00"},
		{name: "truncation", fmt: "abcdef", size: 4, want: 7, out: "abc\x00"},
		{name: "size 1", fmt: "abc", size: 1, want: 4, out: "\x00"},
		{name: "exact fit", fmt: "abc", size: 4, want: 4, out: "abc\x00"},
		{name: "truncated number", fmt: "%d", size: 3, args: []any{12345}, want: 6, out: "12\x00"},
		{name: "size 0 writes nothing", fmt: "abc", size: 0, want: 4},
		{name: "size 0 still checks the format", fmt: "%o", size: 0, args: []any{1}, want: einval},
		{name: "no argument", fmt: "%d", size: 16, want: einval},
		{name: "extra arguments are ignored", fmt: "x", size: 16, args: []any{1}, want: 2, out: "x\x00"},
		{name: "percent with an argument", fmt: "%%", size: 16, args: []any{1}, want: 2, out: "%\x00"},
		{name: "too few arguments", fmt: "%d %d", size: 16, args: []any{1}, want: einval},
		{name: "unknown conversion", fmt: "%o", size: 16, args: []any{1}, want: einval},
		{name: "float", fmt: "%f", size: 16, args: []any{1}, want: einval},
		{name: "precision", fmt: "%.2d", size: 16, args: []any{1}, want: einval},
		{name: "star width", fmt: "%*d", size: 16, args: []any{1}, want: einval},
		{name: "trailing percent", fmt: "abc%", size: 16, want: einval},
		{name: "modifier on s", fmt: "%ls", size: 16, args: []any{"a"}, want: einval},
		{name: "unknown pointer extension", fmt: "%pZ", size: 16, args: []any{1}, want: einval},
		{name: "bad ip family", fmt: "%pI5", size: 16, args: []any{1}, want: einval},
		{name: "control byte in format", fmt: "a\x01b", size: 16, want: einval},
		{name: "non-ASCII byte in format is copied", fmt: "a\xffb", size: 16, want: 4, out: "a\xffb\x00"},
		{name: "data_len not a multiple of 8", fmt: "%d", size: 16, args: []any{1}, dataLen: 4, want: einval},
		{name: "data_len too large", fmt: "x", size: 16, dataLen: 104, want: einval},
		{name: "px width pads with spaces", fmt: "%20px|", size: 32, args: []any{0x1234}, want: 22, out: "                1234|\x00"},
		{name: "twelve arguments", fmt: "%d%d%d%d%d%d%d%d%d%d%d%d", size: 32, args: []any{1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2}, want: 13, out: "123456789012\x00"},
		{name: "thirteen conversions", fmt: "%d%d%d%d%d%d%d%d%d%d%d%d%d", size: 32, args: []any{1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2}, want: e2big},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ret, out := snprintfRun(t, tc)
			if ret != tc.want {
				t.Fatalf("returned %d, want %d", ret, tc.want)
			}
			// The buffer holds the output, then what it held before.
			want := bytes.Repeat([]byte{0xaa}, 96)
			copy(want, tc.out)
			if tc.want < 0 {
				want = bytes.Repeat([]byte{0xaa}, 96)
			}
			if got := out[:96]; !bytes.Equal(got, want) {
				n := len(tc.out) + 4
				t.Errorf("buffer %q, want %q", got[:n], want[:n])
			}
		})
	}
}

// TestSnprintfNullPointers covers the shapes the verifier allows: a NULL
// output with a size of 0, which returns the length needed, and NULL data
// with a data_len of 0.
func TestSnprintfNullPointers(t *testing.T) {
	tests := []struct {
		name         string
		fmt          string
		nullStr      bool
		nullData     bool
		size, dataLn int32
		want         int64
	}{
		{"null data", "ok", false, true, 16, 0, 3},
		{"null str, size 0", "hello", true, false, 0, 0, 6},
		{"null str and data", "hello", true, true, 0, 0, 6},
		{"null str with a conversion", "%d", true, false, 0, 8, 6},
		{"null data with a conversion", "%d", false, true, 16, 0, -22},
		{"null data with data_len", "x", false, true, 16, 8, -22},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := []Instruction{StDW(R10, -16, 12345), Mov64Reg(R1, R10), Add64Imm(R1, -16)}
			if tc.nullStr {
				p = append(p, Mov64Imm(R1, 0))
			}
			p = append(p, Mov64Imm(R2, tc.size), LdMapValue(R3, 0, strFmtOff), Mov64Reg(R4, R10), Add64Imm(R4, -16))
			if tc.nullData {
				p = append(p, Mov64Imm(R4, 0))
			}
			p = append(p, Mov64Imm(R5, tc.dataLn), CallImm(HelperSnprintf))
			r0, _ := strRun(t, map[int][]byte{strFmtOff: append([]byte(tc.fmt), 0)}, p)
			if int64(r0) != tc.want {
				t.Errorf("returned %d, want %d", int64(r0), tc.want)
			}
		})
	}
}

func TestStrncmp(t *testing.T) {
	tests := []struct {
		s1   string
		size int32
		s2   string
		want int64
	}{
		{"abc", 4, "abc", 0},
		{"abc", 3, "abc", 0},
		{"abc", 8, "abc", 0},
		{"abc", 4, "abd", -1},
		{"abd", 4, "abc", 1},
		{"ab", 4, "abc", -1},
		{"abc", 4, "ab", 1},
		{"abc", 2, "abd", 0},
		{"abc", 3, "abd", -1},
		{"", 1, "", 0},
		{"", 1, "a", -1},
		{"a", 1, "", 1},
		{"abc", 1, "axyz", 0},
		{"\xff", 1, "a", 1},
		{"a", 1, "\xff", -1},
		{"abcdef", 3, "abcxyz", 0},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%q_%d_%q", tc.s1, tc.size, tc.s2), func(t *testing.T) {
			p := []Instruction{
				LdMapValue(R1, 0, 0),
				Mov64Imm(R2, tc.size),
				LdMapValue(R3, 0, 64),
				CallImm(HelperStrncmp),
			}
			r0, _ := strRun(t, map[int][]byte{0: append([]byte(tc.s1), 0), 64: append([]byte(tc.s2), 0)}, p)
			if int64(r0) != tc.want {
				t.Errorf("got %d, want %d", int64(r0), tc.want)
			}
		})
	}
	t.Run("zero size", func(t *testing.T) {
		p := []Instruction{LdMapValue(R1, 0, 0), Mov64Imm(R2, 0), LdMapValue(R3, 0, 64), CallImm(HelperStrncmp)}
		r0, _ := strRun(t, map[int][]byte{0: []byte("a\x00"), 64: []byte("b\x00")}, p)
		if r0 != 0 {
			t.Errorf("got %d, want 0", int64(r0))
		}
	})
	t.Run("s2 without terminator is fine when size ends first", func(t *testing.T) {
		rom := map[int][]byte{0: []byte("ab\x00"), strRoSize - 2: []byte("ab")}
		p := []Instruction{LdMapValue(R1, 0, 0), Mov64Imm(R2, 2), LdMapValue(R3, 0, strRoSize-2), CallImm(HelperStrncmp)}
		r0, _ := strRun(t, rom, p)
		if r0 != 0 {
			t.Errorf("got %d, want 0", int64(r0))
		}
	})
}

func TestStrtox(t *testing.T) {
	const (
		einval = -22
		erange = -34
	)
	u := func(v int64) uint64 { return uint64(v) }
	tests := []struct {
		name   string
		signed bool
		in     string
		length int32 // 0: len(in) + 1
		flags  int32
		ret    int64
		val    uint64
	}{
		{name: "decimal", signed: true, in: "123", flags: 10, ret: 3, val: 123},
		{name: "decimal then text", signed: true, in: "42abc", flags: 10, ret: 2, val: 42},
		{name: "base 0 decimal", signed: false, in: "99", ret: 2, val: 99},
		{name: "leading space", signed: true, in: "  \t\n7", flags: 10, ret: 5, val: 7},
		{name: "negative", signed: true, in: "-15", flags: 10, ret: 3, val: u(-15)},
		{name: "space then negative", signed: true, in: " -15", flags: 10, ret: 4, val: u(-15)},
		{name: "unsigned refuses a sign", signed: false, in: "-15", flags: 10, ret: einval},
		{name: "plus sign is no digit", signed: true, in: "+5", flags: 10, ret: einval},
		{name: "sign alone", signed: true, in: "-", flags: 10, ret: einval},
		{name: "no digits", signed: true, in: "abc", flags: 10, ret: einval},
		{name: "empty", signed: true, in: "", flags: 10, ret: einval},
		{name: "only spaces", signed: true, in: "   ", flags: 10, ret: einval},
		{name: "hex", signed: false, in: "ff", flags: 16, ret: 2, val: 255},
		{name: "hex with prefix", signed: false, in: "0xFF", flags: 16, ret: 4, val: 255},
		{name: "hex prefix without digits", signed: false, in: "0xg", flags: 16, ret: einval},
		{name: "hex prefix alone", signed: false, in: "0x", flags: 16, ret: einval},
		{name: "hex prefix cut", signed: false, in: "0x1f", length: 2, flags: 16, ret: einval},
		{name: "base 0 hex", signed: false, in: "0x1f", ret: 4, val: 31},
		{name: "base 0 octal", signed: false, in: "017", ret: 3, val: 15},
		{name: "base 0 zero", signed: false, in: "0", ret: 1, val: 0},
		{name: "base 0 0x alone is zero", signed: false, in: "0x", ret: 1, val: 0},
		{name: "base 0 octal stops at 8", signed: false, in: "078", ret: 2, val: 7},
		{name: "octal", signed: false, in: "17", flags: 8, ret: 2, val: 15},
		{name: "octal rejects 9", signed: false, in: "9", flags: 8, ret: einval},
		{name: "decimal rejects hex digits", signed: false, in: "1f", flags: 10, ret: 1, val: 1},
		{name: "length limits the parse", signed: false, in: "12345", length: 3, flags: 10, ret: 3, val: 123},
		{name: "length 1 reads the first digit", signed: false, in: "12345", length: 1, flags: 10, ret: 1, val: 1},
		{name: "u64 max", signed: false, in: "18446744073709551615", flags: 10, ret: 20, val: ^uint64(0)},
		{name: "u64 overflow", signed: false, in: "18446744073709551616", flags: 10, ret: erange},
		{name: "s64 max", signed: true, in: "9223372036854775807", flags: 10, ret: 19, val: 1<<63 - 1},
		{name: "s64 overflow", signed: true, in: "9223372036854775808", flags: 10, ret: erange},
		{name: "s64 min", signed: true, in: "-9223372036854775808", flags: 10, ret: 20, val: 1 << 63},
		{name: "s64 min overflow", signed: true, in: "-9223372036854775809", flags: 10, ret: erange},
		{name: "long overflow", signed: false, in: "99999999999999999999999999", flags: 10, ret: erange},
		{name: "base 2 refused", signed: false, in: "1", flags: 2, ret: einval},
		{name: "base 3 refused", signed: false, in: "1", flags: 3, ret: einval},
		{name: "base 36 refused", signed: false, in: "1", flags: 36, ret: einval},
		{name: "high flag bits refused", signed: false, in: "1", flags: 0x20 | 10, ret: einval},
		{name: "zero length", signed: false, in: "1", length: -1, flags: 10, ret: einval},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			length := tc.length
			switch length {
			case 0:
				length = int32(len(tc.in)) + 1
			case -1:
				length = 0
			}
			id := HelperStrtoul
			if tc.signed {
				id = HelperStrtol
			}
			p := []Instruction{
				StDW(R10, -8, 0x5a5a5a5a),
				LdMapValue(R1, 0, 0),
				Mov64Imm(R2, length),
				Mov64Imm(R3, tc.flags),
				Mov64Reg(R4, R10), Add64Imm(R4, -8),
				CallImm(id),
				Mov64Reg(R6, R0),
			}
			p = append(p, copyToOut(-8, 1)...)
			p = append(p, Mov64Reg(R0, R6))
			r0, out := strRun(t, map[int][]byte{0: append([]byte(tc.in), 0)}, p)
			if int64(r0) != tc.ret {
				t.Fatalf("returned %d, want %d", int64(r0), tc.ret)
			}
			got := binary.NativeEndian.Uint64(out)
			want := tc.val
			if tc.ret < 0 {
				want = 0 // cleared on failure
			}
			if got != want {
				t.Errorf("*res = %#x, want %#x", got, want)
			}
		})
	}
}

func TestStrHelpersAreRegistered(t *testing.T) {
	h := DefaultHelpers()
	for _, id := range []int32{HelperStrtol, HelperStrtoul, HelperSnprintf, HelperStrncmp} {
		if !h.Has(id) {
			t.Errorf("helper %d is not in the default set", id)
		}
	}
}
