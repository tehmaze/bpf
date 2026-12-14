package testasm

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

func encode(t *testing.T, prog []ebpf.Instruction) string {
	t.Helper()
	b, err := ebpf.Encode(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestAssembleEncoding(t *testing.T) {
	tests := []struct {
		name, src, want string
	}{
		{"mov imm", "mov %r0, 1", "b700000001000000"},
		{"mov32 imm", "mov32 %r0, 0", "b400000000000000"},
		{"mov negative", "mov %r0, -1", "b7000000ffffffff"},
		{"mov hex imm32", "mov %r0, 0xffffffff", "b7000000ffffffff"},
		{"mov reg", "mov %r3, %r4", "bf43000000000000"},
		{"add32 imm", "add32 %r1, -3", "04010000fdffffff"},
		{"add reg", "add %r1, %r2", "0f21000000000000"},
		{"add64 alias", "add64 %r1, %r2", "0f21000000000000"},
		{"neg32", "neg32 %r1", "8401000000000000"},
		{"neg", "neg %r1", "8701000000000000"},
		{"sdiv", "sdiv %r1, %r2", "3f21010000000000"},
		{"smod32 imm", "smod32 %r1, 7", "9401010007000000"},
		{"arsh32", "arsh32 %r1, 4", "c401000004000000"},
		{"movsx832", "movsx832 %r1, %r2", "bc21080000000000"},
		{"movsx864", "movsx864 %r1, %r2", "bf21080000000000"},
		{"movsx1632", "movsx1632 %r1, %r2", "bc21100000000000"},
		{"movsx1664", "movsx1664 %r1, %r2", "bf21100000000000"},
		{"movsx3264", "movsx3264 %r1, %r2", "bf21200000000000"},
		{"le16", "le16 %r1", "d401000010000000"},
		{"le64", "le64 %r1", "d401000040000000"},
		{"be16", "be16 %r1", "dc01000010000000"},
		{"be32", "be32 %r1", "dc01000020000000"},
		{"swap16", "swap16 %r1", "d701000010000000"},
		{"bswap64", "bswap64 %r1", "d701000040000000"},
		{"lddw hex", "lddw %r0, 0x1122334455667788", "18000000887766550000000044332211"},
		{"lddw negative", "lddw %r1, -1", "18010000ffffffff00000000ffffffff"},
		{"ldxw", "ldxw %r0, [%r1+4]", "6110040000000000"},
		{"ldxdw neg off", "ldxdw %r0, [%r10-8]", "79a0f8ff00000000"},
		{"ldxb no off", "ldxb %r0, [%r1]", "7110000000000000"},
		{"ldxh spaces", "ldxh %r0, [ %r1 + 2 ]", "6910020000000000"},
		{"ldxsb", "ldxsb %r0, [%r1+0]", "9110000000000000"},
		{"ldxsh", "ldxsh %r0, [%r1+0]", "8910000000000000"},
		{"ldxsw", "ldxsw %r0, [%r1+0]", "8110000000000000"},
		{"stw", "stw [%r1+2], 5", "6201020005000000"},
		{"stb", "stb [%r1+2], 5", "7201020005000000"},
		{"sth", "sth [%r1+2], 5", "6a01020005000000"},
		{"stdw", "stdw [%r1+2], -5", "7a010200fbffffff"},
		{"stxdw", "stxdw [%r10-8], %r1", "7b1af8ff00000000"},
		{"stxb", "stxb [%r1+0], %r2", "7321000000000000"},
		{"stxh", "stxh [%r1+0], %r2", "6b21000000000000"},
		{"stxw", "stxw [%r1+0], %r2", "6321000000000000"},
		{"jeq imm", "jeq %r1, 0x11, +2", "1501020011000000"},
		{"jeq neg off", "jeq %r1, 0, -1", "1501ffff00000000"},
		{"jne32 reg", "jne32 %r1, %r2, +1", "5e21010000000000"},
		{"jset", "jset %r1, 1, +1", "4501010001000000"},
		{"jsle", "jsle %r1, 1, +1", "d501010001000000"},
		{"jslt32", "jslt32 %r1, 1, +1", "c601010001000000"},
		{"ja", "ja +3", "0500030000000000"},
		{"ja32", "ja32 +3", "0600000003000000"},
		{"call default helper", "call 5", "8500000005000000"},
		{"call helper", "call helper 5", "8500000005000000"},
		{"call reg", "call %r2", "8d02000000000000"},
		{"call local offset", "call local +4", "8510000004000000"},
		{"call runtime", "call runtime 9", "8520000009000000"},
		{"exit", "exit", "9500000000000000"},
		{"lock add", "lock add [%r10-8], %r1", "db1af8ff00000000"},
		{"lock add32", "lock add32 [%r10-4], %r1", "c31afcff00000000"},
		{"lock or", "lock or [%r10-8], %r1", "db1af8ff40000000"},
		{"lock and", "lock and [%r10-8], %r1", "db1af8ff50000000"},
		{"lock xor", "lock xor [%r10-8], %r1", "db1af8ffa0000000"},
		{"lock fetch add32", "lock fetch add32 [%r10-8], %r1", "c31af8ff01000000"},
		{"lock fetch xor", "lock fetch xor [%r10-8], %r3", "db3af8ffa1000000"},
		{"lock xchg", "lock xchg [%r10-8], %r1", "db1af8ffe1000000"},
		{"lock xchg32", "lock xchg32 [%r10-8], %r1", "c31af8ffe1000000"},
		{"lock cmpxchg", "lock cmpxchg [%r10-8], %r1", "db1af8fff1000000"},
		{"lock cmpxchg32", "lock cmpxchg32 [%r10-8], %r1", "c31af8fff1000000"},
		{"comment and blanks", "\n# hello\nmov %r0, 1 # trailing\n\n", "b700000001000000"},
		{"no commas", "mov %r0 1", "b700000001000000"},
		{"crlf", "mov %r0, 1\r\nexit\r\n", "b7000000010000009500000000000000"},
		{"label forward", "ja done\nmov %r0, 1\ndone:\nexit", "0500010000000000" + "b700000001000000" + "9500000000000000"},
		{"label backward", "top:\nmov %r0, 1\nja top", "b700000001000000" + "05" + "00" + "feff" + "00000000"},
		{"label counts lddw as two slots", "ja done\nlddw %r0, 1\ndone:\nexit", "0500020000000000" + "18000000010000000000000000000000" + "9500000000000000"},
		{"call local label", "call local f\nexit\nf:\nexit", "8510000001000000" + "9500000000000000" + "9500000000000000"},
		{"ja32 label", "ja32 end\nexit\nend:\nexit", "0600000001000000" + "9500000000000000" + "9500000000000000"},
		{"implicit exit label", "ja exit\nmov %r0, 1\nexit", "0500010000000000" + "b700000001000000" + "9500000000000000"},
		{"jump to label", "jeq %r1, 2, out\nmov %r0, 1\nout:\nexit", "1501010002000000" + "b700000001000000" + "9500000000000000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prog, err := Assemble(tc.src)
			if err != nil {
				t.Fatal(err)
			}
			if got := encode(t, prog); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestAssembleStructure(t *testing.T) {
	prog, err := Assemble("lddw %r2, 0x1122334455667788\nexit")
	if err != nil {
		t.Fatal(err)
	}
	if len(prog) != 2 {
		t.Fatalf("len = %d, want 2 (lddw is one Instruction)", len(prog))
	}
	want := ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: 2, Imm: 0x55667788, Imm64: 0x1122334455667788}
	if prog[0] != want {
		t.Errorf("lddw = %+v, want %+v", prog[0], want)
	}
	if prog, err = Assemble(""); err != nil || len(prog) != 0 {
		t.Errorf("empty source = %v, %v", prog, err)
	}
}

func TestAssembleString(t *testing.T) {
	// Spot-check that the assembled instructions print as LLVM syntax.
	tests := map[string]string{
		"mov32 %r0, 5":                 "w0 = 0x5",
		"ldxw %r0, [%r1+4]":            "w0 = *(u32 *)(r1 + 0x4)",
		"jeq %r1, 0x11, +2":            "if r1 == 0x11 goto +0x2",
		"lock fetch add [%r10-8], %r1": "r1 = atomic_fetch_add((u64 *)(r10 - 0x8), r1)",
		"be16 %r3":                     "r3 = be16 r3",
		"movsx832 %r1, %r2":            "w1 = (s8)w2",
		"lock cmpxchg32 [%r10-8], %r1": "w0 = cmpxchg32_32(r10 - 0x8, w0, w1)",
		"sdiv %r1, %r2":                "r1 s/= r2",
		"call 5":                       "call 0x5",
	}
	for src, want := range tests {
		prog, err := Assemble(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if got := prog[0].String(); got != want {
			t.Errorf("%s: String = %q, want %q", src, got, want)
		}
	}
}

func TestAssembleErrors(t *testing.T) {
	tests := []struct{ name, src, want string }{
		{"mnemonic", "ldxq %r0, [%r1+2]", "invalid mnemonic"},
		{"mnemonic 2", "frobnicate %r0", "invalid mnemonic"},
		{"register", "mov %r16, 1", "invalid register"},
		{"register bare", "mov r1, 1", "invalid register"},
		{"lock operands", "lock or [%r10-8]", "operands"},
		{"lock op", "lock nand [%r10-8], %r1", "invalid atomic"},
		{"label", "ja NOT_A_LABEL\nexit", "invalid label"},
		{"duplicate label", "a:\na:\nexit", "duplicate label"},
		{"offset hex range", "ldxb %r0, [%r1+0x10000]", "out of 16-bit range"},
		{"offset dec range", "ldxb %r0, [%r1+40000]", "out of 16-bit range"},
		{"imm hex range", "mov %r0, 0x100000000", "out of 32-bit range"},
		{"imm dec range", "mov %r0, 4294967296", "out of 32-bit range"},
		{"imm junk", "mov %r0, banana", "invalid immediate"},
		{"operand count", "mov %r0", "operands"},
		{"exit operand", "exit 1", "operands"},
		{"memory operand", "ldxw %r0, %r1", "invalid memory operand"},
		{"call mode", "call bogus 1", "invalid call mode"},
		{"movsx imm", "movsx832 %r1, 4", "register source"},
		{"swap width", "be17 %r1", "invalid mnemonic"},
		{"bad label line", "a: mov %r0, 1", "malformed label"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Assemble(tc.src)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestErrorLineNumbers(t *testing.T) {
	_, err := Assemble("mov %r0, 1\n\nbogus\nexit")
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error = %v, want line 3", err)
	}
	_, err = Assemble("mov %r0, 1\nja nowhere\nexit")
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error = %v, want line 2", err)
	}
}
