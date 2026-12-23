package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// jumpTable is the map of a jump table with the given entries.
func jumpTable(entries ...uint32) MapSpec {
	return MapSpec{Name: ".jumptables", Type: maps.TypeInsnArray, KeySize: 4, ValueSize: maps.InsnArraySize,
		MaxEntries: uint32(len(entries)), Frozen: true, JumpTable: entries}
}

// jtLoad loads the entry at off of the jump table, in slots 0 to 3.
func jtLoad(off int32, dst ebpf.Register) []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.LdMapValue(dst, 0, 0), ebpf.Add64Imm(dst, off), ebpf.LdxDW(dst, dst, 0)}
}

// gotoxCase is a program with one jump table. want is empty for a program
// that is accepted, "not implemented" for one that is left open, else a part
// of the message.
type gotoxCase struct {
	name   string
	kernel string
	insns  []ebpf.Instruction
	tables []MapSpec
	opts   []Option
	want   string

	// kind is the kind of the rejection, when it is to be checked.
	kind Kind

	// typ is the program type, socket filter when unset.
	typ progs.Type
}

func seq(parts ...[]ebpf.Instruction) []ebpf.Instruction {
	var out []ebpf.Instruction
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func runGotoxCases(t *testing.T, cases []gotoxCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			typ := tc.typ
			if typ == progs.TypeUnspec {
				typ = progs.TypeSocketFilter
			}
			p := callbackFuncs(&Program{Instructions: tc.insns, Type: typ, GPL: true, Maps: tc.tables})
			opts := tc.opts
			if tc.kernel != "" {
				opts = append(opts, WithKernel(kernelOf(t, tc.kernel)))
			}
			_, err := Verify(p, opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil:
				t.Fatalf("accepted, want %q", tc.want)
			case tc.want == "not implemented":
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case errors.Is(err, ErrNotImplemented):
				t.Fatalf("not judged (%v), want %q", err, tc.want)
			case !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %q, want it to contain %q", err, tc.want)
			}
			var e *Error
			if tc.kind != KindOther && errors.As(err, &e) && e.Kind != tc.kind {
				t.Fatalf("kind %v, want %v", e.Kind, tc.kind)
			}
		})
	}
}

// okProg is the program of the selftest jump_table_ok: slots 0 to 8, a table
// of the entries 5 and 7.
func okProg(load []ebpf.Instruction) []ebpf.Instruction {
	return seq(load, ins(ebpf.Gotox(r0)), ins(ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit()))
}

func TestGotoxVerdicts(t *testing.T) {
	two := []MapSpec{jumpTable(5, 7)}
	runGotoxCases(t, []gotoxCase{
		{name: "entry loaded and jumped to", insns: okProg(jtLoad(8, r0)), tables: two},
		{name: "entry loaded and jumped to on 6.19", kernel: "6.19", insns: okProg(jtLoad(8, r0)), tables: two},
		{name: "first entry", insns: okProg(jtLoad(0, r0)), tables: two},
		{name: "any register", insns: seq(jtLoad(8, r0)[:2], ins(ebpf.LdxDW(r7, r0, 0), ebpf.Gotox(r7), ebpf.Mov64Imm(r0, 0),
			ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: two},
		{name: "added and subtracted offsets", insns: okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Sub64Imm(r0, 24),
			ebpf.Add64Imm(r0, 32), ebpf.LdxDW(r0, r0, 0))), tables: []MapSpec{jumpTable(6, 8)}},
		{name: "entries that repeat", insns: okProg(jtLoad(8, r0)), tables: []MapSpec{jumpTable(5, 7, 5, 7, 5, 7)}},
		{name: "not before 6.19", kernel: "6.18", insns: okProg(jtLoad(8, r0)), tables: two, want: "indirect jump", kind: KindUnsupported},
		{name: "reserved source register", insns: seq(jtLoad(8, r0), ins(ebpf.Instruction{Op: ebpf.OpGotox, Dst: r0, Src: r1},
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: two,
			want: "BPF_JA|BPF_X uses reserved fields"},
		{name: "reserved offset", insns: seq(jtLoad(8, r0), ins(ebpf.Instruction{Op: ebpf.OpGotox, Dst: r0, Off: 1},
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: two,
			want: "BPF_JA|BPF_X uses reserved fields"},
		{name: "reserved immediate", insns: seq(jtLoad(8, r0), ins(ebpf.Instruction{Op: ebpf.OpGotox, Dst: r0, Imm: 1},
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: two,
			want: "BPF_JA|BPF_X uses reserved fields"},
		{name: "scalar target", insns: seq(jtLoad(8, r0), ins(ebpf.Mov64Imm(r1, 42), ebpf.Gotox(r1), ebpf.Mov64Imm(r0, 0),
			ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: []MapSpec{jumpTable(6, 8)},
			want: "R1 has type scalar, expected PTR_TO_INSN"},
		{name: "no jump table", insns: ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 1), ebpf.Exit()),
			want: "no jump tables found for subprog starting at 0"},
		{name: "read of a byte", insns: okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Add64Imm(r0, 8), ebpf.LdxB(r0, r0, 0))),
			tables: two, want: "Invalid read of 1 bytes from insn_array"},
		{name: "read of a half", insns: okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Add64Imm(r0, 8), ebpf.LdxH(r0, r0, 0))),
			tables: two, want: "Invalid read of 2 bytes from insn_array"},
		{name: "read of a word", insns: okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Add64Imm(r0, 8), ebpf.LdxW(r0, r0, 0))),
			tables: two, want: "Invalid read of 4 bytes from insn_array"},
		{name: "misaligned read", insns: okProg(jtLoad(1, r0)), tables: two, want: "misaligned value access"},
		{name: "read past the entries", insns: okProg(jtLoad(24, r0)), tables: two, want: "invalid access to map value"},
		{name: "read before the entries", insns: okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Sub64Imm(r0, 24), ebpf.LdxDW(r0, r0, 0))),
			tables: two, want: "invalid access to map value"},
		{name: "read at a variable offset", insns: okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxW(r1, r10, -4),
			ebpf.And64Imm(r1, 8), ebpf.Add64Reg(r0, r1), ebpf.LdxDW(r0, r0, 0))), tables: two, want: "not implemented"},
		{name: "write", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Add64Imm(r0, 8), ebpf.Mov64Imm(r1, 0xbeef),
			ebpf.StxDW(r0, r1, 0), ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit())),
			tables: []MapSpec{jumpTable(6, 8)}, want: "write into map forbidden"},
		{name: "map that is not frozen", insns: okProg(jtLoad(8, r0)), tables: []MapSpec{func() MapSpec {
			m := jumpTable(5, 7)
			m.Frozen = false
			return m
		}()}, want: "not implemented"},
		{name: "unprivileged", insns: okProg(jtLoad(8, r0)), tables: two, opts: []Option{WithUnprivileged()}, want: "not implemented"},
		{name: "entry that is no instruction", insns: okProg(jtLoad(8, r0)), tables: []MapSpec{jumpTable(5, 99)}, want: "not implemented"},
		{name: "entry in the second slot of a load", insns: seq(jtLoad(8, r0), ins(ebpf.Gotox(r0), ebpf.LdImm64(r1, 7), ebpf.Mov64Imm(r0, 1), ebpf.Exit())),
			tables: []MapSpec{jumpTable(5, 6)}, want: "not implemented"},
		{name: "entry outside the subprogram", insns: seq(jtLoad(8, r0), ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Imm(r0, 1), ebpf.CallRel(1), ebpf.Exit(), ebpf.Mov32Imm(r0, 0), ebpf.Exit())),
			tables: []MapSpec{jumpTable(5, 7, 10)}, want: "jump table for insn 4 points outside of the subprog [0,10]"},
		{name: "code only the fall-through reaches", insns: seq(jtLoad(8, r0), ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: []MapSpec{jumpTable(6, 6)}, want: "not implemented"},
		{name: "gotox that ends the program on 6.19", kernel: "6.19", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0),
			ebpf.JA(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Gotox(r0))), tables: []MapSpec{jumpTable(4)},
			want: "jump out of range from insn 6 to 7"},
		{name: "gotox that ends the program on 7.2", kernel: "7.2", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0),
			ebpf.JA(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Gotox(r0))), tables: []MapSpec{jumpTable(4)},
			want: "jump out of range from insn 6 to 7"},
		{name: "gotox that ends the program on 7.3", kernel: "7.3", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0),
			ebpf.JA(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Gotox(r0))), tables: []MapSpec{jumpTable(4)}},
		{name: "gotox that ends a subprogram on 6.19", kernel: "6.19", insns: seq(ins(ebpf.CallRel(2), ebpf.CallRel(8), ebpf.Exit(),
			ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0), ebpf.JA(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Gotox(r0),
			ebpf.Mov32Imm(r0, 0), ebpf.Exit())), tables: []MapSpec{jumpTable(7)}, want: "jump out of range from insn 9 to 10"},
		{name: "gotox that ends a subprogram on 7.3", kernel: "7.3", insns: seq(ins(ebpf.CallRel(2), ebpf.CallRel(8), ebpf.Exit(),
			ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0), ebpf.JA(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Gotox(r0),
			ebpf.Mov32Imm(r0, 0), ebpf.Exit())), tables: []MapSpec{jumpTable(7)}},
		{name: "entry spilled and filled on 7.2", kernel: "7.2", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0),
			ebpf.StxDW(r10, r0, -8), ebpf.LdxDW(r0, r10, -8), ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())),
			tables: []MapSpec{jumpTable(6)}, want: "R0 has type scalar, expected PTR_TO_INSN"},
		{name: "entry spilled and filled on 6.19", kernel: "6.19", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0),
			ebpf.StxDW(r10, r0, -8), ebpf.LdxDW(r0, r10, -8), ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())),
			tables: []MapSpec{jumpTable(6)}, want: "R0 has type scalar, expected PTR_TO_INSN"},
		{name: "entry spilled and filled on 7.3", kernel: "7.3", insns: seq(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.LdxDW(r0, r0, 0),
			ebpf.StxDW(r10, r0, -8), ebpf.LdxDW(r0, r10, -8), ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())),
			tables: []MapSpec{jumpTable(6)}},
		{name: "entry returned", insns: seq(jtLoad(8, r0), ins(ebpf.Exit())), tables: []MapSpec{jumpTable(0)},
			want: "not implemented"},
		{name: "jump table with a missing entry", insns: okProg(jtLoad(8, r0)), tables: []MapSpec{func() MapSpec {
			m := jumpTable(5, 7)
			m.MaxEntries = 3
			return m
		}()}, want: "not implemented"},
		{name: "jump table read without a gotox, unprivileged", insns: seq(jtLoad(8, r0), ins(ebpf.Mov64Imm(r0, 0), ebpf.Exit())),
			tables: two, opts: []Option{WithUnprivileged()}, want: "not implemented"},
		{name: "ordinary map value next to a jump table", insns: seq(ins(ebpf.LdMapValue(r1, 1, 0), ebpf.Mov64Imm(r1, 0)), okProg(jtLoad(8, r0))),
			tables: []MapSpec{jumpTable(8, 10), {Name: "data", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Frozen: false}}},
		{name: "table loaded by index", insns: okProg(ins(ebpf.Instruction{Op: ebpf.OpLdImm64, Dst: r0, Src: ebpf.PseudoMapIdxValue, Imm: 0},
			ebpf.Add64Imm(r0, 8), ebpf.LdxDW(r0, r0, 0))), tables: two},
		{name: "entry before the subprogram", insns: ins(
			ebpf.CallRel(1), ebpf.Exit(), // 0, 1
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r1, r6, 0), ebpf.Gotox(r1), // 2 to 5
			ebpf.Mov64Imm(r0, 0), ebpf.Exit()), // 6, 7
			tables: []MapSpec{jumpTable(0, 6)}, want: "jump table for insn 5 points outside of the subprog [2,8]"},
		{name: "entry that loops back", insns: seq(jtLoad(0, r0), ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())),
			tables: []MapSpec{jumpTable(0, 5)}, want: "not implemented"},
		{name: "arithmetic on an entry", insns: seq(jtLoad(8, r0), ins(ebpf.Add64Imm(r0, 8), ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: []MapSpec{jumpTable(6, 8)}, want: "not implemented"},
		{name: "table read past the first 16 bytes", insns: okProg(jtLoad(16, r0)), tables: []MapSpec{jumpTable(5, 7, 5, 7)}, want: "not implemented"},
		{name: "table of one entry read at its second slot", insns: okProg(jtLoad(8, r0)), tables: []MapSpec{jumpTable(5)}, want: "not implemented"},
		{name: "table read past the end of a long table", insns: okProg(jtLoad(32, r0)), tables: []MapSpec{jumpTable(5, 7, 5, 7)}, want: "invalid access"},
	})
}

// TestGotoxTargetsAllWalked checks that a program is judged on every entry of
// the table, not only the one its index picks: the entry that the program
// never takes holds a read of an uninitialised register.
func TestGotoxTargetsAllWalked(t *testing.T) {
	runGotoxCases(t, []gotoxCase{
		{name: "every entry is sound", insns: seq(jtLoad(0, r0), ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Imm(r0, 1), ebpf.Exit())), tables: []MapSpec{jumpTable(5, 7)}},
		{name: "an entry reads an uninitialised register", insns: seq(jtLoad(0, r0), ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Reg(r0, r5), ebpf.Exit())), tables: []MapSpec{jumpTable(5, 7)}, want: "R5 !read_ok"},
		{name: "an entry in the middle of a repeated table", insns: seq(jtLoad(0, r0), ins(ebpf.Gotox(r0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Reg(r0, r5), ebpf.Exit())), tables: []MapSpec{jumpTable(5, 5, 7, 5)}, want: "R5 !read_ok"},
	})
}

// TestGotoxRuns runs the accepted programs in the VM, which faults on a jump
// that leaves the program.
func TestGotoxRuns(t *testing.T) {
	for _, tc := range []struct {
		name  string
		insns []ebpf.Instruction
		slots []uint32
		want  uint64
	}{
		{"second entry", okProg(jtLoad(8, r0)), []uint32{5, 7}, 1},
		{"first entry", okProg(jtLoad(0, r0)), []uint32{5, 7}, 0},
		{"added and subtracted", okProg(ins(ebpf.LdMapValue(r0, 0, 0), ebpf.Sub64Imm(r0, 24), ebpf.Add64Imm(r0, 32), ebpf.LdxDW(r0, r0, 0))), []uint32{6, 8}, 1},
		{"repeated entries", okProg(jtLoad(8, r0)), []uint32{5, 7, 5, 7, 5, 7}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tables := make([]MapSpec, 1)
			tables[0] = jumpTable(tc.slots...)
			p := &Program{Instructions: tc.insns, Type: progs.TypeSocketFilter, GPL: true, Maps: tables}
			if _, err := Verify(p); err != nil {
				t.Fatalf("rejected: %v", err)
			}
			vm, err := ebpf.New(tc.insns, ebpf.WithMaps(maps.NewInsnArray(tc.slots...)), ebpf.WithProgramType(progs.TypeSocketFilter))
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.Run(make([]byte, 64))
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if got != tc.want {
				t.Fatalf("returned %d, want %d", got, tc.want)
			}
		})
	}
}

// TestCheckerJumpTable checks that the map a VM holds describes itself to the
// verifier as a frozen jump table.
func TestCheckerJumpTable(t *testing.T) {
	s := mapSpecOf(maps.NewInsnArray(5, 7))
	if s.Type != maps.TypeInsnArray || !s.Frozen || len(s.JumpTable) != 2 || s.JumpTable[1] != 7 {
		t.Fatalf("got %+v", s)
	}
}

func TestGotoxOtherUses(t *testing.T) {
	runGotoxCases(t, []gotoxCase{
		{name: "entries of two tables meet", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdMapValue(r8, 1, 0), // 0 to 3
			ebpf.CallImm(hKtime), ebpf.JneImm(r0, 0, 2), // 4, 5
			ebpf.LdxDW(r7, r6, 0), ebpf.JA(1), // 6, 7
			ebpf.LdxDW(r7, r8, 0),             // 8
			ebpf.Gotox(r7),                    // 9
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(), // 10, 11
			ebpf.Mov64Reg(r0, r5), ebpf.Exit()), // 12, 13
			tables: []MapSpec{jumpTable(10), jumpTable(12)}, want: "R5 !read_ok"},
		{name: "entry in one path and a scalar in the other", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r7, r6, 0), // 0 to 2
			ebpf.CallImm(hKtime), ebpf.JneImm(r0, 0, 1), // 3, 4
			ebpf.JA(1),                         // 5
			ebpf.Mov64Imm(r7, 42),              // 6
			ebpf.Gotox(r7),                     // 7
			ebpf.Mov64Imm(r0, 0), ebpf.Exit()), // 8, 9
			tables: []MapSpec{jumpTable(8)}, want: "R7 has type scalar, expected PTR_TO_INSN"},
		{name: "entry in both paths", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r7, r6, 0),
			ebpf.CallImm(hKtime), ebpf.JneImm(r0, 0, 1),
			ebpf.JA(1),
			ebpf.LdxDW(r7, r6, 0),
			ebpf.Gotox(r7),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(8)}},
		{name: "register copy of an entry", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r7, r6, 0), ebpf.Mov64Reg(r8, r7),
			ebpf.Gotox(r8), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(5)}},
		{name: "entry of another subprogram's table", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r1, r6, 0), // 0 to 2
			ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), // 3 to 5
			ebpf.LdMapValue(r2, 1, 0), ebpf.Gotox(r1), // 6 to 8
			ebpf.Mov64Imm(r0, 0), ebpf.Exit()), // 9, 10
			tables: []MapSpec{jumpTable(4), jumpTable(9)}, want: "not implemented"},
		{name: "table of the subprogram", insns: ins(
			ebpf.CallRel(1), ebpf.Exit(), // 0, 1
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r1, r6, 0), ebpf.Gotox(r1), // 2 to 5
			ebpf.Mov64Imm(r0, 0), ebpf.Exit()), // 6, 7
			tables: []MapSpec{jumpTable(6)}},
		{name: "entry compared with zero", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r7, r6, 0), ebpf.JeqImm(r7, 0, 1),
			ebpf.Mov64Imm(r0, 1), ebpf.Exit()), tables: []MapSpec{jumpTable(0)}, want: "not implemented"},
		{name: "entry as a helper argument", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r1, r6, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.StW(r10, -4, 0), ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(0)}, want: "not implemented"},
		{name: "table as a helper argument", insns: ins(
			ebpf.LdMapValue(r1, 0, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.StW(r10, -4, 0), ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(0)}, want: "not implemented"},
		{name: "table loaded as a map", insns: ins(ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(0)}, want: "not implemented"},
		{name: "table loaded at an offset", insns: ins(ebpf.LdMapValue(r1, 0, 8), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(0, 0)}, want: "not implemented"},
		{name: "entry stored in the map value of a table", insns: ins(
			ebpf.LdMapValue(r6, 0, 0), ebpf.LdxDW(r7, r6, 0), ebpf.StxDW(r6, r7, 8), ebpf.Mov64Imm(r0, 0), ebpf.Exit()),
			tables: []MapSpec{jumpTable(0, 0)}, want: "not implemented"},
	})
}

// TestGotoxTableUpdateAfterNew checks that a jump table changed after the VM
// was created does not lead the program to a target that was not verified.
func TestGotoxTableUpdateAfterNew(t *testing.T) {
	insns := []ebpf.Instruction{
		ebpf.LdMapValue(r1, 0, 0),
		ebpf.LdxDW(r1, r1, 0),
		{Op: ebpf.OpGotox, Dst: r1},
		ebpf.Mov64Imm(r0, 7), // slot 4
		ebpf.Exit(),
		ebpf.Mov64Imm(r0, 9), // slot 6
		ebpf.Exit(),
	}
	table := maps.NewInsnArray(4, 6)
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSocketFilter), ebpf.WithMaps(table), ebpf.WithVerifier(New()))
	if err != nil {
		t.Fatal(err)
	}
	if vm.Unverified() != nil {
		t.Fatal(vm.Unverified())
	}
	for _, slot := range []byte{4, 6, 5, 99} {
		value := make([]byte, maps.InsnArraySize)
		value[0] = slot
		if err := table.Update(make([]byte, 4), value, 0); err != nil {
			t.Fatal(err)
		}
		if got, err := vm.RunRaw(nil, nil); err != nil || got != 7 {
			t.Errorf("entry 0 set to slot %d: returned %d, %v, want 7", slot, got, err)
		}
	}
}
