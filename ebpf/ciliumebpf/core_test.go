package ciliumebpf

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	cbtf "github.com/cilium/ebpf/btf"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
)

// kernelsTxt lists the pinned kernel series, "version tag digest" per line.
const kernelsTxt = "../../internal/harness/vmrun/kernels.txt"

// cachedKernelBTF returns, per pinned kernel series, the raw vmlinux BTF that
// the harness package internal/harness/kernelbtf extracted into the
// bpf-loadcheck cache. A series whose BTF is not cached is left out; the
// harness is another module, so the cache layout is repeated here.
func cachedKernelBTF(t *testing.T) (versions []string, raw map[string][]byte) {
	t.Helper()
	f, err := os.Open(kernelsTxt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	cache := os.Getenv("BPF_KERNEL_CACHE")
	if cache == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			c = os.TempDir()
		}
		cache = filepath.Join(c, "bpf-loadcheck")
	}
	raw = map[string][]byte{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 3 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		dir := filepath.Join(cache, strings.TrimPrefix(fs[2], "sha256:")[:16]+"-amd64")
		if b, err := os.ReadFile(filepath.Join(dir, "vmlinux.btf")); err == nil {
			versions = append(versions, fs[0])
			raw[fs[0]] = b
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(versions) == 0 {
		t.Skip("no kernel BTF in the bpf-loadcheck cache")
	}
	return versions, raw
}

// coreDisagreements are the places where cilium and the object reader give
// different results, by kernel series and program, with the analysis. Every
// entry must still be needed: a difference that disappears fails the test.
var coreDisagreements = map[string]string{}

// poisonSentinel is the helper ID, and the constant of a poisoned dword load,
// that both loaders write for a relocation without a match.
const poisonSentinel = 0xbad2310

// slots flattens instructions into one token per 8-byte slot, with the poison
// that either loader writes (a call of the sentinel, two of them, or a dword
// load of the sentinel into R10) as "poison", since the loaders choose
// different but equivalent encodings; only the slots must agree.
func slots(insns []ebpf.Instruction) []string {
	var out []string
	for _, ins := range insns {
		poison := (ins.Op == ebpf.OpCall && ins.Imm == poisonSentinel) ||
			(ins.Op == ebpf.OpLdImm64 && ins.Dst == ebpf.R10 && ins.Imm64 == poisonSentinel)
		tok := fmt.Sprintf("%+v", ins)
		if poison {
			tok = "poison"
		}
		out = append(out, tok)
		if ins.Slots() == 2 {
			out = append(out, tok+"/2")
			if poison {
				out[len(out)-1] = "poison"
			}
		}
	}
	return out
}

// fixupView reads the fields of cilium's COREFixup, which has none exported.
type fixupView struct {
	local, target uint64
	poison, skip  bool
}

func viewOf(f cbtf.COREFixup) fixupView {
	v := reflect.ValueOf(f)
	return fixupView{
		local:  v.FieldByName("local").Uint(),
		target: v.FieldByName("target").Uint(),
		poison: v.FieldByName("poison").Bool(),
		skip:   v.FieldByName("skipLocalValidation").Bool(),
	}
}

// applyFixup writes a fixup of cilium into an instruction the way
// [cbtf.COREFixup.Apply] does: it checks that the instruction still holds the
// local value, then sets the offset or constant, and replaces a poisoned
// instruction by a call of the sentinel helper (a dword load of it into R10 for
// a dword load). Apply itself refuses to run outside Linux, where this test
// cannot be told apart from loading a program, so its rules are repeated here
// on top of the computed fixup, which is what is under comparison.
func applyFixup(ins *asm.Instruction, f fixupView) error {
	if f.poison {
		if ins.OpCode.IsDWordLoad() {
			*ins = asm.LoadImm(asm.R10, poisonSentinel, asm.DWord)
		} else {
			*ins = asm.Instruction{OpCode: asm.Call.Op(asm.ImmSource), Constant: poisonSentinel}
		}
		return nil
	}
	switch class := ins.OpCode.Class(); class {
	case asm.LdXClass, asm.StClass, asm.StXClass:
		if !f.skip && int16(f.local) != ins.Offset {
			return fmt.Errorf("offset %d, expected %d", ins.Offset, f.local)
		}
		if f.target > math.MaxInt16 {
			return fmt.Errorf("offset %d exceeds MaxInt16", f.target)
		}
		ins.Offset = int16(f.target)
	case asm.LdClass:
		if !ins.IsConstantLoad(asm.DWord) {
			return errors.New("not a dword-sized immediate load")
		}
		if !f.skip && int64(f.local) != ins.Constant {
			return fmt.Errorf("immediate %d, expected %d", ins.Constant, f.local)
		}
		ins.Constant = int64(f.target)
	case asm.ALUClass, asm.ALU64Class:
		if ins.OpCode.Source() != asm.ImmSource {
			return errors.New("not an immediate source")
		}
		if !f.skip && int64(f.local) != ins.Constant {
			return fmt.Errorf("immediate %d, expected %d", ins.Constant, f.local)
		}
		if f.target > math.MaxInt32 {
			return fmt.Errorf("immediate %d exceeds MaxInt32", f.target)
		}
		ins.Constant = int64(f.target)
	default:
		return fmt.Errorf("invalid class %s", class)
	}
	return nil
}

// TestCOREAgainstCilium relocates core.c with cilium's CO-RE implementation
// against the vmlinux BTF of every cached pinned kernel, without loading
// anything, and compares the patched instructions with what the object reader
// produces for the same BTF. The oracle only covers the little endian
// object: cilium refuses to relocate across byte orders.
func TestCOREAgainstCilium(t *testing.T) {
	const file = "../testdata/object/core.bpfel.o"
	versions, raw := cachedKernelBTF(t)
	used := map[string]bool{}
	defer func() {
		for k := range coreDisagreements {
			if !used[k] && slices.Contains(versions, strings.SplitN(k, "/", 2)[0]) {
				t.Errorf("the known disagreement %s no longer occurs; remove it", k)
			}
		}
	}()
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			ourTarget, err := btf.Parse(raw[v])
			if err != nil {
				t.Fatal(err)
			}
			theirTarget, err := cbtf.LoadSpecFromReader(bytes.NewReader(raw[v]))
			if err != nil {
				t.Fatal(err)
			}
			ours, err := object.LoadFile(file, object.WithTargetBTF(ourTarget))
			if err != nil {
				t.Fatal(err)
			}
			spec, err := cebpf.LoadCollectionSpec(file)
			if err != nil {
				t.Fatal(err)
			}

			records := 0
			for name, ps := range spec.Programs {
				op := ours.Program(name)
				if op == nil {
					t.Errorf("%s: not read by the object reader", name)
					continue
				}
				if v == "5.4" && name == "core_types_and_enums" {
					// The 5.4.296 BTF holds struct task_struct twice, so the
					// target type ID is ambiguous: both loaders reject it.
					if !errors.Is(op.Err, object.ErrCORE) || !strings.Contains(op.Err.Error(), "ambiguous") {
						t.Errorf("%s: object reader err %v, want an ambiguity", name, op.Err)
					}
					if _, err := cbtf.CORERelocate(coreRelos(ps), []*cbtf.Spec{theirTarget}, binary.LittleEndian, spec.Types.TypeID); err == nil {
						t.Errorf("%s: cilium relocated an ambiguous type ID", name)
					}
					continue
				}
				if op.Err != nil {
					t.Errorf("%s: object reader: %v", name, op.Err)
					continue
				}

				var relos []*cbtf.CORERelocation
				var at []int
				for i := range ps.Instructions {
					if r := cbtf.CORERelocationMetadata(&ps.Instructions[i]); r != nil {
						relos = append(relos, r)
						at = append(at, i)
					}
				}
				records += len(relos)
				fixups, err := cbtf.CORERelocate(relos, []*cbtf.Spec{theirTarget}, binary.LittleEndian, spec.Types.TypeID)
				if err != nil {
					if why, ok := coreDisagreements[v+"/"+name]; ok {
						used[v+"/"+name] = true
						t.Logf("%s: cilium: %v (%s)", name, err, why)
						continue
					}
					t.Errorf("%s: cilium cannot relocate: %v; the object reader gave %d fixups", name, err, len(op.CORE))
					continue
				}
				for i, fx := range fixups {
					if err := applyFixup(&ps.Instructions[at[i]], viewOf(fx)); err != nil {
						t.Fatalf("%s: apply %v: %v", name, fx, err)
					}
				}
				theirs, err := FromInstructions(ps.Instructions)
				if err != nil {
					t.Fatal(err)
				}

				a, b := slots(op.Instructions), slots(theirs)
				if len(a) != len(b) {
					t.Errorf("%s: %d slots, cilium has %d", name, len(a), len(b))
					continue
				}
				for i := range a {
					if a[i] != b[i] {
						rec := "no record"
						for j, r := range op.CORE {
							if r.Insn == i {
								rec = fmt.Sprintf("%v of %+v", r.Fixup.Kind, op.CORE[j].Fixup)
							}
						}
						t.Errorf("%s slot %d (%s):\n  object reader: %s\n  cilium:        %s", name, i, rec, a[i], b[i])
					}
				}
			}
			if records == 0 {
				t.Fatal("no CO-RE records found")
			}
			t.Logf("kernel %s: %d records compared", v, records)
		})
	}
}

// coreRelos returns the CO-RE relocations of a program, in instruction order.
func coreRelos(ps *cebpf.ProgramSpec) []*cbtf.CORERelocation {
	var out []*cbtf.CORERelocation
	for i := range ps.Instructions {
		if r := cbtf.CORERelocationMetadata(&ps.Instructions[i]); r != nil {
			out = append(out, r)
		}
	}
	return out
}
