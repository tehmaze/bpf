//go:build linux

package loadcheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleInnerConstantKey reads the value of a lookup in an inner array
// without a check for NULL, with a constant key that is in range.
func TestOracleInnerConstantKey(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	inner := &MapSpec{Name: "inner", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}
	for _, outer := range []MapSpec{
		{Name: "arrmaps", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, Inner: inner},
		{Name: "hashmaps", Type: maps.TypeHashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, Inner: inner},
	} {
		for _, key := range []struct {
			name string
			off  int32
			v    int32
		}{{"0 at fp-8", -8, 0}, {"0 at fp-4", -4, 0}, {"1 at fp-8", -8, 1}} {
			for _, checked := range []bool{false, true} {
				b := &cilB{env: cilEnvNamed("socket_filter")}
				b.emit(ebpf.StW(cR10, -16, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -16),
					ebpf.CallImm(ebpf.HelperMapLookupElem))
				b.exitIf(ebpf.JeqImm(cR0, 0, 0))
				b.emit(ebpf.StW(cR10, int16(key.off), key.v), ebpf.Mov64Reg(cR1, cR0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, key.off),
					ebpf.CallImm(ebpf.HelperMapLookupElem))
				name := outer.Name + ", key " + key.name
				if checked {
					name += ", checked"
					b.exitIf(ebpf.JeqImm(cR0, 0, 0))
				}
				b.emit(ebpf.LdxB(cR0, cR0, 0))
				insns, err := b.build()
				if err != nil {
					t.Fatal(err)
				}
				t.Run(name, func(t *testing.T) {
					cilCheck(t, k, rel, cilCase{helper: "map_lookup_elem", name: name, env: b.env, license: "GPL", maps: []MapSpec{outer}, insns: insns})
				})
			}
		}
	}
}

// TestOracleStackAfterHelper checks what a program may still do with the
// stack bytes that it gave to a helper: use a stored zero as a known zero,
// and use a spilled context. The helper is one that reads
// (bpf_csum_diff) or one that fills (bpf_skb_load_bytes) the 8 bytes at fp-16,
// or at fp-16 or fp-8 when the offset is variable.
func TestOracleStackAfterHelper(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	val := MapSpec{Name: "one", Type: maps.TypeArray, KeySize: 4, ValueSize: 1, MaxEntries: 1}
	stores := []struct {
		name string
		at   []ebpf.Instruction // what fp-16 holds
		ctx  bool
	}{
		{"zero", []ebpf.Instruction{ebpf.StDW(cR10, -16, 0)}, false},
		{"zero from a register", []ebpf.Instruction{ebpf.Mov64Imm(cR7, 0), ebpf.StxDW(cR10, cR7, -16)}, false},
		{"zero words", []ebpf.Instruction{ebpf.StW(cR10, -16, 0), ebpf.StW(cR10, -12, 0)}, false},
		{"context", []ebpf.Instruction{ebpf.StxDW(cR10, cR6, -16)}, true},
	}
	for _, s := range stores {
		for _, fills := range []bool{false, true} {
			for _, where := range []string{"at fp-16", "at fp-16 or fp-8", "at fp-16 or fp-8, fp-8 not written"} {
				b := &cilB{env: cilEnvNamed("sched_cls")}
				b.emit(ebpf.Mov64Reg(cR6, cR1))
				b.emit(s.at...)
				if where != "at fp-16 or fp-8, fp-8 not written" {
					b.emit(ebpf.StDW(cR10, -8, 0))
				}
				b.emit(ebpf.Mov64Reg(cR8, cR10), ebpf.Add64Imm(cR8, -16))
				if where != "at fp-16" {
					b.emit(ebpf.LdxW(cR3, cR6, 0), ebpf.And64Imm(cR3, 8), ebpf.Add64Reg(cR8, cR3))
				}
				name := "read by the helper "
				if fills {
					name = "filled by the helper "
					b.emit(ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Reg(cR3, cR8), ebpf.Mov64Imm(cR4, 8),
						ebpf.CallImm(ebpf.HelperSkbLoadBytes))
				} else {
					b.emit(ebpf.Mov64Reg(cR1, cR8), ebpf.Mov64Imm(cR2, 8), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Imm(cR4, 0), ebpf.Mov64Imm(cR5, 0),
						ebpf.CallImm(ebpf.HelperCsumDiff))
				}
				for _, use := range []string{"not used", "used", "low byte used"} {
					c := &cilB{env: b.env}
					before, err := b.a.Assemble()
					if err != nil {
						t.Fatal(err)
					}
					c.emit(before...)
					switch {
					case use == "not used":
					case s.ctx && use == "used":
						c.emit(ebpf.LdxDW(cR1, cR10, -16), ebpf.LdxW(cR0, cR1, 0))
					case s.ctx:
						continue
					default:
						ld := ebpf.LdxDW(cR7, cR10, -16)
						if use == "low byte used" {
							ld = ebpf.LdxB(cR7, cR10, -16)
						}
						c.emit(ld, ebpf.LdMapValue(cR1, 0, 0), ebpf.Add64Reg(cR1, cR7), ebpf.LdxB(cR0, cR1, 0))
					}
					insns, err := c.build()
					if err != nil {
						t.Fatal(err)
					}
					full := s.name + " " + name + where + ", " + use
					t.Run(full, func(t *testing.T) {
						cilCheck(t, k, rel, cilCase{helper: "stack", name: full, env: b.env, license: "GPL", maps: []MapSpec{val}, insns: insns})
					})
				}
			}
		}
	}
}

// TestOracleZeroPartlyOverwritten stores zeros at fp-8, overwrites a part of
// them, and uses what is left as a known zero: the offset into a map value
// of one byte.
func TestOracleZeroPartlyOverwritten(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	val := MapSpec{Name: "one", Type: maps.TypeArray, KeySize: 4, ValueSize: 1, MaxEntries: 1}
	random := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(cR8, cR0)}
	stores := []struct {
		name string
		in   []ebpf.Instruction
	}{
		{"double word", []ebpf.Instruction{ebpf.StDW(cR10, -8, 0)}},
		{"double word from a register", []ebpf.Instruction{ebpf.Mov64Imm(cR7, 0), ebpf.StxDW(cR10, cR7, -8)}},
		{"two words", []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StW(cR10, -4, 0)}},
		{"two words from the top", []ebpf.Instruction{ebpf.StW(cR10, -4, 0), ebpf.StW(cR10, -8, 0)}},
		{"eight bytes", []ebpf.Instruction{ebpf.StB(cR10, -8, 0), ebpf.StB(cR10, -7, 0), ebpf.StB(cR10, -6, 0), ebpf.StB(cR10, -5, 0),
			ebpf.StB(cR10, -4, 0), ebpf.StB(cR10, -3, 0), ebpf.StB(cR10, -2, 0), ebpf.StB(cR10, -1, 0)}},
	}
	overs := []struct {
		name string
		in   []ebpf.Instruction
	}{
		{"nothing", nil},
		{"byte 0 with 1", []ebpf.Instruction{ebpf.StB(cR10, -8, 1)}},
		{"byte 0 with 0", []ebpf.Instruction{ebpf.StB(cR10, -8, 0)}},
		{"byte 0 with a random value", append(append([]ebpf.Instruction{}, random...), ebpf.StxB(cR10, cR8, -8))},
		{"word 0 with a random value", append(append([]ebpf.Instruction{}, random...), ebpf.StxW(cR10, cR8, -8))},
		{"byte 7 with 1", []ebpf.Instruction{ebpf.StB(cR10, -1, 1)}},
		{"word 1 with 1", []ebpf.Instruction{ebpf.StW(cR10, -4, 1)}},
	}
	loads := []struct {
		name string
		in   ebpf.Instruction
	}{
		{"double word", ebpf.LdxDW(cR9, cR10, -8)}, {"word 0", ebpf.LdxW(cR9, cR10, -8)}, {"word 1", ebpf.LdxW(cR9, cR10, -4)},
		{"byte 1", ebpf.LdxB(cR9, cR10, -7)}, {"byte 4", ebpf.LdxB(cR9, cR10, -4)}, {"byte 7", ebpf.LdxB(cR9, cR10, -1)},
	}
	for _, s := range stores {
		for _, o := range overs {
			for _, l := range loads {
				insns := append(append(append([]ebpf.Instruction{}, s.in...), o.in...), l.in, ebpf.LdMapValue(cR1, 0, 0),
					ebpf.Add64Reg(cR1, cR9), ebpf.LdxB(cR0, cR1, 0), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
				name := "zero " + s.name + ", over " + o.name + ", load " + l.name
				// Linux 7.1 alone keeps the upper zeros of a double word when
				// a helper call comes before the store over the lower half.
				stricter := k.Major == 7 && k.Minor == 1 && s.name != "eight bytes" && strings.Contains(o.name, "random")
				// Linux 5.10 to 6.1 keep the zeros next to a value about which
				// nothing is known. The verifier forgets them on purpose
				// (stackOpts.forgetZeros).
				if k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
					stricter = strings.Contains(o.name, "random")
				}
				t.Run(name, func(t *testing.T) {
					cilCheck(t, k, rel, cilCase{helper: "zero", name: name, env: cilEnvNamed("sched_cls"), license: "GPL",
						maps: []MapSpec{val}, insns: insns, stricter: stricter})
				})
			}
		}
	}
}

// TestOracleLockOfTwoLookups takes the spin lock of an array value through one
// lookup of a constant key and releases it through another.
func TestOracleLockOfTwoLookups(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	look := func(dst uint8) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(cR0, 0, 2), ebpf.Mov64Imm(cR0, 0), ebpf.Exit(), ebpf.Mov64Reg(ebpf.Register(dst), cR0)}
	}
	direct := []ebpf.Instruction{ebpf.LdMapValue(cR7, 0, 0)}
	call := func(r uint8, id int32) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.Mov64Reg(cR1, ebpf.Register(r)), ebpf.CallImm(id)}
	}
	for _, c := range []struct {
		name           string
		second         []ebpf.Instruction
		locked, opened uint8
	}{
		{"same lookup", look(7), 6, 6}, {"two lookups", look(7), 6, 7}, {"lookup and direct value", direct, 6, 7}, {"direct value twice", direct, 7, 7},
	} {
		t.Run(c.name, func(t *testing.T) {
			var insns []ebpf.Instruction
			for _, part := range [][]ebpf.Instruction{look(6), c.second, call(c.locked, ebpf.HelperSpinLock), call(c.opened, ebpf.HelperSpinUnlock),
				{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}} {
				insns = append(insns, part...)
			}
			res, err := LoadEBPF(ProgramSpec{Type: ProgSchedCLS, Name: "two_locks", Instructions: insns, BTF: spinLockBTF(), License: "GPL",
				Maps: []MapSpec{{Name: "locked", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, BTFKey: 1, BTFValue: 3}}})
			if err != nil {
				t.Fatal(err)
			}
			if !res.Loaded && (res.BTF != BTFUsed || strings.Contains(res.Log, "unknown func")) {
				t.Skipf("Linux %s has no bpf_spin_lock", rel)
			}
			_, err = verifier.Verify(&verifier.Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true, Maps: []verifier.MapSpec{
				{Name: "locked", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true}}}, verifier.WithKernel(k))
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				t.Logf("CILH spin_lock %s [%s] accepts=%v, not judged: %v; %s", rel, c.name, res.Loaded, err, tailLog(res.Log, 2))
			case (err == nil) != res.Loaded:
				t.Errorf("CILH spin_lock %s [%s] accepts=%v, DISAGREE the verifier says %v; %s", rel, c.name, res.Loaded, errOrOK(err), tailLog(res.Log, 2))
			default:
				t.Logf("CILH spin_lock %s [%s] accepts=%v, agreed: %v; %s", rel, c.name, res.Loaded, errOrOK(err), tailLog(res.Log, 2))
			}
		})
	}
}
