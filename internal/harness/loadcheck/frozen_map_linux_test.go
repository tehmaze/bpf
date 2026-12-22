//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleFrozenMapReads compares the verifier with the kernel on which
// loads from a map value give a known scalar, and which one. Each program
// loads a value and dereferences it as a pointer unless it is the expected
// constant, so it is accepted only when the verifier knows the constant.
func TestOracleFrozenMapReads(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	first := bpf.KernelVersion{Major: 5, Minor: 2}
	if !k.AtLeast(first) {
		t.Skipf("Linux %s has no BPF_F_RDONLY_PROG and no BPF_MAP_FREEZE", rel)
	}
	const (
		r0  = ebpf.R0
		r1  = ebpf.R1
		r2  = ebpf.R2
		r3  = ebpf.R3
		r6  = ebpf.R6
		r10 = ebpf.R10
	)
	value := []byte{0x05, 0x86, 0x07, 0x88, 0x09, 0x8a, 0x0b, 0x8c, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
	word := func(off, size int, signed bool) uint64 {
		var b [8]byte
		copy(b[:], value[off:off+size])
		v := binary.LittleEndian.Uint64(b[:])
		if signed {
			s := 64 - 8*uint(size)
			v = uint64(int64(v<<s) >> s)
		}
		return v
	}
	// known ends a program that has the loaded value in R1.
	known := func(want uint64) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.LdImm64(r2, want), ebpf.Sub64Reg(r1, r2), ebpf.JeqImm(r1, 0, 1), ebpf.LdxB(r0, r1, 0),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		}
	}
	direct := func(off uint32) []ebpf.Instruction { return []ebpf.Instruction{ebpf.LdMapValue(r1, 0, off)} }
	lookup := func(key int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.StW(r10, -4, key), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(r0, 0, 1), ebpf.Exit(), ebpf.Mov64Reg(r1, r0),
		}
	}
	one := func(ins ...ebpf.Instruction) []ebpf.Instruction { return ins }
	arr := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(len(value)), MaxEntries: 1, Elems: [][]byte{value}}
	with := func(flags uint32, freeze bool) MapSpec {
		m := arr
		m.Flags, m.Freeze = flags, freeze
		return m
	}
	ro := with(maps.FlagRdonlyProg, true)
	two := ro
	two.MaxEntries, two.Elems = 2, [][]byte{value, value}
	typed := func(typ maps.Type) MapSpec {
		m := ro
		m.Type = typ
		if typ != maps.TypeArray {
			m.Elems = nil
		}
		return m
	}

	type fcase struct {
		name  string
		m     MapSpec
		insns []ebpf.Instruction
		since bpf.KernelVersion
	}
	var cases []fcase
	add := func(name string, m MapSpec, insns ...[]ebpf.Instruction) {
		cases = append(cases, fcase{name: name, m: m, insns: sysJoin(insns...), since: first})
	}
	for _, s := range []struct {
		size      int
		load, sxt func(dst, src ebpf.Register, off int16) ebpf.Instruction
		acq       func(dst, src ebpf.Register, off int16) ebpf.Instruction
	}{
		{1, ebpf.LdxB, ebpf.LdxsB, ebpf.AtomicLoadAcq8},
		{2, ebpf.LdxH, ebpf.LdxsH, ebpf.AtomicLoadAcq16},
		{4, ebpf.LdxW, ebpf.LdxsW, ebpf.AtomicLoadAcq32},
		{8, ebpf.LdxDW, nil, ebpf.AtomicLoadAcq64},
	} {
		for _, off := range []int{0, 3, 8} {
			n := fmt.Sprintf("size %d at %d", s.size, off)
			add(n, ro, direct(0), one(s.load(r1, r1, int16(off))), known(word(off, s.size, false)))
			add(n+", split offset", ro, direct(uint32(off)), one(ebpf.Add64Imm(r1, 2), s.load(r1, r1, -2)), known(word(off, s.size, false)))
			add(n+", looked up", ro, lookup(0), one(s.load(r1, r1, int16(off))), known(word(off, s.size, false)))
			add(n+", another constant", ro, direct(0), one(s.load(r1, r1, int16(off))), known(word(off, s.size, false)^1))
			if s.sxt != nil {
				add(n+", signed", ro, direct(0), one(s.sxt(r1, r1, int16(off))), known(word(off, s.size, true)))
				add(n+", signed, zero-extended constant", ro, direct(0), one(s.sxt(r1, r1, int16(off))), known(word(off, s.size, false)))
				for i := len(cases) - 2; i < len(cases); i++ {
					cases[i].since = bpf.KernelVersion{Major: 6, Minor: 6}
				}
			}
			if off%s.size == 0 {
				add(n+", load-acquire", ro, direct(0), one(s.acq(r1, r1, int16(off))), known(word(off, s.size, false)))
				cases[len(cases)-1].since = bpf.KernelVersion{Major: 6, Minor: 15}
			}
		}
	}
	load := one(ebpf.LdxW(r1, r1, 0))
	want := known(word(0, 4, false))
	add("read-only, not frozen", with(maps.FlagRdonlyProg, false), direct(0), load, want)
	add("frozen, not read-only", with(0, true), direct(0), load, want)
	add("neither", with(0, false), direct(0), load, want)
	add("beyond the value", ro, direct(0), one(ebpf.LdxW(r1, r1, 13)), want)
	add("before the value", ro, direct(0), one(ebpf.LdxW(r1, r1, -1)), want)
	add("two entries, key 0", two, lookup(0), load, want)
	add("two entries, key 1", two, lookup(1), load, want)
	add("two entries, loaded only", two, lookup(0), load, sysEnd())
	add("two entries, sign-extending load only", two, lookup(0), one(ebpf.LdxsW(r1, r1, 0)), sysEnd())
	cases[len(cases)-1].since = bpf.KernelVersion{Major: 6, Minor: 6}
	add("two entries, variable offset", two, one(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(r6, r0), ebpf.And64Imm(r6, 7)),
		lookup(0), one(ebpf.Add64Reg(r1, r6)), load, sysEnd())
	add("hash", typed(maps.TypeHash), lookup(0), load, want)
	add("hash, loaded only", typed(maps.TypeHash), lookup(0), load, sysEnd())
	add("per-CPU array", typed(maps.TypePerCPUArray), lookup(0), load, want)
	add("per-CPU array, loaded only", typed(maps.TypePerCPUArray), lookup(0), load, sysEnd())
	add("variable offset", ro, one(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(r0, 7)), direct(0),
		one(ebpf.Add64Reg(r1, r0)), load, want)
	add("variable offset, loaded only", ro, one(ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.And64Imm(r0, 7)), direct(0),
		one(ebpf.Add64Reg(r1, r0)), load, sysEnd())
	add("offset loaded from the map", ro, direct(0), one(ebpf.LdxB(r3, r1, 0), ebpf.Add64Reg(r1, r3), ebpf.LdxB(r1, r1, 0)), known(word(5, 1, false)))
	add("spilled", ro, direct(0), load, one(ebpf.StxDW(r10, r1, -8), ebpf.Mov64Imm(r1, 0), ebpf.LdxDW(r1, r10, -8)), want)

	for _, c := range cases {
		if !k.AtLeast(c.since) {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			spec := ProgramSpec{Type: progs.TypeKprobe, License: "GPL", Instructions: c.insns, Maps: []MapSpec{c.m}}
			p, res, err := LoadProgram(spec, WithLogLevel(1))
			if err != nil {
				t.Fatal(err)
			}
			accepts, why := p != nil, ""
			if accepts {
				_ = p.Close()
			} else {
				why = tailLog(res.Log, 2)
			}
			m := verifier.MapSpec{Type: c.m.Type, KeySize: c.m.KeySize, ValueSize: c.m.ValueSize, MaxEntries: c.m.MaxEntries,
				Flags: c.m.Flags, Frozen: c.m.Freeze}
			if len(c.m.Elems) > 0 {
				m.Value = c.m.Elems[0]
			}
			vp := &verifier.Program{Instructions: c.insns, Type: progs.TypeKprobe, GPL: true, Maps: []verifier.MapSpec{m}}
			_, err = verifier.Verify(vp, verifier.WithKernel(k))
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				t.Logf("FROZEN %s accepts=%v, not judged: %v; %s", rel, accepts, err, why)
			case (err == nil) != accepts:
				t.Errorf("FROZEN %s accepts=%v, the verifier says %v; %s", rel, accepts, errOrOK(err), why)
			default:
				t.Logf("FROZEN %s accepts=%v, agreed: %v; %s", rel, accepts, errOrOK(err), why)
			}
		})
	}
}
