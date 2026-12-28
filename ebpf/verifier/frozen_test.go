package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// boundedByMap loads the 32-bit word at offset 4 of map 0 and uses it as an
// offset into the 8-byte value of map 1, which is only within bounds when the
// word is known to be small.
func boundedByMap(load ebpf.Instruction) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.LdMapValue(r1, 0, 0), load, ebpf.LdMapValue(r2, 1, 0), ebpf.Add64Reg(r2, r3),
		ebpf.LdxB(r0, r2, 0), ebpf.Exit(),
	}
}

// TestFrozenLoad checks which loads from a map value give a known scalar.
// The kernels' answers are in TestOracleFrozenMapReads of package loadcheck.
func TestFrozenLoad(t *testing.T) {
	const word = 4
	load, sload := ebpf.LdxW(r3, r1, word), ebpf.LdxsB(r3, r1, word)
	ro := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: mapFlagRdonlyProg, Frozen: true,
		Value: []byte{0xff, 0xff, 0xff, 0xff, 7, 0, 0, 0}}
	with := func(f func(m *MapSpec)) MapSpec {
		m := ro
		f(&m)
		return m
	}
	for _, tc := range []struct {
		name   string
		m      MapSpec
		load   ebpf.Instruction
		kernel bpf.KernelVersion
		want   string
	}{
		{name: "frozen and read-only", m: ro, load: load},
		{name: "on 5.4", m: ro, load: load, kernel: bpf.KernelVersion{Major: 5, Minor: 4}},
		{name: "sign-extending", m: ro, load: sload},
		{name: "one too large", m: with(func(m *MapSpec) { m.Value = []byte{0, 0, 0, 0, 8, 0, 0, 0} }), load: load, want: "invalid access to map value, value_size=8 off=8 size=1"},
		{name: "negative", m: with(func(m *MapSpec) { m.Value = []byte{0, 0, 0, 0, 0xff, 0, 0, 0} }), load: sload, want: "min value is negative"},
		{name: "not frozen", m: with(func(m *MapSpec) { m.Frozen = false }), load: load, want: "unbounded memory access"},
		{name: "not read-only", m: with(func(m *MapSpec) { m.Flags = 0 }), load: load, want: "unbounded memory access"},
		{name: "contents not known", m: with(func(m *MapSpec) { m.Value = nil }), load: load, want: "unbounded memory access"},
		{name: "contents short", m: with(func(m *MapSpec) { m.Value = m.Value[:6] }), load: load, want: "unbounded memory access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: boundedByMap(tc.load), Type: progs.TypeKprobe, GPL: true, Maps: []MapSpec{
				tc.m, {Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1},
			}}
			var opts []Option
			if tc.kernel != (bpf.KernelVersion{}) {
				opts = append(opts, WithKernel(tc.kernel))
			}
			_, err := Verify(p, opts...)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestFrozenLoadEntries checks that a load from a frozen read-only array of
// two entries is refused at a constant offset and accepted at a variable one.
func TestFrozenLoadEntries(t *testing.T) {
	for _, variable := range []bool{false, true} {
		insns := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetPrandomU32), ebpf.Mov64Reg(r6, r0), ebpf.And64Imm(r6, 3),
			ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(r0, 0, 1), ebpf.Exit()}
		if variable {
			insns = append(insns, ebpf.Add64Reg(r0, r6))
		}
		insns = append(insns, ebpf.LdxW(r0, r0, 0), ebpf.Exit())
		_, err := Verify(&Program{Instructions: insns, Type: progs.TypeKprobe, GPL: true, Maps: []MapSpec{{
			Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 2, Flags: mapFlagRdonlyProg, Frozen: true, Value: make([]byte, 8),
		}}})
		if (err == nil) != variable || errors.Is(err, ErrNotImplemented) {
			t.Errorf("variable offset %v: %v", variable, err)
		}
	}
}

// TestCheckerFrozenMap checks that the Checker takes the contents of a map as
// known only once it is frozen, and that they cannot change after that.
func TestCheckerFrozenMap(t *testing.T) {
	m, err := maps.New(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: maps.FlagRdonlyProg})
	if err != nil {
		t.Fatal(err)
	}
	a := m.(*maps.Array)
	if err := a.Set(0, []byte{0, 0, 0, 0, 7, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	out := maps.NewArray(8, 1)
	if err := out.Set(0, []byte{0, 0, 0, 0, 0, 0, 0, 42}); err != nil {
		t.Fatal(err)
	}
	load := func() (*ebpf.VM, error) {
		return ebpf.New(boundedByMap(ebpf.LdxW(r3, r1, 4)), ebpf.WithProgramType(progs.TypeKprobe), ebpf.WithMaps(a, out), ebpf.WithVerifier(New()))
	}
	if _, err := load(); err == nil || !strings.Contains(err.Error(), "unbounded memory access") {
		t.Errorf("before the freeze: %v", err)
	}
	if err := a.Freeze(); err != nil {
		t.Fatal(err)
	}
	vm, err := load()
	if err != nil {
		t.Fatalf("after the freeze: %v", err)
	}
	if vm.Unverified() != nil {
		t.Errorf("after the freeze: %v", vm.Unverified())
	}
	// The program was verified with the word 7. The host cannot make it point
	// out of bounds afterwards.
	if err := a.Set(0, []byte{0, 0, 0, 0, 0xff, 0xff, 0, 0}); !errors.Is(err, maps.ErrFrozen) {
		t.Errorf("update of the verified map: %v", err)
	}
	if got, err := vm.RunRaw(nil, nil); err != nil || got != 42 {
		t.Errorf("run: %d, %v", got, err)
	}
}
