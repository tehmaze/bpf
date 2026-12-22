package ebpf

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/internal/testenv"
	"github.com/tehmaze/bpf/kernel"
)

// mainlineOption is the other spelling of [WithKernel].
func mainlineOption(v bpf.KernelVersion) Option { return WithFeatures(kernel.Mainline(v)) }

var updateGolden = flag.Bool("update-withkernel", false, "rewrite testdata/kernel/withkernel.golden")

// oracleTargets are the kernels the equivalence oracle runs: every tag of the
// tables, three releases older than the floor (the error text prints the
// target as given), and one newer than the tables.
func oracleTargets() []bpf.KernelVersion {
	vs := []bpf.KernelVersion{{Major: 3, Minor: 10}, {Major: 4, Minor: 4}, {Major: 4, Minor: 18}}
	vs = append(vs, releases...)
	return append(vs, bpf.KernelVersion{Major: 7, Minor: 9}, bpf.KernelVersion{Major: 9})
}

// oracleHelpers registers helper IDs -2 to 400, so that the helper gate and
// not the helper set decides.
func oracleHelpers() *HelperSet {
	set := NewHelperSet()
	for id := int32(-2); id <= 400; id++ {
		set.Register(id, func(*Call) (uint64, error) { return 0, nil })
	}
	return set
}

// oracleTranscript verifies every instruction feature and every helper ID
// with the option that opt gives for target v, and returns one line per
// program with the error text.
func oracleTranscript(v bpf.KernelVersion, opt func(bpf.KernelVersion) Option) string {
	var b strings.Builder
	line := func(name string, insns []Instruction, opts ...Option) {
		err := Validate(insns, append(opts, opt(v))...)
		_, nerr := New(insns, append(opts, opt(v))...)
		if (err == nil) != (nerr == nil) || (err != nil && err.Error() != nerr.Error()) {
			fmt.Fprintf(&b, "%s: Verify and New differ: %v / %v\n", name, err, nerr)
			return
		}
		if err == nil {
			fmt.Fprintf(&b, "%s: ok\n", name)
			return
		}
		fmt.Fprintf(&b, "%s: %v\n", name, err)
	}
	for _, c := range gateCases() {
		line(featureTable[c.feat].name, c.insns, append(c.opts, WithHelpers(oracleHelpers()))...)
	}
	line("atomic_store_release", prog(movK(R0, 0), AtomicStoreRel8(R10, R1, -1), exit()))
	set := oracleHelpers()
	for id := int32(-2); id <= 400; id++ {
		line(fmt.Sprintf("helper %d", id), prog(movK(R0, 0), callH(id), exit()), WithHelpers(set))
	}
	return b.String()
}

// goldenFull lists the targets whose whole transcript is kept in the golden
// file, for a readable diff; the others are kept as hashes.
var goldenFull = map[string]bool{"3.10": true, "5.4": true, "6.1": true}

// oracleGolden renders the golden file for the option constructor opt.
func oracleGolden(opt func(bpf.KernelVersion) Option) []byte {
	var out bytes.Buffer
	for _, v := range oracleTargets() {
		tr := oracleTranscript(v, opt)
		fmt.Fprintf(&out, "== %v %x\n", v, sha256.Sum256([]byte(tr)))
		if goldenFull[v.String()] {
			out.WriteString(tr)
		}
	}
	return out.Bytes()
}

// TestWithKernelGolden is oracle 2 of the design of phase 13: the answers of
// the old WithKernel, captured to testdata/kernel/withkernel.golden before it
// became sugar for WithFeatures, are what both WithKernel(v) and
// WithFeatures(Mainline(v)) return now, byte for byte, for every tag from 4.19
// to 7.3 (and some targets off the tables), over every instruction feature
// and the helper IDs -2 to 400.
func TestWithKernelGolden(t *testing.T) {
	testenv.SkipUnderRace(t)
	const path = "testdata/kernel/withkernel.golden"
	if *updateGolden {
		if err := os.WriteFile(path, oracleGolden(WithKernel), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, opt := range map[string]func(bpf.KernelVersion) Option{"WithKernel": WithKernel, "WithFeatures": mainlineOption} {
		t.Run(name, func(t *testing.T) {
			got := oracleGolden(opt)
			if bytes.Equal(want, got) {
				return
			}
			wl, gl := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
			for i := 0; i < len(wl) && i < len(gl); i++ {
				if wl[i] != gl[i] {
					t.Fatalf("golden line %d:\n got %s\nwant %s", i+1, gl[i], wl[i])
				}
			}
			t.Fatalf("golden length: got %d lines, want %d", len(gl), len(wl))
		})
	}
}

// stubMap is a map of any type, for the checks of New.
type stubMap struct {
	maps.Map
	typ maps.Type
}

func (m stubMap) Type() maps.Type { return m.typ }

// TestMapTypeOracle checks the map type gate of New against the since tables
// for every map type and every target: WithKernel and WithFeatures(Mainline)
// answer the same, and reject exactly the types that are newer than the
// target.
func TestMapTypeOracle(t *testing.T) {
	exit := prog(movK(R0, 0), exit())
	for _, v := range oracleTargets() {
		floored := v
		if floored.Compare(since.Floor) < 0 {
			floored = since.Floor
		}
		for typ := maps.Type(0); typ < 70; typ++ {
			m := stubMap{typ: typ}
			_, a := New(exit, WithMaps(m), WithKernel(v))
			_, b := New(exit, WithMaps(m), mainlineOption(v))
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Fatalf("%v, map type %v: WithKernel %v, WithFeatures %v", v, typ, a, b)
			}
			row, known := since.ByID(since.MapTypes, int64(typ))
			if !known {
				if a != nil {
					t.Errorf("%v, map type %d is not in the tables, got %v", v, typ, a)
				}
				continue
			}
			if want := floored.Compare(row.Since) < 0; (a != nil) != want {
				t.Errorf("%v, map type %v since %v: err %v", v, typ, row.Since, a)
			}
			if a != nil {
				want := fmt.Sprintf("%v: map 0: map type %v requires kernel %v (target %v)", ErrUnsupportedByKernel, typ, row.Since, v)
				if a.Error() != want || !errors.Is(a, ErrUnsupportedByKernel) {
					t.Errorf("error %q, want %q", a, want)
				}
			}
		}
	}
}

func loadGateProfile(t testing.TB) *kernel.Set {
	t.Helper()
	b, err := os.ReadFile("../kernel/testdata/ebpf-gate.json")
	if err != nil {
		t.Fatal(err)
	}
	var s kernel.Set
	if err := s.UnmarshalJSON(b); err != nil {
		t.Fatal(err)
	}
	return &s
}

// TestFeaturesProfile gates on a hand-built profile that lacks the signed
// division (an instruction set feature), helper 6 (trace_printk), helper 5
// (ktime_get_ns) for socket filters only, and the program array map type. The
// profile marks everything it does not name Unknown.
func TestFeaturesProfile(t *testing.T) {
	fs := loadGateProfile(t)
	set := oracleHelpers()
	sdiv := prog(movK(R0, 0), Instruction{Op: Opcode(ClassALU64) | Opcode(ALUDiv) | Opcode(SourceX), Dst: R1, Src: R2, Off: 1}, exit())
	call := func(id int32) []Instruction { return prog(movK(R0, 0), callH(id), exit()) }
	cases := []struct {
		name   string
		insns  []Instruction
		opts   []Option
		strict bool
		want   string // "" accepts
	}{
		{name: "sdiv absent", insns: sdiv, want: "pc 1: ebpf: unsupported by the target kernel: signed division or modulo is absent from ebpf-gate"},
		{name: "ISA present", insns: prog(movK(R0, 0), atomicOp(SizeDW, AtomicXchg, R10, R1, -8), exit())},
		{name: "ISA unknown", insns: prog(movK(R0, 0), MayGoto(0), exit())},
		{name: "ISA unknown strict", insns: prog(movK(R0, 0), MayGoto(0), exit()), strict: true, want: "pc 1: ebpf: unsupported by the target kernel: may_goto was not measured on ebpf-gate"},
		{name: "helper absent", insns: call(6), opts: []Option{WithProgramType(progs.TypeKprobe)}, want: "pc 1: ebpf: unsupported by the target kernel: helper bpf_trace_printk is absent from ebpf-gate"},
		{name: "helper absent, no type", insns: call(6), want: "pc 1: ebpf: unsupported by the target kernel: helper bpf_trace_printk is absent from ebpf-gate"},
		{name: "helper global only", insns: call(5)},
		{name: "helper per type ok", insns: call(5), opts: []Option{WithProgramType(progs.TypeKprobe)}},
		{name: "helper per type absent", insns: call(5), opts: []Option{WithProgramType(progs.TypeSocketFilter)}, want: "pc 1: ebpf: unsupported by the target kernel: helper bpf_ktime_get_ns is not callable from socket_filter on ebpf-gate"},
		{name: "other helper on that type", insns: call(1), opts: []Option{WithProgramType(progs.TypeSocketFilter)}},
		// The per-type data comes from programs that do not sleep: a
		// sleepable one gets the global answer.
		{name: "helper per type absent, sleepable", insns: call(5), opts: []Option{WithProgramType(progs.TypeSocketFilter), WithLoadInfo(LoadInfo{Flags: 1 << 4})}},
		{name: "absent program type, sleepable", insns: call(1), opts: []Option{WithProgramType(progs.TypeSchedACT), WithLoadInfo(LoadInfo{Flags: 1 << 4})}, want: "pc 1: ebpf: unsupported by the target kernel: helper bpf_map_lookup_elem is not callable from sched_act on ebpf-gate"},
		{name: "absent program type", insns: call(1), opts: []Option{WithProgramType(progs.TypeSchedACT)}, want: "pc 1: ebpf: unsupported by the target kernel: helper bpf_map_lookup_elem is not callable from sched_act on ebpf-gate"},
		{name: "helper unknown to the profile", insns: call(300)},
		{name: "helper unknown strict", insns: call(300), strict: true, want: "pc 1: ebpf: unsupported by the target kernel: helper 300 was not measured on ebpf-gate"},
		{name: "no program type needed without calls", insns: prog(movK(R0, 0), exit()), opts: []Option{WithProgramType(progs.TypeSchedACT)}},
		{name: "type unknown strict falls back", insns: call(1), strict: true, opts: []Option{WithProgramType(progs.TypeXDP)}},
		{name: "helper unknown with type strict", insns: call(300), strict: true, opts: []Option{WithProgramType(progs.TypeXDP)}, want: "pc 1: ebpf: unsupported by the target kernel: helper 300 was not measured for xdp programs on ebpf-gate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := append([]Option{WithHelpers(set), WithFeatures(fs)}, c.opts...)
			if c.strict {
				opts = append(opts, WithStrictFeatures())
			}
			for name, run := range map[string]func() error{
				"Verify": func() error { return Validate(c.insns, opts...) },
				"New":    func() error { _, err := New(c.insns, opts...); return err },
			} {
				err := run()
				if c.want == "" {
					if err != nil {
						t.Errorf("%s: %v", name, err)
					}
					continue
				}
				if err == nil || err.Error() != c.want || !errors.Is(err, ErrUnsupportedByKernel) {
					t.Errorf("%s: err = %v, want %q", name, err, c.want)
				}
			}
		})
	}
}

// TestFeaturesProfileExact checks that the profile rejects exactly what it
// removes: with every helper ID and every instruction of the gate cases, the
// rejected set is the removed one (and what the profile leaves Unknown stays
// allowed).
func TestFeaturesProfileExact(t *testing.T) {
	fs := loadGateProfile(t)
	set := oracleHelpers()
	var rejected []string
	for id := int32(-2); id <= 400; id++ {
		err := Validate(prog(movK(R0, 0), callH(id), exit()), WithHelpers(set), WithFeatures(fs))
		if err != nil {
			rejected = append(rejected, fmt.Sprint(id))
		}
	}
	if want := []string{"6"}; !slices.Equal(rejected, want) {
		t.Errorf("helpers rejected: %v, want %v", rejected, want)
	}
	rejected = nil
	for id := int32(-2); id <= 400; id++ {
		err := Validate(prog(movK(R0, 0), callH(id), exit()), WithHelpers(set), WithFeatures(fs), WithProgramType(progs.TypeSocketFilter))
		if err != nil {
			rejected = append(rejected, fmt.Sprint(id))
		}
	}
	if want := []string{"5", "6"}; !slices.Equal(rejected, want) {
		t.Errorf("helpers rejected for socket filters: %v, want %v", rejected, want)
	}
	rejected = nil
	for _, c := range gateCases() {
		if err := Validate(c.insns, append(c.opts, WithHelpers(set), WithFeatures(fs))...); errors.Is(err, ErrUnsupportedByKernel) {
			rejected = append(rejected, featureNames[c.feat])
		}
	}
	if want := []string{"sdiv"}; !slices.Equal(rejected, want) {
		t.Errorf("instruction features rejected: %v, want %v", rejected, want)
	}
	for typ := maps.Type(0); typ < 40; typ++ {
		_, err := New(prog(movK(R0, 0), exit()), WithMaps(stubMap{typ: typ}), WithFeatures(fs))
		if want := typ == maps.TypeProgArray; (err != nil) != want {
			t.Errorf("map type %v: err = %v", typ, err)
		}
	}
	_, err := New(prog(movK(R0, 0), exit()), WithMaps(stubMap{typ: maps.TypeHash}, stubMap{typ: maps.TypePerfEventArray}), WithFeatures(fs), WithStrictFeatures())
	if want := "ebpf: unsupported by the target kernel: map 1: map type perf_event_array was not measured on ebpf-gate"; err == nil || err.Error() != want {
		t.Errorf("strict map: %v, want %q", err, want)
	}
	_, err = New(prog(movK(R0, 0), exit()), WithMaps(stubMap{typ: maps.TypeProgArray}), WithFeatures(fs))
	if want := "ebpf: unsupported by the target kernel: map 0: map type prog_array is absent from ebpf-gate"; err == nil || err.Error() != want {
		t.Errorf("absent map: %v, want %q", err, want)
	}
}

// TestMainlineProgramType checks the per-type helper gate on mainline sets,
// which have no per-type data: the answer is the global one, and a program
// type that the release lacks rejects every helper with its own message.
func TestMainlineProgramType(t *testing.T) {
	set := oracleHelpers()
	insns := prog(movK(R0, 0), callH(HelperKtimeGetNS), exit())
	for _, v := range releases {
		a := Validate(insns, WithHelpers(set), WithKernel(v))
		b := Validate(insns, WithHelpers(set), WithKernel(v), WithProgramType(progs.TypeXDP))
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("%v: with a program type %v, without %v", v, b, a)
		}
	}
	err := Validate(insns, WithHelpers(set), WithKernel(mustVersion(t, "6.3")), WithProgramType(progs.TypeNetfilter))
	if want := "pc 1: ebpf: unsupported by the target kernel: program type netfilter requires kernel 6.4 (target 6.3)"; err == nil || err.Error() != want {
		t.Errorf("netfilter on 6.3: %v, want %q", err, want)
	}
	if err := Validate(insns, WithHelpers(set), WithKernel(mustVersion(t, "6.4")), WithProgramType(progs.TypeNetfilter)); err != nil {
		t.Errorf("netfilter on 6.4: %v", err)
	}
	// A strict check against a mainline release: what the tables date is
	// known; what they do not name is not.
	if err := Validate(insns, WithHelpers(set), WithKernel(mustVersion(t, "6.1")), WithStrictFeatures()); err != nil {
		t.Errorf("strict, dated helper: %v", err)
	}
	err = Validate(prog(movK(R0, 0), callH(399), exit()), WithHelpers(set), WithKernel(mustVersion(t, "6.1")), WithStrictFeatures())
	if want := "pc 1: ebpf: unsupported by the target kernel: helper 399 was not measured on mainline-6.1"; err == nil || err.Error() != want {
		t.Errorf("strict, undated helper: %v, want %q", err, want)
	}
}

// TestFeaturesNilAndOrder checks that a nil set restricts nothing, that the
// last of WithKernel and WithFeatures wins, and that a nil option is skipped.
func TestFeaturesNilAndOrder(t *testing.T) {
	insns := prog(movK(R0, 0), gotol(0), exit())
	old := mustVersion(t, "5.0")
	for name, opts := range map[string][]Option{
		"nil":          {WithFeatures(nil), WithStrictFeatures()},
		"kernel, nil":  {WithKernel(old), WithFeatures(nil)},
		"kernel, zero": {WithKernel(old), WithKernel(bpf.KernelVersion{})},
		"nil option":   {nil, WithFeatures(nil)},
	} {
		if err := Validate(insns, opts...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Validate(insns, WithFeatures(nil), WithKernel(old)); !errors.Is(err, ErrUnsupportedByKernel) {
		t.Errorf("nil, kernel: %v", err)
	}
}

// FuzzFeaturesEquivalence checks that WithKernel(v) and
// WithFeatures(Mainline(v)) give the same answer, errors included, for
// Verify and New, with and without maps, and with a program type, which
// changes nothing for a mainline set.
func FuzzFeaturesEquivalence(f *testing.F) {
	f.Add(insnBytes(movK(R0, 0), exit()), uint16(0), false)
	f.Add(insnBytes(callH(HelperKtimeGetNS), exit()), uint16(3), false)
	f.Add(insnBytes(ldMapValue(R1, 0, 8), exit()), uint16(20), true)
	f.Add(insnBytes(atomicOp(SizeDW, AtomicXchg, R10, R1, -8), exit()), uint16(25), false)
	f.Add(insnBytes(gotol(0), MayGoto(0), exit()), uint16(40), true)
	f.Add(insnBytes(AtomicStoreRel8(R10, R1, -1), exit()), uint16(60), false)
	f.Fuzz(func(t *testing.T, data []byte, kv uint16, withMaps bool) {
		insns := insnsFromBytes(data)
		set := NewHelperSet()
		for id := int32(-2); id <= 300; id++ {
			set.Register(id, func(*Call) (uint64, error) { return 0, nil })
		}
		for i := range insns {
			if insns[i].Op == OpCall && insns[i].Src == CallHelper {
				insns[i].Imm %= 400 // keep most IDs in the range of the tables
			}
		}
		opts := []Option{WithHelpers(set)}
		if withMaps {
			opts = append(opts, WithMaps(maps.NewArray(16, 1), stubMap{typ: maps.Type(kv % 40)}))
		}
		vs := append(oracleTargets(), bpf.KernelVersion{Major: 5, Minor: kv % 100})
		v := vs[int(kv)%len(vs)]
		for _, extra := range [][]Option{nil, {WithProgramType(progs.Type(kv % 40))}} {
			a := append(slices.Clone(opts), extra...)
			b := slices.Clone(a)
			a, b = append(a, WithKernel(v)), append(b, mainlineOption(v))
			ea, eb := Validate(insns, a...), Validate(insns, b...)
			if fmt.Sprint(ea) != fmt.Sprint(eb) {
				t.Fatalf("Verify at %v: WithKernel %v, WithFeatures %v", v, ea, eb)
			}
			_, na := New(insns, a...)
			_, nb := New(insns, b...)
			if fmt.Sprint(na) != fmt.Sprint(nb) {
				t.Fatalf("New at %v: WithKernel %v, WithFeatures %v", v, na, nb)
			}
		}
	})
}
