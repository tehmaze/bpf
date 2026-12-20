package ebpf

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/since"
)

// helperSetCPU is a test helper that moves the run to the CPU in r1, which
// Run cannot do by itself.
const helperSetCPU int32 = 200

func cpuHelpers() Option {
	set := DefaultHelpers()
	set.Register(helperSetCPU, func(c *Call) (uint64, error) {
		c.m.env = &ctx.Env{CPU: uint32(c.R1)}
		return 0, nil
	})
	return WithHelpers(set)
}

func onCPU(cpu int32) []Instruction { return prog(movK(R1, cpu), callH(helperSetCPU)) }

// updateProg updates key (a u32) of map 0 with the u64 value on cpu and
// returns the helper's result.
func updateProg(cpu int32, key, val int32, flags int32) []Instruction {
	return prog(
		onCPU(cpu),
		st(SizeW, R10, -4, key),
		st(SizeDW, R10, -16, val),
		ldMap(R1, 0),
		movX(R2, R10), alu64K(ALUAdd, R2, -4),
		movX(R3, R10), alu64K(ALUAdd, R3, -16),
		movK(R4, flags),
		callH(HelperMapUpdateElem),
		exit(),
	)
}

// lookupProg returns the u64 at key of map 0 on cpu through
// bpf_map_lookup_elem, or all ones for NULL.
func lookupProg(cpu int32, key int32) []Instruction {
	return prog(
		onCPU(cpu),
		st(SizeW, R10, -4, key),
		ldMap(R1, 0),
		movX(R2, R10), alu64K(ALUAdd, R2, -4),
		callH(HelperMapLookupElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		ldx(SizeDW, R0, R0, 0),
		exit(),
	)
}

// lookupCPUProg returns the u64 at key of map 0 on target through
// bpf_map_lookup_percpu_elem, run on cpu, or all ones for NULL.
func lookupCPUProg(cpu int32, key int32, target int32) []Instruction {
	return prog(
		onCPU(cpu),
		st(SizeW, R10, -4, key),
		ldMap(R1, 0),
		movX(R2, R10), alu64K(ALUAdd, R2, -4),
		movK(R3, target),
		callH(HelperMapLookupPerCPUElem),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		ldx(SizeDW, R0, R0, 0),
		exit(),
	)
}

func slot(m maps.PerCPU, key uint32, cpu uint32) uint64 {
	v := m.LookupCPU(binary.LittleEndian.AppendUint32(nil, key), cpu)
	if v == nil {
		return 1<<64 - 1
	}
	return binary.LittleEndian.Uint64(v)
}

func perCPUByType() map[string]maps.PerCPU {
	return map[string]maps.PerCPU{
		"array": maps.NewPerCPUArray(8, 4, 4),
		"hash":  maps.NewPerCPUHash(4, 8, 4, 4),
		"lru":   maps.NewLRUPerCPUHash(4, 8, 4, 0, 4),
	}
}

func TestHelperUpdatePerCPUTouchesOneSlot(t *testing.T) {
	for name, m := range perCPUByType() {
		t.Run(name, func(t *testing.T) {
			for cpu, val := range []int32{11, 22, 33} {
				got, err := run(t, updateProg(int32(cpu), 1, val, 0), nil, WithMaps(m), cpuHelpers())
				if err != nil || got != 0 {
					t.Fatalf("update on cpu %d = %d, %v", cpu, int64(got), err)
				}
			}
			for cpu, want := range []uint64{11, 22, 33, 0} {
				if got := slot(m, 1, uint32(cpu)); got != want {
					t.Errorf("cpu %d slot = %d, want %d", cpu, got, want)
				}
			}
		})
	}
}

func TestHelperLookupPerCPUReadsOwnSlot(t *testing.T) {
	for name, m := range perCPUByType() {
		t.Run(name, func(t *testing.T) {
			key := binary.LittleEndian.AppendUint32(nil, 2)
			vals := make([]byte, m.CPUs()*8)
			for cpu := range m.CPUs() {
				binary.LittleEndian.PutUint64(vals[cpu*8:], uint64(100+cpu))
			}
			if err := m.UpdateAll(key, vals, maps.UpdateAny); err != nil {
				t.Fatal(err)
			}
			for cpu := range int32(m.CPUs()) {
				got, err := run(t, lookupProg(cpu, 2), nil, WithMaps(m), cpuHelpers())
				if err != nil || got != uint64(100+cpu) {
					t.Errorf("lookup on cpu %d = %d, %v, want %d", cpu, int64(got), err, 100+cpu)
				}
			}
		})
	}
}

func TestHelperLookupPointerWritesOwnSlot(t *testing.T) {
	m := maps.NewPerCPUHash(4, 8, 4, 2)
	if err := m.UpdateAll(binary.LittleEndian.AppendUint32(nil, 0), make([]byte, 16), maps.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for cpu := range int32(2) {
		insns := prog(onCPU(cpu), incr(0), movK(R0, 0), exit())
		for range 3 + int(cpu) {
			if _, err := run(t, insns, nil, WithMaps(m), cpuHelpers()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if a, b := slot(m, 0, 0), slot(m, 0, 1); a != 3 || b != 4 {
		t.Errorf("slots = %d, %d, want 3, 4", a, b)
	}
}

func TestHelperLookupPerCPUElem(t *testing.T) {
	for name, m := range perCPUByType() {
		t.Run(name, func(t *testing.T) {
			key := binary.LittleEndian.AppendUint32(nil, 3)
			vals := make([]byte, m.CPUs()*8)
			for cpu := range m.CPUs() {
				binary.LittleEndian.PutUint64(vals[cpu*8:], uint64(7*(cpu+1)))
			}
			if err := m.UpdateAll(key, vals, maps.UpdateAny); err != nil {
				t.Fatal(err)
			}
			const null = 1<<64 - 1
			for _, tc := range []struct {
				name        string
				cpu, target int32
				key         int32
				want        uint64
			}{
				{"own cpu", 1, 1, 3, 14},
				{"other cpu", 0, 3, 3, 28},
				{"cpu out of range", 0, 4, 3, null},
				{"far out of range", 0, 1 << 30, 3, null},
				{"absent key", 0, 0, 0, null},
			} {
				got, err := run(t, lookupCPUProg(tc.cpu, tc.key, tc.target), nil, WithMaps(m), cpuHelpers())
				if name == "array" && tc.name == "absent key" {
					tc.want = 0 // every array index exists, and index 0 is zero
				}
				if err != nil || got != tc.want {
					t.Errorf("%s: r0 = %#x, %v, want %#x", tc.name, got, err, tc.want)
				}
			}
		})
	}
}

func TestHelperLookupPerCPUElemOnPlainMap(t *testing.T) {
	a := maps.NewArray(8, 1)
	got, err := run(t, lookupCPUProg(0, 0, 0), nil, WithMaps(a), cpuHelpers())
	if err != nil || got != 1<<64-1 {
		t.Errorf("r0 = %#x, %v, want NULL", got, err)
	}
}

func TestHelperUpdateErrnosPerCPU(t *testing.T) {
	h := maps.NewPerCPUHash(4, 8, 1, 2)
	for _, tc := range []struct {
		name  string
		cpu   int32
		key   int32
		flags int32
		want  int
	}{
		{"exist on absent", 0, 1, 2, eNOENT},
		{"create", 0, 1, 1, 0},
		{"noexist on present", 1, 1, 1, 17},
		{"full", 0, 2, 0, e2BIG},
		{"cpu beyond the map", 5, 1, 0, eINVAL},
	} {
		got, err := run(t, updateProg(tc.cpu, tc.key, 5, tc.flags), nil, WithMaps(h), cpuHelpers())
		if want := negE(tc.want); tc.want == 0 && got != 0 || tc.want != 0 && got != want || err != nil {
			t.Errorf("%s: r0 = %d, %v, want -%d", tc.name, int64(got), err, tc.want)
		}
	}
}

func TestHelperUpdateLRUEvicts(t *testing.T) {
	m := maps.NewLRUHash(4, 8, 3, 0, 1)
	for key := int32(0); key < 20; key++ {
		got, err := run(t, updateProg(0, key, key+100, 0), nil, WithMaps(m), cpuHelpers())
		if err != nil || got != 0 {
			t.Fatalf("update %d = %d, %v", key, int64(got), err)
		}
	}
	if m.Len() != 3 {
		t.Errorf("%d entries, want 3", m.Len())
	}
	if got, err := run(t, lookupProg(0, 19), nil, WithMaps(m), cpuHelpers()); err != nil || got != 119 {
		t.Errorf("newest = %d, %v", got, err)
	}
	if got, err := run(t, lookupProg(0, 0), nil, WithMaps(m), cpuHelpers()); err != nil || got != 1<<64-1 {
		t.Errorf("oldest = %#x, %v, want NULL", got, err)
	}
}

// TestHelperLookupKeepsLRUKey runs the lookup helper of a program on the
// oldest key between insertions: lookups refresh the key, so it survives.
func TestHelperLookupKeepsLRUKey(t *testing.T) {
	m := maps.NewLRUHash(4, 8, 3, 0, 1)
	for key := int32(0); key < 3; key++ {
		if got, err := run(t, updateProg(0, key, key, 0), nil, WithMaps(m), cpuHelpers()); err != nil || got != 0 {
			t.Fatal(got, err)
		}
	}
	if got, err := run(t, lookupProg(0, 0), nil, WithMaps(m), cpuHelpers()); err != nil || got != 0 {
		t.Fatal(got, err)
	}
	if got, err := run(t, updateProg(0, 9, 9, 0), nil, WithMaps(m), cpuHelpers()); err != nil || got != 0 {
		t.Fatal(got, err)
	}
	if m.Peek(binary.LittleEndian.AppendUint32(nil, 0)) == nil {
		t.Error("the looked-up key was evicted")
	}
}

func TestHelperForEachMapElemPerCPU(t *testing.T) {
	for name, m := range map[string]maps.PerCPU{
		"array": maps.NewPerCPUArray(8, 3, 2),
		"hash":  maps.NewPerCPUHash(4, 8, 3, 2),
		"lru":   maps.NewLRUPerCPUHash(4, 8, 3, 0, 2),
	} {
		t.Run(name, func(t *testing.T) {
			for i := range uint32(3) {
				k := binary.LittleEndian.AppendUint32(nil, i)
				v := make([]byte, 16)
				binary.LittleEndian.PutUint64(v, uint64(i+1))          // CPU 0
				binary.LittleEndian.PutUint64(v[8:], uint64(10*(i+1))) // CPU 1
				if err := m.UpdateAll(k, v, maps.UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			// The callback sums the values it sees into ctx[0] at fp-8 and
			// returns it from the program.
			var a Assembler
			a.Emit(movK(R1, 1), callH(helperSetCPU), st(SizeDW, R10, -8, 0), ldMap(R1, 0))
			a.LdFunc(R2, "cb")
			a.Emit(movX(R3, R10), alu64K(ALUAdd, R3, -8), movK(R4, 0), callH(HelperForEachMapElem), ldx(SizeDW, R0, R10, -8), exit())
			a.Label("cb")
			a.Emit(ldx(SizeDW, R5, R3, 0), ldx(SizeDW, R0, R4, 0), Add64Reg(R5, R0), stx(SizeDW, R4, R5, 0), movK(R0, 0), exit())
			insns, err := a.Assemble()
			if err != nil {
				t.Fatal(err)
			}
			got, err := run(t, insns, nil, WithMaps(m), cpuHelpers())
			if err != nil || got != 60 {
				t.Errorf("sum on cpu 1 = %d, %v, want 60", got, err)
			}
		})
	}
}

func TestPerCPUConcurrentRuns(t *testing.T) {
	m := maps.NewPerCPUHash(4, 8, 4, 4)
	if err := m.UpdateAll(binary.LittleEndian.AppendUint32(nil, 0), make([]byte, 32), maps.UpdateAny); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for cpu := range int32(4) {
		vm, err := New(prog(onCPU(cpu), incr(0), movK(R0, 0), exit()), WithMaps(m), cpuHelpers())
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 200 {
					if _, err := vm.Run(nil); err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
	}
	wg.Wait()
	for cpu := range uint32(4) {
		if got := slot(m, 0, cpu); got != 400 {
			t.Errorf("cpu %d counter = %d, want 400", cpu, got)
		}
	}
}

func TestMapLookupPerCPUElemRegistered(t *testing.T) {
	if !DefaultHelpers().Has(HelperMapLookupPerCPUElem) || !defaultHelpers().Has(HelperMapLookupPerCPUElem) {
		t.Fatal("helper 195 is not in the default set")
	}
	p, ok := HelperPrototype(HelperMapLookupPerCPUElem)
	want := HelperProto{ID: 195, Name: "map_lookup_percpu_elem", Ret: RetPtrToMapValueOrNull, Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMapKey, ArgAnything}}
	if !ok || p != want {
		t.Errorf("prototype = %+v, %v", p, ok)
	}
}

func TestKernelGatesPerCPUAndLRU(t *testing.T) {
	v519 := bpf.KernelVersion{Major: 5, Minor: 19}
	insns := prog(movK(R0, 0), exit())
	for name, m := range map[string]maps.Map{
		"percpu array": maps.NewPerCPUArray(8, 1, 2),
		"percpu hash":  maps.NewPerCPUHash(4, 8, 1, 2),
		"lru hash":     maps.NewLRUHash(4, 8, 1, 0, 1),
		"lru percpu":   maps.NewLRUPerCPUHash(4, 8, 1, 0, 2),
	} {
		// The since-table dates these types at its floor, so every
		// supported kernel accepts them.
		row, ok := since.ByID(since.MapTypes, int64(m.Type()))
		if !ok || row.Since != kernelFloor {
			t.Fatalf("%s: since-table row %+v, %v", name, row, ok)
		}
		for _, v := range []bpf.KernelVersion{{Major: 4, Minor: 4}, kernelFloor, v519, {}} {
			if _, err := New(insns, WithMaps(m), WithKernel(v)); err != nil {
				t.Errorf("%s on %v: %v", name, v, err)
			}
		}
	}

	m := maps.NewPerCPUArray(8, 1, 2)
	call195 := prog(movK(R0, 0), callH(HelperMapLookupPerCPUElem), exit())
	_, err := New(call195, WithMaps(m), WithKernel(bpf.KernelVersion{Major: 5, Minor: 18}))
	wantUnsupported(t, err, v519)
	for _, v := range []bpf.KernelVersion{v519, {Major: 6, Minor: 1}, {}} {
		if _, err := New(call195, WithMaps(m), WithKernel(v)); err != nil {
			t.Errorf("bpf_map_lookup_percpu_elem on %v: %v", v, err)
		}
	}
}

func TestPerCPUBytesStayInMap(t *testing.T) {
	m := maps.NewPerCPUArray(8, 1, 2)
	if _, err := run(t, updateProg(1, 0, 42, 0), nil, WithMaps(m), cpuHelpers()); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 16)
	want[8] = 42
	if got := m.LookupAll(make([]byte, 4)); !bytes.Equal(got, want) {
		t.Errorf("LookupAll = %v, want %v", got, want)
	}
}
