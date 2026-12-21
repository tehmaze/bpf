package ctx

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// miniSpec holds a struct with the shapes that paths must handle: a typedef
// behind const, an anonymous union, bitfields, a pointer, an array of
// structs and a char array; plus ksym variables and a per-CPU DATASEC.
func miniSpec(t testing.TB) *btf.Spec {
	b := newSpecBuilder()
	u8 := b.int("unsigned char", 1)
	u16 := b.int("unsigned short", 2)
	u32 := b.int("unsigned int", 4)
	u64 := b.int("unsigned long", 8)
	i32 := b.int("int", 4)
	chr := b.int("char", 1)
	kuid := b.strct("", 4, member{name: "val", typ: u32})
	kuidT := b.ref(btf.KindTypedef, "kuid_t", kuid)
	constKuid := b.ref(btf.KindConst, "", kuidT)
	inner := b.strct("inner", 8, member{name: "pid", typ: i32}, member{name: "tag", typ: u32, bit: 32})
	anon := b.compound(btf.KindUnion, "", 4, member{name: "x", typ: u32}, member{name: "y", typ: u16})
	comm := b.array(chr, u32, 16)
	pids := b.array(inner, u32, 2)
	// The pointer is the next type and the struct the one after it.
	selfPtr := b.ptr(b.n + 2)
	obj := b.strct("obj", 64,
		member{name: "flag", typ: u8},
		member{name: "id", typ: u32, bit: 32},
		member{name: "uid", typ: constKuid, bit: 64},
		member{name: "comm", typ: comm, bit: 96},
		member{typ: anon, bit: 224},
		member{name: "a", typ: u32, bit: 256, bits: 3},
		member{name: "b", typ: u32, bit: 259, bits: 5},
		member{name: "c", typ: u32, bit: 264, bits: 1},
		member{name: "next", typ: selfPtr, bit: 320},
		member{name: "pids", typ: pids, bit: 384},
	)
	gv := b.variable("global_obj", obj, btf.LinkageGlobal)
	cv := b.variable("counter", u32, btf.LinkageGlobal)
	pv := b.variable("pcpu_counter", u64, btf.LinkageGlobal)
	pi := b.variable("pcpu_inner", inner, btf.LinkageGlobal)
	b.datasec(".data", 128, [3]uint32{gv, 0, 64}, [3]uint32{cv, 64, 4})
	b.datasec(".data..percpu", 0x100, [3]uint32{pv, 0x10, 8}, [3]uint32{pi, 0x40, 8})
	return b.spec(t)
}

func TestObjectPaths(t *testing.T) {
	k := NewKernel(miniSpec(t))
	o, err := k.Alloc("obj")
	if err != nil {
		t.Fatal(err)
	}
	if o.Addr() < KernelBase || o.Addr()%8 != 0 || o.Size() != 64 {
		t.Fatalf("addr %#x size %d", o.Addr(), o.Size())
	}
	tests := []struct {
		path string
		set  uint64
		off  uint32
	}{
		{"flag", 0xfe, 0},
		{"id", 0xdeadbeef, 4},
		{"uid.val", 1000, 8},
		{"x", 0x11223344, 28}, // through the anonymous union
		{"y", 0xbeef, 28},
		{"pids[1].pid", 77, 56},
		{"pids[0].tag", 5, 52},
		{"id", ^uint64(0), 4}, // -1 as a sign-extended value
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if err := o.Set(tt.path, tt.set); err != nil {
				t.Fatal(err)
			}
			if off, err := o.Offset(tt.path); err != nil || off != tt.off {
				t.Fatalf("Offset = %d, %v, want %d", off, err, tt.off)
			}
			want := tt.set
			if tt.path == "id" && tt.set == ^uint64(0) {
				want = 0xffffffff
			}
			if got, err := o.Get(tt.path); err != nil || got != want {
				t.Fatalf("Get = %#x, %v, want %#x", got, err, want)
			}
		})
	}

	t.Run("union members share bytes", func(t *testing.T) {
		_ = o.Set("x", 0x11223344)
		if y, _ := o.Get("y"); y != 0x3344 {
			t.Fatalf("y = %#x", y)
		}
	})
	t.Run("bitfields", func(t *testing.T) {
		for _, p := range []string{"a", "b", "c"} {
			if err := o.Set(p, 0); err != nil {
				t.Fatal(err)
			}
		}
		if err := o.Set("b", 0x1f); err != nil {
			t.Fatal(err)
		}
		if a, _ := o.Get("a"); a != 0 {
			t.Fatalf("a = %d, neighbour overwritten", a)
		}
		if c, _ := o.Get("c"); c != 0 {
			t.Fatalf("c = %d", c)
		}
		_ = o.Set("a", 5)
		_ = o.Set("c", 1)
		var raw [2]byte
		if err := k.Memory().Read(raw[:], o.Addr()+32); err != nil {
			t.Fatal(err)
		}
		// a in bits 0-2, b in 3-7, c in bit 8.
		if raw != [2]byte{0x1f<<3 | 5, 1} {
			t.Fatalf("bytes = %#x", raw)
		}
		if err := o.Set("a", 8); !errors.Is(err, ErrBadSize) {
			t.Fatalf("Set a=8: %v", err)
		}
		if _, err := o.Offset("a"); !errors.Is(err, ErrBadType) {
			t.Fatalf("Offset of a bitfield: %v", err)
		}
	})
	t.Run("string and bytes", func(t *testing.T) {
		if err := o.SetString("comm", "bash"); err != nil {
			t.Fatal(err)
		}
		var got [16]byte
		if err := k.Memory().Read(got[:], o.Addr()+12); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:], append([]byte("bash"), make([]byte, 12)...)) {
			t.Fatalf("comm = %q", got)
		}
		if err := o.SetString("comm", "0123456789abcdef"); !errors.Is(err, ErrBadSize) {
			t.Fatalf("long string: %v", err)
		}
		if err := o.SetBytes("comm", make([]byte, 15)); !errors.Is(err, ErrBadSize) {
			t.Fatalf("short bytes: %v", err)
		}
		if err := o.SetBytes("comm", bytes.Repeat([]byte{'z'}, 16)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("pointers", func(t *testing.T) {
		o2, _ := k.Alloc("obj")
		if err := o.SetPtr("next", o2); err != nil {
			t.Fatal(err)
		}
		if got, _ := o.Get("next"); got != o2.Addr() {
			t.Fatalf("next = %#x, want %#x", got, o2.Addr())
		}
		if err := o.SetPtr("next", nil); err != nil {
			t.Fatal(err)
		}
		if got, _ := o.Get("next"); got != 0 {
			t.Fatalf("next = %#x", got)
		}
		if err := o.SetPtr("id", o2); !errors.Is(err, ErrBadType) {
			t.Fatalf("SetPtr on an integer: %v", err)
		}
		if err := o.Set("next.id", 1); !errors.Is(err, ErrBadType) {
			t.Fatalf("path through a pointer: %v", err)
		}
	})
	t.Run("errors", func(t *testing.T) {
		for _, tt := range []struct {
			name string
			err  error
			want error
		}{
			{"unknown member", o.Set("nope", 1), ErrNoMember},
			{"index out of range", o.Set("pids[2].pid", 1), ErrNoMember},
			{"index of a scalar", o.Set("id[0]", 1), ErrBadType},
			{"bad index", o.Set("pids[x].pid", 1), ErrNoMember},
			{"set a struct", o.Set("pids[0]", 1), ErrBadType},
			{"too wide", o.Set("flag", 0x100), ErrBadSize},
			{"set a string", o.SetString("id", "x"), ErrBadType},
		} {
			if !errors.Is(tt.err, tt.want) {
				t.Errorf("%s: %v, want %v", tt.name, tt.err, tt.want)
			}
		}
		if _, err := k.Alloc("nothing"); !errors.Is(err, ErrNoType) {
			t.Errorf("Alloc unknown: %v", err)
		}
	})
	t.Run("objects are separate and faulting between", func(t *testing.T) {
		o2, _ := k.Alloc("inner")
		if o2.Addr() < o.Addr()+uint64(o.Size())+8 {
			t.Fatalf("%#x follows %#x too closely", o2.Addr(), o.Addr())
		}
		var b [1]byte
		if err := k.Memory().Read(b[:], o.Addr()+uint64(o.Size())); !errors.Is(err, ErrFault) {
			t.Fatalf("read past the end: %v", err)
		}
	})
}

func TestKsyms(t *testing.T) {
	k := NewKernel(miniSpec(t))
	g, err := k.Ksym("global_obj")
	if err != nil {
		t.Fatal(err)
	}
	if g.Size() != 64 {
		t.Fatalf("size %d", g.Size())
	}
	c, err := k.Ksym("counter")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Set("", 42); err != nil {
		t.Fatal(err)
	}
	if again, _ := k.Ksym("counter"); again != c {
		t.Fatal("second Ksym allocated another object")
	}
	syms := k.Ksyms()
	if syms["global_obj"] != g.Addr() || syms["counter"] != c.Addr() || len(syms) != 2 {
		t.Fatalf("Ksyms = %#v", syms)
	}
	syms["x"] = 1
	if len(k.Ksyms()) != 2 {
		t.Fatal("Ksyms returned the internal map")
	}
	if _, err := k.Ksym("missing"); !errors.Is(err, ErrNoType) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := k.Ksym("pcpu_counter"); !errors.Is(err, ErrNoPerCPU) {
		t.Fatalf("per-CPU before PerCPU: %v", err)
	}
}

func TestPerCPU(t *testing.T) {
	k := NewKernel(miniSpec(t))
	base := k.PerCPU(2)
	if base(0) == 0 || base(1) == 0 || base(0) == base(1) || base(2) != 0 {
		t.Fatalf("bases %#x %#x %#x", base(0), base(1), base(2))
	}
	o0, err := k.PerCPUObject("pcpu_counter", 0)
	if err != nil {
		t.Fatal(err)
	}
	o1, _ := k.PerCPUObject("pcpu_counter", 1)
	_ = o0.Set("", 100)
	_ = o1.Set("", 101)
	if got := k.Ksyms()["pcpu_counter"]; got != 0x10 {
		t.Fatalf("ksym = %#x, want the DATASEC offset 0x10", got)
	}
	for cpu, want := range []uint64{100, 101} {
		var b [8]byte
		if err := k.Memory().Read(b[:], base(uint32(cpu))+0x10); err != nil {
			t.Fatal(err)
		}
		if got := uint64(b[0]); got != want {
			t.Fatalf("cpu %d: %d, want %d", cpu, got, want)
		}
	}
	if s, err := k.Ksym("pcpu_inner"); err != nil || s.Addr() != base(0)+0x40 {
		t.Fatalf("Ksym per-CPU: %v, %v", s, err)
	}
	for _, tt := range []struct {
		name string
		cpu  int
	}{{"pcpu_counter", 2}, {"pcpu_counter", -1}, {"counter", 0}} {
		if _, err := k.PerCPUObject(tt.name, tt.cpu); !errors.Is(err, ErrNoPerCPU) {
			t.Errorf("PerCPUObject(%q, %d): %v", tt.name, tt.cpu, err)
		}
	}
	grown := k.PerCPU(3)
	if grown(0) != base(0) || grown(2) == 0 {
		t.Fatalf("growing moved the areas: %#x vs %#x", grown(0), base(0))
	}
}
