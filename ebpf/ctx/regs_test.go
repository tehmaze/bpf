package ctx

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestRegsLayoutOffsets(t *testing.T) {
	for _, tc := range []struct {
		arch Arch
		size uint32
		offs map[string]uint32
	}{
		{ArchX86_64, 168, map[string]uint32{
			"r15": 0, "r14": 8, "r13": 16, "r12": 24, "bp": 32, "bx": 40, "r11": 48, "r10": 56,
			"r9": 64, "r8": 72, "ax": 80, "cx": 88, "dx": 96, "si": 104, "di": 112,
			"orig_ax": 120, "ip": 128, "cs": 136, "flags": 144, "sp": 152, "ss": 160,
		}},
		{ArchARM64, 336, map[string]uint32{
			"regs[0]": 0, "regs[1]": 8, "regs[30]": 240, "sp": 248, "pc": 256, "pstate": 264, "orig_x0": 272,
		}},
	} {
		t.Run(tc.arch.String(), func(t *testing.T) {
			l := RegsLayout(tc.arch)
			if l.Size != tc.size || l.Type != progs.TypeKprobe || !l.Direct || l.Struct != "pt_regs" {
				t.Fatalf("layout = %+v", l)
			}
			var end uint32
			for _, f := range l.Fields {
				if f.Off < end {
					t.Errorf("field %s at %d overlaps the previous one", f.Name, f.Off)
				}
				end = f.Off + f.Size
				if !f.Read || f.Write != (tc.arch == ArchX86_64) {
					t.Errorf("field %s: read=%v write=%v", f.Name, f.Read, f.Write)
				}
				if want, ok := tc.offs[f.Name]; ok {
					if f.Off != want {
						t.Errorf("%s at %d, want %d", f.Name, f.Off, want)
					}
					delete(tc.offs, f.Name)
				}
			}
			if end != l.Size {
				t.Errorf("fields end at %d, size %d", end, l.Size)
			}
			if len(tc.offs) != 0 {
				t.Errorf("missing fields: %v", tc.offs)
			}
		})
	}
	if RegsLayout(0) != nil {
		t.Error("layout for unknown arch")
	}
}

func TestRegsArgumentsLandInCallingConventionRegisters(t *testing.T) {
	x86 := NewRegs(ArchX86_64)
	for n, name := range []string{"di", "si", "dx", "cx", "r8", "r9"} {
		x86.SetArg(n+1, uint64(100+n))
		if v, _ := x86.Get(name); v != uint64(100+n) {
			t.Errorf("x86 arg %d: %s = %d", n+1, name, v)
		}
		if x86.Arg(n+1) != uint64(100+n) {
			t.Errorf("x86 Arg(%d) = %d", n+1, x86.Arg(n+1))
		}
	}
	x86.SetArg(7, 1) // no register: ignored
	x86.SetReturn(0xdead)
	x86.SetIP(0xffffffff81000000)
	x86.SetSP(0x7ffc0000)
	for name, want := range map[string]uint64{"ax": 0xdead, "ip": 0xffffffff81000000, "sp": 0x7ffc0000} {
		if v, _ := x86.Get(name); v != want {
			t.Errorf("x86 %s = %#x, want %#x", name, v, want)
		}
	}
	if x86.Return() != 0xdead || x86.IP() != 0xffffffff81000000 || x86.SP() != 0x7ffc0000 {
		t.Error("accessors disagree with the registers")
	}

	arm := NewRegs(ArchARM64)
	for n := 1; n <= 8; n++ {
		arm.SetArg(n, uint64(n*11))
	}
	for n := range 8 {
		if v, _ := arm.Get("regs[" + string(rune('0'+n)) + "]"); v != uint64((n+1)*11) {
			t.Errorf("arm64 x%d = %d", n, v)
		}
	}
	arm.SetReturn(5)
	arm.SetIP(0x1234)
	arm.SetSP(0x5678)
	for name, want := range map[string]uint64{"regs[0]": 5, "pc": 0x1234, "sp": 0x5678} {
		if v, _ := arm.Get(name); v != want {
			t.Errorf("arm64 %s = %#x, want %#x", name, v, want)
		}
	}
}

func TestRegsLoadStore(t *testing.T) {
	r := NewRegs(ArchX86_64)
	r.SetArg(1, 0x1122334455667788)
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{112, 8, 0x1122334455667788},
		{112, 4, 0x55667788},
		{116, 4, 0x11223344},
		{112, 2, 0x7788},
		{113, 1, 0x77},
	} {
		v, err := r.Load(tc.off, tc.size)
		if err != nil || v.V != tc.want || v.Kind != KindScalar {
			t.Errorf("Load(%d, %d) = %+v, %v; want %#x", tc.off, tc.size, v, err, tc.want)
		}
	}
	if _, err := r.Load(164, 8); !errors.Is(err, ErrAccess) {
		t.Errorf("load past the end: %v", err)
	}
	if err := r.Store(112, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("Store = %v, want ErrAccess", err)
	}
	if v, _ := r.Get("di"); v != 0x1122334455667788 {
		t.Error("refused store changed the register")
	}
	if p, w := r.Packet(); p != nil || w {
		t.Error("kprobe has a packet")
	}
	if err := r.Set("nope", 1); err == nil {
		t.Error("Set of an unknown register succeeded")
	}
	if _, ok := r.Get("nope"); ok {
		t.Error("Get of an unknown register succeeded")
	}
}
