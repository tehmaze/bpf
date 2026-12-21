package ctx

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestPerfEventLoad(t *testing.T) {
	p := NewPerfEvent(ArchX86_64)
	p.Regs().SetArg(1, 0x1122334455667788)
	p.Regs().SetIP(0xffffffff81000000)
	p.SetSamplePeriod(0x0102030405060708)
	p.SetAddr(0xa1a2a3a4a5a6a7a8)
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{112, 8, 0x1122334455667788},
		{128, 8, 0xffffffff81000000},
		{168, 8, 0x0102030405060708},
		{168, 4, 0x05060708},
		{172, 4, 0x01020304},
		{170, 2, 0x0506},
		{175, 1, 0x01},
		{176, 8, 0xa1a2a3a4a5a6a7a8},
		{180, 4, 0xa1a2a3a4},
		{176, 1, 0xa8},
	} {
		v, err := p.Load(tc.off, tc.size)
		if err != nil || v.V != tc.want || v.Kind != KindScalar {
			t.Errorf("Load(%d, %d) = %+v, %v; want %#x", tc.off, tc.size, v, err, tc.want)
		}
	}
	if p.SamplePeriod() != 0x0102030405060708 || p.Addr() != 0xa1a2a3a4a5a6a7a8 || p.Arch() != ArchX86_64 {
		t.Error("accessors disagree with the context")
	}
	if _, err := p.Load(184, 8); !errors.Is(err, ErrAccess) {
		t.Errorf("load past the struct: %v", err)
	}
	if err := p.Store(168, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("Store = %v, want ErrAccess", err)
	}
	if q, w := p.Packet(); q != nil || w {
		t.Error("perf event has a packet")
	}
}

func TestPerfEventARM64(t *testing.T) {
	p := NewPerfEvent(ArchARM64)
	p.Regs().SetArg(1, 7)
	p.Regs().SetSP(0x1000)
	p.SetSamplePeriod(99)
	p.SetAddr(5)
	if p.Layout().Size != 288 {
		t.Fatalf("size %d", p.Layout().Size)
	}
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{{0, 8, 7}, {248, 8, 0x1000}, {272, 8, 99}, {280, 8, 5}, {280, 4, 5}} {
		if v, err := p.Load(tc.off, tc.size); err != nil || v.V != tc.want {
			t.Errorf("Load(%d, %d) = %#x, %v; want %#x", tc.off, tc.size, v.V, err, tc.want)
		}
	}
	if _, err := p.Layout().Access(272, 1, false, bpf.KernelVersion{}); err != nil {
		t.Error(err)
	}
}

func TestNewPerfEventPanicsOnUnknownArch(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("NewPerfEvent(unknown) did not panic")
		}
	}()
	NewPerfEvent(Arch(99))
}

func TestRegsStoreFollowsTheKernel(t *testing.T) {
	r := NewRegs(ArchX86_64)
	if err := r.Store(112, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("no kernel set: %v", err)
	}
	r.Kernel = bpf.KernelVersion{Major: 6, Minor: 12}
	if err := r.Store(112, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("6.12: %v", err)
	}
	r.Kernel = bpf.KernelVersion{Major: 7, Minor: 3}
	if err := r.Store(112, 4, 0xabcd); err != nil {
		t.Fatalf("7.3: %v", err)
	}
	if v, _ := r.Get("di"); v != 0xabcd {
		t.Errorf("di = %#x after the store", v)
	}
	if err := r.Store(136, 8, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("7.3 cs: %v", err)
	}
	if r.KernelVersion() != r.Kernel {
		t.Error("KernelVersion disagrees with Kernel")
	}
}
