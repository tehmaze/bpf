package ctx_test

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

func xdpPacket(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i + 1)
	}
	return p
}

func TestNewXDP(t *testing.T) {
	pkt := xdpPacket(64)
	x := ctx.NewXDP(pkt)
	if got := x.Data(); !bytes.Equal(got, pkt) {
		t.Errorf("Data() = %x, want the packet", got)
	}
	if got := x.Meta(); len(got) != 0 {
		t.Errorf("Meta() has %d bytes, want none", len(got))
	}
	buf, writable := x.Packet()
	if !writable {
		t.Error("an XDP packet must be writable")
	}
	data, _ := x.Load(0, 4)
	end, _ := x.Load(4, 4)
	meta, _ := x.Load(8, 4)
	if data.Kind != ctx.KindPacket || end.Kind != ctx.KindPacketEnd || meta.Kind != ctx.KindPacketMeta {
		t.Errorf("pointer kinds: %v %v %v", data.Kind, end.Kind, meta.Kind)
	}
	if data.V != 256 || end.V != 320 || meta.V != data.V {
		t.Errorf("data %d data_end %d data_meta %d, want 256 320 256", data.V, end.V, meta.V)
	}
	if !bytes.Equal(buf[data.V:end.V], pkt) {
		t.Error("the packet is not at data in the buffer")
	}
}

func TestXDPDoesNotAliasInput(t *testing.T) {
	pkt := xdpPacket(32)
	x := ctx.NewXDP(pkt)
	x.Data()[0] = 0xee
	if pkt[0] == 0xee {
		t.Error("NewXDP aliases its argument")
	}
}

func TestXDPAdjust(t *testing.T) {
	type step struct {
		op    string // head, meta, tail
		delta int32
		want  int
	}
	tests := []struct {
		name  string
		steps []step
		// Final state: packet length, metadata length.
		length, metaLen int
		kernel          bpf.KernelVersion
	}{
		{"head grows into the headroom", []step{{"head", -216, 0}}, 64 + 216, 0, bpf.KernelVersion{}},
		{"head stops at the xdp_frame struct", []step{{"head", -217, 22}}, 64, 0, bpf.KernelVersion{}},
		{"head shrinks to an Ethernet header", []step{{"head", 50, 0}}, 14, 0, bpf.KernelVersion{}},
		{"head cannot cut below an Ethernet header", []step{{"head", 51, 22}}, 64, 0, bpf.KernelVersion{}},
		{"tail shrinks", []step{{"tail", -50, 0}}, 14, 0, bpf.KernelVersion{}},
		{"tail cannot cut below an Ethernet header", []step{{"tail", -51, 22}}, 64, 0, bpf.KernelVersion{}},
		{"tail grows into the tailroom", []step{{"tail", 3520 - 64, 0}}, 3520, 0, bpf.KernelVersion{}},
		{"tail cannot pass the tailroom", []step{{"tail", 3520 - 63, 22}}, 64, 0, bpf.KernelVersion{}},
		{"meta takes 4-byte multiples", []step{{"meta", -8, 0}}, 64, 8, bpf.KernelVersion{}},
		{"meta of 36 bytes is too long before 6.12", []step{{"meta", -36, 13}}, 64, 0, bpf.KernelVersion{Major: 6, Minor: 6}},
		{"meta of 36 bytes is fine from 6.12", []step{{"meta", -36, 0}}, 64, 36, bpf.KernelVersion{Major: 6, Minor: 12}},
		{"meta of 216 bytes is fine in the newest kernel", []step{{"meta", -216, 0}}, 64, 216, bpf.KernelVersion{}},
		{"tail cannot grow in 5.4", []step{{"tail", 0, 22}}, 64, 0, bpf.KernelVersion{Major: 5, Minor: 4}},
		{"tail can shrink in 5.4", []step{{"tail", -4, 0}}, 60, 0, bpf.KernelVersion{Major: 5, Minor: 4}},
		{"tail grows in 5.10", []step{{"tail", 4, 0}}, 68, 0, bpf.KernelVersion{Major: 5, Minor: 10}},
		{"head reaches 224 bytes in 5.10", []step{{"head", -224, 0}}, 64 + 224, 0, bpf.KernelVersion{Major: 5, Minor: 10}},
		{"head stops at 216 bytes in 5.15", []step{{"head", -224, 22}}, 64, 0, bpf.KernelVersion{Major: 5, Minor: 15}},
		{"meta of 3 bytes is not a multiple of 4", []step{{"meta", -3, 13}}, 64, 0, bpf.KernelVersion{}},
		{"meta cannot start in the xdp_frame struct", []step{{"meta", -217, 22}}, 64, 0, bpf.KernelVersion{}},
		{"meta cannot start after data", []step{{"meta", 4, 22}}, 64, 0, bpf.KernelVersion{}},
		{"head keeps the metadata in front", []step{{"meta", -8, 0}, {"head", 10, 0}}, 54, 8, bpf.KernelVersion{}},
		{"head cannot swallow the metadata room", []step{{"meta", -8, 0}, {"head", -209, 22}}, 64, 8, bpf.KernelVersion{}},
		{"meta with data at the end of a shrunk head", []step{{"head", 20, 0}, {"meta", -4, 0}}, 44, 4, bpf.KernelVersion{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := ctx.NewXDP(xdpPacket(64))
			x.Kernel = tt.kernel
			for _, s := range tt.steps {
				var got int
				switch s.op {
				case "head":
					got = x.AdjustHead(s.delta)
				case "meta":
					got = x.AdjustMeta(s.delta)
				case "tail":
					got = x.AdjustTail(s.delta)
				}
				if got != s.want {
					t.Fatalf("%s(%d) = %d, want %d", s.op, s.delta, got, s.want)
				}
			}
			if got := len(x.Data()); got != tt.length {
				t.Errorf("packet is %d bytes, want %d", got, tt.length)
			}
			if got := len(x.Meta()); got != tt.metaLen {
				t.Errorf("metadata is %d bytes, want %d", got, tt.metaLen)
			}
		})
	}
}

func TestXDPAdjustHeadMovesMetadata(t *testing.T) {
	x := ctx.NewXDP(xdpPacket(64))
	if r := x.AdjustMeta(-4); r != 0 {
		t.Fatal(r)
	}
	copy(x.Meta(), []byte{0xa, 0xb, 0xc, 0xd})
	if r := x.AdjustHead(-8); r != 0 {
		t.Fatal(r)
	}
	if got := x.Meta(); !bytes.Equal(got, []byte{0xa, 0xb, 0xc, 0xd}) {
		t.Errorf("metadata after adjust_head = %x, want 0a0b0c0d", got)
	}
}

func TestXDPAdjustTailZeroesGrownBytes(t *testing.T) {
	x := ctx.NewXDP(xdpPacket(64))
	if r := x.AdjustTail(-10); r != 0 {
		t.Fatal(r)
	}
	if r := x.AdjustTail(10); r != 0 {
		t.Fatal(r)
	}
	if got := x.Data()[54:]; !bytes.Equal(got, make([]byte, 10)) {
		t.Errorf("regrown tail = %x, want zeroes", got)
	}
}

func TestXDPOutput(t *testing.T) {
	for _, tt := range []struct {
		kernel bpf.KernelVersion
		want   int
	}{
		{bpf.KernelVersion{Major: 5, Minor: 10}, 64},
		{bpf.KernelVersion{Major: 5, Minor: 15}, 72},
		{bpf.KernelVersion{}, 72},
	} {
		x := ctx.NewXDP(xdpPacket(64))
		x.Kernel = tt.kernel
		if r := x.AdjustMeta(-8); r != 0 {
			t.Fatal(r)
		}
		if got := len(x.Output()); got != tt.want {
			t.Errorf("kernel %v: Output() has %d bytes, want %d", tt.kernel, got, tt.want)
		}
	}
}

func TestXDPStoreFails(t *testing.T) {
	x := ctx.NewXDP(xdpPacket(64))
	if err := x.Store(0, 4, 1); err == nil {
		t.Error("Store into xdp_md succeeded")
	}
}
