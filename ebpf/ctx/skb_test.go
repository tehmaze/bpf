package ctx_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// ethernet returns a frame with the given addresses and EtherType and n
// bytes of payload.
func ethernet(dst, src [6]byte, ethertype uint16, n int) []byte {
	b := append(dst[:], src[:]...)
	b = binary.BigEndian.AppendUint16(b, ethertype)
	for i := range n {
		b = append(b, byte(0x80+i))
	}
	return b
}

func load(t *testing.T, c ctx.Context, off, size uint32) uint64 {
	t.Helper()
	v, err := c.Load(off, size)
	if err != nil {
		t.Fatalf("Load(%d, %d): %v", off, size, err)
	}
	return v.V
}

func TestNewSKB(t *testing.T) {
	host := [6]byte{}
	other := [6]byte{2, 0, 0, 0, 0, 1}
	bcast := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	mcast := [6]byte{1, 0, 0x5e, 0, 0, 1}
	tests := []struct {
		name      string
		typ       progs.Type
		frame     []byte
		length    uint64
		data      uint64
		protocol  uint64
		pktType   uint64
		family    uint64
		wantSplit bool
	}{
		{"tc sees the Ethernet header", progs.TypeSchedCLS, ethernet(host, other, 0x0800, 50), 64, 0, 0x0008, 0, 2, false},
		{"tc action", progs.TypeSchedACT, ethernet(host, other, 0x86dd, 50), 64, 0, 0xdd86, 0, 10, false},
		{"socket filter starts at the network header", progs.TypeSocketFilter, ethernet(other, other, 0x0800, 50), 50, 14, 0x0008, 3, 2, true},
		{"cgroup skb starts at the network header", progs.TypeCgroupSKB, ethernet(bcast, other, 0x0806, 46), 46, 14, 0x0608, 2, 0, true},
		{"multicast", progs.TypeSchedCLS, ethernet(mcast, other, 0x0800, 20), 34, 0, 0x0008, 2, 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := ctx.NewSKB(tt.typ, tt.frame)
			if got := load(t, s, 0, 4); got != tt.length {
				t.Errorf("len = %d, want %d", got, tt.length)
			}
			if s.Protocol != uint32(tt.protocol) {
				t.Errorf("Protocol = %#x, want %#x", s.Protocol, tt.protocol)
			}
			if got := load(t, s, 16, 4); got != tt.protocol {
				t.Errorf("protocol field = %#x, want %#x", got, tt.protocol)
			}
			if got := load(t, s, 4, 4); got != tt.pktType {
				t.Errorf("pkt_type = %d, want %d", got, tt.pktType)
			}
			if got := load(t, s, 88, 4); got != tt.family {
				t.Errorf("family = %d, want %d", got, tt.family)
			}
			if got := load(t, s, 40, 4); got != 1 {
				t.Errorf("ifindex = %d, want 1", got)
			}
			if tt.typ == progs.TypeSchedCLS || tt.typ == progs.TypeSchedACT {
				if got := load(t, s, 160, 4); got != 0 {
					t.Errorf("wire_len = %d, want 0", got)
				}
			}
			d, _ := s.Load(76, 4)
			e, _ := s.Load(80, 4)
			m, _ := s.Load(140, 4)
			if d.Kind != ctx.KindPacket || e.Kind != ctx.KindPacketEnd || m.Kind != ctx.KindPacketMeta {
				t.Errorf("pointer kinds: %v %v %v", d.Kind, e.Kind, m.Kind)
			}
			if d.V != tt.data || e.V != uint64(len(tt.frame)) || m.V != d.V {
				t.Errorf("data %d data_end %d data_meta %d, want %d %d %d", d.V, e.V, m.V, tt.data, len(tt.frame), tt.data)
			}
			if !bytes.Equal(s.Data(), tt.frame[tt.data:]) {
				t.Error("Data() is not the packet from data")
			}
			dataIdx, link, net := s.Offsets()
			if uint64(dataIdx) != tt.data || link != 0 || net != 14 {
				t.Errorf("Offsets() = %d %d %d, want %d 0 14", dataIdx, link, net, tt.data)
			}
			sk, _ := s.Load(168, 8)
			if sk.Kind != ctx.KindSocketOrNull || sk.V != 0 {
				t.Errorf("sk = %+v, want a NULL socket", sk)
			}
		})
	}
}

func TestSKBPacketWritable(t *testing.T) {
	frame := ethernet([6]byte{}, [6]byte{}, 0x0800, 10)
	for _, tt := range []struct {
		typ  progs.Type
		want bool
	}{
		{progs.TypeSchedCLS, true},
		{progs.TypeSchedACT, true},
		{progs.TypeSocketFilter, false},
		{progs.TypeCgroupSKB, false},
	} {
		if _, w := ctx.NewSKB(tt.typ, frame).Packet(); w != tt.want {
			t.Errorf("%v: packet writable = %v, want %v", tt.typ, w, tt.want)
		}
	}
}

func TestSKBLoadStore(t *testing.T) {
	s := ctx.NewSKB(progs.TypeSchedCLS, ethernet([6]byte{}, [6]byte{}, 0x0800, 10))
	stores := []struct {
		off, size uint32
		v         uint64
	}{
		{8, 4, 0x11223344},
		{32, 4, 7},
		{44, 4, 9},
		{72, 4, 0x10001},
		{12, 4, 3},
		{48, 4, 0xaabbccdd},
		{52, 8, 0x0807060504030201},
		{60, 2, 0xbeef},
		{62, 1, 0x5a},
		{152, 8, 0x1122334455667788},
	}
	for _, st := range stores {
		if err := s.Store(st.off, st.size, st.v); err != nil {
			t.Fatalf("Store(%d, %d): %v", st.off, st.size, err)
		}
	}
	if s.Mark != 0x11223344 || s.Priority != 7 || s.TCIndex != 9 || s.TCClassid != 0x10001 || s.QueueMapping != 3 {
		t.Errorf("fields after stores: %+v", s)
	}
	if s.CB[0] != 0xaabbccdd || s.CB[1] != 0x04030201 || s.CB[2] != 0x08070605 || s.CB[3] != 0x005abeef {
		t.Errorf("cb = %x", s.CB)
	}
	if s.Tstamp != 0x1122334455667788 {
		t.Errorf("Tstamp = %#x", s.Tstamp)
	}
	loads := []struct {
		off, size uint32
		want      uint64
	}{
		{8, 4, 0x11223344},
		{8, 2, 0x3344},
		{10, 2, 0x1122},
		{9, 1, 0x33},
		{11, 1, 0x11},
		{52, 8, 0x0807060504030201},
		{56, 4, 0x08070605},
		{152, 8, 0x1122334455667788},
		{156, 4, 0x11223344},
		{60, 1, 0xef},
	}
	for _, ld := range loads {
		if got := load(t, s, ld.off, ld.size); got != ld.want {
			t.Errorf("Load(%d, %d) = %#x, want %#x", ld.off, ld.size, got, ld.want)
		}
	}
}
