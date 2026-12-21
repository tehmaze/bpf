package ctx_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestCgroupDeviceLoads(t *testing.T) {
	d := &ctx.CgroupDevice{AccessType: (2|4)<<16 | 2, Major: 0x01020304, Minor: 5}
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{0, 4, 0x00060002},
		{0, 2, 2},
		{2, 2, 6},
		{0, 1, 2},
		{2, 1, 6},
		{3, 1, 0},
		{4, 4, 0x01020304},
		{8, 4, 5},
	} {
		v, err := d.Load(tc.off, tc.size)
		if err != nil || v.V != tc.want || v.Kind != ctx.KindScalar {
			t.Errorf("Load(%d, %d) = %+v, %v, want %#x", tc.off, tc.size, v, err, tc.want)
		}
	}
	if _, err := d.Load(12, 4); !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("Load past the struct: %v", err)
	}
	if err := d.Store(8, 4, 1); !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("Store: %v", err)
	}
	if l, ok := ctx.Lookup(progs.TypeCgroupDevice, 0); !ok || d.Layout() != l {
		t.Error("Layout is not the lookup's layout")
	}
	if p, w := d.Packet(); p != nil || w {
		t.Error("a device context has no packet")
	}
}

func TestSysctlContext(t *testing.T) {
	s := &ctx.Sysctl{Write: true, FilePos: 0x0102, Name: "net/ipv4/ip_local_port_range", New: []byte("1\n")}
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{0, 4, 1}, {0, 2, 1}, {0, 1, 1}, {1, 1, 0}, {4, 4, 0x0102}, {4, 2, 0x0102}, {4, 1, 2}, {5, 1, 1},
	} {
		v, err := s.Load(tc.off, tc.size)
		if err != nil || v.V != tc.want {
			t.Errorf("Load(%d, %d) = %+v, %v, want %#x", tc.off, tc.size, v, err, tc.want)
		}
	}
	if err := s.Store(4, 4, 0xdeadbeef00000009); err != nil || s.FilePos != 9 {
		t.Errorf("Store: %v, FilePos = %d", err, s.FilePos)
	}
	for _, off := range []uint32{0, 8} {
		if err := s.Store(off, 4, 1); !errors.Is(err, ctx.ErrAccess) {
			t.Errorf("Store at %d: %v", off, err)
		}
	}
	if _, err := s.Load(8, 4); !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("Load past the struct: %v", err)
	}
	if l, ok := ctx.Lookup(progs.TypeCgroupSysctl, progs.AttachCgroupSysctl); !ok || s.Layout() != l {
		t.Error("Layout is not the lookup's layout")
	}
	if _, writable := s.Packet(); writable {
		t.Error("a sysctl context has no packet")
	}
}

func TestSysctlNewValue(t *testing.T) {
	s := &ctx.Sysctl{Write: true, New: []byte("old\n")}
	if v, replaced := s.NewValue(); replaced || string(v) != "old\n" {
		t.Errorf("NewValue = %q, %v", v, replaced)
	}
	in := []byte("new\n")
	s.SetNewValue(in)
	in[0] = 'X'
	if v, replaced := s.NewValue(); !replaced || string(v) != "new\n" {
		t.Errorf("NewValue = %q, %v: SetNewValue must copy", v, replaced)
	}
	s.SetNewValue(nil)
	if v, replaced := s.NewValue(); !replaced || len(v) != 0 {
		t.Errorf("NewValue after an empty replacement = %q, %v", v, replaced)
	}
	if string(s.New) != "old\n" {
		t.Errorf("New = %q", s.New)
	}
}

func TestNewSockopt(t *testing.T) {
	val := bytes.Repeat([]byte{7}, 6000)
	for _, at := range []progs.AttachType{progs.AttachCgroupGetsockopt, progs.AttachCgroupSetsockopt} {
		s, err := ctx.NewSockopt(at, nil, 6, 13, val)
		if err != nil {
			t.Fatal(err)
		}
		if s.Level != 6 || s.Optname != 13 || s.Optlen != 6000 || s.Retval != 0 {
			t.Errorf("%v: %+v", at, s)
		}
		if len(s.Optval()) != 4096 {
			t.Errorf("%v: the program sees %d bytes, want 4096", at, len(s.Optval()))
		}
		short, err := ctx.NewSockopt(at, nil, 6, 13, []byte{1, 2, 3, 4})
		if err != nil {
			t.Fatal(err)
		}
		// A setsockopt program reaches 16 bytes of a short value, a
		// getsockopt program only the buffer it was given.
		want := 4
		if at == progs.AttachCgroupSetsockopt {
			want = 16
		}
		if len(short.Optval()) != want || short.Optlen != 4 || !bytes.Equal(short.Optval()[:4], []byte{1, 2, 3, 4}) {
			t.Errorf("%v: a 4-byte value gives %d visible bytes and optlen %d, want %d and 4", at, len(short.Optval()), short.Optlen, want)
		}
		if p, w := s.Packet(); !w || len(p) != 4096 || &p[0] != &s.Optval()[0] {
			t.Errorf("%v: Packet is not the writable value", at)
		}
		if l, ok := ctx.Lookup(progs.TypeCgroupSockopt, at); !ok || s.Layout() != l {
			t.Errorf("%v: Layout is not the lookup's layout", at)
		}
		if sk := s.Socket(); sk == nil || sk.Protocol != ctx.ProtoTCP {
			t.Errorf("%v: default socket = %+v", at, sk)
		}
	}
	val[0] = 1
	s, err := ctx.NewSockopt(progs.AttachCgroupSetsockopt, nil, 0, 0, val[:4])
	if err != nil {
		t.Fatal(err)
	}
	val[1] = 9
	if !bytes.Equal(s.Optval()[:4], []byte{1, 7, 7, 7}) {
		t.Errorf("Optval = %v: NewSockopt must copy", s.Optval())
	}
	for _, at := range []progs.AttachType{0, progs.AttachCgroupInet4Bind, progs.AttachCgroupDevice} {
		if _, err := ctx.NewSockopt(at, nil, 0, 0, nil); !errors.Is(err, ctx.ErrAttachType) {
			t.Errorf("attach type %v: error = %v, want ErrAttachType", at, err)
		}
	}
}

func TestSockoptLoadStore(t *testing.T) {
	s, err := ctx.NewSockopt(progs.AttachCgroupGetsockopt, nil, -1, 2, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	s.Retval = -92
	for _, tc := range []struct {
		off  uint32
		want ctx.Value
	}{
		{0, ctx.Value{Kind: ctx.KindSocket}},
		{8, ctx.Value{Kind: ctx.KindPacket}},
		{16, ctx.Value{Kind: ctx.KindPacketEnd, V: 3}},
		{24, ctx.Value{V: 0xffffffff}},
		{28, ctx.Value{V: 2}},
		{32, ctx.Value{V: 3}},
		{36, ctx.Value{V: 0xffffffa4}},
	} {
		size := uint32(4)
		if tc.off < 24 {
			size = 8
		}
		if v, err := s.Load(tc.off, size); err != nil || v != tc.want {
			t.Errorf("Load(%d, %d) = %+v, %v, want %+v", tc.off, size, v, err, tc.want)
		}
	}
	if err := s.Store(32, 4, 0xffffffff); err != nil || s.Optlen != -1 {
		t.Errorf("Store optlen: %v, %d", err, s.Optlen)
	}
	if err := s.Store(36, 4, uint64(uint32(0xfffffff3))); err != nil || s.Retval != -13 {
		t.Errorf("Store retval: %v, %d", err, s.Retval)
	}
	for _, off := range []uint32{0, 8, 16, 40} {
		if err := s.Store(off, 8, 1); !errors.Is(err, ctx.ErrAccess) {
			t.Errorf("8-byte store at %d: %v", off, err)
		}
	}
	if err := s.Store(8, 4, 1); !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("4-byte store to optval: %v", err)
	}

	set, err := ctx.NewSockopt(progs.AttachCgroupSetsockopt, nil, 1, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.Load(36, 4); !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("setsockopt retval load: %v", err)
	}
	if err := set.Store(36, 4, 1); !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("setsockopt retval store: %v", err)
	}
	if err := set.Store(24, 4, 41); err != nil || set.Level != 41 {
		t.Errorf("Store level: %v, %d", err, set.Level)
	}
	if v, err := set.Load(16, 8); err != nil || v.Kind != ctx.KindPacketEnd || v.V != 16 {
		t.Errorf("optval_end of an empty value: %+v, %v", v, err)
	}
}
