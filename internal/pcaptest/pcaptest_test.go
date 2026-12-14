package pcaptest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// build assembles a pcap file with two packets, the second truncated.
func build(order binary.ByteOrder, magic uint32) []byte {
	var b bytes.Buffer
	w := func(v any) { _ = binary.Write(&b, order, v) }
	w(magic)
	w(uint16(2))
	w(uint16(4))
	w(int32(0))
	w(uint32(0))
	w(uint32(65535))
	w(uint32(1)) // Ethernet
	for _, p := range []struct {
		data []byte
		orig uint32
	}{{[]byte{1, 2, 3}, 3}, {[]byte{9, 8}, 100}} {
		w(uint32(1))
		w(uint32(2))
		w(uint32(len(p.data)))
		w(p.orig)
		b.Write(p.data)
	}
	return b.Bytes()
}

func TestRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order binary.ByteOrder
		magic uint32
	}{
		{"le-micro", binary.LittleEndian, magicMicro},
		{"le-nano", binary.LittleEndian, magicNano},
		{"be-micro", binary.BigEndian, magicMicro},
		{"be-nano", binary.BigEndian, magicNano},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkts, err := Read(bytes.NewReader(build(tc.order, tc.magic)))
			if err != nil {
				t.Fatal(err)
			}
			if len(pkts) != 2 {
				t.Fatalf("got %d packets, want 2", len(pkts))
			}
			if !bytes.Equal(pkts[0].Data, []byte{1, 2, 3}) || pkts[0].OrigLen != 3 || pkts[0].LinkType != 1 {
				t.Errorf("packet 1 = %+v", pkts[0])
			}
			if !bytes.Equal(pkts[1].Data, []byte{9, 8}) || pkts[1].OrigLen != 100 {
				t.Errorf("packet 2 = %+v", pkts[1])
			}
		})
	}
}

func TestReadErrors(t *testing.T) {
	good := build(binary.LittleEndian, magicMicro)
	ng := append([]byte{0x0a, 0x0d, 0x0d, 0x0a}, make([]byte, 28)...)
	for _, tc := range []struct {
		name string
		in   []byte
		is   error
	}{
		{"pcapng", ng, ErrPcapNG},
		{"bad magic", make([]byte, 24), nil},
		{"empty", nil, nil},
		{"truncated record header", good[:24+5], nil},
		{"truncated data", good[:len(good)-1], nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Read(bytes.NewReader(tc.in))
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("err = %v, want %v", err, tc.is)
			}
		})
	}
}
