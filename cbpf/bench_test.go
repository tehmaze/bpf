package cbpf

import (
	"strings"
	"testing"
)

// tcpPort80 is the output of "tcpdump -dd 'tcp port 80'" for Ethernet.
var tcpPort80 = mustParseDD(`
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 6, 0x000086dd },
{ 0x30, 0, 0, 0x00000014 },
{ 0x15, 0, 15, 0x00000006 },
{ 0x28, 0, 0, 0x00000036 },
{ 0x15, 12, 0, 0x00000050 },
{ 0x28, 0, 0, 0x00000038 },
{ 0x15, 10, 11, 0x00000050 },
{ 0x15, 0, 10, 0x00000800 },
{ 0x30, 0, 0, 0x00000017 },
{ 0x15, 0, 8, 0x00000006 },
{ 0x28, 0, 0, 0x00000014 },
{ 0x45, 6, 0, 0x00001fff },
{ 0xb1, 0, 0, 0x0000000e },
{ 0x48, 0, 0, 0x0000000e },
{ 0x15, 2, 0, 0x00000050 },
{ 0x48, 0, 0, 0x00000010 },
{ 0x15, 0, 1, 0x00000050 },
{ 0x6, 0, 0, 0x0000ffff },
{ 0x6, 0, 0, 0x00000000 },
`)

func mustParseDD(s string) []RawInstruction {
	prog, err := ParseDD(strings.NewReader(s))
	if err != nil {
		panic(err)
	}
	return prog
}

// benchPacket is an Ethernet/IPv4/TCP SYN from 10.0.0.1:12345 to
// 10.0.0.2:80.
var benchPacket = []byte{
	0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00,
	0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
	10, 0, 0, 1, 10, 0, 0, 2,
	0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
}

func TestTCPPort80(t *testing.T) {
	vm, err := NewRaw(tcpPort80)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := vm.Run(benchPacket); got != 0xffff {
		t.Errorf("match: got %#x", got)
	}
	other := append([]byte(nil), benchPacket...)
	other[37] = 81 // destination port 81
	if got, _ := vm.Run(other); got != 0 {
		t.Errorf("no match: got %#x", got)
	}
}

func BenchmarkRun(b *testing.B) {
	vm, err := NewRaw(tcpPort80)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPacket)))
	for i := 0; i < b.N; i++ {
		if _, err := vm.Run(benchPacket); err != nil {
			b.Fatal(err)
		}
	}
}
