package ebpf_test

import (
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/conformance"
	"github.com/tehmaze/bpf/internal/pcaptest"
	"github.com/tehmaze/bpf/internal/testelf"
)

// BenchmarkCompute runs the clang-compiled fib and crc32 programs (cpu v1 to
// v4) on the largest golden input of each.
func BenchmarkCompute(b *testing.B) {
	cases, err := conformance.LoadCompute("testdata/compute")
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range cases {
		if c.Name != "fib" && c.Name != "crc32" {
			continue
		}
		in := c.Inputs[0]
		for _, x := range c.Inputs {
			if len(x.Mem) > len(in.Mem) || (c.Name == "fib" && len(x.Mem) > 0 && x.Mem[0] > in.Mem[0]) {
				in = x
			}
		}
		b.Run(c.Name+"/"+c.CPU, func(b *testing.B) {
			vm, err := ebpf.New(c.Program)
			if err != nil {
				b.Fatal(err)
			}
			mem := append([]byte(nil), in.Mem...)
			b.ReportAllocs()
			b.SetBytes(int64(len(mem)))
			for b.Loop() {
				if _, err := vm.Run(mem); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkXDPProtocount runs the protocount XDP program (array map, helper
// free) over every packet of the testdata pcaps; one iteration is one packet.
func BenchmarkXDPProtocount(b *testing.B) {
	pcaps, err := filepath.Glob("../testdata/pcap/*.pcap")
	if err != nil || len(pcaps) == 0 {
		b.Fatalf("no pcaps: %v", err)
	}
	var pkts [][]byte
	for _, p := range pcaps {
		ps, err := pcaptest.ReadFile(p)
		if err != nil {
			b.Fatal(err)
		}
		for _, pk := range ps {
			pkts = append(pkts, pk.Data)
		}
	}
	obj, err := testelf.Load("testdata/xdp/protocount.o")
	if err != nil {
		b.Fatal(err)
	}
	ms := makeMaps(b, obj.Maps)
	vm := newVM(b, obj.Programs["prog"], ms)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if _, err := vm.Run(pkts[i]); err != nil {
			b.Fatal(err)
		}
		if i++; i == len(pkts) {
			i = 0
		}
	}
}
