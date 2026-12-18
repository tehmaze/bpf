package cbpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
)

// BenchmarkFilters runs each of the 20 libpcap filters of testdata/filters
// over one Ethernet/IPv4/TCP packet (benchPacket).
func BenchmarkFilters(b *testing.B) {
	files, _ := filepath.Glob(filepath.Join(testenv.Data(b, "testdata", "filters"), "*.dd"))
	if len(files) != 20 {
		b.Fatalf("%d filters, want 20", len(files))
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".dd")
		b.Run(name, func(b *testing.B) {
			f, err := os.Open(file)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			prog, err := ParseDD(f)
			if err != nil {
				b.Fatal(err)
			}
			vm, err := NewRaw(prog)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(benchPacket)))
			for b.Loop() {
				if _, err := vm.Run(benchPacket); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
