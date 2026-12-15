package bpf

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BenchmarkFilters runs each of the 20 libpcap filters of testdata/filters
// over one Ethernet/IPv4/TCP packet (benchPacket).
func BenchmarkFilters(b *testing.B) {
	files, _ := filepath.Glob(filepath.Join("testdata", "filters", "*.dd"))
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

// BenchmarkSeccompDockerDefault runs the libseccomp-exported docker default
// profile for an allowed and a denied system call.
func BenchmarkSeccompDockerDefault(b *testing.B) {
	raw, err := os.ReadFile(filepath.Join("testdata", "seccomp", "docker_default.bin"))
	if err != nil {
		b.Fatal(err)
	}
	prog, err := Decode(raw, binary.LittleEndian)
	if err != nil {
		b.Fatal(err)
	}
	vm, err := NewRaw(prog, WithSeccomp(binary.LittleEndian))
	if err != nil {
		b.Fatal(err)
	}
	const archX8664 = 0xc000003e
	for _, c := range []struct {
		name string
		nr   int32
	}{{"read", 0}, {"reboot", 169}, {"unknown", 9999}} {
		b.Run(c.name, func(b *testing.B) {
			d := SeccompData{NR: c.nr, Arch: archX8664}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := vm.RunSeccomp(&d); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
