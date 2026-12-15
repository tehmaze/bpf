package ebpf_test

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/pcaptest"
	"github.com/tehmaze/bpf/internal/testelf"
)

// TestXDPFixtures runs clang-built programs that use maps, helpers and tail
// calls over the Phase 1 pcaps, and compares the final map contents with
// goldens derived from tshark (see testdata/xdp/README.md).
func TestXDPFixtures(t *testing.T) {
	pcaps, err := filepath.Glob("../testdata/pcap/*.pcap")
	if err != nil || len(pcaps) == 0 {
		t.Fatalf("no pcaps: %v", err)
	}
	tests := []struct {
		golden string // golden file prefix
		object string
		mapIdx int // index of the map whose contents are compared
		skip   int // prog-array slot left empty (-1: none)
	}{
		{"protocount", "protocount.o", 0, -1},
		{"ipbytes", "ipbytes.o", 0, -1},
		{"dispatch", "dispatch.o", 1, -1},
		{"dispatchnoudp", "dispatch.o", 1, 1},
	}
	for _, tt := range tests {
		for _, pcap := range pcaps {
			name := strings.TrimSuffix(filepath.Base(pcap), ".pcap")
			t.Run(tt.golden+"/"+name, func(t *testing.T) {
				obj, err := testelf.Load(filepath.Join("testdata/xdp", tt.object))
				if err != nil {
					t.Fatal(err)
				}
				ms := makeMaps(t, obj.Maps)
				entry := newVM(t, obj.Programs["prog"], ms)
				for _, m := range ms {
					pa, ok := m.(*maps.ProgArray)
					if !ok {
						continue
					}
					for i, sec := range []string{"tcp", "udp", "other"} {
						if i == tt.skip {
							continue
						}
						if err := pa.Set(uint32(i), newVM(t, obj.Programs[sec], ms)); err != nil {
							t.Fatal(err)
						}
					}
				}

				pkts, err := pcaptest.ReadFile(pcap)
				if err != nil {
					t.Fatal(err)
				}
				for i, p := range pkts {
					if _, err := entry.Run(p.Data); err != nil {
						t.Fatalf("frame %d: %v", i+1, err)
					}
				}

				got := dumpMap(t, ms[tt.mapIdx])
				want := readGolden(t, filepath.Join("testdata/xdp", tt.golden+"__"+name+".golden"))
				if !slices.Equal(got, want) {
					t.Errorf("map contents mismatch\n got: %q\nwant: %q", got, want)
				}
			})
		}
	}
}

func makeMaps(t testing.TB, defs []testelf.MapDef) []maps.Map {
	t.Helper()
	var ms []maps.Map
	for _, d := range defs {
		switch maps.Type(d.Type) {
		case maps.TypeArray:
			ms = append(ms, maps.NewArray(d.ValueSize, d.MaxEntries))
		case maps.TypeHash:
			ms = append(ms, maps.NewHash(d.KeySize, d.ValueSize, d.MaxEntries))
		case maps.TypeProgArray:
			ms = append(ms, maps.NewProgArray(d.MaxEntries))
		default:
			t.Fatalf("map %s: unsupported type %d", d.Name, d.Type)
		}
	}
	return ms
}

func newVM(t testing.TB, prog []ebpf.Instruction, ms []maps.Map) *ebpf.VM {
	t.Helper()
	if prog == nil {
		t.Fatal("program section missing")
	}
	vm, err := ebpf.New(prog, ebpf.WithMaps(ms...))
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

// dumpMap renders a map as golden lines: "<key hex> <u64 value decimal>".
func dumpMap(t *testing.T, m maps.Map) []string {
	t.Helper()
	var out []string
	add := func(k, v []byte) {
		out = append(out, fmt.Sprintf("%s %d", hex.EncodeToString(k), binary.LittleEndian.Uint64(v)))
	}
	switch m := m.(type) {
	case *maps.Array:
		for k, v := range m.All() {
			add(k, v)
		}
	case *maps.Hash:
		for k, v := range m.All() {
			add(k, v)
		}
	default:
		t.Fatalf("cannot dump %T", m)
	}
	slices.Sort(out)
	return out
}

func readGolden(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			t.Fatalf("%s: bad line %q", path, s.Text())
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		out = append(out, fmt.Sprintf("%s %d", strings.ToLower(fields[0]), v))
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}
