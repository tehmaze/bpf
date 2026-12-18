package cbpf

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/pcaptest"
	"github.com/tehmaze/bpf/internal/testenv"
)

// TestFixtures is the libpcap oracle: for each golden file (the frames
// tcpdump matched for a filter on a capture) the compiled "tcpdump -dd"
// program, run by this package's VM, must match exactly the same frames.
func TestFixtures(t *testing.T) {
	goldens, _ := filepath.Glob(filepath.Join(testenv.Data(t, "testdata", "golden"), "*.golden"))
	if len(goldens) == 0 {
		t.Fatal("testdata/golden has no fixtures")
	}
	pcaps := map[string][]pcaptest.Packet{}
	for _, g := range goldens {
		base := strings.TrimSuffix(filepath.Base(g), ".golden")
		filter, pcapName, ok := strings.Cut(base, "__")
		if !ok {
			t.Errorf("%s: name is not <filter>__<pcap>", g)
			continue
		}
		t.Run(filter+"/"+pcapName, func(t *testing.T) {
			pkts, ok := pcaps[pcapName]
			if !ok {
				var err error
				pkts, err = pcaptest.ReadFile(testenv.Data(t, "..", "testdata", "pcap", pcapName+".pcap"))
				if err != nil {
					t.Fatal(err)
				}
				pcaps[pcapName] = pkts
			}
			f, err := os.Open(testenv.Data(t, "testdata", "filters", filter+".dd"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			prog, err := ParseDD(f)
			if err != nil {
				t.Fatal(err)
			}
			vm, err := NewRaw(prog)
			if err != nil {
				t.Fatal(err)
			}
			want := map[int]bool{}
			text, err := os.ReadFile(g)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Fields(string(text)) {
				n, err := strconv.Atoi(line)
				if err != nil {
					t.Fatalf("golden: %v", err)
				}
				want[n] = true
			}
			for i, p := range pkts {
				got, err := vm.RunPacket(p.Data, uint32(p.OrigLen))
				if err != nil {
					t.Fatal(err)
				}
				if (got != 0) != want[i+1] {
					t.Errorf("frame %d (caplen %d, len %d): result %d, tcpdump matched = %v", i+1, len(p.Data), p.OrigLen, got, want[i+1])
				}
				delete(want, i+1)
			}
			for n := range want {
				t.Errorf("golden lists frame %d, but the capture has %d frames", n, len(pkts))
			}
		})
	}
}
