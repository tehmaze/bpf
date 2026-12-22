package bpfpolicy

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/tetragon"
)

// sampleArgs is where the arguments start in the events of [sample].
const sampleArgs = 12

// sample is an event of n bytes, with the size of its arguments where
// msg_common has it.
func sample(n int) []byte {
	b := bytes.Repeat([]byte{0xaa}, n)
	binary.LittleEndian.PutUint32(b[4:], uint32(n-sampleArgs)) //nolint:gosec // a small size.
	return b
}

func TestPerfReader(t *testing.T) {
	a := maps.NewPerfEventArray(2)
	if err := a.AttachAll(128); err != nil {
		t.Fatal(err)
	}
	for n := 16; n < 32; n++ {
		read := perfReader(a, sampleArgs)
		if err := a.Output(1, 1, sample(n)); err != nil {
			t.Fatal(err)
		}
		if recs, err := read(); err != nil || len(recs) != 1 || !bytes.Equal(recs[0], sample(n)) {
			t.Errorf("size %d: got %x, %v", n, recs, err)
		}
	}

	// A lost sample fails the run it was lost in, although no later sample
	// carries the news, and not the run after it.
	read := perfReader(a, sampleArgs)
	if err := a.Output(0, 0, sample(256)); err == nil {
		t.Fatal("the sample fits")
	}
	if _, err := read(); err == nil {
		t.Error("a lost sample gives no error")
	}
	read = perfReader(a, sampleArgs)
	if err := a.Output(0, 0, sample(16)); err != nil {
		t.Fatal(err)
	}
	if recs, err := read(); err != nil || len(recs) != 1 {
		t.Errorf("run after a loss: %d events, %v", len(recs), err)
	}

	// An event whose size does not match its sample is not cut blindly.
	for _, size := range []uint32{0, 9, 64} {
		b := sample(20)
		binary.LittleEndian.PutUint32(b[4:], size)
		read := perfReader(a, sampleArgs)
		if err := a.Output(0, 0, b); err != nil {
			t.Fatal(err)
		}
		if _, err := read(); err == nil {
			t.Errorf("arguments of %d bytes in a sample of 20 bytes gives no error", size)
		}
	}
}

// TestPerfEvents runs the recorded calls in the objects for 5.3, which post to
// a perf event array, and in those for 6.1, which post to a ring buffer: the
// events have to be the same to the byte.
func TestPerfEvents(t *testing.T) {
	tetragonobj.Require(t)
	var events int
	for _, name := range []string{"matchargs-file", "matchargs-int", "matchargs-string", "no-selectors-posts-all", "openat_write", "write"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(corpus, name)
			pol := parse(t, dir)
			b, err := os.ReadFile(filepath.Join(dir, "export.json"))
			if err != nil {
				t.Fatal(err)
			}
			set, err := tetragon.ReadExport(bytes.NewReader(b), "export.json")
			if err != nil {
				t.Fatal(err)
			}
			for i, h := range pol.Hooks() {
				enc, err := Encode(h)
				if err != nil {
					t.Fatal(err)
				}
				ring, perf := machineFor(t, objectName, enc), machineFor(t, "bpf_generic_kprobe_v53.o", enc)
				for _, m := range []*Machine{ring, perf} {
					if err := m.LoadAt(0, enc); err != nil {
						t.Fatal(err)
					}
				}
				for _, c := range callsOf(t, dir, pol, set) {
					if normFn(h.Call) != c.fn {
						continue
					}
					call := callOf(h, sized(h, c))
					call.Return = false
					want, err := ring.Run(call)
					if err != nil {
						t.Fatal(err)
					}
					got, err := perf.Run(call)
					if err != nil {
						t.Fatal(err)
					}
					if len(got.Events) != len(want.Events) {
						t.Fatalf("%s: hook %d: %d events, want %d", c.where, i, len(got.Events), len(want.Events))
					}
					for j := range want.Events {
						events++
						if !bytes.Equal(got.Events[j], want.Events[j]) {
							t.Errorf("%s: hook %d: event of %d bytes differs from the one of %d bytes\n%x\n%x", c.where, i, len(got.Events[j]), len(want.Events[j]), got.Events[j], want.Events[j])
						}
					}
				}
			}
		})
	}
	if events == 0 {
		t.Error("no call posts an event")
	}
	t.Logf("%d events are the same", events)
}
