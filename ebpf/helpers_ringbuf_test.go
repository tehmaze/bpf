package ebpf

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

func newTestRing(t testing.TB, size uint32) *maps.RingBuf {
	t.Helper()
	rb, err := maps.NewRingBuf(size)
	if err != nil {
		t.Fatal(err)
	}
	return rb
}

// newTestVM builds the helper set at run time: the package-level default set
// is created before the init functions that register the ring buffer helpers.
func newTestVM(t testing.TB, insns []Instruction, ms ...maps.Map) *VM {
	t.Helper()
	vm, err := New(insns, WithMaps(ms...), WithHelpers(DefaultHelpers()))
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

// reserveProgram reserves size bytes with flags, stores marker in the first
// 8 of them, releases the record with release (HelperRingbufSubmit or
// HelperRingbufDiscard, 0 to leave it open) and returns 0; it returns 99
// when the reservation fails.
func reserveProgram(size int32, flags int32, marker int32, release int32) []Instruction {
	insns := []Instruction{
		LdMapFD(R1, 0),
		Mov64Imm(R2, size),
		Mov64Imm(R3, flags),
		CallImm(HelperRingbufReserve),
		JeqImm(R0, 0, 0), // patched below
		Mov64Reg(R6, R0),
		StDW(R6, 0, marker),
	}
	if release != 0 {
		insns = append(insns, Mov64Reg(R1, R6), Mov64Imm(R2, 0), CallImm(release))
	}
	insns = append(insns, Mov64Imm(R0, 0), Exit(), Mov64Imm(R0, 99), Exit())
	insns[4].Off = int16(len(insns) - 2 - 5)
	return insns
}

// outputProgram writes the 8-byte value v from the stack into the ring with
// the flags and returns the helper's result.
func outputProgram(v int32, size int32, flags int32) []Instruction {
	return []Instruction{
		StDW(R10, -8, v),
		LdMapFD(R1, 0),
		Mov64Reg(R2, R10),
		Add64Imm(R2, -8),
		Mov64Imm(R3, size),
		Mov64Imm(R4, flags),
		CallImm(HelperRingbufOutput),
		Exit(),
	}
}

func records(rb *maps.RingBuf) [][]byte {
	var out [][]byte
	for rec := range rb.Reader().All() {
		out = append(out, rec)
	}
	return out
}

func rbU64(v uint64) []byte {
	b := make([]byte, 8)
	for i := range b {
		b[i] = byte(v >> (8 * i))
	}
	return b
}

func TestRingbufHelpers(t *testing.T) {
	tests := []struct {
		name string
		prog []Instruction
		ret  int64
		recs [][]byte
	}{
		{"reserve and submit", reserveProgram(8, 0, 0x1234, HelperRingbufSubmit), 0, [][]byte{rbU64(0x1234)}},
		{"reserve and discard", reserveProgram(8, 0, 0x1234, HelperRingbufDiscard), 0, nil},
		{"reserve with flags is NULL", reserveProgram(8, 1, 0x1234, HelperRingbufSubmit), 99, nil},
		{"reserve above the ring is NULL", reserveProgram(5000, 0, 1, HelperRingbufSubmit), 99, nil},
		{"unreleased reservation stays busy", reserveProgram(8, 0, 0x1234, 0), 0, nil},
		{"output", outputProgram(0x55, 8, 0), 0, [][]byte{rbU64(0x55)}},
		{"output of 3 bytes", outputProgram(0x55, 3, 0), 0, [][]byte{{0x55, 0, 0}}},
		{"output of nothing", outputProgram(0x55, 0, 0), 0, [][]byte{{}}},
		{"output wakeup flags", outputProgram(0x55, 8, 3), 0, [][]byte{rbU64(0x55)}},
		{"output with a bad flag", outputProgram(0x55, 8, 4), -22, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rb := newTestRing(t, 4096)
			vm := newTestVM(t, tc.prog, rb)
			ret, err := vm.Run(nil)
			if err != nil {
				t.Fatal(err)
			}
			if int64(ret) != tc.ret {
				t.Errorf("returned %d, want %d", int64(ret), tc.ret)
			}
			got := records(rb)
			if len(got) != len(tc.recs) {
				t.Fatalf("records %v, want %v", got, tc.recs)
			}
			for i := range got {
				if !bytes.Equal(got[i], tc.recs[i]) {
					t.Errorf("record %d = %v, want %v", i, got[i], tc.recs[i])
				}
			}
		})
	}
}

func TestRingbufOutputFull(t *testing.T) {
	rb := newTestRing(t, 4096)
	// r2 = ctx (8192 bytes), size 5000: larger than the ring.
	prog := []Instruction{
		Mov64Reg(R2, R1),
		LdMapFD(R1, 0),
		Mov64Imm(R3, 5000),
		Mov64Imm(R4, 0),
		CallImm(HelperRingbufOutput),
		Exit(),
	}
	vm := newTestVM(t, prog, rb)
	ret, err := vm.Run(make([]byte, 8192))
	if err != nil || int64(ret) != -11 {
		t.Errorf("output of an oversized record = %d, %v; want -EAGAIN", int64(ret), err)
	}
}

func TestRingbufQuery(t *testing.T) {
	rb := newTestRing(t, 8192)
	if err := rb.Output(make([]byte, 20), 0); err != nil { // 32 bytes
		t.Fatal(err)
	}
	if _, ok := rb.Reader().Read(); !ok {
		t.Fatal("nothing to read")
	}
	if err := rb.Output(make([]byte, 1), 0); err != nil { // 16 bytes
		t.Fatal(err)
	}
	for flag, want := range map[int32]uint64{0: 16, 1: 8192, 2: 32, 3: 48, 4: 0, 100: 0} {
		prog := []Instruction{LdMapFD(R1, 0), Mov64Imm(R2, flag), CallImm(HelperRingbufQuery), Exit()}
		ret, err := newTestVM(t, prog, rb).Run(nil)
		if err != nil || ret != want {
			t.Errorf("query(%d) = %d, %v; want %d", flag, ret, err, want)
		}
	}
}

func TestRingbufReleaseOfBadPointer(t *testing.T) {
	for _, tc := range []struct {
		name string
		prog []Instruction
	}{
		{"stack pointer", []Instruction{
			Mov64Reg(R1, R10), Add64Imm(R1, -8), Mov64Imm(R2, 0), CallImm(HelperRingbufSubmit), Mov64Imm(R0, 0), Exit(),
		}},
		{"not a pointer", []Instruction{
			Mov64Imm(R1, 0), Mov64Imm(R2, 0), CallImm(HelperRingbufDiscard), Mov64Imm(R0, 0), Exit(),
		}},
		{"interior pointer", []Instruction{
			LdMapFD(R1, 0), Mov64Imm(R2, 16), Mov64Imm(R3, 0), CallImm(HelperRingbufReserve),
			Mov64Reg(R1, R0), Add64Imm(R1, 8), Mov64Imm(R2, 0), CallImm(HelperRingbufSubmit), Mov64Imm(R0, 0), Exit(),
		}},
		{"released twice", []Instruction{
			LdMapFD(R1, 0), Mov64Imm(R2, 8), Mov64Imm(R3, 0), CallImm(HelperRingbufReserve),
			Mov64Reg(R6, R0),
			Mov64Reg(R1, R6), Mov64Imm(R2, 0), CallImm(HelperRingbufSubmit),
			Mov64Reg(R1, R6), Mov64Imm(R2, 0), CallImm(HelperRingbufDiscard), Mov64Imm(R0, 0), Exit(),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := newTestVM(t, tc.prog, newTestRing(t, 4096))
			_, err := vm.Run(nil)
			if !errors.Is(err, bpf.ErrInvalidProgram) {
				t.Errorf("error = %v, want one wrapping ErrInvalidProgram", err)
			}
		})
	}
}

func TestRingbufWrongMapType(t *testing.T) {
	prog := []Instruction{LdMapFD(R1, 0), Mov64Imm(R2, 8), Mov64Imm(R3, 0), CallImm(HelperRingbufReserve), Exit()}
	vm := newTestVM(t, prog, maps.NewArray(8, 4))
	if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("error = %v, want one wrapping ErrInvalidProgram", err)
	}
}

func TestRingbufConcurrentRuns(t *testing.T) {
	rb := newTestRing(t, 1<<16)
	// Each run reserves a record and stores r1's ctx byte 0 and 0xcc, then
	// submits it.
	prog := []Instruction{
		LdxB(R7, R1, 0),
		LdMapFD(R1, 0),
		Mov64Imm(R2, 8),
		Mov64Imm(R3, 0),
		CallImm(HelperRingbufReserve),
		JeqImm(R0, 0, 6),
		StxB(R0, R7, 0),
		StB(R0, 1, 0x7f),
		Mov64Reg(R1, R0),
		Mov64Imm(R2, 0),
		CallImm(HelperRingbufSubmit),
		Mov64Imm(R0, 0),
		Exit(),
		Mov64Imm(R0, 1),
		Exit(),
	}
	vm := newTestVM(t, prog, rb)
	const runners, perRunner = 8, 400
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := make([]int, runners)
	stop := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		rd := rb.Reader()
		drain := func() {
			for rec := range rd.All() {
				if len(rec) != 8 || rec[1] != 0x7f {
					t.Errorf("bad record %v", rec)
					return
				}
				mu.Lock()
				got[rec[0]]++
				mu.Unlock()
			}
		}
		for {
			select {
			case <-stop:
				drain()
				return
			default:
				drain()
			}
		}
	}()
	retried := make([]int, runners)
	for r := range runners {
		wg.Go(func() {
			for range perRunner {
				for {
					ret, err := vm.Run([]byte{byte(r)})
					if err != nil {
						t.Error(err)
						return
					}
					if ret == 0 {
						break
					}
					retried[r]++
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	<-readerDone
	for r := range got {
		if got[r] != perRunner {
			t.Errorf("runner %d: %d records, want %d", r, got[r], perRunner)
		}
	}
}

// perfProgram writes the 8-byte value v with bpf_perf_event_output to the
// map at index 0, with flags (BPF_F_CURRENT_CPU is 0xffffffff).
func perfProgram(v int32, size int32, flags uint64) []Instruction {
	return []Instruction{
		StDW(R10, -8, v),
		Mov64Reg(R6, R1),
		LdMapFD(R2, 0),
		LdImm64(R3, flags),
		Mov64Reg(R4, R10),
		Add64Imm(R4, -8),
		Mov64Imm(R5, size),
		Mov64Reg(R1, R6),
		CallImm(HelperPerfEventOutput),
		Exit(),
	}
}

func TestPerfEventOutputHelper(t *testing.T) {
	const currentCPU = 0xffffffff
	tests := []struct {
		name   string
		flags  uint64
		size   int32
		attach []uint32
		ret    int64
		cpu0   int // samples expected in slot 0
	}{
		{"current cpu", currentCPU, 8, []uint32{0}, 0, 1},
		{"explicit index", 0, 8, []uint32{0}, 0, 1},
		{"index out of range", 2, 8, []uint32{0}, -7, 0},
		{"current cpu out of range", currentCPU, 8, nil, -2, 0},
		{"empty slot", 0, 8, nil, -2, 0},
		{"slot of another cpu", 1, 8, []uint32{0, 1}, -95, 0},
		{"bits above the index", 1 << 32, 8, []uint32{0}, -22, 0},
		{"buffer too small", 0, 8, []uint32{0}, -28, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			arr := maps.NewPerfEventArray(2)
			if tc.name == "index out of range" {
				arr = maps.NewPerfEventArray(1)
			}
			for _, i := range tc.attach {
				size := 4096
				if tc.name == "buffer too small" {
					size = 20
				}
				if err := arr.Attach(i, size); err != nil {
					t.Fatal(err)
				}
			}
			ret, err := newTestVM(t, perfProgram(0x42, tc.size, tc.flags), arr).Run(nil)
			if err != nil {
				t.Fatal(err)
			}
			if int64(ret) != tc.ret {
				t.Errorf("returned %d, want %d", int64(ret), tc.ret)
			}
			n := 0
			for rec := range arr.Reader().All() {
				n++
				if rec.CPU != 0 || !bytes.Equal(rec.Raw[:8], rbU64(0x42)) {
					t.Errorf("sample %+v", rec)
				}
			}
			if n != tc.cpu0 {
				t.Errorf("%d samples, want %d", n, tc.cpu0)
			}
		})
	}
}

func TestPerfEventOutputWrongMap(t *testing.T) {
	vm := newTestVM(t, perfProgram(1, 8, 0), maps.NewArray(8, 4))
	if _, err := vm.Run(nil); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("error = %v, want one wrapping ErrInvalidProgram", err)
	}
}

func TestRingbufHelperPrototypes(t *testing.T) {
	for id, want := range map[int32]struct {
		name     string
		releases int
		ret      RetKind
	}{
		HelperPerfEventOutput: {"perf_event_output", 0, RetInteger},
		HelperRingbufOutput:   {"ringbuf_output", 0, RetInteger},
		HelperRingbufReserve:  {"ringbuf_reserve", 0, RetPtrToAllocMemOrNull},
		HelperRingbufSubmit:   {"ringbuf_submit", 1, RetVoid},
		HelperRingbufDiscard:  {"ringbuf_discard", 1, RetVoid},
		HelperRingbufQuery:    {"ringbuf_query", 0, RetInteger},
	} {
		p, ok := HelperPrototype(id)
		if !ok || p.Name != want.name || p.Releases != want.releases || p.Ret != want.ret || p.ID != id {
			t.Errorf("prototype of %d = %+v, %v", id, p, ok)
		}
		if !DefaultHelpers().Has(id) {
			t.Errorf("helper %d is not in the default set", id)
		}
	}
}
