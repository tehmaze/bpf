//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/tehmaze/bpf"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// The oracle tests of the dynptr helpers (Linux 5.19) run raw tracepoint
// programs with BPF_PROG_TEST_RUN. Map 0 is an array whose 64-byte value the
// dynptrs cover, map 1 receives what the program saw, and map 2 is a ring
// buffer for bpf_ringbuf_reserve_dynptr. The program keeps the dynptr at
// fp-16, 32 bytes of source data at fp-48 and a 32-byte destination at fp-80;
// it stores the return value of each helper in a result slot of map 1 and
// copies the destination to the end of the map's value.
//
// Each case is its own program: the verifier of older kernels does not allow
// every way to reuse a dynptr slot, and a program that it rejects must not
// hide the other cases.

const (
	dynDataSize = 64
	dynSlots    = 16
	dynDstOff   = 8 * dynSlots // the destination snapshot follows the slots
	dynOutSize  = dynDstOff + 32
)

// dynProg builds a program from steps.
type dynProg struct {
	insns []ebpf.Instruction
	slots int
}

func newDynProg() *dynProg {
	p := &dynProg{}
	p.add(ebpf.LdMapValue(ebpf.R6, 0, 0), ebpf.LdMapValue(ebpf.R9, 1, 0))
	for i := range 4 {
		p.add(ebpf.LdImm64(ebpf.R1, 0x0101010101010101*uint64(0x30+i)), ebpf.StxDW(ebpf.R10, ebpf.R1, int16(-48+8*i)))
	}
	p.add(ebpf.LdImm64(ebpf.R1, 0xaaaaaaaaaaaaaaaa))
	for i := range 4 {
		p.add(ebpf.StxDW(ebpf.R10, ebpf.R1, int16(-80+8*i)))
	}
	return p
}

func (p *dynProg) add(i ...ebpf.Instruction) { p.insns = append(p.insns, i...) }

// result stores r0 in the next result slot.
func (p *dynProg) result() {
	p.add(ebpf.StxDW(ebpf.R9, ebpf.R0, int16(8*p.slots)))
	p.slots++
}

func (p *dynProg) dynptr(r ebpf.Register) {
	p.add(ebpf.Mov64Reg(r, ebpf.R10), ebpf.Add64Imm(r, -16))
}

func (p *dynProg) fromMem(size, flags int32) {
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Mov64Imm(ebpf.R2, size), ebpf.Mov64Imm(ebpf.R3, flags))
	p.dynptr(ebpf.R4)
	p.add(ebpf.CallImm(ebpf.HelperDynptrFromMem))
	p.result()
}

func (p *dynProg) reserve(size, flags int32) {
	p.add(ebpf.LdMapFD(ebpf.R1, 2), ebpf.Mov64Imm(ebpf.R2, size), ebpf.Mov64Imm(ebpf.R3, flags))
	p.dynptr(ebpf.R4)
	p.add(ebpf.CallImm(ebpf.HelperRingbufReserveDynptr))
	p.result()
}

func (p *dynProg) release(id int32, flags int32) {
	p.dynptr(ebpf.R1)
	p.add(ebpf.Mov64Imm(ebpf.R2, flags), ebpf.CallImm(id))
}

func (p *dynProg) read(n, off, flags int32) {
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -80), ebpf.Mov64Imm(ebpf.R2, n))
	p.dynptr(ebpf.R3)
	p.add(ebpf.Mov64Imm(ebpf.R4, off), ebpf.Mov64Imm(ebpf.R5, flags), ebpf.CallImm(ebpf.HelperDynptrRead))
	p.result()
}

func (p *dynProg) write(off, n, flags int32) {
	p.dynptr(ebpf.R1)
	p.add(ebpf.Mov64Imm(ebpf.R2, off), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -48),
		ebpf.Mov64Imm(ebpf.R4, n), ebpf.Mov64Imm(ebpf.R5, flags), ebpf.CallImm(ebpf.HelperDynptrWrite))
	p.result()
}

// data calls bpf_dynptr_data and records whether it returned a pointer (1) or
// NULL (0). With poke, the last byte of the returned memory is set to 0xee.
func (p *dynProg) data(off, n int32, poke bool) {
	p.dynptr(ebpf.R1)
	p.add(ebpf.Mov64Imm(ebpf.R2, off), ebpf.Mov64Imm(ebpf.R3, n), ebpf.CallImm(ebpf.HelperDynptrData),
		ebpf.Mov64Reg(ebpf.R7, ebpf.R0), ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.JeqImm(ebpf.R7, 0, 1), ebpf.Mov64Imm(ebpf.R0, 1))
	p.result()
	if poke && n > 0 {
		p.add(ebpf.JeqImm(ebpf.R7, 0, 1), ebpf.StB(ebpf.R7, int16(n-1), 0xee))
	}
}

func (p *dynProg) finish() []ebpf.Instruction {
	for i := range 4 {
		p.add(ebpf.LdxDW(ebpf.R1, ebpf.R10, int16(-80+8*i)), ebpf.StxDW(ebpf.R9, ebpf.R1, int16(dynDstOff+8*i)))
	}
	p.add(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return p.insns
}

func dynData() []byte {
	b := make([]byte, dynDataSize)
	for i := range b {
		b[i] = byte(0x10 + i)
	}
	return b
}

// dynCase runs the program that build makes in the kernel and in the
// interpreter and compares the results, the destination, the data map and
// the ring buffer records.
func dynCase(t *testing.T, build func(p *dynProg)) {
	t.Helper()
	p := newDynProg()
	build(p)
	insns := p.finish()
	if p.slots > dynSlots {
		t.Fatalf("%d result slots, at most %d", p.slots, dynSlots)
	}
	specs := []MapSpec{
		{Name: "data", Type: maps.TypeArray, KeySize: 4, ValueSize: dynDataSize, MaxEntries: 1, Init: dynData()},
		{Name: "out", Type: maps.TypeArray, KeySize: 4, ValueSize: dynOutSize, MaxEntries: 1},
		{Name: "ring", Type: maps.TypeRingBuf, MaxEntries: uint32(os.Getpagesize())},
	}
	prog, res, err := LoadProgram(ProgramSpec{Type: ProgRawTracepoint, Name: "dynptr", Instructions: insns, Maps: specs})
	if err != nil {
		t.Skipf("creating the maps: %v", err)
	}
	if !res.Loaded {
		if regexp.MustCompile(`unknown func|invalid func|cannot use helper`).MatchString(res.Log) {
			t.Skipf("the kernel does not offer the helper here: %s", lastLogLine(res.Log))
		}
		t.Errorf("the kernel rejects the program: %s", lastLogLine(res.Log))
		return
	}
	t.Cleanup(func() { _ = prog.Close() })

	dm := maps.NewArray(dynDataSize, 1)
	if err := dm.Set(0, dynData()); err != nil {
		t.Fatal(err)
	}
	om := maps.NewArray(dynOutSize, 1)
	rb, err := maps.NewRingBuf(maps.PageSize)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := ebpf.New(insns, ebpf.WithMaps(dm, om, rb), ebpf.WithHelpers(ebpf.DefaultHelpers()))
	if err != nil {
		t.Fatalf("the interpreter rejected the program: %v", err)
	}
	kr := mapKring(t, prog.maps[2], maps.PageSize)

	if _, err := prog.TestRunWith(TestRunOptions{}); err != nil {
		skipStackTestRun(t, err)
		t.Fatalf("kernel test run: %v", err)
	}
	if ret, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{}); err != nil || ret != 0 {
		t.Fatalf("interpreter run = %d, %v", ret, err)
	}

	kout := dynKernelMap(t, prog.maps[1], dynOutSize)
	oout := om.Get(0)
	for k := range p.slots {
		got, want := binary.NativeEndian.Uint64(oout[8*k:]), binary.NativeEndian.Uint64(kout[8*k:])
		if got != want {
			t.Errorf("result %d: interpreter %d, kernel %d", k, int64(got), int64(want))
		}
	}
	if got, want := oout[dynDstOff:], kout[dynDstOff:]; !bytes.Equal(got, want) {
		t.Errorf("destination: interpreter %x, kernel %x", got, want)
	}
	if got, want := dm.Get(0), dynKernelMap(t, prog.maps[0], dynDataSize); !bytes.Equal(got, want) {
		t.Errorf("data map: interpreter %x, kernel %x", got, want)
	}
	if got, want := rb.Query(maps.RingBufProdPos), kr.producerPos(); got != want {
		t.Errorf("ring producer position: interpreter %d, kernel %d", got, want)
	}
	want := kr.consume()
	var got [][]byte
	for rec := range rb.Reader().All() {
		got = append(got, rec)
	}
	if len(got) != len(want) {
		t.Fatalf("ring records: interpreter %x, kernel %x", got, want)
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("ring record %d: interpreter %x, kernel %x", i, got[i], want[i])
		}
	}
}

func dynKernelMap(t *testing.T, fd, size int) []byte {
	t.Helper()
	m := &kmap{fd: fd, keySize: 4, valueSize: uint32(size)}
	v, errno := m.lookup(make([]byte, 4), size)
	if errno != 0 {
		t.Fatalf("reading a map of the kernel: %v", errno)
	}
	return v
}

func dynNeed(t *testing.T) {
	t.Helper()
	hsKernelSupports(t, ebpf.HelperDynptrFromMem)
	if os.Getpagesize() != maps.PageSize {
		t.Skipf("page size %d: the interpreter's ring buffers are in units of %d", os.Getpagesize(), maps.PageSize)
	}
}

// TestOracleDynptrFromMem compares bpf_dynptr_from_mem with sizes and flags,
// and the use of a dynptr that a failed call left invalid.
//
// Run with: go test ./loadcheck -run TestOracleDynptrFromMem
func TestOracleDynptrFromMem(t *testing.T) {
	dynNeed(t)
	for _, tc := range []struct{ size, flags int32 }{
		{64, 0}, {32, 0}, {1, 0}, {0, 0},
		{64, 1}, {64, 2}, {64, 0x7fffffff}, {0, 1},
	} {
		t.Run(fmt.Sprintf("size%d_flags%d", tc.size, tc.flags), func(t *testing.T) {
			dynCase(t, func(p *dynProg) {
				p.fromMem(tc.size, tc.flags)
				p.read(8, 0, 0)
				p.write(0, 4, 0)
				p.data(0, 4, true)
				p.read(0, 0, 0)
				p.write(0, 0, 0)
			})
		})
	}
}

// TestOracleDynptrRead compares bpf_dynptr_read at a table of offsets and
// lengths, in range and beyond the end of the dynptr, and with flags.
//
// Run with: go test ./loadcheck -run TestOracleDynptrRead
func TestOracleDynptrRead(t *testing.T) {
	dynNeed(t)
	for _, size := range []int32{64, 20} {
		t.Run(fmt.Sprintf("size%d", size), func(t *testing.T) {
			dynCase(t, func(p *dynProg) {
				p.fromMem(size, 0)
				for _, c := range [][2]int32{
					{8, 0}, {8, 12}, {8, 13}, {8, 56}, {8, 57}, {32, 32}, {32, 33}, {1, 63}, {1, 64},
					{0, 0}, {0, size}, {0, size + 1}, {1, size}, {16, 1 << 30}, {16, 0x7fffffff},
				} {
					p.read(c[0], c[1], 0)
				}
			})
		})
	}
	t.Run("flags", func(t *testing.T) {
		dynCase(t, func(p *dynProg) {
			p.fromMem(64, 0)
			for _, flags := range []int32{1, 2, 0x7fffffff} {
				p.read(8, 0, flags)
			}
			p.read(8, 100, 1) // flags and range at once
		})
	})
}

// TestOracleDynptrWrite compares bpf_dynptr_write at a table of offsets and
// lengths and the bytes it leaves in the map value.
//
// Run with: go test ./loadcheck -run TestOracleDynptrWrite
func TestOracleDynptrWrite(t *testing.T) {
	dynNeed(t)
	for _, size := range []int32{64, 20} {
		t.Run(fmt.Sprintf("size%d", size), func(t *testing.T) {
			dynCase(t, func(p *dynProg) {
				p.fromMem(size, 0)
				for _, c := range [][2]int32{
					{0, 8}, {4, 8}, {size - 4, 4}, {size - 3, 4}, {size, 0}, {size, 1}, {size + 1, 0},
					{0, 32}, {1, 32}, {1 << 30, 4}, {0x7fffffff, 4},
				} {
					p.write(c[0], c[1], 0)
				}
			})
		})
	}
	t.Run("flags", func(t *testing.T) {
		dynCase(t, func(p *dynProg) {
			p.fromMem(64, 0)
			for _, flags := range []int32{1, 2, 0x7fffffff} {
				p.write(0, 8, flags)
			}
			// Observed: 5.19 to 6.1 check the flags before the range and
			// answer -EINVAL here; 6.6 and later answer -E2BIG, which the
			// interpreter follows.
			if kv, _ := RunningKernel(); kv.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
				p.write(100, 8, 1)
			} else {
				t.Logf("documented divergence on %v: flags are checked before the range", kv)
			}
		})
	})
}

// TestOracleDynptrData compares bpf_dynptr_data over a table of offsets and
// lengths, writing through the pointer it returns.
//
// Run with: go test ./loadcheck -run TestOracleDynptrData
func TestOracleDynptrData(t *testing.T) {
	dynNeed(t)
	for _, size := range []int32{64, 20} {
		t.Run(fmt.Sprintf("size%d", size), func(t *testing.T) {
			dynCase(t, func(p *dynProg) {
				p.fromMem(size, 0)
				for _, c := range [][2]int32{
					{0, 1}, {0, 8}, {4, 8}, {size - 1, 1}, {size - 8, 8}, {size - 7, 8}, {size, 1},
					{size + 1, 1}, {0, size}, {0, size + 1}, {1 << 30, 1},
				} {
					p.data(c[0], c[1], true)
				}
			})
		})
	}
}

// TestOracleDynptrRingbuf compares bpf_ringbuf_reserve_dynptr with submit and
// discard: the return values, the records the consumer reads, the producer
// position and the use of the record through read, write and data.
//
// Run with: go test ./loadcheck -run TestOracleDynptrRingbuf
func TestOracleDynptrRingbuf(t *testing.T) {
	dynNeed(t)
	page := int32(os.Getpagesize())
	for _, tc := range []struct {
		name        string
		size, flags int32
		release     int32
		relFlags    int32
	}{
		{"submit", 16, 0, ebpf.HelperRingbufSubmitDynptr, 0},
		{"discard", 16, 0, ebpf.HelperRingbufDiscardDynptr, 0},
		{"submit with wakeup flags", 24, 0, ebpf.HelperRingbufSubmitDynptr, 2},
		{"discard with no wakeup", 24, 0, ebpf.HelperRingbufDiscardDynptr, 1},
		{"odd size", 5, 0, ebpf.HelperRingbufSubmitDynptr, 0},
		{"empty record", 0, 0, ebpf.HelperRingbufSubmitDynptr, 0},
		{"flags", 16, 1, ebpf.HelperRingbufSubmitDynptr, 0},
		{"larger than the ring", page + 8, 0, ebpf.HelperRingbufSubmitDynptr, 0},
		{"larger than a dynptr", 1 << 24, 0, ebpf.HelperRingbufSubmitDynptr, 0},
		{"larger than a dynptr, with flags", 1 << 24, 1, ebpf.HelperRingbufSubmitDynptr, 0},
		{"just below the dynptr limit", 1<<24 - 1, 0, ebpf.HelperRingbufSubmitDynptr, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dynCase(t, func(p *dynProg) {
				p.reserve(tc.size, tc.flags)
				if tc.size <= 16 && tc.size > 0 && tc.flags == 0 {
					// The record can hold the 16 bytes; they stay
					// within it for a smaller one.
					n := min(tc.size, 8)
					p.write(0, n, 0)
					p.read(n, 0, 0)
					p.data(0, n, true)
					p.write(tc.size, 1, 0) // one past the end
					p.read(1, tc.size, 0)
				} else {
					p.write(0, 1, 0)
					p.read(1, 0, 0)
					p.data(0, 1, true)
				}
				p.release(tc.release, tc.relFlags)
			})
		})
	}
}

// TestOracleDynptrRingbufSequence reserves, submits and discards in one
// program in turn, so that the producer position and the consumer's records
// cover several shapes at once.
//
// Run with: go test ./loadcheck -run TestOracleDynptrRingbufSequence
func TestOracleDynptrRingbufSequence(t *testing.T) {
	dynNeed(t)
	dynCase(t, func(p *dynProg) {
		for i, sz := range []int32{8, 13, 8, 1, 40} {
			p.reserve(sz, 0)
			p.write(0, min(sz, 8), 0)
			if i%2 == 0 {
				p.release(ebpf.HelperRingbufSubmitDynptr, 0)
			} else {
				p.release(ebpf.HelperRingbufDiscardDynptr, 0)
			}
		}
	})
}
