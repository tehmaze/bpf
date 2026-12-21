//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// The tests in this file compare the ring buffer and the perf event array of
// package ebpf/maps, and the helpers that write to them, with the kernel's:
// the same program runs with BPF_PROG_TEST_RUN and in the interpreter, and
// the records that arrive in the host's buffers are compared.

const resultSlots = 64

// ringProg is a program of the shape every test here uses: map 0 is the
// buffer under test and map 1 an array with one value of resultSlots 8-byte
// slots, which the program stores the return value of each helper call in.
// Both the kernel and the interpreter run its instructions.
type ringProg struct {
	insns []ebpf.Instruction
}

func newRingProg() *ringProg {
	// r6 holds the context, r9 points to the results and r10-16 holds 16
	// bytes of data to send.
	return &ringProg{insns: []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.StDW(ebpf.R10, -16, 0x11223344),
		ebpf.StDW(ebpf.R10, -8, 0x55667788),
		ebpf.LdMapValue(ebpf.R9, 1, 0),
	}}
}

func (p *ringProg) add(i ...ebpf.Instruction) { p.insns = append(p.insns, i...) }

// store keeps r0 in result slot k.
func (p *ringProg) store(k int) { p.add(ebpf.StxDW(ebpf.R9, ebpf.R0, int16(8*k))) }

// ringOutput is bpf_ringbuf_output of size bytes of the data on the stack.
func (p *ringProg) ringOutput(k int, size, flags int32) {
	p.add(ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -16),
		ebpf.Mov64Imm(ebpf.R3, size), ebpf.Mov64Imm(ebpf.R4, flags), ebpf.CallImm(ebpf.HelperRingbufOutput))
	p.store(k)
}

// ringRecord reserves size bytes, fills them with fill and releases the
// record with the helper release and the flags relFlags. Result slot k is 1
// if the reservation succeeded and 0 if it returned NULL.
func (p *ringProg) ringRecord(k int, size, flags int32, fill byte, release int32, relFlags int32) {
	p.add(ebpf.Mov64Imm(ebpf.R8, 0),
		ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Imm(ebpf.R2, size), ebpf.Mov64Imm(ebpf.R3, flags),
		ebpf.CallImm(ebpf.HelperRingbufReserve),
		ebpf.JeqImm(ebpf.R0, 0, int16(size+4)),
		ebpf.Mov64Imm(ebpf.R8, 1))
	for i := range size {
		p.add(ebpf.StB(ebpf.R0, int16(i), int32(fill)+i))
	}
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R0), ebpf.Mov64Imm(ebpf.R2, relFlags), ebpf.CallImm(release),
		ebpf.StxDW(ebpf.R9, ebpf.R8, int16(8*k)))
}

func (p *ringProg) ringQuery(k int, flag int32) {
	p.add(ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Imm(ebpf.R2, flag), ebpf.CallImm(ebpf.HelperRingbufQuery))
	p.store(k)
}

// perfOutput is bpf_perf_event_output of size bytes of the stack data to map
// 0, with the given flags (loaded as a 64-bit value).
func (p *ringProg) perfOutput(k int, size int32, flags uint64) {
	p.add(ebpf.LdMapFD(ebpf.R2, 0), ebpf.LdImm64(ebpf.R3, flags), ebpf.Mov64Reg(ebpf.R4, ebpf.R10),
		ebpf.Add64Imm(ebpf.R4, -16), ebpf.Mov64Imm(ebpf.R5, size), ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
		ebpf.CallImm(ebpf.HelperPerfEventOutput))
	p.store(k)
}

func (p *ringProg) finish() []ebpf.Instruction {
	return append(p.insns, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
}

// oracleRun runs one program in the kernel and in the interpreter against
// buffers that the caller sets up. The kernel side is a loaded program with
// its maps; the interpreter side a VM with a pure-Go twin of each map.
type oracleRun struct {
	t       *testing.T
	prog    *Program
	vm      *ebpf.VM
	ours    maps.Map
	results *maps.Array
}

// loadOracle loads insns with the buffer map spec and a results map in the
// kernel, and builds the VM over ours. It skips the test when the kernel
// refuses the program for lack of a feature.
func loadOracle(t *testing.T, insns []ebpf.Instruction, buf MapSpec, ours maps.Map, configure func(*Program)) *oracleRun {
	t.Helper()
	spec := ProgramSpec{
		Type: ProgSchedCLS, Name: "ringperf", Instructions: insns,
		Maps: []MapSpec{buf, {Name: "results", Type: maps.TypeArray, KeySize: 4, ValueSize: 8 * resultSlots, MaxEntries: 1}},
	}
	prog, res, err := LoadProgram(spec)
	if err != nil {
		t.Skipf("the kernel cannot create the maps: %v", err)
	}
	if !res.Loaded {
		t.Skipf("the kernel rejected the program: %s", lastLogLine(res.Log))
	}
	t.Cleanup(func() { _ = prog.Close() })
	if configure != nil {
		configure(prog)
	}
	results := maps.NewArray(8*resultSlots, 1)
	vm, err := ebpf.New(insns, ebpf.WithMaps(ours, results), ebpf.WithHelpers(ebpf.DefaultHelpers()))
	if err != nil {
		t.Fatalf("the interpreter rejected the program: %v", err)
	}
	return &oracleRun{t: t, prog: prog, vm: vm, ours: ours, results: results}
}

// run executes the program in both worlds and checks that every result slot
// below n agrees.
func (o *oracleRun) run(n int) {
	o.t.Helper()
	if _, err := o.prog.TestRunWith(TestRunOptions{Data: make([]byte, 64), DataOutSize: 128, Repeat: 1}); err != nil {
		skipTestRun(o.t, err)
		o.t.Fatalf("kernel test run: %v", err)
	}
	if ret, err := o.vm.Run(nil); err != nil || ret != 0 {
		o.t.Fatalf("interpreter run = %d, %v", ret, err)
	}
	km := kmap{fd: o.prog.maps[1], keySize: 4, valueSize: 8 * resultSlots}
	kv, errno := km.lookup(make([]byte, 4), 8*resultSlots)
	if errno != 0 {
		o.t.Fatalf("reading kernel results: %v", errno)
	}
	ov := o.results.Lookup(make([]byte, 4))
	for k := range n {
		got, want := binary.NativeEndian.Uint64(ov[8*k:]), binary.NativeEndian.Uint64(kv[8*k:])
		if got != want {
			o.t.Errorf("result %d: interpreter %#x, kernel %#x (%d, %d)", k, got, want, int64(got), int64(want))
		}
	}
	// A second run starts from zeroed results in neither world, but every
	// slot is written again, so no reset is needed.
}

func skipTestRun(t *testing.T, err error) {
	t.Helper()
	if errorsIsAny(err, syscall.EOPNOTSUPP, syscall.EINVAL, syscall.ENOTSUP) {
		t.Skipf("BPF_PROG_TEST_RUN is not available for this program here: %v", err)
	}
}

func errorsIsAny(err error, targets ...error) bool {
	for _, tg := range targets {
		if errors.Is(err, tg) {
			return true
		}
	}
	return false
}

// kring is the kernel's ring buffer mapped into this process: the consumer
// page, then the producer page and the data area, which the kernel maps twice
// in a row so that records never wrap.
type kring struct {
	cons []byte
	prod []byte
	data []byte
	mask uint64
}

func mapKring(t *testing.T, fd int, size int) *kring {
	t.Helper()
	page := os.Getpagesize()
	cons, err := unix.Mmap(fd, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Skipf("mapping the consumer page: %v", err)
	}
	pd, err := unix.Mmap(fd, int64(page), page+2*size, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Munmap(cons)
		t.Skipf("mapping the producer page and data: %v", err)
	}
	t.Cleanup(func() { _ = unix.Munmap(cons); _ = unix.Munmap(pd) })
	return &kring{cons: cons, prod: pd[:page], data: pd[page:], mask: uint64(size) - 1}
}

func (k *kring) pos(b []byte) *uint64 { return (*uint64)(unsafe.Pointer(&b[0])) }

func (k *kring) consumerPos() uint64 { return atomic.LoadUint64(k.pos(k.cons)) }
func (k *kring) producerPos() uint64 { return atomic.LoadUint64(k.pos(k.prod)) }

// consume reads the committed records in order, as a user space consumer of
// the kernel's ring does, and returns their payloads.
func (k *kring) consume() [][]byte {
	var out [][]byte
	cons := k.consumerPos()
	for cons < k.producerPos() {
		off := cons & k.mask
		n := binary.NativeEndian.Uint32(k.data[off:])
		if n&uint32(maps.RingBufBusyBit) != 0 {
			break
		}
		size := n &^ uint32(maps.RingBufBusyBit|maps.RingBufDiscardBit)
		if n&uint32(maps.RingBufDiscardBit) == 0 {
			out = append(out, bytes.Clone(k.data[off+8:off+8+uint64(size)]))
		}
		cons += (uint64(size) + 8 + 7) &^ 7
		atomic.StoreUint64(k.pos(k.cons), cons)
	}
	return out
}

func ringSpec(size uint32) MapSpec {
	return MapSpec{Name: "ring", Type: maps.TypeRingBuf, MaxEntries: size}
}

// TestOracleRingBufCreate compares which ring buffer sizes the kernel
// accepts with the sizes of maps.NewRingBuf.
func TestOracleRingBufCreate(t *testing.T) {
	needDisposableMaps(t)
	page := uint32(os.Getpagesize())
	if _, errno := newKmap(t, MapSpec{Type: maps.TypeRingBuf, MaxEntries: page}); errno != 0 {
		t.Skipf("the kernel has no ring buffer map: %v", errno)
	}
	for _, size := range []uint32{0, 1, 8, 4095, 4096, 6144, 8192, 12288, 1 << 16, 1<<16 + 4096, 1 << 20} {
		_, errno := newKmap(t, MapSpec{Type: maps.TypeRingBuf, MaxEntries: size})
		kernelOK := errno == 0
		if page != maps.PageSize {
			// The kernel's rule is in units of its own page size.
			wantOK := size != 0 && size&(size-1) == 0 && size%page == 0
			if kernelOK != wantOK {
				t.Errorf("size %d: kernel ok=%v (%v), rule says %v", size, kernelOK, errno, wantOK)
			}
			continue
		}
		_, err := maps.NewRingBuf(size)
		if kernelOK != (err == nil) {
			t.Errorf("size %d: kernel ok=%v (%v), maps.NewRingBuf error %v", size, kernelOK, errno, err)
		}
		if !kernelOK && errno != unix.EINVAL {
			t.Errorf("size %d: kernel errno %v, want EINVAL", size, errno)
		}
	}
	for _, spec := range []MapSpec{
		{Type: maps.TypeRingBuf, KeySize: 4, MaxEntries: page},
		{Type: maps.TypeRingBuf, ValueSize: 4, MaxEntries: page},
	} {
		if _, errno := newKmap(t, spec); errno != unix.EINVAL {
			t.Errorf("key %d value %d: errno %v, want EINVAL", spec.KeySize, spec.ValueSize, errno)
		}
	}
}

// TestOracleRingBufSyscalls records the errnos the kernel gives the map
// system calls on a ring buffer. The package returns nil from Lookup and
// ErrInvalidOperation from Update and Delete; the kernel's errnos are
// ENOTSUPP-style (524) or EINVAL depending on the release, so only the fact
// that each call fails is asserted.
func TestOracleRingBufSyscalls(t *testing.T) {
	needDisposableMaps(t)
	m, errno := newKmap(t, MapSpec{Type: maps.TypeRingBuf, MaxEntries: uint32(os.Getpagesize())})
	if errno != 0 {
		t.Skipf("the kernel has no ring buffer map: %v", errno)
	}
	rb, err := maps.NewRingBuf(maps.PageSize)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Lookup(nil) != nil || rb.Update(nil, nil, 0) == nil || rb.Delete(nil) == nil {
		t.Error("the ring buffer accepts an element operation")
	}
	key := make([]byte, 4)
	for name, got := range map[string]syscall.Errno{
		"update":   m.update(key, make([]byte, 4), 0),
		"delete":   m.delete(key),
		"get next": func() syscall.Errno { _, e := m.nextKey(nil); return e }(),
		"lookup":   func() syscall.Errno { _, e := m.lookup(key, 4); return e }(),
	} {
		t.Logf("kernel %s on a ring buffer: %v", name, got)
		if got == 0 {
			t.Errorf("kernel %s on a ring buffer succeeded", name)
		}
	}
}

// ringSequence is the helper sequence of TestOracleRingBuf: it covers output,
// reserve with submit and discard, the wakeup flags, a bad flag, NULL
// reservations and every query flag.
func ringSequence() ([]ebpf.Instruction, int) {
	p := newRingProg()
	k := 0
	step := func(f func(k int)) { f(k); k++ }
	step(func(k int) { p.ringOutput(k, 8, 0) })
	step(func(k int) { p.ringOutput(k, 3, int32(maps.RingBufNoWakeup)) })
	step(func(k int) { p.ringOutput(k, 0, int32(maps.RingBufForceWakeup)) })
	step(func(k int) { p.ringOutput(k, 8, 4) })
	step(func(k int) { p.ringRecord(k, 5, 0, 0x10, ebpf.HelperRingbufSubmit, 0) })
	step(func(k int) { p.ringRecord(k, 12, 0, 0x20, ebpf.HelperRingbufDiscard, 0) })
	step(func(k int) { p.ringRecord(k, 24, 0, 0x30, ebpf.HelperRingbufSubmit, int32(maps.RingBufNoWakeup)) })
	step(func(k int) { p.ringRecord(k, 8, 1, 0x40, ebpf.HelperRingbufSubmit, 0) })
	step(func(k int) { p.ringRecord(k, 1, 0, 0x50, ebpf.HelperRingbufDiscard, int32(maps.RingBufForceWakeup)) })
	step(func(k int) { p.ringRecord(k, 7, 0, 0x60, ebpf.HelperRingbufSubmit, 8) })
	for _, flag := range []int32{0, 1, 2, 3, 100} {
		step(func(k int) { p.ringQuery(k, flag) })
	}
	return p.finish(), k
}

// TestOracleRingBuf runs a program that writes records of several shapes to a
// ring buffer, and compares the helper results, the positions and the records
// the consumer reads with the kernel's.
func TestOracleRingBuf(t *testing.T) {
	needDisposableMaps(t)
	if os.Getpagesize() != maps.PageSize {
		t.Skipf("page size %d: the interpreter's ring buffers are in units of %d", os.Getpagesize(), maps.PageSize)
	}
	insns, n := ringSequence()
	ours, err := maps.NewRingBuf(maps.PageSize)
	if err != nil {
		t.Fatal(err)
	}
	o := loadOracle(t, insns, ringSpec(maps.PageSize), ours, nil)
	kr := mapKring(t, o.prog.maps[0], maps.PageSize)
	for round := range 2 {
		o.run(n)
		if got, want := ours.Query(maps.RingBufProdPos), kr.producerPos(); got != want {
			t.Errorf("round %d: producer position %d, kernel %d", round, got, want)
		}
		want := kr.consume()
		var got [][]byte
		for rec := range ours.Reader().All() {
			got = append(got, rec)
		}
		if len(got) != len(want) {
			t.Fatalf("round %d: interpreter has %d records, kernel %d\n%x\n%x", round, len(got), len(want), got, want)
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Errorf("round %d record %d: interpreter %x, kernel %x", round, i, got[i], want[i])
			}
		}
		if got, want := ours.Query(maps.RingBufConsPos), kr.consumerPos(); got != want {
			t.Errorf("round %d: consumer position %d, kernel %d", round, got, want)
		}
	}
}

// TestOracleRingBufFull fills the ring until the kernel refuses a record, and
// compares where that happens, across a wrap of the data area.
func TestOracleRingBufFull(t *testing.T) {
	needDisposableMaps(t)
	if os.Getpagesize() != maps.PageSize {
		t.Skipf("page size %d: the interpreter's ring buffers are in units of %d", os.Getpagesize(), maps.PageSize)
	}
	// Ten outputs of 504 bytes, 512 with the header: seven fit, because
	// the producer may not get a whole area ahead of the consumer.
	p := &ringProg{insns: []ebpf.Instruction{ebpf.LdMapValue(ebpf.R9, 1, 0)}}
	for i := range 63 {
		p.add(ebpf.StDW(ebpf.R10, int16(-512+8*i), int32(i+1)))
	}
	for k := range 10 {
		p.add(ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -512),
			ebpf.Mov64Imm(ebpf.R3, 504), ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(ebpf.HelperRingbufOutput))
		p.store(k)
	}
	ours, err := maps.NewRingBuf(maps.PageSize)
	if err != nil {
		t.Fatal(err)
	}
	o := loadOracle(t, p.finish(), ringSpec(maps.PageSize), ours, nil)
	kr := mapKring(t, o.prog.maps[0], maps.PageSize)
	for round := range 3 {
		o.run(10)
		want := kr.consume()
		var got [][]byte
		for rec := range ours.Reader().All() {
			got = append(got, rec)
		}
		if len(got) != len(want) {
			t.Fatalf("round %d: interpreter %d records, kernel %d", round, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Errorf("round %d record %d differs", round, i)
			}
		}
		if got, want := ours.Query(maps.RingBufProdPos), kr.producerPos(); got != want {
			t.Errorf("round %d: producer position %d, kernel %d", round, got, want)
		}
	}
}

// perfTest is a perf event per CPU, whose ring the test reads.
type perfTest struct {
	fd   int
	page []byte
	data []byte
}

// openPerfOutput opens a PERF_COUNT_SW_BPF_OUTPUT event on cpu and maps a
// ring of one page of data.
func openPerfOutput(t *testing.T, cpu int) *perfTest {
	t.Helper()
	attr := unix.PerfEventAttr{
		Type: unix.PERF_TYPE_SOFTWARE, Config: unix.PERF_COUNT_SW_BPF_OUTPUT,
		Size: uint32(unsafe.Sizeof(unix.PerfEventAttr{})), Sample: 1, Sample_type: unix.PERF_SAMPLE_RAW, Wakeup: 1,
	}
	fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		t.Skipf("perf_event_open of a BPF_OUTPUT event on cpu %d: %v", cpu, err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	page := os.Getpagesize()
	mem, err := unix.Mmap(fd, 0, 2*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Skipf("mapping the perf ring: %v", err)
	}
	t.Cleanup(func() { _ = unix.Munmap(mem) })
	return &perfTest{fd: fd, page: mem[:page], data: mem[page:]}
}

// perfSample is a record read from the kernel's perf ring.
type perfSample struct {
	raw  []byte
	lost uint64
}

// read returns the records between the tail and the head of the ring and
// moves the tail.
func (p *perfTest) read() []perfSample {
	meta := (*unix.PerfEventMmapPage)(unsafe.Pointer(&p.page[0]))
	head := atomic.LoadUint64(&meta.Data_head)
	tail := meta.Data_tail
	size := uint64(len(p.data))
	at := func(pos uint64, n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = p.data[(pos+uint64(i))%size]
		}
		return b
	}
	var out []perfSample
	for tail < head {
		hdr := at(tail, 8)
		typ, recSize := binary.NativeEndian.Uint32(hdr), uint64(binary.NativeEndian.Uint16(hdr[6:]))
		body := at(tail+8, int(recSize)-8)
		switch typ {
		case unix.PERF_RECORD_SAMPLE:
			n := binary.NativeEndian.Uint32(body)
			out = append(out, perfSample{raw: body[4 : 4+n]})
		case unix.PERF_RECORD_LOST:
			out = append(out, perfSample{lost: binary.NativeEndian.Uint64(body[8:])})
		}
		tail += recSize
	}
	atomic.StoreUint64(&meta.Data_tail, tail)
	return out
}

// pinToCPU0 locks the test goroutine to a thread that runs on CPU 0, so that
// BPF_F_CURRENT_CPU and the test run agree with the interpreter's CPU. The
// thread is not unlocked: it exits with the test, which keeps the affinity
// from leaking.
func pinToCPU0(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	var set unix.CPUSet
	set.Set(0)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Skipf("pinning to CPU 0: %v", err)
	}
}

const (
	perfIndexCurrentCPU = 0xffffffff
	perfSlots           = 4
)

// perfSequence is the helper sequence of TestOraclePerfEventOutput: valid
// samples of several sizes, then the error cases.
func perfSequence() ([]ebpf.Instruction, int) {
	p := newRingProg()
	k := 0
	step := func(size int32, flags uint64) {
		p.perfOutput(k, size, flags)
		k++
	}
	step(8, perfIndexCurrentCPU)  // 0: ok
	step(5, 0)                    // 1: ok, explicit slot 0
	step(12, perfIndexCurrentCPU) // 2: ok
	step(0, perfIndexCurrentCPU)  // 3: ok, empty sample
	step(8, perfSlots)            // 4: -E2BIG
	step(8, perfSlots-1)          // 5: -ENOENT, slot without an event
	step(8, 1<<60)                // 6: -EINVAL
	step(8, 1)                    // 7: slot 1: -EOPNOTSUPP or -ENOENT
	return p.finish(), k
}

// TestOraclePerfEventOutput runs bpf_perf_event_output against perf events
// of the kernel and against the interpreter's perf event array, on CPU 0, and
// compares the results and the samples that arrive.
func TestOraclePerfEventOutput(t *testing.T) {
	needDisposableMaps(t)
	pinToCPU0(t)
	events := map[int]*perfTest{0: openPerfOutput(t, 0)}
	if runtime.NumCPU() > 1 {
		events[1] = openPerfOutput(t, 1)
	}
	insns, n := perfSequence()
	ours := maps.NewPerfEventArray(perfSlots)
	spec := MapSpec{Name: "events", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: perfSlots}
	o := loadOracle(t, insns, spec, ours, func(p *Program) {
		for cpu, ev := range events {
			if err := p.UpdateMap(0, binary.NativeEndian.AppendUint32(nil, uint32(cpu)), binary.NativeEndian.AppendUint32(nil, uint32(ev.fd))); err != nil {
				t.Skipf("storing the perf event in the map: %v", err)
			}
		}
	})
	for cpu := range events {
		if err := ours.Attach(uint32(cpu), os.Getpagesize()); err != nil {
			t.Fatal(err)
		}
	}
	o.run(n)
	// The reader serves all CPUs, so drain it once and sort the samples by
	// CPU before comparing them with each CPU's kernel ring.
	byCPU := map[uint32][][]byte{}
	for rec := range ours.Reader().All() {
		byCPU[rec.CPU] = append(byCPU[rec.CPU], rec.Raw)
	}
	for cpu := range perfSlots {
		ev, ok := events[cpu]
		if !ok {
			if len(byCPU[uint32(cpu)]) != 0 {
				t.Errorf("cpu %d: interpreter has samples for a slot without an event", cpu)
			}
			continue
		}
		got := byCPU[uint32(cpu)]
		want := ev.read()
		if len(got) != len(want) {
			t.Errorf("cpu %d: interpreter has %d samples, kernel %d", cpu, len(got), len(want))
			continue
		}
		sizes := []int{8, 5, 12, 0}
		for i := range want {
			// The kernel pads the data with bytes it does not define, so
			// compare the length and the bytes the program wrote.
			if len(got[i]) != len(want[i].raw) {
				t.Errorf("cpu %d sample %d: interpreter %d bytes, kernel %d", cpu, i, len(got[i]), len(want[i].raw))
				continue
			}
			if i < len(sizes) && !bytes.Equal(got[i][:sizes[i]], want[i].raw[:sizes[i]]) {
				t.Errorf("cpu %d sample %d: interpreter %x, kernel %x", cpu, i, got[i], want[i].raw)
			}
		}
	}
}

// TestOraclePerfBufferFull fills the kernel's perf ring with samples until it
// drops them, and compares how many fit, the error, and the lost record that
// follows, with the interpreter's buffer of the same size.
func TestOraclePerfBufferFull(t *testing.T) {
	needDisposableMaps(t)
	pinToCPU0(t)
	ev := openPerfOutput(t, 0)
	const calls = 40
	p := newRingProg()
	for i := range 12 { // 96 bytes of data, 100 with the length: 104 padded
		p.add(ebpf.StDW(ebpf.R10, int16(-112+8*i), int32(i)))
	}
	for k := range calls {
		p.add(ebpf.LdMapFD(ebpf.R2, 0), ebpf.LdImm64(ebpf.R3, perfIndexCurrentCPU),
			ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -112), ebpf.Mov64Imm(ebpf.R5, 96),
			ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.CallImm(ebpf.HelperPerfEventOutput))
		p.store(k)
	}
	ours := maps.NewPerfEventArray(perfSlots)
	spec := MapSpec{Name: "events", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: perfSlots}
	o := loadOracle(t, p.finish(), spec, ours, func(pr *Program) {
		if err := pr.UpdateMap(0, make([]byte, 4), binary.NativeEndian.AppendUint32(nil, uint32(ev.fd))); err != nil {
			t.Skipf("storing the perf event in the map: %v", err)
		}
	})
	if err := ours.Attach(0, os.Getpagesize()); err != nil {
		t.Fatal(err)
	}
	o.run(calls)
	got, want := 0, ev.read()
	for range ours.Reader().All() {
		got++
	}
	if got != len(want) {
		t.Errorf("interpreter stored %d samples, kernel %d", got, len(want))
	}
	if lost := ours.Lost(0); lost != uint64(calls-got) {
		t.Errorf("interpreter lost %d samples, want %d", lost, calls-got)
	}
	// Once the ring is drained, the next sample is preceded by a lost record.
	o.run(calls)
	var kLost uint64
	for _, s := range ev.read() {
		kLost += s.lost
	}
	var oLost uint64
	for rec := range ours.Reader().All() {
		oLost += rec.Lost
	}
	if oLost != kLost {
		t.Errorf("lost samples reported: interpreter %d, kernel %d", oLost, kLost)
	}
}
