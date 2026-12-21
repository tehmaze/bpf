//go:build linux

package loadcheck

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// probeLoad is one load through the file argument of the mmap_file hook:
// size bytes at off from the pointer.
type probeLoad struct {
	off  int32
	size int
}

func (l probeLoad) String() string { return fmt.Sprintf("%d bytes at +%d", l.size, l.off) }

// probeLoadInsns loads l through r8 into r2, with the offset in the
// instruction when it fits there and added to a copy of the pointer when it
// does not.
func probeLoadInsns(l probeLoad) []ebpf.Instruction {
	ldx := map[int]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{
		1: ebpf.LdxB, 2: ebpf.LdxH, 4: ebpf.LdxW, 8: ebpf.LdxDW,
	}[l.size]
	if l.off < 1<<14 {
		return []ebpf.Instruction{ldx(ebpf.R2, ebpf.R8, int16(l.off))}
	}
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R3, ebpf.R8),
		ebpf.Add64Imm(ebpf.R3, l.off),
		ldx(ebpf.R2, ebpf.R3, 0),
	}
}

// mmapFileProbeProg runs on the mmap_file hook for the thread group in the
// first word of its map value. It stores the file argument in the second
// word and the value of each load through it in the words after.
func mmapFileProbeProg(loads []probeLoad) []ebpf.Instruction {
	var body []ebpf.Instruction
	body = append(body,
		ebpf.LdxDW(ebpf.R8, ebpf.R6, 0),
		ebpf.StxDW(ebpf.R7, ebpf.R8, 8),
	)
	for i, l := range loads {
		body = append(body, probeLoadInsns(l)...)
		body = append(body, ebpf.StxDW(ebpf.R7, ebpf.R2, int16(16+8*i)))
	}
	prog := []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.CallImm(ebpf.HelperGetCurrentPidTgid),
		ebpf.Rsh64Imm(ebpf.R0, 32),
		ebpf.LdMapValue(ebpf.R7, 0, 0),
		ebpf.LdxW(ebpf.R1, ebpf.R7, 0),
		ebpf.JneReg(ebpf.R0, ebpf.R1, int16(len(body))),
	}
	prog = append(prog, body...)
	return append(prog, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
}

// probeLoadCandidates are the loads the test tries, in the order of the
// words they fill: aligned 8-byte loads over the struct, narrow loads at its
// start, the last bytes of the struct, and loads past its end, which the
// verifier may refuse.
func probeLoadCandidates(size int32) []probeLoad {
	var c []probeLoad
	for off := int32(0); off+8 <= size; off += 8 {
		c = append(c, probeLoad{off, 8})
	}
	for _, sz := range []int{1, 2, 4} {
		c = append(c, probeLoad{0, sz}, probeLoad{4, sz}, probeLoad{size - int32(sz), sz})
	}
	for _, off := range []int32{size, size + 8, 4096, 1 << 20} {
		for _, sz := range []int{8, 4, 1} {
			c = append(c, probeLoad{off, sz})
		}
	}
	return c
}

// TestOracleLSMProbeLoadNull compares loads through a NULL BTF pointer. The
// mmap_file hook of the BPF LSM gets a NULL file for an anonymous mapping.
// The program loads from that pointer at the offsets inside struct file and,
// where the verifier takes them, past it (+4096 and +1<<20); the kernel
// rewrites each load into a probe load that reads 0 when it faults. The test
// compares the words the program stores in a map with a run of the same
// program in the interpreter on a context whose file argument is NULL and on
// one with an address that nothing maps, without kernel memory. Every value
// must be 0 in all three. Loads the verifier refuses are left out and
// logged. The BPF LSM must be active. The test runs on Linux 5.7 to 6.5 only,
// see the comment in the body.
func TestOracleLSMProbeLoadNull(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 7}) {
		t.Skipf("lsm programs are in Linux 5.7, this is %v", kv)
	}
	// The program loads through the file argument without a NULL check.
	// Linux 6.6 to 6.19 treat that argument as trusted and non-NULL: the JIT
	// emits a plain load with no exception entry, and the anonymous mapping
	// of this test oopses the kernel. Upstream commit 94e948b7e684 ("bpf:
	// annotate file argument as __nullable in bpf_lsm_mmap_file"), first
	// released in Linux 7.0, makes the verifier require the check, so 7.0
	// and later refuse the program. It is not in the stable releases this
	// harness pins (6.6.164, 6.12.121, 6.18.67 and 6.19.12 all oops), and no
	// stable backport of it was found on the stable lists. The probe loads
	// of the NULL case exist before 6.6 only; the walk test below covers the
	// later kernels without a NULL dereference.
	if kv.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
		t.Skipf("the file argument of mmap_file is trusted and non-NULL on Linux 6.6 to 6.19 and refused unchecked from 7.0: a NULL load oopses, this is %v", kv)
	}
	s := kernelBTF(t)
	id, err := VmlinuxFuncID("bpf_lsm_mmap_file")
	if err != nil {
		t.Skipf("%v", err)
	}
	if !bpfLSMActive(t) {
		t.Skip("the BPF LSM is not active: boot with lsm=...,bpf")
	}
	var fileSize int32
	for _, st := range s.TypesByName("file", btf.KindStruct) {
		fileSize = int32(st.Size)
		break
	}
	if fileSize == 0 {
		t.Skip("the kernel BTF has no struct file")
	}

	// Keep the loads the verifier takes, one program each.
	var loads []probeLoad
	for _, l := range probeLoadCandidates(fileSize) {
		p, res, err := LoadProgram(ProgramSpec{
			Type: ProgLSM, AttachType: attachLSMMac, AttachBTFID: id, Name: "lsm_probe_try",
			Maps:         []MapSpec{{Name: "cfg", Type: maps.TypeArray, KeySize: 4, ValueSize: 32, MaxEntries: 1}},
			Instructions: mmapFileProbeProg([]probeLoad{l}),
		}, WithLogLevel(1))
		if err != nil {
			t.Fatalf("load %v: %v", l, err)
		}
		if p == nil {
			t.Logf("kernel %v: the verifier refuses %v: %v: %s", kv, l, res.Errno, lastLine(res.Log))
			continue
		}
		_ = p.Close()
		loads = append(loads, l)
	}
	if len(loads) == 0 {
		t.Skip("the verifier refuses every load through the file argument")
	}
	t.Logf("kernel %v: %d loads accepted of %d tried", kv, len(loads), len(probeLoadCandidates(fileSize)))

	valueSize := 16 + 8*len(loads)
	prog := mmapFileProbeProg(loads)
	p, res, err := LoadProgram(ProgramSpec{
		Type: ProgLSM, AttachType: attachLSMMac, AttachBTFID: id, Name: "lsm_probe",
		Maps:         []MapSpec{{Name: "cfg", Type: maps.TypeArray, KeySize: 4, ValueSize: uint32(valueSize), MaxEntries: 1}},
		Instructions: prog,
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("load refused with %v:\n%s", res.Errno, res.Log)
	}
	defer func() { _ = p.Close() }()
	km := &kmap{fd: p.maps[0], keySize: 4, valueSize: uint32(valueSize)}
	key := make([]byte, 4)
	cfg := make([]byte, valueSize)
	binary.NativeEndian.PutUint32(cfg, uint32(os.Getpid()))
	for i := 1; i < valueSize/8; i++ {
		binary.NativeEndian.PutUint64(cfg[8*i:], 0xdead)
	}
	link, err := p.AttachTracing()
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	defer func() { _ = link.Close() }()

	// The Go runtime may map a file in the same process between our calls:
	// run again until the program saw a NULL file.
	var kernelVals []byte
	for try := 0; try < 8; try++ {
		if errno := km.update(key, cfg, 0); errno != 0 {
			t.Fatalf("update: %v", errno)
		}
		mem, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
		if err != nil {
			t.Fatalf("mmap: %v", err)
		}
		_ = unix.Munmap(mem)
		v, errno := km.lookup(key, valueSize)
		if errno != 0 {
			t.Fatalf("lookup: %v", errno)
		}
		if binary.NativeEndian.Uint64(v[8:]) == 0 {
			kernelVals = v
			break
		}
		t.Logf("the hook saw file %#x, trying again", binary.NativeEndian.Uint64(v[8:]))
	}
	if kernelVals == nil {
		t.Fatal("the program never saw a NULL file for an anonymous mapping")
	}

	for _, file := range []uint64{0, 0xffff_8880_1234_0000} {
		tc, err := newMmapFileCtx(s, file)
		if err != nil {
			t.Fatal(err)
		}
		m := maps.NewArray(uint32(valueSize), 1)
		if err := m.Update(key, cfg, 0); err != nil {
			t.Fatalf("interpreter map update: %v", err)
		}
		vm, err := ebpf.New(prog, ebpf.WithMaps(m), ebpf.WithProgramType(progs.TypeLSM))
		if err != nil {
			t.Fatalf("interpreter: %v", err)
		}
		env := &ctx.Env{Task: &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid())}}
		if _, err := vm.RunContext(tc, env); err != nil {
			t.Fatalf("interpreter run with file %#x: %v", file, err)
		}
		got := m.Lookup(key)
		for i, l := range loads {
			k := binary.NativeEndian.Uint64(kernelVals[16+8*i:])
			v := binary.NativeEndian.Uint64(got[16+8*i:])
			if k != v {
				t.Errorf("file %#x, load of %v: kernel %#x, interpreter %#x", file, l, k, v)
			}
			if k != 0 {
				t.Errorf("file NULL, load of %v: kernel read %#x, want 0", l, k)
			}
		}
	}
}

// newMmapFileCtx returns the context of the mmap_file hook with the given
// file argument and zeros in the other arguments.
func newMmapFileCtx(s *btf.Spec, file uint64) (*ctx.Tracing, error) {
	for n := 1; n <= 12; n++ {
		args := make([]uint64, n)
		args[0] = file
		tc, err := ctx.NewTracingFunc(s, progs.AttachLSMMAC, "mmap_file", args...)
		if err == nil {
			return tc, nil
		}
	}
	return nil, fmt.Errorf("NewTracingFunc(mmap_file): no argument count fits")
}

// walkLoad is one load through the inode pointer that the walk program reads
// from struct file: size bytes at off, sign-extended when signed.
type walkLoad struct {
	off    int32
	size   int
	signed bool
}

func (l walkLoad) String() string {
	sign := ""
	if l.signed {
		sign = " signed"
	}
	return fmt.Sprintf("%d bytes%s at +%d", l.size, sign, l.off)
}

// walkProg runs on the mmap_file hook for the thread group in the first word
// of its map value. When the file is not NULL it sets the second word to 1,
// reads the pointer at fileOff of the file, and when that is not NULL stores
// the value of each load through it in the words from the third on. It never
// dereferences a NULL file: an anonymous mapping by another thread of the
// process gets the hook too, and Linux 6.6 to 6.19 oops on such a load.
func walkProg(fileOff int16, loads []walkLoad) []ebpf.Instruction {
	var body []ebpf.Instruction
	body = append(body,
		ebpf.Mov64Imm(ebpf.R2, 1),
		ebpf.StxDW(ebpf.R7, ebpf.R2, 8),
		ebpf.LdxDW(ebpf.R9, ebpf.R8, fileOff),
	)
	var loadInsns []ebpf.Instruction
	for i, l := range loads {
		var ldx func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction
		switch {
		case l.signed:
			ldx = map[int]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{1: ebpf.LdxsB, 2: ebpf.LdxsH, 4: ebpf.LdxsW}[l.size]
		default:
			ldx = map[int]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{1: ebpf.LdxB, 2: ebpf.LdxH, 4: ebpf.LdxW, 8: ebpf.LdxDW}[l.size]
		}
		loadInsns = append(loadInsns, ldx(ebpf.R2, ebpf.R9, int16(l.off)), ebpf.StxDW(ebpf.R7, ebpf.R2, int16(16+8*i)))
	}
	prog := []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.CallImm(ebpf.HelperGetCurrentPidTgid),
		ebpf.Rsh64Imm(ebpf.R0, 32),
		ebpf.LdMapValue(ebpf.R7, 0, 0),
		ebpf.LdxW(ebpf.R1, ebpf.R7, 0),
	}
	// Skips: the tgid test jumps over everything to the exit; the file test
	// over the rest after it; the inode test over the loads.
	total := 1 + 1 + len(body) + 1 + len(loadInsns)
	prog = append(prog,
		ebpf.JneReg(ebpf.R0, ebpf.R1, int16(total)),
		ebpf.LdxDW(ebpf.R8, ebpf.R6, 0),
		ebpf.JeqImm(ebpf.R8, 0, int16(len(body)+1+len(loadInsns))),
	)
	prog = append(prog, body...)
	prog = append(prog, ebpf.JeqImm(ebpf.R9, 0, int16(len(loadInsns))))
	prog = append(prog, loadInsns...)
	return append(prog, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
}

// TestOracleLSMProbeLoadWalk compares loads through a pointer that the
// program walks from the file argument of the mmap_file hook (the inode of
// the mapped file), on every kernel from 5.7. The pointer is real kernel
// memory, so the loaded values are the kernel's; the test recovers them
// byte by byte (the 1-byte loads the verifier takes), maps those bytes into
// the interpreter's kernel memory model (Env.Kernel) behind a fake file and
// inode, and compares every other accepted load whose bytes it knows and
// that did not change between two runs. The loads are 2, 4 and 8 bytes at
// every offset of the first 96 bytes of struct inode, aligned or not, and
// on Linux 6.6 and later their sign-extending forms. The verifier refuses
// loads that cross members or touch pointers; the test logs how many it
// took per class. The program checks the file for NULL, so it does not
// oops on Linux 6.6 to 6.19. The BPF LSM must be active.
func TestOracleLSMProbeLoadWalk(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 7}) {
		t.Skipf("lsm programs are in Linux 5.7, this is %v", kv)
	}
	s := kernelBTF(t)
	id, err := VmlinuxFuncID("bpf_lsm_mmap_file")
	if err != nil {
		t.Skipf("%v", err)
	}
	if !bpfLSMActive(t) {
		t.Skip("the BPF LSM is not active: boot with lsm=...,bpf")
	}
	var fileSize int32
	var inodeOff int32 = -1
	if sts := s.TypesByName("file", btf.KindStruct); len(sts) > 0 {
		fileSize = int32(sts[0].Size)
		for _, m := range sts[0].Members {
			if m.Name == "f_inode" {
				inodeOff = int32(m.Offset / 8)
			}
		}
	}
	if fileSize == 0 || inodeOff < 0 {
		t.Skip("the kernel BTF has no struct file with f_inode")
	}
	const span = 96
	signedOK := kv.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6})

	spec := func(prog []ebpf.Instruction, valueSize uint32) ProgramSpec {
		return ProgramSpec{
			Type: ProgLSM, AttachType: attachLSMMac, AttachBTFID: id, Name: "lsm_walk",
			Maps:         []MapSpec{{Name: "cfg", Type: maps.TypeArray, KeySize: 4, ValueSize: valueSize, MaxEntries: 1}},
			Instructions: prog,
		}
	}
	var cands []walkLoad
	for off := int32(0); off < span; off++ {
		cands = append(cands, walkLoad{off, 1, false})
	}
	for _, size := range []int{2, 4, 8} {
		for off := int32(0); off+int32(size) <= span; off++ {
			cands = append(cands, walkLoad{off, size, false})
		}
	}
	if signedOK {
		for _, size := range []int{1, 2, 4} {
			for off := int32(0); off+int32(size) <= span; off++ {
				cands = append(cands, walkLoad{off, size, true})
			}
		}
	}
	var loads []walkLoad
	accepted := map[string]int{}
	tried := map[string]int{}
	offsets := map[string][]int32{}
	for _, l := range cands {
		class := fmt.Sprintf("%d bytes", l.size)
		if l.signed {
			class += " signed"
		}
		if l.size > 1 && l.off%int32(l.size) != 0 {
			class += " unaligned"
		}
		tried[class]++
		p, _, err := LoadProgram(spec(walkProg(int16(inodeOff), []walkLoad{l}), 32), WithLogLevel(0))
		if err != nil {
			t.Fatalf("load %v: %v", l, err)
		}
		if p == nil {
			continue
		}
		_ = p.Close()
		accepted[class]++
		offsets[class] = append(offsets[class], l.off)
		loads = append(loads, l)
	}
	for class, n := range tried {
		t.Logf("kernel %v: %d of %d loads of %s accepted by the verifier, at offsets %v", kv, accepted[class], n, class, offsets[class])
	}
	if len(loads) == 0 {
		t.Skip("the verifier refuses every load through the inode pointer")
	}

	valueSize := 16 + 8*len(loads)
	prog := walkProg(int16(inodeOff), loads)
	p, res, err := LoadProgram(spec(prog, uint32(valueSize)))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("load refused with %v:\n%s", res.Errno, res.Log)
	}
	defer func() { _ = p.Close() }()
	km := &kmap{fd: p.maps[0], keySize: 4, valueSize: uint32(valueSize)}
	key := make([]byte, 4)
	cfg := make([]byte, valueSize)
	binary.NativeEndian.PutUint32(cfg, uint32(os.Getpid()))
	link, err := p.AttachTracing()
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	defer func() { _ = link.Close() }()
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()

	// Two runs, to find the bytes that change under us.
	run := func() []byte {
		for try := 0; try < 8; try++ {
			if errno := km.update(key, cfg, 0); errno != 0 {
				t.Fatalf("update: %v", errno)
			}
			mem, err := unix.Mmap(int(f.Fd()), 0, 4096, unix.PROT_READ, unix.MAP_PRIVATE)
			if err != nil {
				t.Fatalf("mmap: %v", err)
			}
			_ = unix.Munmap(mem)
			v, errno := km.lookup(key, valueSize)
			if errno != 0 {
				t.Fatalf("lookup: %v", errno)
			}
			if binary.NativeEndian.Uint64(v[8:]) == 1 {
				return v
			}
		}
		t.Fatal("the program never saw the mapped file")
		return nil
	}
	first, second := run(), run()
	word := func(v []byte, i int) uint64 { return binary.NativeEndian.Uint64(v[16+8*i:]) }

	// Recover the bytes of the inode, and mark the ones that changed.
	known := make([]bool, span)
	volatile := make([]bool, span)
	inode := make([]byte, span)
	for i, l := range loads {
		if l.size != 1 || l.signed {
			continue
		}
		known[l.off] = true
		inode[l.off] = byte(word(first, i))
		volatile[l.off] = word(first, i) != word(second, i)
	}

	const fileAddr, inodeAddr = 0xffff_8880_1000_0000, 0xffff_8880_2000_0000
	fileBytes := make([]byte, fileSize)
	binary.LittleEndian.PutUint64(fileBytes[inodeOff:], inodeAddr)
	mem := &ctx.Memory{}
	if err := mem.Map(fileAddr, fileBytes); err != nil {
		t.Fatal(err)
	}
	if err := mem.Map(inodeAddr, inode); err != nil {
		t.Fatal(err)
	}
	tc, err := newMmapFileCtx(s, fileAddr)
	if err != nil {
		t.Fatal(err)
	}
	m := maps.NewArray(uint32(valueSize), 1)
	if err := m.Update(key, cfg, 0); err != nil {
		t.Fatalf("interpreter map update: %v", err)
	}
	vm, err := ebpf.New(prog, ebpf.WithMaps(m), ebpf.WithProgramType(progs.TypeLSM))
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	env := &ctx.Env{Kernel: mem, Task: &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid())}}
	if _, err := vm.RunContext(tc, env); err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	got := m.Lookup(key)
	compared, skipped := 0, 0
	for i, l := range loads {
		decidable := true
		for b := l.off; b < l.off+int32(l.size); b++ {
			if !known[b] || volatile[b] {
				decidable = false
			}
		}
		if !decidable {
			skipped++
			continue
		}
		compared++
		if k, v := word(first, i), word(got, i); k != v {
			t.Errorf("kernel %v: load of %v: kernel %#x, interpreter %#x", kv, l, k, v)
		}
	}
	t.Logf("kernel %v: %d loads compared, %d skipped (bytes not recovered or changing)", kv, compared, skipped)
}
