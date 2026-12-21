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
// logged. The BPF LSM must be active.
func TestOracleLSMProbeLoadNull(t *testing.T) {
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
