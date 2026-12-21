//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// hseDstLen is the size of the destination buffer that the programs of
// TestOracleProbeReadStrEmpty prefill with 0xff and copy to the output map.
const hseDstLen = 16

// hseProgram calls helper id with a hseDstLen byte destination at fp-32,
// prefilled with 0xff, and size. The source is the address in rodata at
// hsDataOff (rodata), the stack (fp-48) or the user address addr. The
// program copies the destination and the helper's result to the output map.
func hseProgram(id, size int32, src string, addr uint64) []ebpf.Instruction {
	p := []ebpf.Instruction{ebpf.StW(ebpf.R10, -40, 0)}
	for i := range hseDstLen / 4 {
		p = append(p, ebpf.StW(ebpf.R10, int16(-32+4*i), -1))
	}
	switch src {
	case "stack":
		// The stack string is always empty.
		p = append(p, ebpf.StW(ebpf.R10, -48, 0), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -48))
	case "map value":
		p = append(p, ebpf.LdMapValue(ebpf.R3, 0, hsDataOff))
	case "user":
		p = append(p, ebpf.LdImm64(ebpf.R3, addr))
	}
	return append(p,
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -32),
		ebpf.Mov64Imm(ebpf.R2, size),
		ebpf.CallImm(id),
		ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.LdMapFD(ebpf.R1, 1),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -40),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JneImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 0x7e),
		ebpf.Exit(),
		ebpf.LdxDW(ebpf.R1, ebpf.R10, -32), ebpf.StxDW(ebpf.R0, ebpf.R1, 0),
		ebpf.LdxDW(ebpf.R1, ebpf.R10, -24), ebpf.StxDW(ebpf.R0, ebpf.R1, 8),
		ebpf.StxDW(ebpf.R0, ebpf.R6, hseDstLen),
		ebpf.StDW(ebpf.R0, hseDstLen+8, 1), // the program ran
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	)
}

// hseAttachRun runs p once or more by attaching it to the raw tracepoint of
// system call entry and making a system call on this thread. Only this
// process makes any in the guest, so the user address in the program is the
// one of the test, and every run gives the same output.
func hseAttachRun(t *testing.T, p *Program) {
	t.Helper()
	name := append([]byte("sys_enter"), 0)
	attr := bpfRawTracepointAttr{Name: uint64(uintptr(unsafe.Pointer(&name[0]))), ProgFD: uint32(p.fd)}
	fd, errno := bpfSyscall(bpfRawTracepointOpen, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(name)
	if errno != 0 {
		t.Fatalf("attaching to sys_enter: %v", errno)
	}
	syscall.Getppid()
	_ = (&link{fd: fd}).Close()
}

// hseOurRun runs insns in the interpreter as kernel k, with user holding
// the string at addr.
func hseOurRun(t *testing.T, k bpf.KernelVersion, insns []ebpf.Instruction, ro []byte, addr uint64, str []byte) hsOutcome {
	t.Helper()
	rom := maps.NewArray(hsRoSize, 1)
	if err := rom.Set(0, ro); err != nil {
		t.Fatal(err)
	}
	outm := maps.NewArray(hsOutSize, 1)
	vm, err := ebpf.New(insns, ebpf.WithMaps(rom, outm), ebpf.WithKernel(k))
	if err != nil {
		t.Fatalf("the interpreter rejected the program: %v", err)
	}
	user := &ctx.Memory{}
	if addr != 0 {
		if err := user.Map(addr, str); err != nil {
			t.Fatal(err)
		}
	}
	ret, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{User: user})
	if err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	return hsOutcome{ret: uint32(ret), out: append([]byte(nil), outm.Get(0)...)}
}

// TestOracleProbeReadStrEmpty runs bpf_probe_read_str, _user_str and
// _kernel_str on an empty string, and on "ab" as a control, in user memory,
// kernel memory (a map value) and on the stack, with a destination prefilled
// with 0xff and sizes of 1, 2, 8 and 16. It compares the result and every
// byte of the destination with the interpreter under
// WithKernel(running kernel). A kernel that cannot test-run the program runs
// it from the raw tracepoint of system call entry.
// Tetragon's string arguments are copied by bpf_probe_read_str. The user
// forms zero the rest of the word that holds the NUL, and return 0 for an
// empty string on 5.10 to 6.12; the interpreter models both.
//
// Run with: go test ./loadcheck -run TestOracleProbeReadStrEmpty -v
func TestOracleProbeReadStrEmpty(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	t.Logf("running kernel %s (%v)", rel, k)

	// The user strings live in memory of this process. The kernel test run
	// executes the program in the context of the calling thread, so the user
	// helpers read it.
	// The bytes after each string are not zero, so that a zeroed tail shows.
	userMem := make([]byte, 64)
	copy(userMem, "\x00ZZZZZZZ")
	copy(userMem[8:], "ab\x00YYYYY")
	emptyAddr := uint64(uintptr(unsafe.Pointer(&userMem[0])))
	abAddr := uint64(uintptr(unsafe.Pointer(&userMem[8])))
	defer runtime.KeepAlive(userMem)

	for _, h := range []struct {
		name string
		id   int32
		srcs []string
	}{
		{"probe_read_str", ebpf.HelperProbeReadStr, []string{"user", "map value", "stack"}},
		{"probe_read_user_str", ebpf.HelperProbeReadUserStr, []string{"user"}},
		{"probe_read_kernel_str", ebpf.HelperProbeReadKernelStr, []string{"map value", "stack"}},
	} {
		for _, src := range h.srcs {
			for _, str := range []string{"", "ab"} {
				if src == "stack" && str != "" {
					continue
				}
				for _, size := range []int32{1, 2, 8, hseDstLen} {
					t.Run(fmt.Sprintf("%s/%s/%q/%d", h.name, src, str, size), func(t *testing.T) {
						hsKernelSupports(t, h.id)
						addr, mem := emptyAddr, userMem[:1]
						if str == "ab" {
							addr, mem = abAddr, userMem[8:11]
						}
						insns := hseProgram(h.id, size, src, addr)
						ro := hsRodata(map[int][]byte{hsDataOff: append([]byte(str), 0)})
						kern, rejected := hsKernelRunOr(t, insns, ro, hseAttachRun)
						if rejected != "" {
							t.Skipf("the kernel rejects the program: %s", rejected)
						}
						ours := hseOurRun(t, k, insns, ro, addr, mem)
						if kern.out[hseDstLen+8] != 1 {
							t.Fatal("the program did not run in the kernel")
						}
						kd, od := kern.out[:hseDstLen], ours.out[:hseDstLen]
						kr, or := int64(binary.LittleEndian.Uint64(kern.out[hseDstLen:])), int64(binary.LittleEndian.Uint64(ours.out[hseDstLen:]))
						if int32(kr) != int32(or) || !bytes.Equal(kd, od) {
							t.Errorf("kernel result %d, destination % x; interpreter result %d, destination % x", int32(kr), kd, int32(or), od)
						}
					})
				}
			}
		}
	}
}
