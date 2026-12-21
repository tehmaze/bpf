//go:build linux

package loadcheck

import (
	"bytes"
	"fmt"
	"runtime"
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

// hseNewest is the release whose behaviour the interpreter follows. On
// older kernels a difference is logged and not failed.
var hseNewest = bpf.KernelVersion{Major: 6, Minor: 18}

// hseProgram calls helper id with a hseDstLen byte destination at fp-32,
// prefilled with 0xff, and size. The source is the address in rodata at
// hsDataOff (rodata), the stack (fp-48) or the user address addr. The
// program copies the destination to the output map and returns the helper's
// result.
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
		ebpf.Mov64Reg(ebpf.R0, ebpf.R6),
		ebpf.Exit(),
	)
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
// WithKernel(running kernel). Tetragon's string arguments are copied by
// bpf_probe_read_str, and its kernel differential saw the bytes after the
// terminator of an empty string differ between Linux 6.12 and 6.18. A
// difference on a kernel before 6.18, the release the interpreter follows,
// is logged as a documented divergence; on 6.18 and later it fails.
//
// Run with: go test ./loadcheck -run TestOracleProbeReadStrEmpty -v
func TestOracleProbeReadStrEmpty(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	t.Logf("running kernel %s (%v)", rel, k)

	// The user strings live in memory of this process. The kernel test run
	// executes the program in the context of the calling thread, so the user
	// helpers read it.
	userMem := make([]byte, 64)
	copy(userMem[8:], "ab")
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
						kern, rejected := hsKernelRun(t, insns, ro)
						if rejected != "" {
							t.Skipf("the kernel rejects the program: %s", rejected)
						}
						ours := hseOurRun(t, k, insns, ro, addr, mem)
						kd, od := kern.out[:hseDstLen], ours.out[:hseDstLen]
						if kern.ret == ours.ret && bytes.Equal(kd, od) {
							return
						}
						msg := fmt.Sprintf("kernel result %d, destination % x; interpreter result %d, destination % x",
							int32(kern.ret), kd, int32(ours.ret), od)
						if k.AtLeast(hseNewest) {
							t.Error(msg)
							return
						}
						t.Logf("documented divergence on Linux %s, before %v: %s", rel, hseNewest, msg)
					})
				}
			}
		}
	}
}
