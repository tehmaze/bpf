//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// probeVMPattern is what the stack, the map value and the raw tracepoint
// arguments hold: two NUL-terminated eight byte strings.
var probeVMPattern = [16]byte{'a', 'b', 'c', 'd', 'e', 'f', 'g', 0, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 0}

// probeVMProgram is a raw tracepoint program that calls the probe_read
// helper id with a 16 byte destination at fp-32, prefilled with 0xff, and
// the source selected by region: the stack (the pattern at fp-16), a map
// value (array map 0, key 0), the context pointer, or NULL. It returns the
// low byte of the helper's result, and bytes 0, 3 and 7 of the destination in
// bits 8, 16 and 24, so that both the result and what was copied show.
func probeVMProgram(id int32, size int32, region string) []ebpf.Instruction {
	p := []ebpf.Instruction{ebpf.Mov64Reg(ebpf.R6, ebpf.R1)}
	for i := range 4 {
		p = append(p, ebpf.StW(ebpf.R10, int16(-32+4*i), -1))
		p = append(p, ebpf.StW(ebpf.R10, int16(-16+4*i), int32(binary.LittleEndian.Uint32(probeVMPattern[4*i:]))))
	}
	switch region {
	case "stack":
		p = append(p, ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -16))
	case "map value":
		p = append(p,
			ebpf.StW(ebpf.R10, -40, 0),
			ebpf.LdMapFD(ebpf.R1, 0),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -40),
			ebpf.CallImm(ebpf.HelperMapLookupElem),
			ebpf.JneImm(ebpf.R0, 0, 2),
			ebpf.Mov64Imm(ebpf.R0, 0x7e),
			ebpf.Exit(),
			ebpf.Mov64Reg(ebpf.R3, ebpf.R0),
		)
	case "ctx":
		p = append(p, ebpf.Mov64Reg(ebpf.R3, ebpf.R6))
	case "null":
		p = append(p, ebpf.Mov64Imm(ebpf.R3, 0))
	}
	return append(p,
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -32),
		ebpf.Mov64Imm(ebpf.R2, size),
		ebpf.CallImm(id),
		ebpf.And64Imm(ebpf.R0, 0xff),
		ebpf.LdxB(ebpf.R7, ebpf.R10, -32), ebpf.Lsh64Imm(ebpf.R7, 8), ebpf.Or64Reg(ebpf.R0, ebpf.R7),
		ebpf.LdxB(ebpf.R7, ebpf.R10, -29), ebpf.Lsh64Imm(ebpf.R7, 16), ebpf.Or64Reg(ebpf.R0, ebpf.R7),
		ebpf.LdxB(ebpf.R7, ebpf.R10, -25), ebpf.Lsh64Imm(ebpf.R7, 24), ebpf.Or64Reg(ebpf.R0, ebpf.R7),
		ebpf.Exit(),
	)
}

// TestOracleProbeReadVM compares the probe_read helpers on pointers into the
// program's own memory, in the kernel and in the interpreter: the stack, a
// map value, the raw tracepoint context and NULL. The user-side helpers 112
// and 114 are expected to fail on all of them on a kernel with split address
// spaces; the others read the program's memory. Run with
// -run 'TestOracleProbeReadVM'.
func TestOracleProbeReadVM(t *testing.T) {
	needDisposableMaps(t)
	spec := MapSpec{Name: "pv", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}
	args := [3]uint64{
		binary.LittleEndian.Uint64(probeVMPattern[:8]),
		binary.LittleEndian.Uint64(probeVMPattern[8:]),
		0x0102030405060708,
	}
	var ctxIn [24]byte
	for i, a := range args {
		binary.LittleEndian.PutUint64(ctxIn[8*i:], a)
	}

	for _, h := range []struct {
		name string
		id   int32
		size int32
	}{
		{"probe_read", ebpf.HelperProbeRead, 8},
		{"probe_read_str", ebpf.HelperProbeReadStr, 16},
		{"probe_read_user", ebpf.HelperProbeReadUser, 8},
		{"probe_read_kernel", ebpf.HelperProbeReadKernel, 8},
		{"probe_read_user_str", ebpf.HelperProbeReadUserStr, 16},
		{"probe_read_kernel_str", ebpf.HelperProbeReadKernelStr, 16},
	} {
		for _, region := range []string{"stack", "map value", "ctx", "null"} {
			t.Run(h.name+"/"+region, func(t *testing.T) {
				insns := probeVMProgram(h.id, h.size, region)
				ps := ProgramSpec{Type: ProgRawTracepoint, Name: "probevm", Instructions: insns, Maps: []MapSpec{spec}}
				prog, res, err := LoadProgram(ps)
				if err != nil {
					t.Skipf("the kernel cannot create the map: %v", err)
				}
				if !res.Loaded {
					t.Skipf("the kernel rejected the program: %s", lastLogLine(res.Log))
				}
				t.Cleanup(func() { _ = prog.Close() })
				if err := prog.UpdateMap(0, []byte{0, 0, 0, 0}, probeVMPattern[:]); err != nil {
					t.Fatal(err)
				}

				// Hand the kernel the arguments; a kernel that refuses a
				// raw tracepoint context in runs the program with zeroes.
				runArgs := args
				kernel, err := prog.TestRunWith(TestRunOptions{Ctx: ctxIn[:]})
				if errors.Is(err, syscall.EINVAL) {
					runArgs = [3]uint64{}
					kernel, err = prog.TestRunWith(TestRunOptions{})
				}
				if err != nil {
					skipStackTestRun(t, err)
					t.Fatalf("kernel test run: %v", err)
				}

				m := maps.NewArray(spec.ValueSize, spec.MaxEntries)
				if err := m.Update([]byte{0, 0, 0, 0}, probeVMPattern[:], 0); err != nil {
					t.Fatal(err)
				}
				vm, err := ebpf.New(insns, ebpf.WithMaps(m))
				if err != nil {
					t.Fatalf("the interpreter rejected the program: %v", err)
				}
				ours, err := vm.RunContext(ctx.NewRawTracepoint(runArgs[:]...), &ctx.Env{})
				if err != nil {
					t.Fatalf("interpreter run: %v", err)
				}
				if uint32(ours) != kernel {
					t.Errorf("kernel %#08x, ours %#08x (result, dst[0], dst[3], dst[7] from the low byte up)", kernel, uint32(ours))
				}
			})
		}
	}
}
