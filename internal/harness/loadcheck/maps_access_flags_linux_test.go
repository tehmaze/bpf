package loadcheck

import (
	"strings"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleMapAccessFlagsCreate compares which map types take the flags
// BPF_F_RDONLY, BPF_F_WRONLY, BPF_F_RDONLY_PROG and BPF_F_WRONLY_PROG with
// maps.New. Linux 4.19 does not know the last two.
func TestOracleMapAccessFlagsCreate(t *testing.T) {
	needDisposableMaps(t)
	kern, _ := RunningKernel()
	inner := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	for _, s := range []MapSpec{
		{Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Type: maps.TypePerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 4},
		{Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 400},
		{Type: maps.TypeLRUPerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 400},
		{Type: maps.TypeLPMTrie, KeySize: 8, ValueSize: 8, MaxEntries: 4, Flags: 1},
		{Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4, Inner: &inner},
		{Type: maps.TypeHashOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 4, Inner: &inner},
		{Type: maps.TypeCgroupStorage, KeySize: 16, ValueSize: 8},
		{Type: maps.TypePerCPUCgroupStorage, KeySize: 16, ValueSize: 8},
		{Type: maps.TypeQueue, ValueSize: 8, MaxEntries: 4},
		{Type: maps.TypeStack, ValueSize: 8, MaxEntries: 4},
		{Type: maps.TypeRingBuf, MaxEntries: 4096},
		{Type: maps.TypeBloomFilter, ValueSize: 8, MaxEntries: 4},
	} {
		if _, errno := newKmap(t, s); errno != 0 {
			t.Logf("kernel %d.%d has no %v: %v", kern.Major, kern.Minor, s.Type, errno)
			continue
		}
		for _, f := range []uint32{0x8, 0x10, 0x18, 0x80, 0x100, 0x180} {
			w := s
			w.Flags |= f
			_, errno := newKmap(t, w)
			if errno != 0 && errno != syscall.EINVAL {
				t.Errorf("%v, flags %#x: kernel %v", s.Type, w.Flags, errno)
				continue
			}
			if f&0x180 != 0 && !kern.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2}) {
				if errno == 0 {
					t.Errorf("%v: kernel %d.%d takes flags %#x", s.Type, kern.Major, kern.Minor, w.Flags)
				}
				continue
			}
			_, err := maps.New(ourMapSpec(w))
			if (errno == 0) != (err == nil) {
				t.Errorf("%v, flags %#x: kernel %v, maps.New %v", s.Type, w.Flags, errno, err)
			}
		}
	}
}

// ourMapSpec is the spec of package maps for s.
func ourMapSpec(s MapSpec) maps.Spec {
	out := maps.Spec{Type: s.Type, KeySize: s.KeySize, ValueSize: s.ValueSize, MaxEntries: s.MaxEntries, Flags: s.Flags, CPUs: 2}
	if s.Inner != nil {
		in := ourMapSpec(*s.Inner)
		out.Inner = &in
	}
	return out
}

// TestOracleMapAccessFlagsProgram loads programs that use a map with
// BPF_F_RDONLY_PROG or BPF_F_WRONLY_PROG and compares the verdict with the
// verifier, and with an unverified run: the interpreter must fail the run of
// exactly the programs that the kernel refuses.
func TestOracleMapAccessFlagsProgram(t *testing.T) {
	needDisposableMaps(t)
	kern, _ := RunningKernel()
	if !kern.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2}) {
		t.Skipf("Linux %d.%d does not know the flags", kern.Major, kern.Minor)
	}
	key := []ebpf.Instruction{ebpf.StW(ebpf.R10, -4, 0), ebpf.StDW(ebpf.R10, -16, 5), ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -4)}
	exit := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	look := func(id int32, extra []ebpf.Instruction, use ...ebpf.Instruction) []ebpf.Instruction {
		p := append(append([]ebpf.Instruction{}, key...), extra...)
		p = append(p, ebpf.CallImm(id), ebpf.JneImm(ebpf.R0, 0, 1), ebpf.Exit())
		return append(append(p, use...), exit...)
	}
	val := []ebpf.Instruction{ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -16), ebpf.Mov64Imm(ebpf.R4, 0)}
	call := func(id int32, extra ...ebpf.Instruction) []ebpf.Instruction {
		return append(append(append(append([]ebpf.Instruction{}, key...), extra...), ebpf.CallImm(id)), exit...)
	}
	stack := func(id int32) []ebpf.Instruction {
		return append([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 5), ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -16), ebpf.Mov64Imm(ebpf.R3, 0), ebpf.CallImm(id)}, exit...)
	}
	arr, hash := MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}, MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 4}
	pcpu, queue := MapSpec{Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}, MapSpec{Type: maps.TypeQueue, ValueSize: 8, MaxEntries: 4}
	for _, c := range []struct {
		name  string
		m     MapSpec
		insns []ebpf.Instruction
	}{
		{"lookup only", arr, look(ebpf.HelperMapLookupElem, nil)},
		{"lookup, load", arr, look(ebpf.HelperMapLookupElem, nil, ebpf.LdxDW(ebpf.R1, ebpf.R0, 0))},
		{"lookup, store", arr, look(ebpf.HelperMapLookupElem, nil, ebpf.StDW(ebpf.R0, 0, 1))},
		{"lookup, atomic add", arr, look(ebpf.HelperMapLookupElem, nil, ebpf.Mov64Imm(ebpf.R1, 1), ebpf.AtomicAdd64(ebpf.R0, ebpf.R1, 0))},
		{"lookup, helper writes value", arr, look(ebpf.HelperMapLookupElem, nil, ebpf.Mov64Reg(ebpf.R1, ebpf.R0), ebpf.Mov64Imm(ebpf.R2, 8), ebpf.Mov64Imm(ebpf.R3, 0), ebpf.CallImm(ebpf.HelperProbeRead))},
		{"lookup, helper reads value", arr, look(ebpf.HelperMapLookupElem, nil, ebpf.Mov64Reg(ebpf.R1, ebpf.R0), ebpf.Mov64Imm(ebpf.R2, 8), ebpf.CallImm(ebpf.HelperTracePrintk))},
		{"direct value load", arr, append([]ebpf.Instruction{ebpf.LdMapValue(ebpf.R1, 0, 0), ebpf.LdxDW(ebpf.R2, ebpf.R1, 0)}, exit...)},
		{"direct value store", arr, append([]ebpf.Instruction{ebpf.LdMapValue(ebpf.R1, 0, 0), ebpf.StDW(ebpf.R1, 0, 1)}, exit...)},
		{"update array", arr, call(ebpf.HelperMapUpdateElem, val...)},
		{"hash lookup, store", hash, look(ebpf.HelperMapLookupElem, nil, ebpf.StDW(ebpf.R0, 0, 1))},
		{"update hash", hash, call(ebpf.HelperMapUpdateElem, val...)},
		{"delete hash", hash, call(ebpf.HelperMapDeleteElem)},
		{"per-CPU lookup, store", pcpu, look(ebpf.HelperMapLookupElem, nil, ebpf.StDW(ebpf.R0, 0, 1))},
		{"per-CPU lookup by CPU, load", pcpu, look(195, []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R3, 0)}, ebpf.LdxDW(ebpf.R1, ebpf.R0, 0))},
		{"queue push", queue, stack(87)},
		{"queue pop", queue, stack(88)},
		{"queue peek", queue, stack(89)},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, f := range []uint32{0, maps.FlagRdonlyProg, maps.FlagWronlyProg} {
				m := c.m
				m.Flags |= f
				p, res, err := LoadProgram(ProgramSpec{Type: progs.TypeKprobe, Instructions: c.insns, Maps: []MapSpec{m}})
				if err != nil {
					t.Fatal(err)
				}
				loaded := p != nil
				if loaded {
					_ = p.Close()
				} else if f == 0 {
					t.Skipf("the kernel refuses it with any map: %s", lastLogLine(res.Log))
				} else if !strings.Contains(res.Log, "forbidden") && !strings.Contains(res.Log, "invalid access to map value") {
					t.Errorf("flags %#x: refused for another reason: %s", f, res.Log)
				}

				mp, err := maps.New(ourMapSpec(m))
				if err != nil {
					t.Fatal(err)
				}
				opts := []ebpf.Option{ebpf.WithProgramType(progs.TypeKprobe), ebpf.WithMaps(mp), ebpf.WithKernel(kern)}
				vm, err := ebpf.New(c.insns, append(opts, ebpf.WithVerifier(verifier.New()))...)
				switch {
				case err == nil && vm.Unverified() != nil:
					t.Logf("flags %#x: not judged by the verifier: %v", f, vm.Unverified())
				case err == nil && !loaded && strings.Contains(res.Log, "write into map forbidden"):
					// The verifier does not check the helpers that change
					// a map; the run below does.
					t.Logf("flags %#x: the verifier accepts a helper call that the kernel refuses", f)
				case (err == nil) != loaded:
					t.Errorf("flags %#x: kernel loaded it: %v, verifier: %v", f, loaded, err)
				}

				if vm, err = ebpf.New(c.insns, opts...); err != nil {
					t.Fatal(err)
				}
				switch m.Type {
				case maps.TypeHash:
					err = mp.Update(make([]byte, 4), make([]byte, 8), 0)
				case maps.TypeQueue:
					err = mp.(*maps.Queue).Push(make([]byte, 8), 0)
				}
				if err != nil {
					t.Fatalf("user space cannot fill the map: %v", err)
				}
				if _, err := vm.RunRaw(nil, nil); (err == nil) != loaded {
					t.Errorf("flags %#x: kernel loaded it: %v, unverified run: %v", f, loaded, err)
				}
			}
		})
	}
}
