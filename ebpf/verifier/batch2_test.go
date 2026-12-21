package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Helpers whose prototypes package ebpf added for its interpreter.
const (
	hCsumUpdate      = 40
	hLoadBytesRel    = 68
	hSkStorageGet    = 107
	hSkStorageDelete = 108
	hNetnsCookie     = 122
	hCheckMTU        = 163
	hSetRetval       = 187
)

// skStorage is the index of a socket storage map with 8-byte values, after
// testMaps.
const skStorage = 6

// withSkb loads __sk_buff.sk into R6, returns when it is NULL and runs body
// otherwise; the context stays in R9.
func withSkb(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r9, r1), ebpf.LdxDW(r6, r1, skbSk), ebpf.JneImm(r6, 0, 2), ebpf.Mov64Imm(r0, 0),
			ebpf.Exit())
		a.Emit(body...)
		exit0(a)
	}
}

// storageGet calls bpf_sk_storage_get on map m with the socket in sk and
// the initial value in val.
func storageGet(m int32, sk ebpf.Instruction, val ...ebpf.Instruction) []ebpf.Instruction {
	out := []ebpf.Instruction{ebpf.LdMapFD(r1, m), sk}
	out = append(out, val...)
	return append(out, ebpf.Mov64Imm(r4, 0), ebpf.CallImm(hSkStorageGet))
}

var batch2Cases = []walkCase{
	{name: "checksum update", typ: progs.TypeSchedCLS, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hCsumUpdate))
		exit0(a)
	}},
	{name: "context at a variable offset", typ: progs.TypeSchedCLS, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 4), ebpf.Add64Reg(r1, r2), ebpf.Mov64Imm(r2, 0),
			ebpf.CallImm(hCsumUpdate))
		exit0(a)
	}, want: "variable ctx access var_off=(0x0; 0x4) disallowed", insn: 4, kind: KindContext},
	{name: "netns cookie of the context", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hNetnsCookie))
		exit0(a)
	}},
	{name: "netns cookie of NULL", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.CallImm(hNetnsCookie))
		exit0(a)
	}},
	{name: "netns cookie of a scalar", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1), ebpf.CallImm(hNetnsCookie))
		exit0(a)
	}, want: "R1 type=scalar expected=ctx", insn: 1, kind: KindHelper},
	{name: "netns cookie of a moved context", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Add64Imm(r1, 8), ebpf.CallImm(hNetnsCookie))
		exit0(a)
	}, want: "dereference of modified ctx ptr R1 off=8 disallowed", insn: 1, kind: KindContext},
	{name: "set_retval to an errno", typ: progs.TypeCgroupDevice, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, -1), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}},
	{name: "set_retval above zero", typ: progs.TypeCgroupDevice, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "At bpf_set_retval the register R1 has smin=1 smax=1 should have been in [-4095, 0]", insn: 1,
		kind: KindReturn},
	{name: "set_retval below -4095", typ: progs.TypeCgroupDevice, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, -4096), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "smin=-4096 smax=-4096", insn: 1, kind: KindReturn},
	{name: "set_retval to an errno moved in 32 bits", typ: progs.TypeCgroupDevice, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov32Imm(r1, -4095), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}},
	{name: "set_retval above zero in the low 32 bits", typ: progs.TypeCgroupDevice, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdImm64(r1, 0xffffffff_00000001), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "smin=1 smax=1", insn: 2, kind: KindReturn},
	{name: "set_retval above zero on Linux 7.1", typ: progs.TypeCgroupDevice,
		opts: []Option{WithKernel(bpf.KernelVersion{Major: 7, Minor: 1})}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r1, 1), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
		}},
	{name: "set_retval of a pointer", typ: progs.TypeCgroupDevice, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.CallImm(hSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}, want: "not implemented"},
	{name: "check_mtu with an unwritten length", typ: progs.TypeSchedCLS, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -4), ebpf.Mov64Imm(r4, 0),
			ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hCheckMTU))
		exit0(a)
	}},
	{name: "check_mtu with an unwritten length on Linux 5.15", typ: progs.TypeSchedCLS,
		opts: []Option{WithKernel(bpf.KernelVersion{Major: 5, Minor: 15})}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -4), ebpf.Mov64Imm(r4, 0),
				ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hCheckMTU))
			exit0(a)
		}, want: "invalid indirect read from stack R3 off -4+0 size 4", insn: 5, kind: KindUninit},
	{name: "check_mtu with an unwritten length on Linux 6.1, which allows reading it", typ: progs.TypeSchedCLS,
		opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 1})}, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -4), ebpf.Mov64Imm(r4, 0),
				ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hCheckMTU))
			exit0(a)
		}},
	{name: "check_mtu writing its length into a read-only map", typ: progs.TypeSchedCLS, prog: checkMTURdonly,
		want: "write into map forbidden, value_size=8 off=0 size=4", insn: 5, kind: KindMemAccess},
	{name: "check_mtu writing its length into a read-only map on Linux 5.15", typ: progs.TypeSchedCLS,
		opts: []Option{WithKernel(bpf.KernelVersion{Major: 5, Minor: 15})}, prog: checkMTURdonly, noRun: true},
	{name: "relative load into the packet", typ: progs.TypeSchedCLS, prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r3, r1, skbData), ebpf.LdxW(r4, r1, skbDataEnd), ebpf.Mov64Reg(r5, r3),
			ebpf.Add64Imm(r5, 8), ebpf.JgtReg(r5, r4, 4), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r4, 8),
			ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hLoadBytesRel))
		exit0(a)
	}, want: "helper access to the packet is not allowed", insn: 8, kind: KindMemAccess},
	{name: "socket storage", typ: progs.TypeSchedCLS, prog: withSkb(
		storageGet(skStorage, ebpf.Mov64Reg(r2, r6), ebpf.Mov64Imm(r3, 0))...)},
	{name: "socket storage with an initial value", typ: progs.TypeSchedCLS, prog: withSkb(
		append([]ebpf.Instruction{ebpf.StDW(r10, -8, 0)}, storageGet(skStorage, ebpf.Mov64Reg(r2, r6),
			ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -8))...)...)},
	{name: "socket storage with a short initial value", typ: progs.TypeSchedCLS, prog: withSkb(
		append([]ebpf.Instruction{ebpf.StW(r10, -4, 0)}, storageGet(skStorage, ebpf.Mov64Reg(r2, r6),
			ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -4))...)...),
		want: "invalid indirect access to stack R3 off=-4 size=8", insn: 12, kind: KindMemAccess},
	{name: "socket storage of a scalar", typ: progs.TypeSchedCLS, prog: withSkb(
		storageGet(skStorage, ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0))...),
		want: "R2 type=scalar expected=sock_common, sock, tcp_sock", insn: 10, kind: KindHelper},
	{name: "socket storage of a moved socket", typ: progs.TypeSchedCLS, prog: withSkb(
		storageGet(skStorage, ebpf.Mov64Reg(r2, r6), ebpf.Add64Imm(r2, 4), ebpf.Mov64Imm(r3, 0))...),
		want: "R2 pointer arithmetic on sock_common prohibited", insn: 8, kind: KindPointerArith},
	{name: "socket storage of another map", typ: progs.TypeSchedCLS, prog: withSkb(
		storageGet(0, ebpf.Mov64Reg(r2, r6), ebpf.Mov64Imm(r3, 0))...),
		want: "cannot pass map_type 2 into func sk_storage_get#107", insn: 10, kind: KindHelper},
	{name: "socket storage delete", typ: progs.TypeSchedCLS, prog: withSkb(
		ebpf.LdMapFD(r1, skStorage), ebpf.Mov64Reg(r2, r6), ebpf.CallImm(hSkStorageDelete))},
	{name: "lookup in socket storage", prog: func(a *ebpf.Assembler) {
		lookup(a, skStorage)
		exit0(a)
	}, want: "cannot pass map_type 24 into func map_lookup_elem#1", insn: 5, kind: KindHelper},
}

func TestBatch2Helpers(t *testing.T) {
	ms := append(testMaps(), MapSpec{Name: "sk", Type: maps.TypeSkStorage, KeySize: 4, ValueSize: 8})
	for _, c := range batch2Cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.program(t)
			p.Maps, p.GPL = ms, true
			checkWalk(t, c, p)
		})
	}
}

// checkMTURdonly passes a value of the read-only map as the length of
// bpf_check_mtu.
func checkMTURdonly(a *ebpf.Assembler) {
	a.Emit(ebpf.LdxW(r2, r1, 40), ebpf.LdMapValue(r3, 2, 0), ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0),
		ebpf.CallImm(hCheckMTU))
	exit0(a)
}
