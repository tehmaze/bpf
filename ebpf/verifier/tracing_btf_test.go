package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// loadN loads size bytes at off of src into dst.
func loadN(size int, dst, src ebpf.Register, off int16) ebpf.Instruction {
	switch size {
	case 1:
		return ebpf.LdxB(dst, src, off)
	case 2:
		return ebpf.LdxH(dst, src, off)
	case 4:
		return ebpf.LdxW(dst, src, off)
	}
	return ebpf.LdxDW(dst, src, off)
}

// viaArg loads size bytes at off through the first argument of the target.
func viaArg(size int, off int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), loadN(size, r3, r2, off))
		exit0(a)
	}
}

// viaArgChecked is viaArg behind a null check of the argument.
func viaArgChecked(size int, off int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0))
		a.Jump(ebpf.JeqImm(r2, 0, 0), "out")
		a.Emit(loadN(size, r3, r2, off))
		a.Label("out")
		exit0(a)
	}
}

// viaPeer loads the pointer at peerOff of the first argument, checks it for
// NULL when check is set, and loads size bytes at off through it.
func viaPeer(peerOff int16, check bool, size int, off int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r2, peerOff))
		if check {
			a.Jump(ebpf.JeqImm(r3, 0, 0), "out")
		}
		a.Emit(loadN(size, r4, r3, off))
		a.Label("out")
		exit0(a)
	}
}

// moved adds off to the first argument of the target, and loads size bytes at
// at through the result.
func moved(off int32, size int, at int16) func(a *ebpf.Assembler) {
	return viaArgOp(ebpf.Add64Imm(r2, off), loadN(size, r3, r2, at))
}

// viaPeerOp runs ins with the first argument of the target in R2 and its
// member peer in R3, checked for NULL when check is set.
func viaPeerOp(check bool, ins ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r2, 8))
		if check {
			a.Jump(ebpf.JeqImm(r3, 0, 0), "out")
		}
		a.Emit(ins...)
		a.Label("out")
		exit0(a)
	}
}

// viaArgSigned is a sign-extending load of size bytes through the first
// argument.
func viaArgSigned(size int, off int16) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		in := ebpf.LdxsH(r3, r2, off)
		switch size {
		case 1:
			in = ebpf.LdxsB(r3, r2, off)
		case 4:
			in = ebpf.LdxsW(r3, r2, off)
		}
		a.Emit(ebpf.LdxDW(r2, r1, 0), in)
		exit0(a)
	}
}

// viaArgOp loads the first argument into R2, runs in and returns 0.
func viaArgOp(ins ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0))
		a.Emit(ins...)
		exit0(a)
	}
}

// The struct node of kernelBTF, by offset: mode 0 (2), flags 2 (2), id 4 (4),
// peer 8 (pointer to node), priv 16 (void pointer), in 24 (two u16), small 28
// (1), a hole 29 to 31, big 32 (8), arr 40 (four u32), lp 56 (pointer to
// leaf), ip 64 (pointer to int), un 72 (a union of a u32 and four bytes) and
// padding 76 to 79.
var btfCases = []traceCase{
	// Loads inside one member.
	tc("u16", fentry, "node_fn", viaArg(2, 0)),
	tc("u16 after u16", fentry, "node_fn", viaArg(2, 2)),
	tc("byte of a u16", fentry, "node_fn", viaArg(1, 1)),
	tc("u32", fentry, "node_fn", viaArg(4, 4)),
	tc("half of a u32", fentry, "node_fn", viaArg(2, 6)),
	tc("unaligned half of a u32", fentry, "node_fn", viaArg(2, 5)),
	tc("u64", fentry, "node_fn", viaArg(8, 32)),
	tc("half of a u64", fentry, "node_fn", viaArg(4, 36)),
	tc("unaligned word of a u64", fentry, "node_fn", viaArg(4, 35)),
	tc("member of a nested struct", fentry, "node_fn", viaArg(2, 26)),
	tc("byte after the nested struct", fentry, "node_fn", viaArg(1, 28)),
	tc("element of an array", fentry, "node_fn", viaArg(4, 44)),
	tc("half of an array element", fentry, "node_fn", viaArg(2, 50)),
	tc("whole void pointer", fentry, "node_fn", viaArg(8, 16)),
	tc("across array elements", fentry, "node_fn", viaArg(8, 40)),
	tc("byte of a union", fentry, "node_fn", viaArg(1, 73)),
	tc("word of a union", fentry, "node_fn", viaArg(4, 72)),

	// Loads that the kernels refuse.
	tc("across two members", fentry, "node_fn", viaArg(4, 0)).
		rejects("access beyond struct node at off 0 size 4", 1, KindMemAccess),
	tc("u32 across two members", fentry, "node_fn", viaArg(4, 5)).
		rejects("access beyond struct node at off 5 size 4", 1, KindMemAccess),
	tc("across nested members", fentry, "node_fn", viaArg(4, 24)).
		rejects("access beyond struct node at off 24 size 4", 1, KindMemAccess),
	tc("u64 into the next member", fentry, "node_fn", viaArg(8, 33)).
		rejects("access beyond struct node at off 33 size 8", 1, KindMemAccess),
	tc("u64 across two members", fentry, "node_fn", viaArg(8, 0)).
		rejects("access beyond struct node at off 0 size 8", 1, KindMemAccess),
	tc("byte of a pointer", fentry, "node_fn", viaArg(1, 8)).
		rejects("access beyond struct node at off 8 size 1", 1, KindMemAccess),
	tc("half of a pointer", fentry, "node_fn", viaArg(4, 12)).
		rejects("access beyond struct node at off 12 size 4", 1, KindMemAccess),
	tc("word of a pointer", fentry, "node_fn", viaArg(4, 8)).
		rejects("access beyond struct node at off 8 size 4", 1, KindMemAccess),
	tc("unaligned pointer", fentry, "node_fn", viaArg(8, 12)).
		rejects("access beyond struct node at off 12 size 8", 1, KindMemAccess),
	tc("past the end", fentry, "node_fn", viaArg(4, 80)).
		rejects("access beyond struct node at off 80 size 4", 1, KindMemAccess),
	tc("across the end", fentry, "node_fn", viaArg(8, 76)).
		rejects("access beyond struct node at off 76 size 8", 1, KindMemAccess),

	// Loads that no run covers.
	tc("a hole", fentry, "node_fn", viaArg(2, 30)).unjudged(),
	tc("into a hole", fentry, "node_fn", viaArg(2, 28)).unjudged(),
	tc("tail padding", fentry, "node_fn", viaArg(4, 76)).unjudged(),
	tc("pointer to int", fentry, "node_fn", viaArg(8, 64)).unjudged(),
	tc("negative offset", fentry, "node_fn", viaArg(4, -4)).
		rejects("invalid negative access: off=-4", 1, KindMemAccess),
	tc("signed from 6.6", fentry, "node_fn", viaArgSigned(2, 0)).on(6, 6),
	tc("signed across members", fentry, "node_fn", viaArgSigned(4, 0)).on(6, 6).
		rejects("access beyond struct node at off 0 size 4", 1, KindMemAccess),
	tc("store", fentry, "node_fn", viaArgOp(ebpf.StW(r2, 0, 0))).unjudged(),
	tc("moved to a member", fentry, "node_fn", moved(4, 4, 0)),
	tc("moved past a member", fentry, "node_fn", moved(12, 4, -8)),
	tc("moved before the struct and back in", fentry, "node_fn", moved(-8, 4, 12)),
	tc("moved before the struct", fentry, "node_fn", moved(-8, 4, 4)).
		rejects("invalid negative access: off=-4", 2, KindMemAccess),
	tc("moved past the struct", fentry, "node_fn", moved(80, 4, 0)).
		rejects("access beyond struct node at off 80 size 4", 2, KindMemAccess),
	tc("moved across members", fentry, "node_fn", moved(1, 2, 0)).
		rejects("access beyond struct node at off 1 size 2", 2, KindMemAccess),
	tc("moved into a pointer", fentry, "node_fn", moved(12, 4, 0)).
		rejects("access beyond struct node at off 12 size 4", 2, KindMemAccess),
	tc("moved into a hole", fentry, "node_fn", moved(28, 2, 0)).unjudged(),
	tc("moved too far", fentry, "node_fn", viaArgOp(ebpf.Add64Imm(r2, 1<<29))).
		rejects("is not allowed", 1, KindPointerArith),
	tc("store after a move", fentry, "node_fn", viaArgOp(ebpf.Add64Imm(r2, 4), ebpf.StW(r2, 0, 0))).unjudged(),
	tc("walked pointer moved after its check", fentry, "node_fn", viaPeerOp(true, ebpf.Add64Imm(r3, 4), ebpf.LdxW(r4, r3, 0))),
	tc("walked pointer moved past the struct", fentry, "node_fn", viaPeerOp(true, ebpf.Add64Imm(r3, 80), ebpf.LdxW(r4, r3, 0))).
		rejects("access beyond struct node at off 80 size 4", 4, KindMemAccess),
	tc("walked pointer moved before its check", fentry, "node_fn", viaPeerOp(false, ebpf.Add64Imm(r3, 4))).unjudged(),
	tc("walked pointer moved by a number", fentry, "node_fn", viaPeerOp(true, ebpf.LdxW(r4, r2, 4), ebpf.Add64Reg(r3, r4))).unjudged(),
	tc("walked pointer multiplied", fentry, "node_fn", viaPeerOp(true, ebpf.Mul64Imm(r3, 4))).unjudged(),
	tc("one path moves past the struct", fentry, "node_fn", func(a *ebpf.Assembler) {
		// The states of the two paths differ in the offset alone.
		a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Jump(ebpf.JneImm(r0, 7, 0), "load")
		a.Emit(ebpf.Add64Imm(r6, 80))
		a.Label("load")
		a.Emit(ebpf.LdxW(r3, r6, 4))
		exit0(a)
	}).rejects("access beyond struct node at off 84 size 4", 4, KindMemAccess),
	tc("walked pointer moved, then read by a helper", fentry, "node_fn", viaPeerOp(true, ebpf.Add64Imm(r3, 4),
		ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8), ebpf.CallImm(ebpf.HelperProbeRead))),
	tc("helper that writes through a walked pointer", fentry, "node_fn", viaPeerOp(true,
		ebpf.Mov64Reg(r1, r3), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperProbeRead))).unjudged(),
	tc("pointer to a helper", fentry, "node_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r6, r1, 0), ebpf.LdxDW(r6, r6, 8))
		a.Jump(ebpf.JeqImm(r6, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8),
			ebpf.Mov64Reg(r3, r6), ebpf.CallImm(ebpf.HelperProbeReadKernel))
		a.Label("out")
		exit0(a)
	}),

	tc("pointer with a type tag", fentry, "tag_fn", viaArg(8, 0)).unjudged(),
	tc("byte of a pointer with a type tag", fentry, "tag_fn", viaArg(1, 0)).
		rejects("access beyond struct tagged at off 0 size 1", 1, KindMemAccess),

	tc("narrow pointer to a byte", fentry, "u8p_fn", readCtx(4, 0)).on(6, 1).unjudged(),
	tc("load through a returned pointer", fexit, "node_ret", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxW(r3, r2, 4))
		exit0(a)
	}).unjudged(),
	tc("symbol pointer", fentry, "node_fn", func(a *ebpf.Assembler) {
		in := ebpf.LdImm64(r2, ktNode)
		in.Src = ebpf.PseudoBTFID
		a.Emit(in)
		a.Emit(ebpf.LdxW(r3, r2, 4))
		exit0(a)
	}).unjudged(),

	// Pointers loaded through a pointer.
	tc("chain behind a null check", fentry, "node_fn", viaPeer(8, true, 4, 4)),
	tc("chain without a null check", fentry, "node_fn", viaPeer(8, false, 4, 4)).unjudged(),
	tc("chain across members", fentry, "node_fn", viaPeer(8, true, 4, 6)).
		rejects("access beyond struct node at off 6 size 4", 3, KindMemAccess),
	tc("chain to another struct", fentry, "node_fn", viaPeer(56, true, 4, 4)),
	tc("chain past another struct", fentry, "node_fn", viaPeer(56, true, 4, 8)).
		rejects("access beyond struct leaf at off 8 size 4", 3, KindMemAccess),
	tc("chain of three", fentry, "node_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r2, 8))
		a.Jump(ebpf.JeqImm(r3, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r4, r3, 8))
		a.Jump(ebpf.JeqImm(r4, 0, 0), "out")
		a.Emit(ebpf.LdxH(r5, r4, 2))
		a.Label("out")
		exit0(a)
	}),
	tc("chain of three with a check missing", fentry, "node_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r2, 8))
		a.Jump(ebpf.JeqImm(r3, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r4, r3, 8), ebpf.LdxH(r5, r4, 2))
		a.Label("out")
		exit0(a)
	}).unjudged(),
	tc("load on the null path", fentry, "node_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r2, 8))
		a.Jump(ebpf.JneImm(r3, 0, 0), "out")
		a.Emit(ebpf.LdxW(r4, r3, 4))
		a.Label("out")
		exit0(a)
	}).rejects("invalid mem access 'scalar'", 3, KindMemAccess),
	tc("load through a void pointer", fentry, "node_fn", func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r2, 16), ebpf.LdxW(r4, r3, 0))
		exit0(a)
	}).rejects("invalid mem access 'scalar'", 2, KindMemAccess),

	// Hooks that pass NULL. The first argument of mmap_file is marked
	// nullable from 7.0.
	tc("nullable argument, checked on 5.10", lsm, "mmap_file", viaArgChecked(4, 4)).on(5, 10),
	tc("nullable argument, checked on 6.6", lsm, "mmap_file", viaArgChecked(4, 4)).on(6, 6),
	tc("nullable argument, checked on 6.19", lsm, "mmap_file", viaArgChecked(4, 4)).on(6, 19),
	tc("nullable argument, checked on 7.0", lsm, "mmap_file", viaArgChecked(4, 4)).on(7, 0),
	tc("nullable argument, checked on 7.3", lsm, "mmap_file", viaArgChecked(4, 4)),
	tc("nullable argument on 5.10", lsm, "mmap_file", viaArg(4, 4)).on(5, 10).unjudged(),
	tc("nullable argument on 6.1", lsm, "mmap_file", viaArg(4, 4)).on(6, 1).unjudged(),
	tc("nullable argument on 6.6", lsm, "mmap_file", viaArg(4, 4)).on(6, 6).unjudged(),
	tc("nullable argument on 6.19", lsm, "mmap_file", viaArg(4, 4)).on(6, 19).unjudged(),
	tc("nullable argument on 7.0", lsm, "mmap_file", viaArg(4, 4)).on(7, 0).
		rejects("R2 invalid mem access 'ptr_or_null_", 1, KindMemAccess),
	tc("nullable argument on 7.3", lsm, "mmap_file", viaArg(4, 4)).
		rejects("R2 invalid mem access 'ptr_or_null_", 1, KindMemAccess),
	tc("nullable argument, bad load after the check", lsm, "mmap_file", viaArgChecked(4, 6)).on(6, 6).
		rejects("access beyond struct node at off 6 size 4", 2, KindMemAccess),
	tc("nullable argument, arithmetic on 6.6", lsm, "mmap_file", viaArgOp(ebpf.Add64Imm(r2, 4))).on(6, 6).unjudged(),
	tc("hook with no nullable argument", lsm, "inode_check", viaArg(4, 4)).on(5, 10),
	tc("hook with no nullable argument on 7.3", lsm, "inode_check", viaArg(4, 4)),
}

func TestTracingBTFPointers(t *testing.T) {
	spec := kernelBTF()
	for _, c := range btfCases {
		t.Run(c.attach.String()+"/"+c.name, func(t *testing.T) {
			c.opts = c.options(spec)
			p := c.program(t)
			p.Externs = testExterns
			checkWalk(t, c.walkCase, p)
		})
	}
}

// TestTracingNullableWithoutMarker checks the hook whose argument a later
// release marks nullable, on a BTF that has no marker: the releases before
// 7.0, and a BTF that lacks it.
func TestTracingNullableWithoutMarker(t *testing.T) {
	spec := kernelBTF()
	plain := &btf.Spec{Types: append([]btf.Type(nil), spec.Types...)}
	for i := range plain.Types {
		if plain.Types[i].Kind != btf.KindFuncProto {
			continue
		}
		ps := append([]btf.Param(nil), plain.Types[i].Params...)
		for j := range ps {
			ps[j].Name = strings.TrimSuffix(ps[j].Name, "__nullable")
		}
		plain.Types[i].Params = ps
	}
	for _, c := range []traceCase{
		tc("unchecked on 6.6", lsm, "mmap_file", viaArg(4, 4)).on(6, 6).unjudged(),
		tc("unchecked on 7.3", lsm, "mmap_file", viaArg(4, 4)).unjudged(),
		tc("checked on 6.6", lsm, "mmap_file", viaArgChecked(4, 4)).on(6, 6),
		tc("other hook", lsm, "inode_check", viaArg(4, 4)).on(6, 6),
	} {
		t.Run(c.name, func(t *testing.T) {
			c.opts = c.options(plain)
			checkWalk(t, c.walkCase, c.program(t))
		})
	}
}
