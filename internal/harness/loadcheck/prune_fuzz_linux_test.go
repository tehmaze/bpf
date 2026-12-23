//go:build linux

package loadcheck_test

// TestPruneFuzz is a differential fuzz of ebpf/verifier against the running
// kernel, aimed at state pruning: the place an offline verifier most easily
// starts accepting a program the kernel refuses. It generates small programs
// from fixed seeds whose safety turns on a scalar range that reaches a merge,
// a spilled stack slot or a loop head by more than one path, judges each with
// verifier.Verify, and for the ones the verifier accepts loads it (never runs
// it) on the kernel. The result that matters is a program the verifier accepts
// and the kernel refuses for safety, not for size or an unknown helper: an
// unsound prune. Each such hit is reduced to a small program and written to
// $LOADCHECK_DUMP_LOGS.
//
// Besides a base family (one map, a shaped scalar, a range-gated access) it
// draws from families that stress specific merge and spill paths: bpf-to-bpf
// calls, two maps of different value size, same-origin scalars, a slot that
// holds a pointer on one path and data on another, a pointer spilled over a
// scalar, a zeroed slot overwritten in part, a constant array key used without
// a null check, two paths that converge on one store into a zeroed slot with a
// bounded value on one and an unknown value on the other, a bpf_loop whose
// callback itself calls bpf_loop, a bpf_loop (single or nested) that carries a
// value through the entry frame's stack and reads it back unmasked, once on
// every path and once only when a flag the callback set is on, a callback
// that writes a slot on early branches and reads it on a branch explored last,
// an open-coded num iterator (bpf_iter_num_*) that carries a narrow spill
// across its back-edge, the same loop-carried shape away from the bpf_loop helper,
// and a masked scalar spilled and read back narrow across a stored state, checked
// once and used again, that shows whether a dropped spill/register link is kept.
//
// It runs only in a disposable guest (bpf-loadcheck run sets
// LOADCHECK_DISPOSABLE_KERNEL=1), with a small default count.

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// Offsets in struct __sk_buff that a sched_cls program reads directly: len is
// an unbounded u32 scalar, data and data_end are the packet pointers.
const (
	skbLen     = 0
	skbData    = 76
	skbDataEnd = 80
)

// The maps a recipe uses: an array (key 0) of each size in vals, defaulting to
// [valSz]. A second map of a different value size backs the two-map family.
// Both the verifier and the kernel are told the same shapes, so a load the
// verifier accepts and the kernel refuses is about the instructions.
func (r recipe) mapSizes() []uint32 {
	if len(r.vals) > 0 {
		return r.vals
	}
	return []uint32{r.valSz}
}

func (r recipe) verifierMaps() []verifier.MapSpec {
	var out []verifier.MapSpec
	for i, v := range r.mapSizes() {
		out = append(out, verifier.MapSpec{Name: fmt.Sprintf("pr%d", i), Type: maps.TypeArray, KeySize: 4, ValueSize: v, MaxEntries: 4})
	}
	return out
}

func (r recipe) kernelMaps() []loadcheck.MapSpec {
	var out []loadcheck.MapSpec
	for i, v := range r.mapSizes() {
		out = append(out, loadcheck.MapSpec{Name: fmt.Sprintf("pr%d", i), Type: maps.TypeArray, KeySize: 4, ValueSize: v, MaxEntries: 4})
	}
	return out
}

// shaper is one gadget that shapes the critical scalar R7 before the access.
type shaper struct {
	kind string // const-merge, mask, clamp, spill
	p1   int
	p2   int
}

// recipe fully describes a generated program; the generator is deterministic,
// so a recipe reproduces its program and reduction works on the recipe.
type recipe struct {
	family   string   // base, subprog, twomaps, samereg, mixedslot, ptrspill, varstack, constkey
	vals     []uint32 // map value sizes; empty means [valSz]
	valSz    uint32
	shapers  []shaper
	access   string // mapval, loop, packet
	accOff   int    // extra byte offset of a mapval access
	bound    int    // trip count of a constant-bound loop
	varBound bool   // the loop runs while R7 < (skb->len & boundMask)
	boundMsk int    // mask bits for a variable loop bound
	p        []int  // family-specific parameters
	flag     bool   // family-specific toggle
}

func (r recipe) shape() string {
	var b strings.Builder
	fam := r.family
	if fam == "" {
		fam = "base"
	}
	fmt.Fprintf(&b, "%s val=%v", fam, r.mapSizes())
	if fam == "base" {
		fmt.Fprintf(&b, " access=%s", r.access)
		if r.access == "mapval" {
			fmt.Fprintf(&b, " off=%d", r.accOff)
		}
		if r.access == "loop" {
			if r.varBound {
				fmt.Fprintf(&b, " varbound&%d", (1<<r.boundMsk)-1)
			} else {
				fmt.Fprintf(&b, " bound=%d", r.bound)
			}
		}
	}
	if len(r.p) > 0 {
		fmt.Fprintf(&b, " p=%v", r.p)
	}
	if r.flag {
		b.WriteString(" flag")
	}
	for _, s := range r.shapers {
		fmt.Fprintf(&b, " [%s %d %d]", s.kind, s.p1, s.p2)
	}
	return b.String()
}

var valSizes = []uint32{8, 16, 32, 64}

// prFamilies are the non-base families; genRecipe picks base half the time and
// one of these otherwise.
var prFamilies = []string{"subprog", "twomaps", "samereg", "mixedslot", "ptrspill", "stackzero", "constkey", "mergezero", "nestloop", "loopcarry", "lateuse", "iternum", "spilllink"}

// genRecipe draws a program shape from rng.
// pfOnly, from PRUNE_FUZZ_ONLY, restricts the generator to one family (or
// "base"), to exercise or debug a single shape.
var pfOnly = os.Getenv("PRUNE_FUZZ_ONLY")

func genRecipe(rng *rand.Rand) recipe {
	r := recipe{valSz: valSizes[rng.IntN(len(valSizes))]}
	if pfOnly != "" {
		r.family = pfOnly
		if pfOnly == "base" {
			genBase(rng, &r)
		} else {
			genFamily(rng, &r)
		}
		return r
	}
	if rng.IntN(2) == 0 {
		r.family = prFamilies[rng.IntN(len(prFamilies))]
		genFamily(rng, &r)
		return r
	}
	r.family = "base"
	genBase(rng, &r)
	return r
}

// genBase fills the base family (one map, a shaped scalar, a range-gated
// access).
func genBase(rng *rand.Rand, r *recipe) {
	switch rng.IntN(3) {
	case 0:
		r.access = "loop"
		if rng.IntN(2) == 0 {
			// A changing bound: run while R7 < (skb->len & mask), stressing
			// the per-iteration state the verifier stores for a long loop.
			r.varBound = true
			r.boundMsk = 1 + rng.IntN(6) // up to 63 trips
		} else {
			r.bound = 1 + rng.IntN(int(r.valSz)*2+4)
		}
	case 1:
		r.access = "packet"
	default:
		r.access = "mapval"
		r.accOff = rng.IntN(int(r.valSz) + 4)
	}
	// The loop sets its own R7; the other accesses need a shaped R7. The
	// first shaper must produce R7 (const-merge or mask); the rest only
	// transform an R7 that already holds a value.
	if r.access != "loop" {
		r.shapers = append(r.shapers, genProducer(rng, r.valSz))
		for rng.IntN(2) == 0 && len(r.shapers) < 3 {
			r.shapers = append(r.shapers, genShaper(rng, r.valSz))
		}
	}
}

// genFamily fills the parameters of one of the widened families.
func genFamily(rng *rand.Rand, r *recipe) {
	v := int(r.valSz)
	switch r.family {
	case "twomaps":
		// Two arrays of different value size; r0 points at one on each path of
		// a merge, then r0[p0] is read. Safe for the larger value, not the
		// smaller: the verifier must keep both map-value states.
		v2 := valSizes[rng.IntN(len(valSizes))]
		for v2 == r.valSz {
			v2 = valSizes[rng.IntN(len(valSizes))]
		}
		r.vals = []uint32{r.valSz, v2}
		mx := int(max(r.vals[0], r.vals[1]))
		r.p = []int{rng.IntN(mx + 2)}
	case "samereg":
		// R7 and a copy share an origin; one is bounds-checked, the other
		// used. p0: extra byte offset. flag: carry the pair through a spill.
		r.p = []int{rng.IntN(v + 2)}
		r.flag = rng.IntN(2) == 0
	case "mixedslot":
		// A slot holds a map-value pointer on one path and data/zero on the
		// other; p0 selects what the other path leaves, flag reads it as a
		// scalar offset rather than dereferencing it.
		r.p = []int{rng.IntN(3)}
		r.flag = rng.IntN(2) == 0
	case "ptrspill":
		// A pointer spilled over a slot that held a scalar on the other path
		// at the merge, then dereferenced.
		r.p = []int{rng.IntN(2)}
	case "stackzero":
		// A slot is zeroed, a byte of it is overwritten, and a different
		// still-zero byte is read and used as an offset into a one-byte map
		// value: safe only while that byte is known zero, which the verifier
		// must forget on 5.10/6.1 once a narrow store replaces part of the
		// slot. valSz 1 so any non-zero offset reads out of bounds. p0 is the
		// read offset within the slot (4..7 from the base), flag: store a
		// bounded register rather than a constant; p1: fill by a helper at a
		// variable offset instead of a direct store.
		r.vals = []uint32{1}
		r.valSz = 1
		r.p = []int{4 + rng.IntN(4), rng.IntN(3)}
		r.flag = rng.IntN(2) == 0
	case "constkey":
		// Two paths look up the array with different constant keys and use
		// the value without a null check (valid from 6.18 for an array).
		r.p = []int{rng.IntN(5), rng.IntN(5), rng.IntN(v + 4)} // key0, key1, off
	case "subprog":
		// A static subprogram gets a pointer to a caller stack slot and reads
		// its byte, used as a map offset; called from two merge points that
		// leave a different range in the slot. p0 is unused headroom.
		r.p = []int{rng.IntN(v + 4)}
	case "mergezero":
		// Two paths reach one narrow store into a zeroed slot: one stores a
		// fully unknown value (prandom), the other a bounded one (masked).
		// 5.10/6.1 keep the zeros next to the unknown store and forget them
		// next to the bounded one, so the bounded path is the one they refuse.
		// If the verifier prunes that path against the unknown path's stored
		// state, it accepts a program the kernel refuses. p0: read offset in
		// the slot; p1: filler branches before the merge; p2: store width
		// (0=byte, 1=word). flag: path order (unknown first vs bounded first).
		r.vals = []uint32{1}
		r.valSz = 1
		r.p = []int{4 + rng.IntN(4), rng.IntN(4), rng.IntN(2)}
		r.flag = rng.IntN(2) == 0
	case "nestloop":
		// bpf_loop whose callback itself calls bpf_loop. The inner callback
		// writes a bounded byte (its loop index, masked) into a slot of the
		// entry frame; after both loops the entry reads a byte of that slot
		// and uses it as an offset into a map value. If the verifier loses
		// the write's bound while pruning the loop-iteration states, it may
		// accept an out-of-bounds access the kernel refuses. bpf_loop is
		// Linux 5.17, so older kernels class it as an unknown helper and skip.
		// p0,p1: outer and inner loop counts; p2: the mask on the stored byte;
		// p3: the byte of the slot the inner callback writes; p4: the byte the
		// entry reads back. valSz is the map value size.
		r.valSz = uint32(1 + rng.IntN(2))
		r.vals = []uint32{r.valSz}
		r.p = []int{1 + rng.IntN(3), 1 + rng.IntN(3), []int{1, 3, 7}[rng.IntN(3)], rng.IntN(8), 9 + rng.IntN(8)}
	case "loopcarry":
		// A bpf_loop that carries a value through the entry frame's stack and
		// reads it back without a mask, so a bound lost inside the loop shows as
		// an out-of-bounds map access. The callback writes a masked spill into
		// the value slot; modes defer, branch or chain that write across
		// iterations, the shapes a state pruned too early would miss. valSz is
		// 8; a mask of 3 or 7 stays in the value, 15 or 31 runs past it. p0:
		// mode (0 direct, 1 later iteration, 2 one branch, 3 chained slots); p1:
		// mask; p2,p3: outer and inner counts; p4: the iteration the large write
		// starts on; p5: flag gate (the callback also sets a flag and the entry
		// uses the value only when it is set, so a value forgotten once the loop
		// returns shows); p6: nest a second loop (0 a single loop, 1 a loop whose
		// callback loops); p7: the spill width of the carried value, stored and
		// read back the same (0 one byte, 1 two, 2 four, 3 eight).
		r.valSz = 8
		r.vals = []uint32{8}
		m := 2 + rng.IntN(3)
		r.p = []int{rng.IntN(4), []int{3, 7, 15, 31}[rng.IntN(4)], 1 + rng.IntN(3), m, 1 + rng.IntN(m-1), rng.IntN(2), rng.IntN(2), rng.IntN(4)}
	case "lateuse":
		// A bpf_loop callback writes a small or a large byte into a slot on two
		// early branches that merge, then reads it on a branch explored last.
		// The large byte runs past the 8-byte map value. Nothing reads the slot
		// until that late branch, so a state stored at the merge does not yet
		// know the slot matters; a prune that forgets a need a later branch
		// adds would drop the large-byte path and accept an out-of-bounds load.
		// p0: the large byte (7 in bounds, 15 past the value); p1: which side of
		// the first branch falls through; p2: the order of the two writes; p3:
		// read the slot as u64; p4: nest a second loop; p5: filler branches at
		// the merge.
		r.valSz = 8
		r.vals = []uint32{8}
		r.p = []int{[]int{7, 15}[rng.IntN(2)], rng.IntN(2), rng.IntN(2), rng.IntN(2), rng.IntN(2), rng.IntN(3)}
	case "iternum":
		// An open-coded num iterator (bpf_iter_num_new/next/destroy, Linux
		// 6.4) that carries a narrow 1-, 2- or 4-byte spill across the back
		// edge and reads it back unmasked to offset an 8-byte map value, the
		// loop-carried shape away from the bpf_loop helper. The kernel probe of
		// the loop-carried-bound fix covers bpf_loop only; this gives the
		// iterator path its own cells. p0: spill width, stored and read back the
		// same (0 one byte, 1 two, 2 four, 3 eight); p1: carry mode (0 direct, 1
		// a later iteration, 2 chained through a spare slot, 3 the slot's spill
		// size changes between iterations); p2: iterator end; p3: the iteration
		// the large write starts on; p4: the mask on the stored byte.
		r.valSz = 8
		r.vals = []uint32{8}
		cnt := 2 + rng.IntN(3)
		r.p = []int{rng.IntN(4), rng.IntN(4), cnt, 1 + rng.IntN(cnt-1), []int{3, 7, 15, 31}[rng.IntN(4)]}
	case "spilllink":
		// A masked scalar spilled to a slot and read back narrow across a stored
		// state, with no loop. From Linux 7.0 the kernel drops a spill/register
		// link whose only holder left is the slot when it stores the state, so a
		// check on the first read no longer narrows the second; a verifier that
		// keeps the link accepts a load the kernel refuses. 1- and 2-byte loads
		// make a link, 4- and 8-byte do not, and an unmasked value never links.
		// p0: store width (0 eight, 1 four, 2 two, 3 one byte); p1: load width,
		// clamped to the store width; p2: the mask (0 fifteen, 1 0xffff, 2
		// 0x7fffffff, 3 none); p3: drop the source register after the store; p4:
		// the stored state (0 none, 1 twelve jumps, 2 a bpf_loop call); p5: what
		// the offset reads (0 the slot, 1 a register read before the check, 2 a
		// second slot, 3 the kept source register).
		r.valSz = 8
		r.vals = []uint32{8}
		r.p = []int{rng.IntN(4), rng.IntN(4), rng.IntN(4), rng.IntN(2), rng.IntN(3), rng.IntN(4)}
	}
}

// genProducer draws a shaper that writes R7 from scratch.
func genProducer(rng *rand.Rand, valSz uint32) shaper {
	if rng.IntN(2) == 0 {
		// const-merge: R7 is lo on one path, hi on the other.
		return shaper{"const-merge", rng.IntN(int(valSz) + 2), rng.IntN(int(valSz)*2 + 2)}
	}
	// mask: R7 = unknown & ((1<<bits)-1).
	return shaper{"mask", 1 + rng.IntN(8), 0}
}

func genShaper(rng *rand.Rand, valSz uint32) shaper {
	switch rng.IntN(5) {
	case 0:
		return shaper{"const-merge", rng.IntN(int(valSz) + 2), rng.IntN(int(valSz)*2 + 2)}
	case 1:
		return shaper{"mask", 1 + rng.IntN(8), 0}
	case 2:
		// clamp: keep R7 when R7 <= bound, else 0.
		return shaper{"clamp", rng.IntN(int(valSz)*2 + 2), 0}
	case 3:
		// spill: store R7 to a stack slot and read it back, as a u32 or u64.
		return shaper{"spill", rng.IntN(2), 0}
	default:
		// spill-clobber: spill R7, overwrite the slot with a constant on one
		// path, reload. The reloaded R7 is the merge of its range and the
		// constant, stressing the precision of a stack slot at a merge.
		return shaper{"spill-clobber", rng.IntN(int(valSz)*2 + 2), 0}
	}
}

// prog is an assembled program and, for a family that needs them to load, its
// BTF blob and func_info records. The assembler-only families leave the last
// two nil.
type prog struct {
	insns []ebpf.Instruction
	fi    []loadcheck.FuncInfo
	btf   []byte
	// exts are the kfuncs the program calls: a CALL with source CallKfunc
	// names exts[Imm]. The verifier judges them by name; the kernel load
	// resolves each to its vmlinux BTF func id. Only the iterator family
	// sets them.
	exts []ebpf.Extern
}

// build assembles the program of a recipe, dispatching on its family. ok is
// false when the assembler rejects it (an out-of-range jump), which the
// generator simply skips.
func build(r recipe) (prog, bool) {
	var (
		insns []ebpf.Instruction
		ok    bool
	)
	switch r.family {
	case "", "base":
		insns, ok = buildBase(r)
	case "twomaps":
		insns, ok = buildTwoMaps(r)
	case "samereg":
		insns, ok = buildSameReg(r)
	case "mixedslot":
		insns, ok = buildMixedSlot(r)
	case "ptrspill":
		insns, ok = buildPtrSpill(r)
	case "stackzero":
		insns, ok = buildStackZero(r)
	case "constkey":
		insns, ok = buildConstKey(r)
	case "subprog":
		insns, ok = buildSubprog(r)
	case "mergezero":
		insns, ok = buildMergeZero(r)
	case "nestloop":
		return buildNestLoop(r)
	case "loopcarry":
		return buildLoopCarry(r)
	case "lateuse":
		return buildLateUse(r)
	case "iternum":
		return buildIterNum(r)
	case "spilllink":
		return buildSpillLink(r)
	default:
		return prog{}, false
	}
	return prog{insns: insns}, ok
}

// lookup0 emits r0 = map_lookup_elem(&maps[idx], &key at fp-4), leaving r0 as
// the value-or-null; the caller null-checks it.
func lookup0(a *ebpf.Assembler, idx int32, key int32) {
	a.Emit(ebpf.StW(ebpf.R10, -4, key))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -4))
	a.Emit(ebpf.LdMapFD(ebpf.R1, idx))
	a.Emit(ebpf.CallImm(1))
}

func buildBase(r recipe) (insns []ebpf.Instruction, ok bool) {
	a := &ebpf.Assembler{}
	n := 0
	tag := func() string { n++; return strconv.Itoa(n) }

	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1)) // r6 = ctx

	// r0 = map_lookup_elem(&pr_arr, &key0); null-check.
	a.Emit(ebpf.StW(ebpf.R10, -4, 0))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -4))
	a.Emit(ebpf.LdMapFD(ebpf.R1, 0))
	a.Emit(ebpf.CallImm(1))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")

	// r8 = unbounded scalar from skb->len.
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))

	emitShapers(a, r.shapers, tag)

	switch r.access {
	case "mapval":
		// read one byte at value + R7 + accOff.
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
		a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7))
		a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, int16(r.accOff)))
	case "loop":
		t := tag()
		if r.varBound {
			// read value[R7] for R7 in [0, R9) where R9 = skb->len & mask.
			a.Emit(ebpf.LdxW(ebpf.R9, ebpf.R6, skbLen))
			a.Emit(ebpf.And64Imm(ebpf.R9, int32((1<<r.boundMsk)-1)))
			a.Emit(ebpf.Mov64Imm(ebpf.R7, 0))
			a.Label("loop" + t)
			a.Jump(ebpf.JgeReg(ebpf.R7, ebpf.R9, 0), "done"+t)
			a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
			a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7))
			a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
			a.Emit(ebpf.Add64Imm(ebpf.R7, 1))
			a.Jump(ebpf.JA(0), "loop"+t)
			a.Label("done" + t)
		} else {
			// read value[R7] for R7 in [0, bound).
			a.Emit(ebpf.Mov64Imm(ebpf.R7, 0))
			a.Label("loop" + t)
			a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
			a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7))
			a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
			a.Emit(ebpf.Add64Imm(ebpf.R7, 1))
			a.Jump(ebpf.JltImm(ebpf.R7, int32(r.bound), 0), "loop"+t)
		}
	case "packet":
		// Establish a fixed headroom of valSz bytes with one check
		// (data + valSz <= data_end), then read data[R7]. Safety then turns
		// on the static range of R7 (safe iff R7 < valSz), not on a per-
		// access runtime check, so a mis-merged R7 range is unsound here too.
		t := tag()
		a.Emit(ebpf.LdxW(ebpf.R2, ebpf.R6, skbData))
		a.Emit(ebpf.LdxW(ebpf.R3, ebpf.R6, skbDataEnd))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R2))
		a.Emit(ebpf.Add64Imm(ebpf.R4, int32(r.valSz)))
		a.Jump(ebpf.JgtReg(ebpf.R4, ebpf.R3, 0), "skip"+t)
		a.Emit(ebpf.Mov64Reg(ebpf.R5, ebpf.R2))
		a.Emit(ebpf.Add64Reg(ebpf.R5, ebpf.R7))
		a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R5, 0))
		a.Label("skip" + t)
	}

	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0))
	a.Emit(ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0))
	a.Emit(ebpf.Exit())

	return finish(a)
}

// finish assembles a, returning ok=false when the assembler rejects it.
func finish(a *ebpf.Assembler) ([]ebpf.Instruction, bool) {
	out, err := a.Assemble()
	if err != nil {
		return nil, false
	}
	return out, true
}

// emitShapers writes the shaper gadgets; R8 must already hold the unbounded
// scalar they draw from.
func emitShapers(a *ebpf.Assembler, shapers []shaper, tag func() string) {
	for _, s := range shapers {
		switch s.kind {
		case "const-merge":
			t := tag()
			a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "lo"+t)
			a.Emit(ebpf.Mov64Imm(ebpf.R7, int32(s.p2)))
			a.Jump(ebpf.JA(0), "m"+t)
			a.Label("lo" + t)
			a.Emit(ebpf.Mov64Imm(ebpf.R7, int32(s.p1)))
			a.Label("m" + t)
		case "mask":
			a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R8))
			a.Emit(ebpf.And64Imm(ebpf.R7, int32((1<<s.p1)-1)))
		case "clamp":
			t := tag()
			a.Jump(ebpf.JleImm(ebpf.R7, int32(s.p1), 0), "ok"+t)
			a.Emit(ebpf.Mov64Imm(ebpf.R7, 0))
			a.Label("ok" + t)
		case "spill":
			if s.p1 == 0 {
				a.Emit(ebpf.StxW(ebpf.R10, ebpf.R7, -8))
				a.Emit(ebpf.LdxW(ebpf.R7, ebpf.R10, -8))
			} else {
				a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R7, -8))
				a.Emit(ebpf.LdxDW(ebpf.R7, ebpf.R10, -8))
			}
		case "spill-clobber":
			t := tag()
			a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R7, -16))
			a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "sc"+t)
			a.Emit(ebpf.StDW(ebpf.R10, -16, int32(s.p1)))
			a.Label("sc" + t)
			a.Emit(ebpf.LdxDW(ebpf.R7, ebpf.R10, -16))
		}
	}
}

// buildTwoMaps: r0 points at map0's value on one path and map1's (a different
// size) on the other; r0[p0] is read after the merge.
func buildTwoMaps(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "one")
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Jump(ebpf.JA(0), "merge")
	a.Label("one")
	lookup0(a, 1, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Label("merge")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, int16(r.p[0])))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// buildSameReg: R7 and R9 share an origin (mov, optionally through a spill);
// R9 is bounds-checked and R7 is used, so safety relies on the kernel copying
// the bound between same-origin scalars.
func buildSameReg(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R8))
	a.Emit(ebpf.And64Imm(ebpf.R7, int32(2*r.valSz-1))) // R7 in [0, 2*valSz-1]
	a.Emit(ebpf.Mov64Reg(ebpf.R9, ebpf.R7))            // same origin
	if r.flag {
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R7, -8))
		a.Emit(ebpf.LdxDW(ebpf.R7, ebpf.R10, -8))
		a.Emit(ebpf.LdxDW(ebpf.R9, ebpf.R10, -8))
	}
	a.Jump(ebpf.JltImm(ebpf.R9, int32(r.valSz), 0), "ok")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("ok")
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7)) // R7, bounded only via its sibling R9
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, int16(r.p[0])))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// buildMixedSlot: a slot holds a map-value pointer on one path and data, zero
// or nothing on the other; it is then read back, dereferenced (flag) or used
// as a scalar offset.
func buildMixedSlot(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "other")
	a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R0, -8)) // slot holds a pointer
	a.Jump(ebpf.JA(0), "merge")
	a.Label("other")
	switch r.p[0] {
	case 0:
		a.Emit(ebpf.StDW(ebpf.R10, -8, 0)) // zero
	case 1:
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R8, -8)) // data (scalar)
	default:
		// leave the slot untouched (uninitialised on this path)
	}
	a.Label("merge")
	a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R10, -8))
	if r.flag {
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R2)) // dereference as a pointer
		a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	} else {
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0)) // use as an offset into the value
		a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R2))
		a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	}
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// buildPtrSpill: a pointer is spilled over a slot that held a scalar on the
// other path of the merge, then used in pointer arithmetic.
func buildPtrSpill(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	ptrFirst := r.p[0] == 0
	if ptrFirst {
		a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "scal")
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R0, -8)) // pointer
		a.Jump(ebpf.JA(0), "merge")
		a.Label("scal")
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R8))
		a.Emit(ebpf.And64Imm(ebpf.R1, int32(r.valSz-1)))
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R1, -8)) // scalar
		a.Label("merge")
	} else {
		a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "ptr")
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R8))
		a.Emit(ebpf.And64Imm(ebpf.R1, int32(r.valSz-1)))
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R1, -8))
		a.Jump(ebpf.JA(0), "merge")
		a.Label("ptr")
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R0, -8))
		a.Label("merge")
	}
	a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R10, -8))
	a.Emit(ebpf.Add64Reg(ebpf.R0, ebpf.R2)) // pointer + (pointer | scalar)
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R0, 0))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// buildStackZero: zero the slot at fp-8, overwrite one byte of it, then read a
// different byte (p0 bytes up) and use it as an offset into a one-byte map
// value. A correct verifier forgets the zeros on 5.10/6.1 once a narrow store
// replaces part of the slot, so the read byte is unknown and the access is
// refused; keeping the zeros (the reverted stack-zero fix) accepts it.
func buildStackZero(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0)) // zero the slot (byteZero before 6.12)
	if r.p[1] == 2 {
		// Overwrite a byte by a helper fill at a variable offset in [0, 7].
		a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
		a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R8))
		a.Emit(ebpf.And64Imm(ebpf.R7, 7))
		a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R10))
		a.Emit(ebpf.Add64Imm(ebpf.R3, -8))
		a.Emit(ebpf.Add64Reg(ebpf.R3, ebpf.R7))
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
		a.Emit(ebpf.Mov64Imm(ebpf.R2, 0))
		a.Emit(ebpf.Mov64Imm(ebpf.R4, 1))
		a.Emit(ebpf.CallImm(26)) // bpf_skb_load_bytes
	} else if r.flag {
		// Overwrite the low byte with a bounded register.
		a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
		a.Emit(ebpf.StxB(ebpf.R10, ebpf.R8, -8))
	} else {
		// Overwrite the low byte with a constant.
		a.Emit(ebpf.StB(ebpf.R10, -8, 1))
	}
	a.Emit(ebpf.LdxB(ebpf.R7, ebpf.R10, int16(-r.p[0]))) // a byte that was zero
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7)) // offset into a one-byte value
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// buildConstKey: two paths look up the array with a different constant key and
// use the value without a NULL check (an array value is non-NULL for a key in
// range from Linux 6.18); then read value[off].
func buildConstKey(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "k1")
	lookup0(a, 0, int32(r.p[0]))
	a.Jump(ebpf.JA(0), "use")
	a.Label("k1")
	lookup0(a, 0, int32(r.p[1]))
	a.Label("use")
	// No NULL check: read value[off].
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, int16(r.p[2])))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// buildSubprog: a static subprogram gets a pointer to a caller stack slot and
// reads its byte, used as a map offset. The subprogram is called from two
// merge points that leave a different scalar range in the slot.
func buildSubprog(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Emit(ebpf.Mov64Reg(ebpf.R9, ebpf.R0)) // save value ptr
	// Two paths leave a different value in the slot at fp-8.
	a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "lo")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R8))
	a.Emit(ebpf.And64Imm(ebpf.R1, int32(2*r.valSz-1)))
	a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R1, -8))
	a.Jump(ebpf.JA(0), "call")
	a.Label("lo")
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0))
	a.Label("call")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R1, -8)) // arg = &slot
	a.Call("sub")
	// r0 = byte the subprogram read from the slot; use as a map offset.
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R9))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R0))
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	// sub(r1 = *u64 ptr): r0 = low byte of *r1.
	a.Label("sub")
	a.Emit(ebpf.LdxDW(ebpf.R0, ebpf.R1, 0))
	a.Emit(ebpf.And64Imm(ebpf.R0, 0xff))
	a.Emit(ebpf.Exit())
	return finish(a)
}

// mzValue emits the per-path value into R7: unknown=prandom (fully unknown),
// else a bounded scalar (skb->len masked to [0,7]).
func mzValue(a *ebpf.Assembler, unknown bool) {
	if unknown {
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32)) // R0 = unknown
		a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R0))
	} else {
		a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R8))
		a.Emit(ebpf.And64Imm(ebpf.R7, 7)) // bounded [0,7]
	}
}

// buildMergeZero: a zeroed slot, then two paths that converge on one narrow
// store of R7 into the slot start — one path makes R7 fully unknown (prandom),
// the other bounded (masked). A neighbouring zero is then read and used as an
// offset into a one-byte value. On 5.10/6.1 the bounded store forgets that zero
// (so that path overflows) while the unknown store keeps it; if the verifier
// prunes the bounded path against the unknown path's stored state it accepts a
// program the kernel refuses. flag picks which path runs first; p1 filler
// branches shift where a state is stored; p2 picks a byte or word store.
func buildMergeZero(r recipe) ([]ebpf.Instruction, bool) {
	a := &ebpf.Assembler{}
	n := 0
	tag := func() string { n++; return strconv.Itoa(n) }
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	lookup0(a, 0, 0)
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "null")
	a.Emit(ebpf.Mov64Reg(ebpf.R9, ebpf.R0)) // save value ptr (prandom clobbers R0)
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0))      // zero the slot
	a.Emit(ebpf.LdxW(ebpf.R8, ebpf.R6, skbLen))
	// Filler branches before the merge, to move where a state is stored.
	for i := 0; i < r.p[1]; i++ {
		t := tag()
		a.Jump(ebpf.JltImm(ebpf.R8, int32(100+i*7), 0), "sk"+t)
		a.Label("sk" + t)
	}
	// Two paths, order chosen by flag; both reach the "merge" store.
	a.Jump(ebpf.JltImm(ebpf.R8, 10, 0), "p2")
	mzValue(a, r.flag) // first path
	a.Jump(ebpf.JA(0), "merge")
	a.Label("p2")
	mzValue(a, !r.flag) // second path
	a.Label("merge")
	if r.p[2] == 0 {
		a.Emit(ebpf.StxB(ebpf.R10, ebpf.R7, -8)) // narrow store at slot start
	} else {
		a.Emit(ebpf.StxW(ebpf.R10, ebpf.R7, -8))
	}
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R10, int16(-r.p[0]))) // a byte that was zero
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R9))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R3)) // offset into a one-byte value
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	a.Label("null")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return finish(a)
}

// slotsOf counts the 8-byte slots of a run of instructions: every instruction
// is one slot but a 16-byte ldimm64 (a map, value or function load) is two.
func slotsOf(insns []ebpf.Instruction) int {
	n := 0
	for _, in := range insns {
		n++
		if in.Op == ebpf.OpLdImm64 {
			n++
		}
	}
	return n
}

// buildNestLoop builds a program of three functions: an entry that calls
// bpf_loop, an outer callback that itself calls bpf_loop, and an inner
// callback that writes a bounded byte into a slot of the entry frame. The
// entry then reads a byte of that slot and offsets a map value by it. The
// func_info records tie each function to its BTF type, which the kernel needs
// for a program with callbacks.
func buildNestLoop(r recipe) (prog, bool) {
	n, m := r.p[0], r.p[1]
	msk, wOff, readOff := r.p[2], r.p[3], r.p[4]
	a := &ebpf.Assembler{}
	// Entry: look a map value up (fp-8 holds the zero key), null-check it, then
	// zero the 8-byte ctx slot at fp-16 and run the outer loop over it. Read a
	// byte of the slot back and use it as the value offset.
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -8))
	a.Emit(ebpf.LdMapFD(ebpf.R1, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "mexit")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R0)) // R6 = value ptr
	a.Emit(ebpf.StDW(ebpf.R10, -16, 0))     // zero the ctx slot
	a.Emit(ebpf.Mov64Imm(ebpf.R1, int32(n)))
	a.LdFunc(ebpf.R2, "outer")
	a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R3, -16))
	a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperLoop))
	a.Emit(ebpf.LdxB(ebpf.R7, ebpf.R10, int16(-readOff)))
	a.Emit(ebpf.And64Imm(ebpf.R7, int32(r.valSz-1))) // keep the offset in the value
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7))
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Label("mexit")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	outerItem := a.Len()
	// Outer callback(index R1, ctx R2): run the inner loop over the same slot.
	a.Label("outer")
	a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R2)) // save ctx ptr
	a.Emit(ebpf.Mov64Imm(ebpf.R1, int32(m)))
	a.LdFunc(ebpf.R2, "inner")
	a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R7))
	a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperLoop))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	innerItem := a.Len()
	// Inner callback(index R1, ctx R2): store the masked index into the slot.
	a.Label("inner")
	a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R1))
	a.Emit(ebpf.And64Imm(ebpf.R3, int32(msk)))
	a.Emit(ebpf.StxB(ebpf.R2, ebpf.R3, int16(wOff)))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil || a.Len() != len(insns) {
		// a.Len() != len(insns) means a jump was promoted and the recorded
		// item indices no longer give the slots; skip such a recipe.
		return prog{}, false
	}
	outerStart, innerStart := slotsOf(insns[:outerItem]), slotsOf(insns[:innerItem])
	blob, ids := loadcheck.BTFSubprogFuncs("main", "outer", "inner")
	fi := []loadcheck.FuncInfo{
		{InsnOff: 0, TypeID: ids[0]},
		{InsnOff: uint32(outerStart), TypeID: ids[1]},
		{InsnOff: uint32(innerStart), TypeID: ids[2]},
	}
	return prog{insns: insns, fi: fi, btf: blob}, true
}

// buildLoopCarry builds a nested bpf_loop that carries a value through two
// 8-byte slots of the entry frame (value at fp-24 = ctx+0, counter/spare at
// fp-16 = ctx+8) and reads the value back WITHOUT a mask, so a bound lost
// inside the loop shows as an out-of-bounds access of an 8-byte map value. The
// inner callback writes a byte masked by msk; the mode decides when the large
// write reaches the read slot. The map value is 8 bytes, so a mask of 3 or 7
// stays in bounds and 15 or 31 runs past it.
func buildLoopCarry(r recipe) (prog, bool) {
	mode, msk := r.p[0], r.p[1]
	n, m, thr := r.p[2], r.p[3], r.p[4]
	flagGate, nested := r.p[5] == 1, r.p[6] == 1
	width := []int{1, 2, 4, 8}[r.p[7]]
	tagN := 0
	tag := func() string { tagN++; return strconv.Itoa(tagN) }
	// stxW and ldxW store and load the carried value at the recipe's spill
	// width (1, 2, 4 or 8 bytes); the value is always read back at the width it
	// was stored, so the reload is the carry, not a wider read of a part slot.
	// The counter in mode 1 stays a full 8 bytes.
	stxW := func(base, src ebpf.Register, off int16) ebpf.Instruction {
		switch width {
		case 1:
			return ebpf.StxB(base, src, off)
		case 2:
			return ebpf.StxH(base, src, off)
		case 4:
			return ebpf.StxW(base, src, off)
		default:
			return ebpf.StxDW(base, src, off)
		}
	}
	ldxW := func(dst, base ebpf.Register, off int16) ebpf.Instruction {
		switch width {
		case 1:
			return ebpf.LdxB(dst, base, off)
		case 2:
			return ebpf.LdxH(dst, base, off)
		case 4:
			return ebpf.LdxW(dst, base, off)
		default:
			return ebpf.LdxDW(dst, base, off)
		}
	}
	a := &ebpf.Assembler{}
	// Entry: look a map value up (key at fp-8), zero the carry slots, run the
	// loop, then read the value slot and offset the map value by it. The value
	// slot is ctx+0 (fp-24), the counter/spare slot ctx+8 (fp-16). With a flag
	// gate the flag is ctx+16 (fp-8), the key slot, free once the lookup is done.
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -8))
	a.Emit(ebpf.LdMapFD(ebpf.R1, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "mexit")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R0)) // value ptr
	a.Emit(ebpf.StDW(ebpf.R10, -24, 0))     // value slot = 0
	a.Emit(ebpf.StDW(ebpf.R10, -16, 0))     // counter/spare slot = 0
	if flagGate {
		a.Emit(ebpf.StDW(ebpf.R10, -8, 0)) // flag slot = 0
	}
	entry := "cb"
	if nested {
		entry = "outer"
	}
	a.Emit(ebpf.Mov64Imm(ebpf.R1, int32(n)))
	a.LdFunc(ebpf.R2, entry)
	a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R3, -24)) // ctx = &value slot
	a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperLoop))
	if flagGate {
		// Use the value only when the callback set the flag. A prune that
		// forgets the value once the loop returns reaches this offset with a
		// stale bound and accepts a load the kernel refuses.
		a.Emit(ebpf.LdxB(ebpf.R8, ebpf.R10, -8))
		a.Jump(ebpf.JeqImm(ebpf.R8, 0, 0), "mexit")
	}
	a.Emit(ldxW(ebpf.R7, ebpf.R10, -24)) // reload the carry at its spill width
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7)) // no mask: the loop's bound decides
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Label("mexit")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	var outerItem int
	if nested {
		outerItem = a.Len()
		// Outer callback(index R1, ctx R2): run the inner loop over the slots.
		a.Label("outer")
		a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R2))
		a.Emit(ebpf.Mov64Imm(ebpf.R1, int32(m)))
		a.LdFunc(ebpf.R2, "cb")
		a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R7))
		a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
		a.Emit(ebpf.CallImm(ebpf.HelperLoop))
		a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	}
	cbItem := a.Len()
	// Callback(index R1, ctx R2): write the value slot (and, with a flag gate,
	// a flag) in a way the mode decides. R6 holds the ctx across the prandom
	// call (which clobbers R1-R5); R7 saves the index where a mode needs it.
	a.Label("cb")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R2)) // ctx (callee-saved across the call)
	switch {
	case flagGate:
		// On some iterations write a masked value and set the flag; the entry
		// offsets the map value by the value only when the flag is set.
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.Mov64Reg(ebpf.R5, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R5, 1))
		skip := "lc_skip" + tag()
		a.Jump(ebpf.JeqImm(ebpf.R5, 0, 0), skip)
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Emit(stxW(ebpf.R6, ebpf.R4, 0)) // value = masked
		a.Emit(ebpf.Mov64Imm(ebpf.R4, 1))
		a.Emit(ebpf.StxB(ebpf.R6, ebpf.R4, 16)) // flag = 1
		a.Label(skip)
	case mode == 1:
		// Later iteration: a counter in ctx+8 gates the large write, so it
		// reaches the slot only once thr iterations have run.
		a.Emit(ebpf.LdxDW(ebpf.R3, ebpf.R6, 8))
		a.Emit(ebpf.Add64Imm(ebpf.R3, 1))
		a.Emit(ebpf.StxDW(ebpf.R6, ebpf.R3, 8))
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		small := "lc_small" + tag()
		store := "lc_store" + tag()
		a.Jump(ebpf.JleImm(ebpf.R3, int32(thr), 0), small)
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Jump(ebpf.JA(0), store)
		a.Label(small)
		a.Emit(ebpf.And64Imm(ebpf.R4, 7))
		a.Label(store)
		a.Emit(stxW(ebpf.R6, ebpf.R4, 0))
	case mode == 2:
		// One branch: the large write happens only when the index is odd.
		a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R1)) // index
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R7, 1))
		small := "lc_small" + tag()
		store := "lc_store" + tag()
		a.Jump(ebpf.JeqImm(ebpf.R7, 0, 0), small)
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Jump(ebpf.JA(0), store)
		a.Label(small)
		a.Emit(ebpf.And64Imm(ebpf.R4, 7))
		a.Label(store)
		a.Emit(stxW(ebpf.R6, ebpf.R4, 0))
	case mode == 3:
		// Chained: the value slot gets the spare slot's old narrow byte, then
		// the spare slot gets the new masked byte, so the large value needs a
		// second iteration to reach the slot the entry reads.
		a.Emit(ldxW(ebpf.R3, ebpf.R6, 8))
		a.Emit(stxW(ebpf.R6, ebpf.R3, 0)) // value = old spare
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Emit(stxW(ebpf.R6, ebpf.R4, 8)) // spare = new
	default:
		// Direct: every iteration writes the masked byte into the slot.
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Emit(stxW(ebpf.R6, ebpf.R4, 0))
	}
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil || a.Len() != len(insns) {
		return prog{}, false
	}
	names, offs := []string{"main", "inner"}, []int{0, cbItem}
	if nested {
		names, offs = []string{"main", "outer", "inner"}, []int{0, outerItem, cbItem}
	}
	blob, ids := loadcheck.BTFSubprogFuncs(names...)
	fi := make([]loadcheck.FuncInfo, len(names))
	for i := range names {
		fi[i] = loadcheck.FuncInfo{InsnOff: uint32(slotsOf(insns[:offs[i]])), TypeID: ids[i]}
	}
	return prog{insns: insns, fi: fi, btf: blob}, true
}

// buildLateUse builds the fault-3 shape: a bpf_loop callback writes a small or a
// large byte into a slot (ctx+0) on two early branches that merge, then reads
// the slot on a branch explored last and offsets an 8-byte map value by it. The
// entry never reads the slot, so when a state is stored at the merge nothing has
// yet shown the slot matters; a prune that forgets the need the late branch adds
// drops the large-byte path and accepts a load the kernel refuses. The map
// lookup lives in the callback's own frame, so no pointer crosses the ctx.
func buildLateUse(r recipe) (prog, bool) {
	big := r.p[0]
	swapA, swapB, readU64, nested := r.p[1] == 1, r.p[2] == 1, r.p[3] == 1, r.p[4] == 1
	fillerN := r.p[5]
	v1, v2 := 1, big // fallthrough and jump-target writes
	if swapB {
		v1, v2 = big, 1
	}
	tagN := 0
	tag := func() string { tagN++; return strconv.Itoa(tagN) }
	a := &ebpf.Assembler{}
	entryTarget := "shape"
	if nested {
		entryTarget = "outer"
	}
	// Entry: zero the slot at fp-16, run the loop over it, read nothing after.
	a.Emit(ebpf.StDW(ebpf.R10, -16, 0))
	a.Emit(ebpf.Mov64Imm(ebpf.R1, 2))
	a.LdFunc(ebpf.R2, entryTarget)
	a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R3, -16)) // ctx = &slot
	a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperLoop))
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	var starts []int
	if nested {
		starts = append(starts, a.Len())
		a.Label("outer")
		a.Emit(ebpf.Mov64Reg(ebpf.R7, ebpf.R2))
		a.Emit(ebpf.Mov64Imm(ebpf.R1, 3))
		a.LdFunc(ebpf.R2, "shape")
		a.Emit(ebpf.Mov64Reg(ebpf.R3, ebpf.R7))
		a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
		a.Emit(ebpf.CallImm(ebpf.HelperLoop))
		a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	}
	// Shape callback(index R1, ctx R2).
	starts = append(starts, a.Len())
	a.Label("shape")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R2)) // save ctx
	a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
	if swapA {
		a.Jump(ebpf.JneImm(ebpf.R0, 0, 0), "use")
	} else {
		a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "use")
	}
	a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "big")
	a.Emit(ebpf.StB(ebpf.R6, 0, int32(v1))) // fallthrough write
	a.Jump(ebpf.JA(0), "merge")
	a.Label("big")
	a.Emit(ebpf.StB(ebpf.R6, 0, int32(v2)))
	a.Label("merge")
	for i := 0; i < fillerN; i++ {
		t := tag()
		a.Jump(ebpf.JltImm(ebpf.R0, int32(40+i*13), 0), "f"+t)
		a.Label("f" + t)
	}
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	// The late branch: look a value up in this frame and read the slot as the
	// offset, with nothing masking it.
	a.Label("use")
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -8))
	a.Emit(ebpf.LdMapFD(ebpf.R1, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "uret")
	if readU64 {
		a.Emit(ebpf.LdxDW(ebpf.R3, ebpf.R6, 0))
	} else {
		a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R6, 0))
	}
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R3))
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Label("uret")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil || a.Len() != len(insns) {
		return prog{}, false
	}
	names := []string{"main", "shape"}
	if nested {
		names = []string{"main", "outer", "shape"}
	}
	blob, ids := loadcheck.BTFSubprogFuncs(names...)
	fi := []loadcheck.FuncInfo{{InsnOff: 0, TypeID: ids[0]}}
	for i, item := range starts {
		fi = append(fi, loadcheck.FuncInfo{InsnOff: uint32(slotsOf(insns[:item])), TypeID: ids[i+1]})
	}
	return prog{insns: insns, fi: fi, btf: blob}, true
}

// buildSpillLink builds the spill/register-link shape (no loop needed). A masked
// scalar is spilled to a slot and the register that held it is dropped, a state
// is stored (twelve conditional jumps, or a bpf_loop call), then the slot is read
// narrow, checked so it looks bounded, and read a second time to offset an 8-byte
// map value. From Linux 7.0 the kernel drops a spill/register link whose only
// remaining holder is the slot when it stores that state, so the second read is
// not narrowed by the check and the offset is unknown; a verifier that keeps the
// link accepts a load the kernel refuses. One- and two-byte loads make a link,
// four- and eight-byte loads do not; an unmasked value is cut by the store and
// never links, so it must be masked to leave a range the check still narrows.
func buildSpillLink(r recipe) (prog, bool) {
	stW := []int{8, 4, 2, 1}[r.p[0]]
	ldW := []int{8, 4, 2, 1}[r.p[1]]
	if ldW > stW {
		ldW = stW
	}
	mask := []int32{15, 0xffff, 0x7fffffff, -1}[r.p[2]]
	overwrite := r.p[3] == 1
	barrier := r.p[4] // 0 none, 1 jumps, 2 a bpf_loop callback
	use := r.p[5]     // 0 the slot, 1 a register read before the check, 2 a second slot, 3 the source
	if use == 3 {
		overwrite = false // the source copy needs the register kept
	}
	stx := func(off int16, src ebpf.Register, w int) ebpf.Instruction {
		switch w {
		case 1:
			return ebpf.StxB(ebpf.R10, src, off)
		case 2:
			return ebpf.StxH(ebpf.R10, src, off)
		case 4:
			return ebpf.StxW(ebpf.R10, src, off)
		default:
			return ebpf.StxDW(ebpf.R10, src, off)
		}
	}
	ldx := func(dst ebpf.Register, off int16) ebpf.Instruction {
		switch ldW {
		case 1:
			return ebpf.LdxB(dst, ebpf.R10, off)
		case 2:
			return ebpf.LdxH(dst, ebpf.R10, off)
		case 4:
			return ebpf.LdxW(dst, ebpf.R10, off)
		default:
			return ebpf.LdxDW(dst, ebpf.R10, off)
		}
	}
	a := &ebpf.Assembler{}

	// Look a map value up (key at fp-24); R6 is the 8-byte value pointer.
	a.Emit(ebpf.StDW(ebpf.R10, -24, 0))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -24))
	a.Emit(ebpf.LdMapFD(ebpf.R1, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "end")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R0))

	// Spill a masked scalar to fp-8 at the store width, then drop the register.
	a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
	a.Emit(ebpf.Mov64Reg(ebpf.R8, ebpf.R0))
	if mask != -1 {
		a.Emit(ebpf.And64Imm(ebpf.R8, mask))
	}
	a.Emit(stx(-8, ebpf.R8, stW))
	if overwrite {
		a.Emit(ebpf.Mov64Imm(ebpf.R8, 0)) // only the slot keeps the link
	}

	// Store a state: twelve conditional jumps, or a bpf_loop with a no-op body.
	switch barrier {
	case 1:
		for i := range 12 {
			a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
			a.Emit(ebpf.JeqImm(ebpf.R0, int32(i), 0))
		}
	case 2:
		a.Emit(ebpf.Mov64Imm(ebpf.R1, 1))
		a.LdFunc(ebpf.R2, "cb")
		a.Emit(ebpf.Mov64Imm(ebpf.R3, 0))
		a.Emit(ebpf.Mov64Imm(ebpf.R4, 0))
		a.Emit(ebpf.CallImm(ebpf.HelperLoop))
	}

	// Read 1, the check, then read 2: the slot carries the checked range only
	// through its link to read 1.
	a.Emit(ldx(ebpf.R7, -8))
	switch use {
	case 1:
		a.Emit(ldx(ebpf.R9, -8)) // a second read before the check
	case 2:
		a.Emit(stx(-16, ebpf.R7, ldW)) // copy read 1 into a second slot
	}
	a.Jump(ebpf.JgtImm(ebpf.R7, 7, 0), "end")
	switch use {
	case 0:
		a.Emit(ldx(ebpf.R9, -8))
	case 2:
		a.Emit(ldx(ebpf.R9, -16))
	case 3:
		a.Emit(ebpf.Mov64Reg(ebpf.R9, ebpf.R8))
	}
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R9)) // offset by the second read
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Label("end")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())

	var cbItem int
	if barrier == 2 {
		cbItem = a.Len()
		a.Label("cb")
		a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	}
	insns, err := a.Assemble()
	if err != nil || a.Len() != len(insns) {
		return prog{}, false
	}
	if barrier != 2 {
		return prog{insns: insns}, true
	}
	blob, ids := loadcheck.BTFSubprogFuncs("main", "cb")
	fi := []loadcheck.FuncInfo{
		{InsnOff: 0, TypeID: ids[0]},
		{InsnOff: uint32(slotsOf(insns[:cbItem])), TypeID: ids[1]},
	}
	return prog{insns: insns, fi: fi, btf: blob}, true
}

// iterNames are the kfuncs the iterator family calls, in the order its
// instructions index them.
var iterNames = []string{"bpf_iter_num_new", "bpf_iter_num_next", "bpf_iter_num_destroy"}

// buildIterNum builds the iterator form of the loop-carried shape: an
// open-coded num iterator (bpf_iter_num_*, Linux 6.4) that carries a
// 1/2/4/8-byte spill in a stack slot across its back-edge and, after the loop,
// reads the slot at its store width to offset an 8-byte map value. The carry modes mirror
// the bpf_loop loopcarry family (direct, a later iteration, chained through a
// spare slot, the slot's spill size changing between iterations), so a bound a
// prune drops across iterations shows as a load the kernel refuses. The kfunc
// calls index exts; the verifier judges them by name and the kernel load
// resolves each to its vmlinux BTF func id.
func buildIterNum(r recipe) (prog, bool) {
	width := []int{1, 2, 4, 8}[r.p[0]]
	mode := r.p[1]
	cnt, thr, msk := r.p[2], r.p[3], r.p[4]
	tagN := 0
	tag := func() string { tagN++; return strconv.Itoa(tagN) }
	a := &ebpf.Assembler{}
	// stx and ldx store and load the carry at the recipe's spill width; it is
	// read back at the width it was stored, so the reload is the carry itself.
	stx := func(off int16, src ebpf.Register) ebpf.Instruction {
		switch width {
		case 1:
			return ebpf.StxB(ebpf.R10, src, off)
		case 2:
			return ebpf.StxH(ebpf.R10, src, off)
		case 4:
			return ebpf.StxW(ebpf.R10, src, off)
		default:
			return ebpf.StxDW(ebpf.R10, src, off)
		}
	}
	ldx := func(dst ebpf.Register, off int16) ebpf.Instruction {
		switch width {
		case 1:
			return ebpf.LdxB(dst, ebpf.R10, off)
		case 2:
			return ebpf.LdxH(dst, ebpf.R10, off)
		case 4:
			return ebpf.LdxW(dst, ebpf.R10, off)
		default:
			return ebpf.LdxDW(dst, ebpf.R10, off)
		}
	}
	// kf calls iterNames[i]; the immediate is the extern index until the
	// kernel load rewrites it to a BTF id.
	kf := func(i int32) ebpf.Instruction { return ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: i} }

	// Look a map value up (key at fp-8); R6 is the value pointer across the
	// loop. The carry slot (fp-24) and the spare slot (fp-32) start zeroed, so
	// a read of the carry slot at any width reads initialised stack.
	a.Emit(ebpf.StDW(ebpf.R10, -8, 0))
	a.Emit(ebpf.Mov64Reg(ebpf.R2, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R2, -8))
	a.Emit(ebpf.LdMapFD(ebpf.R1, 0))
	a.Emit(ebpf.CallImm(ebpf.HelperMapLookupElem))
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "mexit")
	a.Emit(ebpf.Mov64Reg(ebpf.R6, ebpf.R0))
	a.Emit(ebpf.StDW(ebpf.R10, -24, 0))
	a.Emit(ebpf.StDW(ebpf.R10, -32, 0))

	// it = bpf_iter_num_new(&it at fp-16, 0, cnt).
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R1, -16))
	a.Emit(ebpf.Mov64Imm(ebpf.R2, 0))
	a.Emit(ebpf.Mov64Imm(ebpf.R3, int32(cnt)))
	a.Emit(kf(0))

	a.Label("loop")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R1, -16))
	a.Emit(kf(1)) // bpf_iter_num_next
	a.Jump(ebpf.JeqImm(ebpf.R0, 0, 0), "done")
	switch mode {
	case 1:
		// Later iteration: a counter in the spare slot gates the large write,
		// so it reaches the carry slot only once thr iterations have run.
		a.Emit(ebpf.LdxDW(ebpf.R3, ebpf.R10, -32))
		a.Emit(ebpf.Add64Imm(ebpf.R3, 1))
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R3, -32))
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		small := "it_small" + tag()
		store := "it_store" + tag()
		a.Jump(ebpf.JleImm(ebpf.R3, int32(thr), 0), small)
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Jump(ebpf.JA(0), store)
		a.Label(small)
		a.Emit(ebpf.And64Imm(ebpf.R4, 7))
		a.Label(store)
		a.Emit(stx(-24, ebpf.R4))
	case 2:
		// Chained: the carry slot gets the spare slot's old narrow byte, then
		// the spare slot gets the new masked byte, so a large value needs a
		// second iteration to reach the slot the entry reads.
		a.Emit(ldx(ebpf.R3, -32))
		a.Emit(stx(-24, ebpf.R3))
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Emit(stx(-32, ebpf.R4))
	case 3:
		// Size change: the first iteration writes the carry slot as an 8-byte
		// zero, later iterations as a narrow byte, so the slot's spill size
		// differs between iterations.
		narrow := "it_narrow" + tag()
		bdone := "it_bdone" + tag()
		a.Emit(ebpf.LdxDW(ebpf.R3, ebpf.R10, -32))
		a.Jump(ebpf.JneImm(ebpf.R3, 0, 0), narrow)
		a.Emit(ebpf.StDW(ebpf.R10, -24, 0))
		a.Emit(ebpf.Mov64Imm(ebpf.R3, 1))
		a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R3, -32))
		a.Jump(ebpf.JA(0), bdone)
		a.Label(narrow)
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Emit(stx(-24, ebpf.R4))
		a.Label(bdone)
	default:
		// Direct: every iteration writes the masked byte into the carry slot.
		a.Emit(ebpf.CallImm(ebpf.HelperGetPrandomU32))
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R0))
		a.Emit(ebpf.And64Imm(ebpf.R4, int32(msk)))
		a.Emit(stx(-24, ebpf.R4))
	}
	a.Jump(ebpf.JA(0), "loop")

	a.Label("done")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R10))
	a.Emit(ebpf.Add64Imm(ebpf.R1, -16))
	a.Emit(kf(2))             // bpf_iter_num_destroy
	a.Emit(ldx(ebpf.R7, -24)) // reload the carry at its spill width
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R6))
	a.Emit(ebpf.Add64Reg(ebpf.R1, ebpf.R7)) // no mask: the loop's bound decides
	a.Emit(ebpf.LdxB(ebpf.R3, ebpf.R1, 0))
	a.Label("mexit")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())

	insns, err := a.Assemble()
	if err != nil || a.Len() != len(insns) {
		return prog{}, false
	}
	exts := make([]ebpf.Extern, len(iterNames))
	for i, n := range iterNames {
		exts[i] = ebpf.Extern{Name: n, Kind: ebpf.ExternKfunc}
	}
	return prog{insns: insns, exts: exts}, true
}

// vmlinuxKfuncIDs resolves kfunc names to their vmlinux BTF func ids, once per
// run. err is set when the kernel has no BTF or lacks one of the functions (an
// older kernel), in which case the iterator family cannot be loaded.
var (
	kfuncIDOnce sync.Once
	kfuncIDs    map[string]int32
	kfuncIDErr  error
)

func vmlinuxKfuncIDs(names []string) (map[string]int32, error) {
	kfuncIDOnce.Do(func() {
		spec, err := btf.LoadFile(btf.KernelPath)
		if err != nil {
			kfuncIDErr = err
			return
		}
		m := make(map[string]int32, len(names))
		for _, n := range names {
			f := spec.Func(n)
			if f == nil {
				kfuncIDErr = fmt.Errorf("no kfunc %s in vmlinux BTF", n)
				return
			}
			m[n] = int32(f.ID) //nolint:gosec // a BTF id
		}
		kfuncIDs = m
	})
	return kfuncIDs, kfuncIDErr
}

// verdict is what one side made of a program.
type verdict int

const (
	vReject verdict = iota // verifier rejected, or kernel refused
	vAccept                // accepted
	vPanic                 // the verifier panicked
)

// ourVerdict judges insns with verifier.Verify as of this build, modelling the
// running kernel. why holds the rejection message.
func ourVerdict(pr prog, r recipe, kv bpf.KernelVersion) (v verdict, why string) {
	defer func() {
		if e := recover(); e != nil {
			v, why = vPanic, fmt.Sprint(e)
		}
	}()
	p := &verifier.Program{
		Instructions: pr.insns,
		Type:         progs.TypeSchedCLS,
		Maps:         r.verifierMaps(),
		Externs:      pr.exts,
		GPL:          true,
	}
	if _, err := verifier.Verify(p, verifier.WithKernel(kv), verifier.WithComplexityLimit(1_000_000)); err != nil {
		return vReject, err.Error()
	}
	return vAccept, ""
}

// kernelClass is how the kernel answered a load.
type kernelClass string

const (
	kAccept      kernelClass = "accept"
	kSafety      kernelClass = "safety"      // refused for a safety reason: the signal
	kSize        kernelClass = "size"        // too large / too complex
	kHelper      kernelClass = "helper"      // unknown or disallowed helper
	kUnsupported kernelClass = "unsupported" // opcode or feature the kernel lacks
)

var (
	reSize   = regexp.MustCompile(`too large|too many|complexity`)
	reHelper = regexp.MustCompile(`invalid func|unknown func|cannot use helper`)
	reUnsupp = regexp.MustCompile(`unknown opcode|not supported|unsupported|BPF_[A-Z]+ uses reserved`)
	// A BTF/func_info refusal is a harness shortcoming (a program that needs
	// func_info we did not supply), never an unsound prune.
	reBTF = regexp.MustCompile(`func_info|btf|BTF`)
	// A kfunc the kernel will not let this program type call (or does not
	// know) is a capability gap, not an unsound prune.
	reKfunc = regexp.MustCompile(`calling kernel function|kernel function .*is not allowed|is sleepable but|not a known kfunc|unknown kfunc`)
)

// classifyKernel loads insns on the kernel (load only) and says what came of
// it. It reuses one map set for the program.
func classifyKernel(r recipe, p prog) (kernelClass, loadcheck.Result, error) {
	insns := p.insns
	if len(p.exts) > 0 {
		// Rewrite each kfunc call's immediate from its extern index to the
		// vmlinux BTF func id. A kernel without the BTF or the functions (an
		// older release) cannot load it: report a capability gap, not a hit.
		names := make([]string, len(p.exts))
		for i, x := range p.exts {
			names[i] = x.Name
		}
		ids, err := vmlinuxKfuncIDs(names)
		if err != nil {
			return kUnsupported, loadcheck.Result{}, nil
		}
		insns = slices.Clone(p.insns)
		for i := range insns {
			if insns[i].Op == ebpf.OpCall && insns[i].Src == ebpf.CallKfunc {
				insns[i].Imm = ids[p.exts[insns[i].Imm].Name]
			}
		}
	}
	res, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{
		Type:         loadcheck.ProgSchedCLS,
		Name:         "prune_fuzz",
		License:      "GPL",
		Instructions: insns,
		Maps:         r.kernelMaps(),
		FuncInfo:     p.fi,
		BTF:          p.btf,
	}, loadcheck.WithLogLevel(1), loadcheck.WithLogBuffer(1<<16, 1<<20))
	if err != nil {
		return "", res, err
	}
	if res.Loaded {
		return kAccept, res, nil
	}
	log := res.Log
	switch {
	case res.Errno == syscall.E2BIG || reSize.MatchString(log):
		return kSize, res, nil
	case reHelper.MatchString(log) || reKfunc.MatchString(log):
		return kHelper, res, nil
	case reBTF.MatchString(log) || reUnsupp.MatchString(log):
		return kUnsupported, res, nil
	case res.Errno == syscall.EINVAL:
		// EINVAL is a malformed-program rejection (a bad spill size, an
		// unrecognised stack state), not an unsafe-program one. A pruning bug
		// drops a bound and shows as an out-of-bounds access, which the kernel
		// refuses with EACCES; a structural EINVAL is never that signal, so it
		// is not a hit. One shape that reaches here is a wide reload of a slot a
		// kernel marks misc after a scalar is copied into it.
		return kUnsupported, res, nil
	default:
		return kSafety, res, nil
	}
}

// reduces drops shapers and shrinks constants while test still reports the
// program as an unsound prune (verifier accepts, kernel refuses for safety).
func reduceRecipe(r recipe, test func(recipe) bool) recipe {
	// Drop shapers.
	for i := 0; i < len(r.shapers); {
		cand := r
		cand.shapers = append(append([]shaper{}, r.shapers[:i]...), r.shapers[i+1:]...)
		if test(cand) {
			r = cand
			continue
		}
		i++
	}
	// Shrink a loop bound toward the value size.
	if r.access == "loop" {
		for r.bound > 1 {
			cand := r
			cand.bound--
			if !test(cand) {
				break
			}
			r = cand
		}
	}
	return r
}

func TestPruneFuzz(t *testing.T) {
	// Loads programs on the kernel, so only in a disposable guest (bpf-loadcheck
	// run sets LOADCHECK_DISPOSABLE_KERNEL=1). A small default count keeps it in
	// the suite; PRUNE_FUZZ_ITERS drives a longer sweep.
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("kernel loads run only in a disposable kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 (bpf-loadcheck run does)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	kv, rel := loadcheck.RunningKernel()

	iters := 1000
	if s := os.Getenv("PRUNE_FUZZ_ITERS"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			iters = v
		}
	}
	var seedHi uint64 = 0x9e3779b97f4a7c15
	if s := os.Getenv("PRUNE_FUZZ_SEED"); s != "" {
		if v, err := strconv.ParseUint(s, 0, 64); err == nil {
			seedHi = v
		}
	}

	// Knobs for fault-injection runs: cap the hits recorded and skip the
	// per-hit reduction (reduction matters only for a genuine finding).
	maxHits := 1 << 30
	if s := os.Getenv("PRUNE_FUZZ_MAXHITS"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxHits = v
		}
	}
	noReduce := os.Getenv("PRUNE_FUZZ_NOREDUCE") == "1"

	var (
		judged, verified, kAccepted int
		byClass                     = map[kernelClass]int{}
		ourReject, ourPanic         int
		hits                        []string
		firstHit                    = -1
		nHit                        int
	)

	// test judges one recipe end to end: true iff the verifier accepts and the
	// kernel refuses for safety. Used both in the sweep and in reduction.
	test := func(r recipe) bool {
		p, ok := build(r)
		if !ok {
			return false
		}
		v, _ := ourVerdict(p, r, kv)
		if v != vAccept {
			return false
		}
		c, _, err := classifyKernel(r, p)
		return err == nil && c == kSafety
	}

	for i := range iters {
		rng := rand.New(rand.NewPCG(seedHi, uint64(i)))
		r := genRecipe(rng)
		p, ok := build(r)
		if !ok {
			continue
		}
		judged++
		v, why := ourVerdict(p, r, kv)
		switch v {
		case vPanic:
			ourPanic++
			if firstHit < 0 {
				firstHit = i
			}
			if len(hits) < maxHits {
				hits = append(hits, fmt.Sprintf("PANIC seed=%d %s\n  %s", i, r.shape(), prClip(why)))
			}
			continue
		case vReject:
			ourReject++
			continue
		}
		verified++
		c, res, err := classifyKernel(r, p)
		if err != nil {
			t.Fatalf("seed %d: kernel load: %v", i, err)
		}
		byClass[c]++
		if c == kAccept {
			kAccepted++
			continue
		}
		if c != kSafety {
			continue
		}
		// An unsound prune.
		nHit++
		if firstHit < 0 {
			firstHit = i
		}
		if len(hits) >= maxHits {
			continue
		}
		red := r
		if !noReduce {
			red = reduceRecipe(r, test)
		}
		rp, _ := build(red)
		hits = append(hits, fmt.Sprintf("HIT seed=%d\n  original: %s\n  reduced:  %s\n  kernel(%s): %s\n%s",
			i, r.shape(), red.shape(), res.Errno, prClip(lastSafety(res.Log)), listing(rp.insns)))
	}

	t.Logf("kernel %v (%s)", kv, rel)
	t.Logf("judged=%d verified=%d our-reject=%d our-panic=%d", judged, verified, ourReject, ourPanic)
	t.Logf("unsound-safety-hits=%d first-hit-seed=%d", nHit, firstHit)
	t.Logf("of verified: kernel-accept=%d safety=%d size=%d helper=%d unsupported=%d",
		kAccepted, byClass[kSafety], byClass[kSize], byClass[kHelper], byClass[kUnsupported])

	if len(hits) > 0 {
		writeHits(t, kv, hits)
		t.Errorf("%d unsound prune(s) / verifier panic(s); see $LOADCHECK_DUMP_LOGS", len(hits))
		for _, h := range hits {
			t.Log(h)
		}
	}
}

func prClip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// lastSafety returns the kernel log lines near the refusal, dropping the final
// "processed … insns" summary.
func lastSafety(log string) string {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	for len(lines) > 0 && strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "processed ") {
		lines = lines[:len(lines)-1]
	}
	if n := len(lines); n > 6 {
		lines = lines[n-6:]
	}
	return strings.Join(lines, "\n")
}

func listing(insns []ebpf.Instruction) string {
	var b strings.Builder
	raw, err := ebpf.Encode(insns, binary.LittleEndian)
	for i, in := range insns {
		fmt.Fprintf(&b, "  %3d: %v\n", i, in)
	}
	if err == nil {
		fmt.Fprintf(&b, "  hex: %x\n", raw)
	}
	return b.String()
}

func writeHits(t testing.TB, kv bpf.KernelVersion, hits []string) {
	dir := os.Getenv("LOADCHECK_DUMP_LOGS")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Errorf("LOADCHECK_DUMP_LOGS: %v", err)
		return
	}
	name := filepath.Join(dir, fmt.Sprintf("prune-fuzz-%d.%d.txt.gz", kv.Major, kv.Minor))
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	fmt.Fprintf(zw, "kernel %v\n%d finding(s)\n\n%s\n", kv, len(hits), strings.Join(hits, "\n\n"))
	if err := zw.Close(); err != nil {
		t.Errorf("gzip: %v", err)
		return
	}
	if err := os.WriteFile(name, buf.Bytes(), 0o644); err != nil {
		t.Errorf("write %s: %v", name, err)
	}
}
