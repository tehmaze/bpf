package loadcheck

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The programs of the dynptr kfunc oracle (TestOracleDynptrKfuncs). Each is a
// recorder: it calls kfuncs and helpers and stores every result in an 8-byte
// slot of the value of map 0, followed by 64 bytes that local dynptrs cover
// (from bpf_dynptr_from_mem) and 32 bytes into which the program dumps the
// packet through a fresh dynptr at the end. Map 1 is a second 64-byte value
// for dynptrs that copy between two local ones. The kernel runs the program
// with BPF_PROG_TEST_RUN; the interpreter runs the very same instructions on
// the context the run implies, and the maps must agree. The file has no build
// tag, so that the programs also run offline (dynptr_kfunc_offline_test.go).
//
// A kfunc call carries the index of its extern in the instruction; the kernel
// form of the program replaces the index by the BTF id of the function.

const (
	dkSlots     = 32
	dkLocalOff  = 8 * dkSlots
	dkLocalSize = 64
	dkPktOff    = dkLocalOff + dkLocalSize
	dkPktSize   = 32
	dkValue     = dkPktOff + dkPktSize
	dkAuxSize   = 64

	// dkScratch is 32 bytes of the stack with a fixed pattern, the source of
	// writes and of the probe reads. The dump dynptr is at dkDump. Fresh
	// dynptrs come from fp-16 down to fp-384, 24 of them.
	dkScratch = -480
	dkDump    = -512
	dkMaxDyn  = 24

	dkHelperDynptrFromMem = ebpf.HelperDynptrFromMem
)

// dkKind says how much of an 8-byte result is the answer: the kernel leaves
// the upper half of a 32-bit result unspecified, and a bool has one byte.
type dkKind uint8

const (
	dkI64 dkKind = iota
	dkI32
	dkU32
	dkBool
)

// norm reduces a result to the bits that the function defines.
func (k dkKind) norm(v uint64) int64 {
	switch k {
	case dkI32:
		return int64(int32(v)) //nolint:gosec // the point
	case dkU32:
		return int64(uint32(v)) //nolint:gosec // the point
	case dkBool:
		return int64(uint8(v)) //nolint:gosec // the point
	}
	return int64(v) //nolint:gosec // the point
}

// dkCase is one recorder program.
type dkCase struct {
	name string
	typ  progs.Type

	// packet is the data in; nil for a program that has none.
	packet []byte

	// dump is the kfunc that makes the dynptr that reads the packet out at
	// the end of the program, "" for none.
	dump string

	build func(p *dkProg)
}

// dkProg builds the instructions of a case.
type dkProg struct {
	insns []ebpf.Instruction
	names []string
	kinds []dkKind
	dyn   int

	// labels name the result slots, for the report of a difference; last is
	// the name that the next recorded result takes.
	labels []string
	last   string
}

func newDK() *dkProg {
	p := &dkProg{}
	p.add(ebpf.Mov64Reg(ebpf.R9, ebpf.R1), ebpf.LdMapValue(ebpf.R6, 0, 0))
	for i := range 4 {
		p.add(ebpf.StDW(ebpf.R10, int16(dkScratch+8*i), int32(0x35353535+0x01010101*i))) //nolint:gosec // small
	}
	return p
}

func (p *dkProg) add(in ...ebpf.Instruction) { p.insns = append(p.insns, in...) }

// call emits a call of the kfunc called name.
func (p *dkProg) call(name string) {
	i := slices.Index(p.names, name)
	if i < 0 {
		p.names = append(p.names, name)
		i = len(p.names) - 1
	}
	p.last = name
	p.add(ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: int32(i)}) //nolint:gosec // small
}

// newDyn returns the stack offset of a dynptr slot that no call has used.
func (p *dkProg) newDyn() int16 {
	if p.dyn >= dkMaxDyn {
		panic("dkProg: out of dynptr slots")
	}
	p.dyn++
	return int16(-16 * p.dyn)
}

func (p *dkProg) ptr(r ebpf.Register, off int16) {
	p.add(ebpf.Mov64Reg(r, ebpf.R10), ebpf.Add64Imm(r, int32(off)))
}

// rec stores r0 in the next result slot.
func (p *dkProg) rec(k dkKind) {
	if len(p.kinds) >= dkSlots {
		panic("dkProg: out of result slots")
	}
	p.add(ebpf.StxDW(ebpf.R6, ebpf.R0, int16(8*len(p.kinds)))) //nolint:gosec // small
	p.kinds = append(p.kinds, k)
	p.labels = append(p.labels, p.last)
}

// recPtr records whether r0 is a pointer (1 or 0) and the byte it points to
// (-1 for NULL). The pointer stays in r7.
func (p *dkProg) recPtr() {
	p.add(ebpf.Mov64Reg(ebpf.R7, ebpf.R0), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.JeqImm(ebpf.R7, 0, 1), ebpf.Mov64Imm(ebpf.R0, 1))
	p.rec(dkI64)
	p.last += " byte"
	p.add(ebpf.Mov64Imm(ebpf.R0, -1), ebpf.JeqImm(ebpf.R7, 0, 1), ebpf.LdxB(ebpf.R0, ebpf.R7, 0))
	p.rec(dkI64)
}

// poke stores b through the pointer in r7 unless it is NULL.
func (p *dkProg) poke(b int32) { p.add(ebpf.JeqImm(ebpf.R7, 0, 1), ebpf.StB(ebpf.R7, 0, b)) }

// fromMem makes a dynptr over the local bytes of map 0 and returns its slot.
// The helper's result stays in r0 for the caller to record.
func (p *dkProg) fromMem(size, flags int32) int16 {
	off := p.newDyn()
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, dkLocalOff), ebpf.Mov64Imm(ebpf.R2, size), ebpf.Mov64Imm(ebpf.R3, flags))
	p.ptr(ebpf.R4, off)
	p.add(ebpf.CallImm(dkHelperDynptrFromMem))
	p.last = "bpf_dynptr_from_mem"
	return off
}

// fromAux makes a dynptr over map 1.
func (p *dkProg) fromAux() int16 {
	off := p.newDyn()
	p.add(ebpf.LdMapValue(ebpf.R1, 1, 0), ebpf.Mov64Imm(ebpf.R2, dkAuxSize), ebpf.Mov64Imm(ebpf.R3, 0))
	p.ptr(ebpf.R4, off)
	p.add(ebpf.CallImm(dkHelperDynptrFromMem))
	return off
}

// fromCtx calls bpf_dynptr_from_skb, _xdp or _skb_meta on the context.
func (p *dkProg) fromCtx(name string, flags int32) int16 {
	off := p.newDyn()
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R9), ebpf.Mov64Imm(ebpf.R2, flags))
	p.ptr(ebpf.R3, off)
	p.call(name)
	p.rec(dkI32)
	return off
}

// query calls a kfunc that takes only the dynptr.
func (p *dkProg) query(name string, off int16, k dkKind) {
	p.ptr(ebpf.R1, off)
	p.call(name)
	p.rec(k)
}

func (p *dkProg) slice(name string, off int16, at, n int32) {
	p.ptr(ebpf.R1, off)
	p.add(ebpf.Mov64Imm(ebpf.R2, at), ebpf.Mov64Imm(ebpf.R3, 0), ebpf.Mov64Imm(ebpf.R4, n))
	p.call(name)
	p.recPtr()
}

func (p *dkProg) adjust(off int16, start, end int32) {
	p.ptr(ebpf.R1, off)
	p.add(ebpf.Mov64Imm(ebpf.R2, start), ebpf.Mov64Imm(ebpf.R3, end))
	p.call("bpf_dynptr_adjust")
	p.rec(dkI32)
}

// clone clones the dynptr at from and returns the slot of the clone.
func (p *dkProg) clone(from int16) int16 {
	to := p.newDyn()
	p.ptr(ebpf.R1, from)
	p.ptr(ebpf.R2, to)
	p.call("bpf_dynptr_clone")
	p.rec(dkI32)
	return to
}

func (p *dkProg) memset(off int16, at, n, val int32) {
	p.ptr(ebpf.R1, off)
	p.add(ebpf.Mov64Imm(ebpf.R2, at), ebpf.Mov64Imm(ebpf.R3, n), ebpf.Mov64Imm(ebpf.R4, val))
	p.call("bpf_dynptr_memset")
	p.rec(dkI32)
}

func (p *dkProg) copy(dst int16, dstAt int32, src int16, srcAt, n int32) {
	p.ptr(ebpf.R1, dst)
	p.add(ebpf.Mov64Imm(ebpf.R2, dstAt))
	p.ptr(ebpf.R3, src)
	p.add(ebpf.Mov64Imm(ebpf.R4, srcAt), ebpf.Mov64Imm(ebpf.R5, n))
	p.call("bpf_dynptr_copy")
	p.rec(dkI32)
}

// probe calls one of the probe_read dynptr kfuncs with the stack scratch (or
// NULL) as the source.
func (p *dkProg) probe(name string, off int16, at, n int32, null bool) {
	p.ptr(ebpf.R1, off)
	p.add(ebpf.Mov64Imm(ebpf.R2, at), ebpf.Mov64Imm(ebpf.R3, n))
	if null {
		p.add(ebpf.Mov64Imm(ebpf.R4, 0))
	} else {
		p.ptr(ebpf.R4, dkScratch)
	}
	p.call(name)
	p.rec(dkI32)
}

// write calls bpf_dynptr_write(dst, at, scratch, n, flags).
func (p *dkProg) write(off int16, at, n, flags int32) {
	p.ptr(ebpf.R1, off)
	p.add(ebpf.Mov64Imm(ebpf.R2, at))
	p.ptr(ebpf.R3, dkScratch)
	p.add(ebpf.Mov64Imm(ebpf.R4, n), ebpf.Mov64Imm(ebpf.R5, flags), ebpf.CallImm(ebpf.HelperDynptrWrite))
	p.last = "bpf_dynptr_write"
	p.rec(dkI64)
}

// read calls bpf_dynptr_read of n bytes at at into the packet dump area.
func (p *dkProg) read(off int16, at, n int32) {
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, dkPktOff), ebpf.Mov64Imm(ebpf.R2, n))
	p.ptr(ebpf.R3, off)
	p.add(ebpf.Mov64Imm(ebpf.R4, at), ebpf.Mov64Imm(ebpf.R5, 0), ebpf.CallImm(ebpf.HelperDynptrRead))
	p.last = "bpf_dynptr_read"
	p.rec(dkI64)
}

// helper calls a helper of the context: its id, then arguments after the
// context.
func (p *dkProg) helper(id int32, args ...int32) {
	p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R9))
	for i, a := range args {
		p.add(ebpf.Mov64Imm(ebpf.Register(ebpf.R2+ebpf.Register(i)), a))
	}
	p.add(ebpf.CallImm(id))
	p.last = fmt.Sprintf("helper %d", id)
	p.rec(dkI64)
}

// finish ends the program: the packet dump, then 0.
func (p *dkProg) finish(dump string) []ebpf.Instruction {
	if dump != "" {
		p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R9), ebpf.Mov64Imm(ebpf.R2, 0))
		p.ptr(ebpf.R3, dkDump)
		p.call(dump)
		p.add(ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.Add64Imm(ebpf.R1, dkPktOff), ebpf.Mov64Imm(ebpf.R2, dkPktSize))
		p.ptr(ebpf.R3, dkDump)
		p.add(ebpf.Mov64Imm(ebpf.R4, 0), ebpf.Mov64Imm(ebpf.R5, 0), ebpf.CallImm(ebpf.HelperDynptrRead))
	}
	p.add(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	return p.insns
}

// dkBuilt is a built case.
type dkBuilt struct {
	dkCase
	insns  []ebpf.Instruction
	names  []string
	kinds  []dkKind
	labels []string
}

func (c dkCase) built() dkBuilt {
	p := newDK()
	c.build(p)
	insns := p.finish(c.dump)
	return dkBuilt{dkCase: c, insns: insns, names: p.names, kinds: p.kinds, labels: p.labels}
}

func (b dkBuilt) externs() []ebpf.Extern {
	ex := make([]ebpf.Extern, len(b.names))
	for i, n := range b.names {
		ex[i] = ebpf.Extern{Name: n, Kind: ebpf.ExternKfunc}
	}
	return ex
}

// since is the release that has every kfunc of the case, from the table of
// package ebpf.
func (b dkBuilt) since() bpf.KernelVersion {
	var v bpf.KernelVersion
	for _, n := range b.names {
		s, ok := ebpf.KfuncSince(n)
		if ok && (v.IsZero() || s.Compare(v) > 0) {
			v = s
		}
	}
	return v
}

func (b dkBuilt) mapSpecs() []MapSpec {
	value := make([]byte, dkValue)
	for i := range dkLocalSize {
		value[dkLocalOff+i] = byte(0x10 + i)
	}
	aux := make([]byte, dkAuxSize)
	for i := range aux {
		aux[i] = byte(0xc0 + i)
	}
	return []MapSpec{
		{Name: "dk", Type: maps.TypeArray, KeySize: 4, ValueSize: dkValue, MaxEntries: 1, Init: value},
		{Name: "aux", Type: maps.TypeArray, KeySize: 4, ValueSize: dkAuxSize, MaxEntries: 1, Init: aux},
	}
}

// dkOutcome is what a run left in the maps and the packet.
type dkOutcome struct {
	value, aux []byte
}

// model runs the case in the interpreter on the context that kernel version
// kv implies (zero is the newest) and returns the maps.
func (b dkBuilt) model(kv bpf.KernelVersion) (dkOutcome, error) {
	specs := b.mapSpecs()
	m0 := maps.NewArray(dkValue, 1)
	m1 := maps.NewArray(dkAuxSize, 1)
	if err := m0.Set(0, specs[0].Init); err != nil {
		return dkOutcome{}, err
	}
	if err := m1.Set(0, specs[1].Init); err != nil {
		return dkOutcome{}, err
	}
	vm, err := ebpf.New(b.insns, ebpf.WithMaps(m0, m1), ebpf.WithHelpers(ebpf.DefaultHelpers()),
		ebpf.WithExterns(b.externs()), ebpf.WithKernel(kv), ebpf.WithProgramType(b.typ))
	if err != nil {
		return dkOutcome{}, err
	}
	var c ctx.Context
	switch b.typ {
	case progs.TypeXDP:
		x := ctx.NewXDP(b.packet)
		x.Kernel = kv
		c = x
	case progs.TypeSchedCLS, progs.TypeCgroupSKB:
		s := ctx.NewSKB(b.typ, b.packet)
		s.Kernel = kv
		c = s
	case progs.TypeRawTracepoint:
		c = ctx.NewRawTracepoint()
	default:
		return dkOutcome{}, fmt.Errorf("no context for %v programs", b.typ)
	}
	if _, err := vm.RunContext(c, &ctx.Env{}); err != nil {
		return dkOutcome{}, err
	}
	return dkOutcome{value: append([]byte(nil), m0.Get(0)...), aux: append([]byte(nil), m1.Get(0)...)}, nil
}

// slot returns result i of a value.
func dkSlot(value []byte, i int) uint64 {
	return uint64(value[8*i]) | uint64(value[8*i+1])<<8 | uint64(value[8*i+2])<<16 | uint64(value[8*i+3])<<24 |
		uint64(value[8*i+4])<<32 | uint64(value[8*i+5])<<40 | uint64(value[8*i+6])<<48 | uint64(value[8*i+7])<<56
}

// dkPacket makes a packet of n bytes with a distinct byte at each place.
func dkPacket(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(0x40 + i)
	}
	return b
}

// dkPtrPairs are the (offset, size) pairs of the slice tables.
var dkPtrPairs = [][2]int32{{0, 1}, {8, 4}, {60, 4}, {61, 4}, {63, 1}, {64, 1}, {1 << 30, 4}, {0, 64}, {0, 65}}

// dkCases are the recorders, grouped by what they test.
func dkCases() []dkCase {
	pkt := dkPacket(64)
	cases := []dkCase{
		{name: "local/query", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			p.query("bpf_dynptr_size", a, dkU32)
			p.query("bpf_dynptr_is_null", a, dkBool)
			p.query("bpf_dynptr_is_rdonly", a, dkBool)
			for _, c := range dkPtrPairs {
				p.slice("bpf_dynptr_slice", a, c[0], c[1])
			}
		}},
		{name: "local/slice_rdwr", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			for _, c := range dkPtrPairs[:6] {
				p.slice("bpf_dynptr_slice_rdwr", a, c[0], c[1])
				p.poke(0xee)
			}
		}},
		{name: "local/adjust", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			for _, c := range [][2]int32{{0, 64}, {4, 20}, {0, 0}, {64, 64}, {65, 65}, {5, 3}, {0, 65}, {-1, 0}} {
				a := p.fromMem(64, 0)
				p.adjust(a, c[0], c[1])
				p.query("bpf_dynptr_size", a, dkU32)
				p.slice("bpf_dynptr_slice", a, 0, 1)
			}
		}},
		{name: "local/adjust twice", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			p.adjust(a, 4, 20)
			p.adjust(a, 2, 10)
			p.query("bpf_dynptr_size", a, dkU32)
			p.slice("bpf_dynptr_slice", a, 0, 1)
			p.slice("bpf_dynptr_slice", a, 7, 1)
			p.slice("bpf_dynptr_slice", a, 8, 1)
			p.adjust(a, 8, 8)
			p.query("bpf_dynptr_size", a, dkU32)
			p.query("bpf_dynptr_is_null", a, dkBool)
		}},
		{name: "local/clone", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			p.adjust(a, 8, 40)
			b := p.clone(a)
			p.adjust(b, 4, 12)
			p.query("bpf_dynptr_size", a, dkU32)
			p.query("bpf_dynptr_size", b, dkU32)
			p.query("bpf_dynptr_is_rdonly", b, dkBool)
			p.write(b, 0, 2, 0)
			p.slice("bpf_dynptr_slice", a, 4, 1)
		}},
		{name: "null", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			n := p.fromMem(64, 1)
			p.rec(dkI64)
			p.query("bpf_dynptr_is_null", n, dkBool)
			p.query("bpf_dynptr_is_rdonly", n, dkBool)
			p.query("bpf_dynptr_size", n, dkU32)
			p.slice("bpf_dynptr_slice", n, 0, 1)
			p.slice("bpf_dynptr_slice_rdwr", n, 0, 1)
			p.adjust(n, 0, 0)
			m := p.clone(n)
			p.query("bpf_dynptr_is_null", m, dkBool)
			p.write(n, 0, 1, 0)
			p.read(n, 0, 1)
		}},
		{name: "null/memset_copy", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			n := p.fromMem(64, 1)
			p.memset(n, 0, 1, 0xff)
			p.memset(n, 0, 0, 0xff)
			a := p.fromMem(64, 0)
			p.copy(n, 0, a, 0, 4)
			p.copy(a, 0, n, 0, 4)
			p.copy(n, 0, n, 0, 0)
		}},
		{name: "local/clone_memset", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			p.adjust(a, 8, 40)
			b := p.clone(a)
			p.adjust(b, 4, 12)
			p.memset(b, 0, 2, 0x99)
			p.slice("bpf_dynptr_slice", a, 4, 1)
		}},
		{name: "local/memset", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			for _, c := range [][3]int32{{0, 4, 0xab}, {8, 4, 0x1cd}, {60, 5, 1}, {60, 4, 2}, {64, 0, 3}, {65, 0, 4}, {0, 0, 5}, {1 << 30, 1, 6}, {0, 1 << 30, 7}} {
				p.memset(a, c[0], c[1], c[2])
			}
		}},
		{name: "local/copy", typ: progs.TypeSchedCLS, packet: pkt, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			b := p.fromAux()
			p.copy(a, 0, a, 32, 8)
			p.copy(a, 4, a, 0, 8)
			p.copy(a, 60, a, 0, 8)
			p.copy(a, 0, a, 60, 8)
			p.copy(a, 0, a, 0, 0)
			p.copy(a, 64, a, 0, 0)
			p.copy(a, 65, a, 0, 0)
			p.copy(a, 0, a, 65, 0)
			p.copy(a, 8, b, 8, 16)
			p.copy(b, 40, a, 0, 16)
			p.copy(b, 56, a, 0, 16)
			p.adjust(b, 8, 24)
			p.copy(b, 0, a, 0, 16)
			p.copy(b, 0, a, 0, 17)
		}},
	}
	for _, kind := range []string{"xdp", "tc", "cgroup_skb"} {
		cases = append(cases, dkPacketCases(kind)...)
	}
	cases = append(cases,
		dkCase{name: "probe_read", typ: progs.TypeRawTracepoint, build: func(p *dkProg) {
			a := p.fromMem(64, 0)
			p.probe("bpf_probe_read_kernel_dynptr", a, 8, 8, false)
			p.probe("bpf_probe_read_kernel_dynptr", a, 60, 8, false)
			p.probe("bpf_probe_read_kernel_dynptr", a, 0, 0, false)
			p.probe("bpf_probe_read_kernel_dynptr", a, 64, 0, false)
			p.probe("bpf_probe_read_kernel_dynptr", a, 16, 8, true)
			p.probe("bpf_probe_read_user_dynptr", a, 24, 8, false)
			p.probe("bpf_probe_read_user_dynptr", a, 24, 8, true)
			p.probe("bpf_probe_read_kernel_str_dynptr", a, 32, 16, false)
			p.probe("bpf_probe_read_kernel_str_dynptr", a, 48, 4, false)
			p.probe("bpf_probe_read_kernel_str_dynptr", a, 56, 8, true)
			p.probe("bpf_probe_read_user_str_dynptr", a, 40, 8, false)
			p.probe("bpf_probe_read_user_str_dynptr", a, 40, 8, true)
			p.probe("bpf_probe_read_kernel_str_dynptr", a, 60, 8, false)
			p.probe("bpf_probe_read_kernel_str_dynptr", a, 0, 0, false)
		}},
	)
	return cases
}

// dkPacketCases are the recorders of the dynptrs over the packet of one
// context kind: "xdp" (bpf_dynptr_from_xdp), "tc" (bpf_dynptr_from_skb in a
// classifier, which may write) and "cgroup_skb" (the same in a program that
// cannot write packets, so the dynptr is read-only).
func dkPacketCases(kind string) []dkCase {
	from, typ, pkt := "bpf_dynptr_from_skb", progs.TypeSchedCLS, dkPacket(64)
	switch kind {
	case "xdp":
		from, typ = "bpf_dynptr_from_xdp", progs.TypeXDP
	case "cgroup_skb":
		typ = progs.TypeCgroupSKB
	}
	writable := kind != "cgroup_skb"
	name := func(s string) string { return kind + "/" + s }
	cases := []dkCase{
		{name: name("query"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			a := p.fromCtx(from, 0)
			p.query("bpf_dynptr_size", a, dkU32)
			p.query("bpf_dynptr_is_null", a, dkBool)
			p.query("bpf_dynptr_is_rdonly", a, dkBool)
			for _, c := range [][2]int32{{0, 1}, {4, 4}, {46, 4}, {47, 4}, {60, 4}, {61, 4}, {63, 1}, {64, 1}} {
				p.slice("bpf_dynptr_slice", a, c[0], c[1])
			}
		}},
		{name: name("flags"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			p.fromCtx(from, 0)
			for _, f := range []int32{1, 2, 0x7fffffff} {
				b := p.fromCtx(from, f)
				p.query("bpf_dynptr_is_null", b, dkBool)
				p.query("bpf_dynptr_size", b, dkU32)
			}
		}},
		{name: name("memset"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			a := p.fromCtx(from, 0)
			p.memset(a, 8, 4, 0xab)
			p.memset(a, 40, 4, 0xcd)
			p.memset(a, 62, 4, 0xef)
			p.memset(a, 64, 0, 0)
			p.adjust(a, 2, 20)
			p.memset(a, 18, 1, 0x77)
			p.memset(a, 18, 2, 0x78)
		}},
		{name: name("copy"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			a := p.fromCtx(from, 0)
			l := p.fromMem(64, 0)
			p.copy(a, 16, a, 0, 4)
			p.copy(a, 2, a, 0, 8)
			p.copy(a, 8, l, 32, 8)
			p.copy(l, 0, a, 40, 8)
			p.copy(a, 60, l, 0, 8)
			p.copy(l, 60, a, 0, 8)
			c := p.clone(a)
			p.adjust(c, 32, 40)
			p.copy(c, 0, a, 0, 8)
			p.copy(c, 0, a, 0, 9)
		}},
		{name: name("helpers"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			a := p.fromCtx(from, 0)
			for _, f := range []int32{0, 1, 2, 3, 4, 0x8000} {
				p.write(a, 4, 4, f)
			}
			p.write(a, 60, 4, 0)
			p.write(a, 61, 4, 0)
			p.read(a, 2, 8)
			p.read(a, 60, 4)
			p.read(a, 61, 4)
		}},
		{name: name("clone"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			a := p.fromCtx(from, 0)
			p.adjust(a, 8, 40)
			b := p.clone(a)
			p.adjust(b, 4, 12)
			p.query("bpf_dynptr_size", a, dkU32)
			p.query("bpf_dynptr_size", b, dkU32)
			p.query("bpf_dynptr_is_rdonly", b, dkBool)
			p.slice("bpf_dynptr_slice", b, 0, 1)
			p.slice("bpf_dynptr_slice", a, 4, 1)
		}},
	}
	if writable {
		cases = append(cases, dkCase{name: name("slice_rdwr"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
			a := p.fromCtx(from, 0)
			for _, c := range [][2]int32{{0, 1}, {4, 4}, {60, 4}, {61, 4}, {63, 1}, {64, 1}} {
				p.slice("bpf_dynptr_slice_rdwr", a, c[0], c[1])
				p.poke(0xee)
			}
		}})
	}
	switch kind {
	case "xdp":
		cases = append(cases,
			dkCase{name: name("moves"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
				a := p.fromCtx(from, 0)
				p.helper(ebpf.HelperXDPAdjustHead, 16)
				p.slice("bpf_dynptr_slice", a, 0, 1)
				p.slice("bpf_dynptr_slice", a, 56, 8)
				p.read(a, 0, 8)
				p.read(a, 56, 8)
				p.helper(ebpf.HelperXDPAdjustTail, -16)
				p.slice("bpf_dynptr_slice", a, 40, 8)
				p.read(a, 40, 8)
				p.read(a, 0, 8)
			}})
	case "tc":
		cases = append(cases,
			dkCase{name: name("moves"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
				a := p.fromCtx(from, 0)
				p.helper(ebpf.HelperSkbChangeTail, 48, 0)
				p.slice("bpf_dynptr_slice", a, 40, 8)
				p.slice("bpf_dynptr_slice", a, 44, 8)
				p.read(a, 40, 8)
				p.read(a, 44, 8)
			}},
			dkCase{name: name("skb_meta"), typ: typ, packet: pkt, dump: from, build: func(p *dkProg) {
				m := p.fromCtx("bpf_dynptr_from_skb_meta", 0)
				p.query("bpf_dynptr_size", m, dkU32)
				p.query("bpf_dynptr_is_null", m, dkBool)
				p.query("bpf_dynptr_is_rdonly", m, dkBool)
				p.slice("bpf_dynptr_slice", m, 0, 1)
				p.memset(m, 0, 0, 0)
				p.memset(m, 0, 1, 0)
				f := p.fromCtx("bpf_dynptr_from_skb_meta", 1)
				p.query("bpf_dynptr_is_null", f, dkBool)
			}})
	}
	return cases
}
