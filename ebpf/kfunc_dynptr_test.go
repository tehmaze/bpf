package ebpf

import (
	"bytes"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The programs of these tests keep their results in the value of map 0: 32
// slots of 8 bytes, then 64 data bytes 0x10, 0x11, ... that local dynptrs
// cover. The dynptrs live at fp-16 (A) and fp-32 (B).

const (
	kdA        = -16
	kdB        = -32
	kdDataOff  = 256
	kdDataSize = 64
	kdValue    = kdDataOff + kdDataSize
)

type kdProg struct {
	insns []Instruction
	names []string
	slots int
}

func newKD() *kdProg {
	p := &kdProg{}
	p.add(LdMapValue(R6, 0, 0))
	return p
}

func (p *kdProg) add(in ...Instruction) { p.insns = append(p.insns, in...) }

func (p *kdProg) call(name string) {
	for i, n := range p.names {
		if n == name {
			p.add(kcall(int32(i)))
			return
		}
	}
	p.names = append(p.names, name)
	p.add(kcall(int32(len(p.names) - 1)))
}

func (p *kdProg) dyn(r Register, off int16) { p.add(Mov64Reg(r, R10), Add64Imm(r, int32(off))) }

// rec stores r0 in the next result slot.
func (p *kdProg) rec() {
	p.add(StxDW(R6, R0, int16(8*p.slots)))
	p.slots++
}

// recPtr records whether r0 is a pointer (1 or 0) and the byte it points to
// (-1 for NULL). The pointer stays in r7.
func (p *kdProg) recPtr() {
	p.add(Mov64Reg(R7, R0), Mov64Imm(R0, 0), JeqImm(R7, 0, 1), Mov64Imm(R0, 1))
	p.rec()
	p.add(Mov64Imm(R8, -1), JeqImm(R7, 0, 1), LdxB(R8, R7, 0), StxDW(R6, R8, int16(8*p.slots)))
	p.slots++
}

// poke stores b through the pointer in r7 unless it is NULL.
func (p *kdProg) poke(b int32) { p.add(JeqImm(R7, 0, 1), StB(R7, 0, b)) }

func (p *kdProg) fromMem(off int16, size, flags int32) {
	p.add(Mov64Reg(R1, R6), Add64Imm(R1, kdDataOff), Mov64Imm(R2, size), Mov64Imm(R3, flags))
	p.dyn(R4, off)
	p.add(CallImm(HelperDynptrFromMem))
	p.rec()
}

func (p *kdProg) fromCtx(name string, off int16, flags int32) {
	p.add(Mov64Reg(R1, R9), Mov64Imm(R2, flags))
	p.dyn(R3, off)
	p.call(name)
	p.rec()
}

// query calls one of the kfuncs that take a dynptr only and records r0.
func (p *kdProg) query(name string, off int16) {
	p.dyn(R1, off)
	p.call(name)
	p.rec()
}

func (p *kdProg) slice(name string, off int16, at, n int32) {
	p.dyn(R1, off)
	p.add(Mov64Imm(R2, at), Mov64Imm(R3, 0), Mov64Imm(R4, n))
	p.call(name)
	p.recPtr()
}

func (p *kdProg) adjust(off int16, start, end int32) {
	p.dyn(R1, off)
	p.add(Mov64Imm(R2, start), Mov64Imm(R3, end))
	p.call("bpf_dynptr_adjust")
	p.rec()
}

func (p *kdProg) clone(from, to int16) {
	p.dyn(R1, from)
	p.dyn(R2, to)
	p.call("bpf_dynptr_clone")
	p.rec()
}

func (p *kdProg) memset(off int16, at, n, val int32) {
	p.dyn(R1, off)
	p.add(Mov64Imm(R2, at), Mov64Imm(R3, n), Mov64Imm(R4, val))
	p.call("bpf_dynptr_memset")
	p.rec()
}

func (p *kdProg) copy(dst int16, dstAt int32, src int16, srcAt, n int32) {
	p.dyn(R1, dst)
	p.add(Mov64Imm(R2, dstAt))
	p.dyn(R3, src)
	p.add(Mov64Imm(R4, srcAt), Mov64Imm(R5, n))
	p.call("bpf_dynptr_copy")
	p.rec()
}

func (p *kdProg) probe(name string, off int16, at, n int32, addr uint64) {
	p.dyn(R1, off)
	p.add(Mov64Imm(R2, at), Mov64Imm(R3, n), LdImm64(R4, addr))
	p.call(name)
	p.rec()
}

// kdResult is what a program of this file left behind.
type kdResult struct {
	slots []int64
	data  []byte
	err   error
}

// run runs the program on c; r9 holds the context.
func (p *kdProg) run(t *testing.T, c ctx.Context, env *ctx.Env, opts ...Option) kdResult {
	t.Helper()
	m := maps.NewArray(kdValue, 1)
	init := make([]byte, kdValue)
	for i := range kdDataSize {
		init[kdDataOff+i] = byte(0x10 + i)
	}
	if err := m.Set(0, init); err != nil {
		t.Fatal(err)
	}
	ex := make([]Extern, len(p.names))
	for i, n := range p.names {
		ex[i] = Extern{Name: n, Kind: ExternKfunc}
	}
	insns := append([]Instruction{Mov64Reg(R9, R1)}, p.insns...)
	insns = append(insns, Mov64Imm(R0, 0), Exit())
	vm, err := New(insns, append([]Option{WithMaps(m), WithHelpers(DefaultHelpers()), WithExterns(ex)}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = vm.RunContext(c, env)
	val := m.Get(0)
	res := kdResult{data: append([]byte(nil), val[kdDataOff:]...), err: err}
	for i := range p.slots {
		res.slots = append(res.slots, int64(le.Uint64(val[8*i:])))
	}
	return res
}

func (r kdResult) check(t *testing.T, want ...int64) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("run: %v", r.err)
	}
	if len(r.slots) != len(want) {
		t.Fatalf("%d results, want %d", len(r.slots), len(want))
	}
	for i := range want {
		if r.slots[i] != want[i] {
			t.Errorf("result %d = %d, want %d (all: %v)", i, r.slots[i], want[i], r.slots)
		}
	}
}

func kdData() []byte {
	b := make([]byte, kdDataSize)
	for i := range b {
		b[i] = byte(0x10 + i)
	}
	return b
}

func kdPacket(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(0x40 + i)
	}
	return b
}

const (
	errInval = -22
	err2Big  = -7
	errRange = -34
	errFault = -14
	sizeNull = 0xffffffea // -EINVAL as a 32-bit result
)

func TestKfuncDynptrLocal(t *testing.T) {
	p := newKD()
	p.fromMem(kdA, 64, 0)
	p.query("bpf_dynptr_size", kdA)
	p.query("bpf_dynptr_is_null", kdA)
	p.query("bpf_dynptr_is_rdonly", kdA)
	p.slice("bpf_dynptr_slice", kdA, 8, 4)
	p.slice("bpf_dynptr_slice", kdA, 60, 4)
	p.slice("bpf_dynptr_slice", kdA, 61, 4)
	p.slice("bpf_dynptr_slice_rdwr", kdA, 0, 1)
	p.poke(0xee)
	p.adjust(kdA, 4, 20)
	p.query("bpf_dynptr_size", kdA)
	p.slice("bpf_dynptr_slice", kdA, 0, 1)
	p.slice("bpf_dynptr_slice", kdA, 15, 1)
	p.slice("bpf_dynptr_slice", kdA, 16, 1)
	p.adjust(kdA, 0, 17)
	p.adjust(kdA, 17, 17)
	p.adjust(kdA, 5, 3)
	p.query("bpf_dynptr_size", kdA)
	p.adjust(kdA, 16, 16)
	p.query("bpf_dynptr_size", kdA)
	p.query("bpf_dynptr_is_null", kdA)
	r := p.run(t, kdCtx(), nil)
	r.check(t,
		0, 64, 0, 0, // from_mem, size, is_null, is_rdonly
		1, 0x18, 1, 0x4c, 0, -1, // slices at 8, 60 (to the end), 61 (past it)
		1, 0x10, // slice_rdwr, then the poke below
		0, 16, 1, 0x14, 1, 0x23, 0, -1, // adjust 4..20: size, first, last, past
		errRange, errRange, errInval, 16, // adjust failures leave the dynptr alone
		0, 0, 0, // adjust to an empty dynptr: size 0, not null
	)
	want := kdData()
	want[0] = 0xee
	if !bytes.Equal(r.data, want) {
		t.Errorf("data = %x, want %x", r.data, want)
	}
}

// kdCtx makes the context of the tests that have no packet to speak of.
func kdCtx() ctx.Context { return ctx.NewXDP(kdPacket(32)) }

func TestKfuncDynptrInvalid(t *testing.T) {
	p := newKD()
	p.fromMem(kdA, 64, 1) // -EINVAL: A is now invalid
	p.query("bpf_dynptr_is_null", kdA)
	p.query("bpf_dynptr_is_rdonly", kdA)
	p.query("bpf_dynptr_size", kdA)
	p.slice("bpf_dynptr_slice", kdA, 0, 1)
	p.slice("bpf_dynptr_slice_rdwr", kdA, 0, 1)
	p.adjust(kdA, 0, 0)
	p.clone(kdA, kdB)
	p.query("bpf_dynptr_is_null", kdB)
	p.memset(kdA, 0, 1, 0xff)
	p.memset(kdA, 0, 0, 0xff)
	r := p.run(t, kdCtx(), nil)
	r.check(t, errInval, 1, 0, sizeNull, 0, -1, 0, -1, errInval, errInval, 1, err2Big, 0)
	if !bytes.Equal(r.data, kdData()) {
		t.Errorf("data changed: %x", r.data)
	}
}

func TestKfuncDynptrClone(t *testing.T) {
	p := newKD()
	p.fromMem(kdA, 64, 0)
	p.adjust(kdA, 8, 40)
	p.clone(kdA, kdB)
	p.adjust(kdB, 4, 12)
	p.query("bpf_dynptr_size", kdA)
	p.query("bpf_dynptr_size", kdB)
	p.query("bpf_dynptr_is_rdonly", kdB)
	// The clone and the original name the same memory: 8+4 = 12.
	p.memset(kdB, 0, 2, 0x99)
	p.slice("bpf_dynptr_slice", kdA, 4, 1)
	r := p.run(t, kdCtx(), nil)
	r.check(t, 0, 0, 0, 0, 32, 8, 0, 0, 1, 0x99)
	want := kdData()
	want[12], want[13] = 0x99, 0x99
	if !bytes.Equal(r.data, want) {
		t.Errorf("data = %x, want %x", r.data, want)
	}
}

func TestKfuncDynptrMemsetCopy(t *testing.T) {
	p := newKD()
	p.fromMem(kdA, 64, 0)
	p.memset(kdA, 8, 4, 0x1ab) // only the low byte
	p.memset(kdA, 60, 5, 0)
	p.memset(kdA, 64, 0, 0)
	p.memset(kdA, 65, 0, 0)
	p.copy(kdA, 0, kdA, 32, 8)
	p.copy(kdA, 4, kdA, 0, 8) // overlap: memmove
	p.copy(kdA, 60, kdA, 0, 8)
	p.copy(kdA, 0, kdA, 60, 8)
	p.copy(kdA, 0, kdA, 0, 0)
	r := p.run(t, kdCtx(), nil)
	r.check(t, 0, 0, err2Big, 0, err2Big, 0, 0, err2Big, err2Big, 0)
	want := kdData()
	for i := 8; i < 12; i++ {
		want[i] = 0xab
	}
	copy(want[0:8], want[32:40])
	copy(want[4:12], want[0:8])
	if !bytes.Equal(r.data, want) {
		t.Errorf("data = %x, want %x", r.data, want)
	}
}

func TestKfuncDynptrXDP(t *testing.T) {
	x := ctx.NewXDP(kdPacket(32))
	p := newKD()
	p.fromCtx("bpf_dynptr_from_xdp", kdA, 0)
	p.query("bpf_dynptr_size", kdA)
	p.query("bpf_dynptr_is_null", kdA)
	p.query("bpf_dynptr_is_rdonly", kdA)
	p.slice("bpf_dynptr_slice", kdA, 4, 4)
	p.slice("bpf_dynptr_slice", kdA, 29, 4)
	p.slice("bpf_dynptr_slice_rdwr", kdA, 0, 1)
	p.poke(0xee)
	p.memset(kdA, 8, 4, 0xab)
	p.memset(kdA, 30, 4, 0xab)
	p.copy(kdA, 16, kdA, 0, 4)
	p.fromCtx("bpf_dynptr_from_xdp", kdB, 1)
	p.query("bpf_dynptr_is_null", kdB)
	// A dynptr over the packet is no memory that bpf_dynptr_data reaches.
	p.add(Mov64Imm(R0, 0))
	p.dyn(R1, kdA)
	p.add(Mov64Imm(R2, 0), Mov64Imm(R3, 1), CallImm(HelperDynptrData))
	p.rec()
	p.fromMem(kdB, 64, 0)
	p.copy(kdB, 0, kdA, 4, 8) // packet to local
	p.copy(kdA, 24, kdB, 32, 4)
	r := p.run(t, x, nil)
	r.check(t, 0, 32, 0, 0, 1, 0x44, 0, -1, 1, 0x40, 0, err2Big, 0, errInval, 1, 0, 0, 0, 0)
	want := kdPacket(32)
	want[0] = 0xee
	for i := 8; i < 12; i++ {
		want[i] = 0xab
	}
	copy(want[16:20], want[0:4])
	copy(want[24:28], kdData()[32:36])
	if got := x.Data(); !bytes.Equal(got, want) {
		t.Errorf("packet = %x, want %x", got, want)
	}
	if want := []byte{0x44, 0x45, 0x46, 0x47, 0xab, 0xab, 0xab, 0xab}; !bytes.Equal(r.data[:8], want) {
		t.Errorf("local = %x, want %x", r.data[:8], want)
	}
	if got := r.data[32:36]; !bytes.Equal(got, kdData()[32:36]) {
		t.Errorf("local 32..36 = %x", got)
	}
}

func TestKfuncDynptrXDPFollowsPacket(t *testing.T) {
	x := ctx.NewXDP(kdPacket(64))
	p := newKD()
	p.fromCtx("bpf_dynptr_from_xdp", kdA, 0)
	// bpf_xdp_adjust_head(ctx, 16): the packet now starts at byte 16.
	p.add(Mov64Reg(R1, R9), Mov64Imm(R2, 16), CallImm(44))
	p.rec()
	p.slice("bpf_dynptr_slice", kdA, 0, 1)
	// The dynptr kept the size of the packet it was made over; the 16 bytes
	// at its end are gone.
	p.slice("bpf_dynptr_slice", kdA, 56, 8)
	r := p.run(t, x, nil)
	r.check(t, 0, 0, 1, 0x50, 0, -1)
}

func TestKfuncDynptrSkb(t *testing.T) {
	for _, tc := range []struct {
		name  string
		typ   progs.Type
		size  int64
		ro    int64
		slice int64 // result of slice_rdwr
		set   int64 // result of memset
	}{
		{"tc", progs.TypeSchedCLS, 64, 0, 1, 0},
		{"cgroup skb", progs.TypeCgroupSKB, 50, 1, 0, errInval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := ctx.NewSKB(tc.typ, kdPacket(64))
			p := newKD()
			p.fromCtx("bpf_dynptr_from_skb", kdA, 0)
			p.query("bpf_dynptr_size", kdA)
			p.query("bpf_dynptr_is_rdonly", kdA)
			p.slice("bpf_dynptr_slice", kdA, 0, 4)
			p.slice("bpf_dynptr_slice_rdwr", kdA, 0, 4)
			p.memset(kdA, 0, 2, 0xcc)
			p.fromCtx("bpf_dynptr_from_skb", kdB, 2)
			p.query("bpf_dynptr_is_null", kdB)
			p.fromCtx("bpf_dynptr_from_skb_meta", kdB, 0)
			p.query("bpf_dynptr_size", kdB)
			p.slice("bpf_dynptr_slice", kdB, 0, 1)
			first := int64(0x40)
			if tc.typ == progs.TypeCgroupSKB {
				first = 0x4e
			}
			r := p.run(t, s, nil)
			rdwrByte := int64(-1)
			if tc.slice == 1 {
				rdwrByte = first
			}
			r.check(t, 0, tc.size, tc.ro, 1, first, tc.slice, rdwrByte, tc.set, errInval, 1, 0, 0, 0, -1)
		})
	}
}

func TestKfuncDynptrWrongContext(t *testing.T) {
	skb := func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, kdPacket(32)) }
	xdp := func() ctx.Context { return ctx.NewXDP(kdPacket(32)) }
	raw := func() ctx.Context { return ctx.NewRawTracepoint() }
	for _, tc := range []struct {
		kfunc string
		ctx   func() ctx.Context
	}{
		{"bpf_dynptr_from_xdp", skb}, {"bpf_dynptr_from_xdp", raw},
		{"bpf_dynptr_from_skb", xdp}, {"bpf_dynptr_from_skb", raw},
		{"bpf_dynptr_from_skb_meta", xdp}, {"bpf_dynptr_from_skb_meta", raw},
	} {
		p := newKD()
		p.fromCtx(tc.kfunc, kdA, 0)
		if r := p.run(t, tc.ctx(), nil); !errors.Is(r.err, bpf.ErrInvalidProgram) {
			t.Errorf("%s: %v, want ErrInvalidProgram", tc.kfunc, r.err)
		}
	}
}

func TestKfuncDynptrProbeRead(t *testing.T) {
	kernel, user := newMemories(t)
	env := &ctx.Env{Kernel: kernel, User: user}
	const (
		k = 0xffff888000002000
		u = 0x7f0000002000
		s = 0x7f0000001000 // "user"
		n = 0xffff888000001000
	)
	p := newKD()
	p.fromMem(kdA, 64, 0)
	p.probe("bpf_probe_read_user_dynptr", kdA, 8, 4, u)
	p.probe("bpf_probe_read_kernel_dynptr", kdA, 16, 4, k)
	p.probe("bpf_probe_read_kernel_dynptr", kdA, 24, 4, u) // user address
	p.probe("bpf_probe_read_user_dynptr", kdA, 28, 4, k)   // kernel address
	p.probe("bpf_probe_read_user_dynptr", kdA, 60, 8, u)   // outside the dynptr
	p.probe("bpf_probe_read_user_dynptr", kdA, 0, 0, 0)    // nothing to read
	p.probe("bpf_probe_read_user_str_dynptr", kdA, 32, 16, s)
	p.probe("bpf_probe_read_kernel_str_dynptr", kdA, 48, 16, n)
	p.probe("bpf_probe_read_user_str_dynptr", kdA, 48, 4, 0)
	r := p.run(t, kdCtx(), env)
	r.check(t, 0, 0, 0, errRange, errFault, err2Big, 0, 5, 7, errFault)
	want := kdData()
	copy(want[8:], "\x11\x22\x33\x44")
	copy(want[16:], "\x01\x02\x03\x04")
	// A failed read leaves 24..32 alone; the user string leaves a padded
	// word, the kernel one only its bytes.
	copy(want[32:], "user\x00\x00\x00\x00")
	if !bytes.Equal(r.data[:40], want[:40]) {
		t.Errorf("data = %x\nwant   %x", r.data[:40], want[:40])
	}
	if !bytes.Equal(r.data[48:55], []byte("kernel\x00")) {
		t.Errorf("kernel string = %q", r.data[48:55])
	}
}

func TestKfuncDynptrProbeReadOnly(t *testing.T) {
	_, user := newMemories(t)
	s := ctx.NewSKB(progs.TypeCgroupSKB, kdPacket(64))
	p := newKD()
	p.fromCtx("bpf_dynptr_from_skb", kdA, 0)
	p.probe("bpf_probe_read_user_dynptr", kdA, 0, 4, 0x7f0000002000)
	r := p.run(t, s, &ctx.Env{User: user})
	r.check(t, 0, errInval)
}

func TestKfuncDynptrGatedByKernel(t *testing.T) {
	for name, since := range kfuncSince {
		insns := prog(movK(R0, 0), kcall(0), exit())
		ex := WithExterns([]Extern{{Name: name, Kind: ExternKfunc}})
		before := since
		if before.Minor > 0 {
			before.Minor--
		} else {
			before = bpf.KernelVersion{Major: since.Major - 1, Minor: 19}
		}
		if _, err := New(insns, ex, WithKernel(before)); !errors.Is(err, ErrUnsupportedByKernel) {
			t.Errorf("%s on %v: %v, want ErrUnsupportedByKernel", name, before, err)
		}
		if _, err := New(insns, ex, WithKernel(since)); err != nil {
			t.Errorf("%s on %v: %v", name, since, err)
		}
		if _, err := New(insns, ex); err != nil {
			t.Errorf("%s on the newest kernel: %v", name, err)
		}
		if v, ok := KfuncSince(name); !ok || v != since {
			t.Errorf("KfuncSince(%s) = %v, %v", name, v, ok)
		}
	}
	if _, ok := KfuncSince("bpf_strnstr"); ok {
		t.Error("KfuncSince knows bpf_strnstr")
	}
}

func TestDynptrKfuncsHavePrototypes(t *testing.T) {
	for name := range kfuncSince {
		if !DefaultKfuncs().Has(name) {
			t.Errorf("%s is not in DefaultKfuncs", name)
		}
		if p, ok := KfuncPrototype(name); !ok || p.Name != name {
			t.Errorf("%s has no prototype", name)
		}
	}
}

// TestDynptrReadWritePacket covers the dynptr helpers over a packet, which
// the helpers of package ebpf share with the kfuncs.
func TestDynptrReadWritePacket(t *testing.T) {
	s := ctx.NewSKB(progs.TypeSchedCLS, kdPacket(32))
	p := newKD()
	p.fromCtx("bpf_dynptr_from_skb", kdA, 0)
	p.add(StDW(R10, -48, 0x5555))
	// bpf_dynptr_write(A, 4, fp-48, 4, flags)
	for _, flags := range []int32{0, skbFRecomputeCsum, skbFInvalidateHash, 4, 0x8000} {
		p.dyn(R1, kdA)
		p.add(Mov64Imm(R2, 4))
		p.dyn(R3, -48)
		p.add(Mov64Imm(R4, 4), Mov64Imm(R5, flags), CallImm(HelperDynptrWrite))
		p.rec()
	}
	// bpf_dynptr_read(fp-64, 8, A, 2, 0)
	p.dyn(R1, -64)
	p.add(Mov64Imm(R2, 8))
	p.dyn(R3, kdA)
	p.add(Mov64Imm(R4, 2), Mov64Imm(R5, 0), CallImm(HelperDynptrRead), LdxB(R0, R10, -63))
	p.rec()
	r := p.run(t, s, nil)
	r.check(t, 0, 0, 0, 0, errInval, errInval, 0x43)
	want := kdPacket(32)
	copy(want[4:], []byte{0x55, 0x55, 0, 0})
	if got := s.Data(); !bytes.Equal(got, want) {
		t.Errorf("packet = %x, want %x", got, want)
	}
}

func TestKfuncDynptrCopyOrder(t *testing.T) {
	build := func() *kdProg {
		p := newKD()
		a := int16(kdA)
		p.fromCtx("bpf_dynptr_from_skb", a, 0)
		// A read-only dynptr of 8 bytes.
		p.dyn(R1, a)
		p.dyn(R2, kdB)
		p.call("bpf_dynptr_clone")
		p.adjust(kdB, 32, 40)
		p.fromMem(-48, 64, 0)
		p.copy(kdB, 0, -48, 0, 9) // size above the length of the destination
		p.copy(a, 60, -48, 0, 8)  // offset outside, size within
		p.copy(kdB, 0, -48, 0, 8) // fine, but read-only
		return p
	}
	skb := func() ctx.Context { return ctx.NewSKB(progs.TypeCgroupSKB, kdPacket(64)) }
	build().run(t, skb(), nil, WithKernel(bpf.KernelVersion{Major: 7, Minor: 2})).check(t, 0, 0, 0, errInval, errInval, errInval)
	build().run(t, skb(), nil, WithKernel(bpf.KernelVersion{Major: 6, Minor: 19})).check(t, 0, 0, 0, errInval, errInval, errInval)
	build().run(t, skb(), nil, WithKernel(bpf.KernelVersion{Major: 6, Minor: 18})).check(t, 0, 0, 0, err2Big, errInval, errInval)
	build().run(t, skb(), nil, WithKernel(bpf.KernelVersion{Major: 7, Minor: 3})).check(t, 0, 0, 0, err2Big, errInval, errInval)
}

func TestKfuncDynptrCopyInvalid(t *testing.T) {
	p := newKD()
	const n, a = kdB, kdA
	p.fromMem(n, 64, 1)
	p.fromMem(a, 64, 0)
	p.copy(n, 0, a, 0, 4)
	p.copy(a, 0, n, 0, 4)
	p.copy(n, 0, n, 0, 0)
	p.run(t, kdCtx(), nil).check(t, errInval, 0, errInval, errInval, 0)
}

func TestKfuncDynptrXDPReadBeyondPacket(t *testing.T) {
	p := newKD()
	p.fromCtx("bpf_dynptr_from_xdp", kdA, 0)
	p.add(Mov64Reg(R1, R9), Mov64Imm(R2, 16), CallImm(44))
	p.rec()
	p.dyn(R1, -64)
	p.add(Mov64Imm(R2, 8))
	p.dyn(R3, kdA)
	p.add(Mov64Imm(R4, 56), Mov64Imm(R5, 0), CallImm(HelperDynptrRead))
	p.rec()
	p.run(t, ctx.NewXDP(kdPacket(64)), nil).check(t, 0, 0, errInval)
}
