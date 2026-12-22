package verifier

import "testing"

func TestRegString(t *testing.T) {
	m := &MapSpec{Name: "counts", KeySize: 4, ValueSize: 8}
	pkt := newPtr(PtrToPacket, 0)
	pkt.Range = 8
	fp8 := newPtr(PtrToStack, -8)
	mv := newPtr(PtrToMapValue, 0)
	mv.Map = m
	mp := newPtr(ConstPtrToMap, 0)
	mp.Map = m
	mvn := mv
	mvn.Type = PtrToMapValueOrNull
	mvn.ID = 2

	tests := []struct {
		r    regState
		want string
	}{
		{notInit(), "?"},
		{unknownScalar(), "scalar()"},
		{constScalar(5), "scalar(imm=5)"},
		{constScalar(^uint64(0)), "scalar(imm=-1)"},
		{newPtr(PtrToCtx, 0), "ctx()"},
		{newPtr(PtrToCtx, 4), "ctx(off=4)"},
		{newPtr(PtrToStack, 0), "fp"},
		{fp8, "fp-8"},
		{mv, "map_value(map=counts,ks=4,vs=8)"},
		{mvn, "map_value_or_null(id=2,map=counts,ks=4,vs=8)"},
		{mp, "map_ptr(map=counts,ks=4,vs=8)"},
		{pkt, "pkt(r=8)"},
		{newPtr(PtrToPacketEnd, 0), "pkt_end()"},
	}
	for _, tc := range tests {
		if got := tc.r.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
	}
}

func TestCheckRegRead(t *testing.T) {
	s := newVerifierState(512, false)
	if err := s.checkRegRead(10); err != nil {
		t.Errorf("R10: %v", err)
	}
	err := s.checkRegRead(3)
	if err == nil {
		t.Fatal("read of an uninitialised register accepted")
	}
	if e := asError(t, err); e.Msg != "R3 !read_ok" || e.Kind != KindUninit {
		t.Errorf("error = %+v", e)
	}
	s.cur().Regs[3] = unknownScalar()
	if err := s.checkRegRead(3); err != nil {
		t.Errorf("R3: %v", err)
	}
	if err := s.checkRegRead(11); err == nil {
		t.Error("R11 accepted")
	}
}

func TestStateCloneIndependent(t *testing.T) {
	s := newVerifierState(64, false)
	s.cur().Regs[1] = constScalar(7)
	_ = s.cur().Stack.write(10, -8, 8, constScalar(1), false)
	s.Frames = append(s.Frames, newFuncState(1, 4, 1, 64, false))
	s.Cur = 1

	c := s.clone()
	c.cur().Regs[1] = constScalar(8)
	_ = c.cur().Stack.write(10, -8, 8, constScalar(2), false)
	c.Frames[0].Regs[1] = constScalar(9)
	c.Cur = 0
	c.InsnIdx = 5

	if v, _ := s.cur().Regs[1].Var.IsConst(); v != 0 || s.cur().Regs[1].Type != NotInit {
		t.Errorf("original frame 1 R1 changed: %v", s.cur().Regs[1])
	}
	if v, _ := s.Frames[0].Regs[1].Var.IsConst(); v != 7 {
		t.Errorf("original frame 0 R1 changed: %v", s.Frames[0].Regs[1])
	}
	got, _ := s.Frames[0].Stack.read(10, -8, 8)
	if v, _ := got.Var.IsConst(); v != 1 {
		t.Errorf("original stack changed: %v", got)
	}
	if s.Cur != 1 || s.InsnIdx != 0 {
		t.Errorf("original bookkeeping changed: cur %d insn %d", s.Cur, s.InsnIdx)
	}
}

func rangeScalar(lo, hi uint64) regState {
	r := unknownScalar()
	r.Var.UMin, r.Var.UMax = lo, hi
	r.Var.SMin, r.Var.SMax = int64(lo), int64(hi)
	r.Var.U32Min, r.Var.U32Max = uint32(lo), uint32(hi)
	r.Var.S32Min, r.Var.S32Max = int32(lo), int32(hi)
	return r
}

func TestRegCovers(t *testing.T) {
	m1 := &MapSpec{Name: "a", KeySize: 4, ValueSize: 8}
	m2 := &MapSpec{Name: "b", KeySize: 4, ValueSize: 8}
	mkMV := func(m *MapSpec, off int32) regState {
		r := newPtr(PtrToMapValue, off)
		r.Map = m
		return r
	}
	pkt := func(r int) regState {
		p := newPtr(PtrToPacket, 0)
		p.Range = r
		return p
	}
	varOff := newPtr(PtrToMapValue, 0)
	varOff.Map = m1
	varOff.Var = rangeScalar(0, 15).Var

	fixed := mkMV(m1, 0)
	fixed.Var = rangeScalar(0, 3).Var

	tests := []struct {
		name     string
		old, cur regState
		want     bool
	}{
		{"notinit covers notinit", notInit(), notInit(), true},
		{"notinit covers scalar", notInit(), unknownScalar(), true},
		{"notinit covers pointer", notInit(), newPtr(PtrToCtx, 0), true},
		{"scalar needs init", unknownScalar(), notInit(), false},
		{"unknown covers const", unknownScalar(), constScalar(3), true},
		{"const does not cover unknown", constScalar(3), unknownScalar(), false},
		{"same const", constScalar(3), constScalar(3), true},
		{"range covers narrower", rangeScalar(0, 10), rangeScalar(2, 5), true},
		{"range does not cover wider", rangeScalar(2, 5), rangeScalar(0, 10), false},
		{"scalar vs pointer", unknownScalar(), newPtr(PtrToCtx, 0), false},
		{"pointer vs scalar", newPtr(PtrToCtx, 0), unknownScalar(), false},
		{"ctx same", newPtr(PtrToCtx, 4), newPtr(PtrToCtx, 4), true},
		{"ctx other offset", newPtr(PtrToCtx, 4), newPtr(PtrToCtx, 8), false},
		{"map value same map", mkMV(m1, 0), mkMV(m1, 0), true},
		{"map value other map", mkMV(m1, 0), mkMV(m2, 0), false},
		{"map value of another map of the same shape", mkMV(m1, 0), mkMV(&MapSpec{Name: "a", KeySize: 4, ValueSize: 8}, 0), false},
		{"map value other offset", mkMV(m1, 0), mkMV(m1, 4), false},
		{"var offset contained", varOff, fixed, true},
		{"var offset wider in cur", fixed, varOff, false},
		{"packet range more", pkt(4), pkt(8), true},
		{"packet range same", pkt(8), pkt(8), true},
		{"packet range less", pkt(8), pkt(4), false},
		{"stack other frame", func() regState { r := newPtr(PtrToStack, -8); r.Frame = 1; return r }(), newPtr(PtrToStack, -8), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			old, cur := tc.old, tc.cur
			if got := regCovers(&old, &cur, map[uint32]uint32{}); got != tc.want {
				t.Errorf("regCovers(%v, %v) = %v, want %v", old, cur, got, tc.want)
			}
		})
	}
}

func withRegs(regs map[int]regState) *verifierState {
	s := newVerifierState(64, false)
	for i, r := range regs {
		s.cur().Regs[i] = r
	}
	return s
}

// orNullMap is the map of every pointer that orNull makes.
var orNullMap = &MapSpec{Name: "m", KeySize: 4, ValueSize: 8}

func orNull(id uint32) regState {
	r := newPtr(PtrToMapValueOrNull, 0)
	r.Map = orNullMap
	r.ID = id
	return r
}

func TestStateCoversIDs(t *testing.T) {
	tests := []struct {
		name     string
		old, cur map[int]regState
		want     bool
	}{
		{
			"same ids",
			map[int]regState{1: orNull(1), 2: orNull(1)},
			map[int]regState{1: orNull(7), 2: orNull(7)},
			true,
		},
		{
			"cur separates registers old related",
			map[int]regState{1: orNull(1), 2: orNull(1)},
			map[int]regState{1: orNull(7), 2: orNull(8)},
			false,
		},
		{
			"cur relates registers old kept apart",
			map[int]regState{1: orNull(1), 2: orNull(2)},
			map[int]regState{1: orNull(7), 2: orNull(7)},
			true,
		},
		{
			"cur lost the id",
			map[int]regState{1: orNull(1)},
			map[int]regState{1: orNull(0)},
			false,
		},
		{
			"old without id",
			map[int]regState{1: orNull(0)},
			map[int]regState{1: orNull(5)},
			true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := withRegs(tc.old).covers(withRegs(tc.cur), true); got != tc.want {
				t.Errorf("covers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStateCoversFrames(t *testing.T) {
	a := newVerifierState(64, false)
	b := newVerifierState(64, false)
	if !a.covers(b, true) {
		t.Fatal("equal states do not cover")
	}
	b.Frames = append(b.Frames, newFuncState(1, 3, 1, 64, false))
	if a.covers(b, true) || b.covers(a, true) {
		t.Error("states of different depth cover")
	}
	a.Frames = append(a.Frames, newFuncState(1, 4, 1, 64, false))
	if a.covers(b, true) {
		t.Error("states with other call sites cover")
	}
}

func TestStateCoversStack(t *testing.T) {
	mk := func(f func(*stackState)) *verifierState {
		s := newVerifierState(64, false)
		f(&s.cur().Stack)
		return s
	}
	w := func(off, size int, v regState, zero bool) func(*stackState) {
		return func(s *stackState) {
			if err := s.write(10, off, size, v, zero); err != nil {
				panic(err)
			}
		}
	}
	empty := func(*stackState) {}

	tests := []struct {
		name     string
		old, cur func(*stackState)
		want     bool
	}{
		{"old invalid covers anything", empty, w(-8, 8, newPtr(PtrToCtx, 0), false), true},
		{"old misc covers misc", w(-8, 8, unknownScalar(), false), w(-8, 4, unknownScalar(), false), false},
		{"old misc covers spilled scalar", w(-4, 4, unknownScalar(), false), w(-8, 8, constScalar(9), false), true},
		{"old misc covers zero", w(-8, 4, unknownScalar(), false), w(-8, 4, constScalar(0), true), true},
		{"old misc needs init", w(-8, 4, unknownScalar(), false), empty, false},
		{"old misc rejects pointer spill", w(-8, 4, unknownScalar(), false), w(-8, 8, newPtr(PtrToCtx, 0), false), false},
		{"old zero covers zero", w(-8, 4, constScalar(0), true), w(-8, 4, constScalar(0), true), true},
		{"old zero covers spilled zero", w(-8, 4, constScalar(0), true), w(-8, 8, constScalar(0), true), true},
		{"old zero rejects misc", w(-8, 4, constScalar(0), true), w(-8, 4, unknownScalar(), false), false},
		{"spill covers spill", w(-8, 8, unknownScalar(), false), w(-8, 8, constScalar(4), false), true},
		{"spill needs spill", w(-8, 8, unknownScalar(), false), w(-8, 4, unknownScalar(), false), false},
		{"pointer spill same", w(-8, 8, newPtr(PtrToCtx, 0), false), w(-8, 8, newPtr(PtrToCtx, 0), false), true},
		{"pointer spill differs", w(-8, 8, newPtr(PtrToCtx, 0), false), w(-8, 8, newPtr(PtrToCtx, 4), false), false},
		{"pointer spill vs scalar spill", w(-8, 8, newPtr(PtrToCtx, 0), false), w(-8, 8, unknownScalar(), false), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := mk(tc.old).covers(mk(tc.cur), true); got != tc.want {
				t.Errorf("covers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStateCoversIDsAcrossStack(t *testing.T) {
	mk := func(a, b uint32) *verifierState {
		s := newVerifierState(64, false)
		s.cur().Regs[1] = orNull(a)
		_ = s.cur().Stack.write(10, -8, 8, orNull(b), false)
		return s
	}
	if !mk(1, 1).covers(mk(5, 5), true) {
		t.Error("consistent ids across register and spill do not cover")
	}
	if mk(1, 1).covers(mk(5, 6), true) {
		t.Error("split ids across register and spill cover")
	}
}
