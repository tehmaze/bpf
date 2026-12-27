package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestPointerToNumber covers the operations that make a number of a pointer
// from Linux 7.4 on.
func TestPointerToNumber(t *testing.T) {
	stack := ebpf.Mov64Reg(r2, r10)
	for _, c := range []struct {
		name string
		in   []ebpf.Instruction
		old  string
		new  string
		opts []Option
	}{
		{name: "multiply", in: []ebpf.Instruction{stack, ebpf.Mul64Imm(r2, 2)}, old: "*= operator prohibited"},
		{name: "and", in: []ebpf.Instruction{stack, ebpf.And64Imm(r2, -8)}, old: "&= on pointer prohibited"},
		{name: "32-bit and", in: []ebpf.Instruction{stack, ebpf.And32Imm(r2, 7)}, old: "32-bit pointer arithmetic prohibited"},
		{name: "number times pointer", in: []ebpf.Instruction{ebpf.Mov64Imm(r2, 2), ebpf.Mul64Reg(r2, r10)}, old: "*= operator prohibited"},
		{name: "32-bit add", in: []ebpf.Instruction{stack, ebpf.Add32Imm(r2, 1)},
			old: "32-bit pointer arithmetic prohibited", new: "32-bit pointer arithmetic prohibited"},
		{name: "map", in: []ebpf.Instruction{ebpf.LdMapFD(r2, 0), ebpf.And64Imm(r2, -8)},
			old: "pointer arithmetic on map_ptr prohibited", new: "pointer arithmetic on map_ptr prohibited"},
		{name: "unprivileged", in: []ebpf.Instruction{stack, ebpf.And64Imm(r2, -8)},
			old: "&= on pointer prohibited", new: "&= on pointer prohibited", opts: []Option{WithUnprivileged()}},
		// The number cannot be used as a pointer again.
		{name: "read through the result", in: []ebpf.Instruction{stack, ebpf.And64Imm(r2, -8), ebpf.LdxDW(r0, r2, -8)},
			old: "&= on pointer prohibited", new: "invalid mem access 'scalar'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			insns := append(append([]ebpf.Instruction(nil), c.in...), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			for _, k := range []struct {
				minor uint16
				want  string
			}{{3, c.old}, {4, c.new}} {
				p := &Program{Instructions: insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true}
				_, err := Verify(p, append(onKernel(7, k.minor), c.opts...)...)
				verdict74(t, err, k.want)
			}
		})
	}
}

// TestKptrXchgMayBeNull puts back a pointer that may be NULL.
func TestKptrXchgMayBeNull(t *testing.T) {
	back := func(a *ebpf.Assembler) {
		kptrTake(a, kptrOwned)
		kptrPut(a, r0, kptrOwned)
		kptrDrop(a)
	}
	loaded := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r7, r6, kptrOwned))
		kptrPut(a, r7, kptrOwned)
		kptrDrop(a)
	}
	for _, c := range []struct {
		name  string
		prog  func(a *ebpf.Assembler)
		minor uint16
		want  verdictWant
	}{
		{"held", back, 3, refuse},
		// The exchange is taken; the kfunc that releases the result is
		// not judged on Linux 7.4.
		{"held", back, 4, unjudged},
		// The program does not hold what it loaded from the field.
		{"loaded", loaded, 3, refuse},
		{"loaded", loaded, 4, refuse},
	} {
		err := kptrVerdict(t, progs.TypeSchedCLS, kv(7, c.minor), kptrMap(), c.prog)
		if verdictOf(err) != c.want {
			t.Errorf("%s on 7.%d: got %v, want %v", c.name, c.minor, err, c.want)
		}
	}
}

// TestFuncAddressNeverRun loads the address of a function that no path runs.
func TestFuncAddressNeverRun(t *testing.T) {
	prog := func(a *ebpf.Assembler) {
		a.Call("f")
		exit0(a)
		a.Label("f")
		loadG(a)
		exit0(a)
		a.Label("g")
		exit0(a)
	}
	p := callbackFuncs(&Program{Instructions: build(t, prog), Type: progs.TypeSchedCLS, Maps: testMaps(), GPL: true})
	_, err := Verify(p, onKernel(7, 3)...)
	verdict74(t, err, "address of a function that never runs")
	_, err = Verify(p, onKernel(7, 4)...)
	verdict74(t, err, "")
}
