package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestRingbufNullTwice checks memory that is known not to be NULL against
// zero: Linux 6.1 and older walk both ways.
func TestRingbufNullTwice(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperRingbufReserve))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Reg(r7, r0))
		a.Jump(ebpf.JneImm(r7, 0, 0), "discard")
		a.Emit(ebpf.Mov64Imm(r3, 0), ebpf.LdxDW(r3, r3, 0))
		a.Label("discard")
		a.Emit(ebpf.Mov64Reg(r1, r7), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(ebpf.HelperRingbufDiscard))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	for v, want := range map[bpf.KernelVersion]verdictWant{{Major: 5, Minor: 10}: refuse, {Major: 6, Minor: 1}: refuse, {Major: 6, Minor: 6}: accept, {Major: 7, Minor: 3}: accept} {
		_, err := Verify(&Program{Instructions: insns, Type: progs.TypeKprobe, GPL: true,
			Maps: []MapSpec{{Type: maps.TypeRingBuf, MaxEntries: 4096}}}, WithKernel(v))
		if got := verdictOf(err); got != want {
			t.Errorf("Linux %v: %v (%v), want %v", v, got, err, want)
		}
	}
}
