package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestUnreviewedHelper checks that a helper whose prototype package ebpf
// has, but whose rules the verifier lacks, leaves the program unjudged. It
// takes bpf_set_retval off the reviewed list: its prototype does not carry
// the range rule on its argument.
func TestUnreviewedHelper(t *testing.T) {
	if _, ok := ebpf.HelperPrototype(ebpf.HelperSetRetval); !ok {
		t.Skip("package ebpf has no prototype for bpf_set_retval")
	}
	delete(reviewedHelpers, "set_retval")
	t.Cleanup(func() { reviewedHelpers["set_retval"] = true })
	p := &Program{Instructions: build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 1), ebpf.CallImm(ebpf.HelperSetRetval), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}), Type: progs.TypeCgroupDevice, GPL: true}
	if _, err := Verify(p); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("got %v, want ErrNotImplemented", err)
	}
}

// TestReviewedHelpersHavePrototypes checks that every reviewed helper still
// has a prototype in package ebpf, so that the list names no helper by a
// stale name.
func TestReviewedHelpersHavePrototypes(t *testing.T) {
	have := map[string]bool{}
	for id := int32(1); id < 400; id++ {
		if p, ok := ebpf.HelperPrototype(id); ok {
			have[p.Name] = true
		}
	}
	for name := range reviewedHelpers {
		if !have[name] {
			t.Errorf("reviewed helper %s has no prototype in package ebpf", name)
		}
	}
}
