package ebpf_test

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSKSKBStores checks that an sk_skb program writes priority and
// tc_index, as the kernel lets it, and that a store to another field of
// the __sk_buff faults.
func TestSKSKBStores(t *testing.T) {
	insns := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R2, 7),
		ebpf.StxW(ebpf.R1, ebpf.R2, 32), // priority
		ebpf.Mov64Imm(ebpf.R2, 9),
		ebpf.StxW(ebpf.R1, ebpf.R2, 44), // tc_index
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSKSKB))
	if err != nil {
		t.Fatal(err)
	}
	skb := ctx.NewSKB(progs.TypeSKSKB, make([]byte, 64))
	if _, err := vm.RunContext(skb, nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	if skb.Priority != 7 || skb.TCIndex != 9 {
		t.Errorf("priority %d, tc_index %d, want 7 and 9", skb.Priority, skb.TCIndex)
	}

	bad := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R2, 1),
		ebpf.StxW(ebpf.R1, ebpf.R2, 0), // len
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
	vm, err = ebpf.New(bad, ebpf.WithProgramType(progs.TypeSKSKB))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(ctx.NewSKB(progs.TypeSKSKB, make([]byte, 64)), nil); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("store to len: got %v, want ErrOutOfBounds", err)
	}
}
