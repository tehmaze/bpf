package kernel_test

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/support/kernel"
)

// A mainline set answers from the tables of the kernel sources: bpf_loop is a
// helper of Linux 5.17.
func ExampleMainline() {
	for _, v := range []bpf.KernelVersion{{Major: 5, Minor: 15}, {Major: 5, Minor: 17}} {
		s := kernel.Mainline(v)
		fmt.Println(s.Name(), "bpf_loop:", s.Helper(181))
	}
	// What the tables do not cover is unknown, not absent.
	fmt.Println("helper 9999:", kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}).Helper(9999))
	// Output:
	// mainline-5.15 bpf_loop: absent
	// mainline-5.17 bpf_loop: present
	// helper 9999: unknown
}

// The limits depend on the release: the tail call chain grew from 32 to 33
// calls in Linux 5.17.
func ExampleSet_Limit() {
	for _, v := range []bpf.KernelVersion{{Major: 5, Minor: 16}, {Major: 5, Minor: 17}} {
		n, st := kernel.Mainline(v).Limit(kernel.LimitTailCalls)
		fmt.Println(v, n, st)
	}
	// Output:
	// 5.16 32 present
	// 5.17 33 present
}

// A nil set is the latest kernel and restricts nothing.
func ExampleSet_nil() {
	var latest *kernel.Set
	fmt.Println(latest.ISA(kernel.ISAGotox), latest.Syscall("x86_64", "clone3"))
	// Output: present present
}

// Intersect answers "runs on all of these": what one kernel lacks is lacking.
func ExampleIntersect() {
	old := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 4})
	cur := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 6})
	both := kernel.Intersect(old, cur)
	fmt.Println(both.ISA(kernel.ISAJmp32), both.ISA(kernel.ISAGotol))
	// Output: present absent
}

// Diff names what two sets answer differently.
func ExampleSet_Diff() {
	a := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 5})
	b := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 6})
	for _, d := range a.Diff(b) {
		if d.Key[:4] == "isa:" {
			fmt.Println(d.Key, d.A, "->", d.B)
		}
	}
	// Output:
	// isa:memsx absent -> present
	// isa:sdiv absent -> present
	// isa:movsx absent -> present
	// isa:bswap absent -> present
	// isa:gotol absent -> present
}

// A Builder makes the set of a measured kernel; whatever it does not set is
// unknown.
func ExampleBuilder() {
	b := kernel.NewBuilder("lab")
	b.SetISA(kernel.ISAJmp32, kernel.Present)
	b.SetISA(kernel.ISAMayGoto, kernel.Absent)
	s := b.Set()
	fmt.Println(s.ISA(kernel.ISAJmp32), s.ISA(kernel.ISAMayGoto), s.ISA(kernel.ISAGotox))
	// Output: present absent unknown
}

// A set encodes as JSON, byte for byte the same every time.
func ExampleSet_MarshalJSON() {
	b := kernel.NewBuilder("lab")
	b.SetProgramType(progs.TypeXDP, kernel.Present)
	b.SetProgramType(progs.TypeLSM, kernel.Absent)
	data, _ := b.Set().MarshalJSON()
	var back kernel.Set
	if err := back.UnmarshalJSON(data); err != nil {
		fmt.Println(err)
		return
	}
	again, _ := back.MarshalJSON()
	fmt.Println(string(data) == string(again), back.ProgramType(progs.TypeXDP), back.ProgramType(progs.TypeLSM))
	// Output: true present absent
}
