package features_test

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/features"
)

// A mainline set answers from the tables of the kernel sources: bpf_loop is a
// helper of Linux 5.17.
func ExampleMainline() {
	for _, v := range []bpf.KernelVersion{{Major: 5, Minor: 15}, {Major: 5, Minor: 17}} {
		s := features.Mainline(v)
		fmt.Println(s.Name(), "bpf_loop:", s.Helper(181))
	}
	// What the tables do not cover is unknown, not absent.
	fmt.Println("helper 9999:", features.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}).Helper(9999))
	// Output:
	// mainline-5.15 bpf_loop: absent
	// mainline-5.17 bpf_loop: present
	// helper 9999: unknown
}

// The limits depend on the release: the tail call chain grew from 32 to 33
// calls in Linux 5.17.
func ExampleSet_Limit() {
	for _, v := range []bpf.KernelVersion{{Major: 5, Minor: 16}, {Major: 5, Minor: 17}} {
		n, st := features.Mainline(v).Limit(features.LimitTailCalls)
		fmt.Println(v, n, st)
	}
	// Output:
	// 5.16 32 present
	// 5.17 33 present
}

// A nil set is the latest kernel and restricts nothing.
func ExampleSet_nil() {
	var latest *features.Set
	fmt.Println(latest.ISA(features.ISAGotox), latest.Syscall("x86_64", "clone3"))
	// Output: present present
}

// Intersect answers "runs on all of these": what one kernel lacks is lacking.
func ExampleIntersect() {
	old := features.Mainline(bpf.KernelVersion{Major: 5, Minor: 4})
	cur := features.Mainline(bpf.KernelVersion{Major: 6, Minor: 6})
	both := features.Intersect(old, cur)
	fmt.Println(both.ISA(features.ISAJmp32), both.ISA(features.ISAGotol))
	// Output: present absent
}

// Diff names what two sets answer differently.
func ExampleSet_Diff() {
	a := features.Mainline(bpf.KernelVersion{Major: 6, Minor: 5})
	b := features.Mainline(bpf.KernelVersion{Major: 6, Minor: 6})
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
	b := features.NewBuilder("lab")
	b.SetISA(features.ISAJmp32, features.Present)
	b.SetISA(features.ISAMayGoto, features.Absent)
	s := b.Set()
	fmt.Println(s.ISA(features.ISAJmp32), s.ISA(features.ISAMayGoto), s.ISA(features.ISAGotox))
	// Output: present absent unknown
}

// A set encodes as JSON, byte for byte the same every time.
func ExampleSet_MarshalJSON() {
	b := features.NewBuilder("lab")
	b.SetProgramType(progs.TypeXDP, features.Present)
	b.SetProgramType(progs.TypeLSM, features.Absent)
	data, _ := b.Set().MarshalJSON()
	var back features.Set
	if err := back.UnmarshalJSON(data); err != nil {
		fmt.Println(err)
		return
	}
	again, _ := back.MarshalJSON()
	fmt.Println(string(data) == string(again), back.ProgramType(progs.TypeXDP), back.ProgramType(progs.TypeLSM))
	// Output: true present absent
}
