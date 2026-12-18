package seccomp_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// EquivalentStack compares what the kernel does with two stacks of filters:
// here one filter that denies mount and another that denies ptrace, against
// the one filter that denies both, and against one that denies only mount.
func ExampleEquivalentStack() {
	compile := func(denied ...string) []cbpf.RawInstruction {
		p := &seccomp.Policy{
			DefaultAction: seccomp.ActAllow,
			Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		}
		for _, name := range denied {
			p.Rules = append(p.Rules, seccomp.Rule{Syscall: name, Action: seccomp.ActErrno(1)})
		}
		prog, err := p.Compile()
		if err != nil {
			log.Fatal(err)
		}
		return prog
	}

	installed := [][]cbpf.RawInstruction{compile("mount"), compile("ptrace")}
	merged := [][]cbpf.RawInstruction{compile("mount", "ptrace")}
	partial := [][]cbpf.RawInstruction{compile("mount")}

	equal, _, err := seccomp.EquivalentStack(installed, merged)
	fmt.Println(equal, err)

	equal, witness, err := seccomp.EquivalentStack(installed, partial)
	if err != nil {
		log.Fatal(err)
	}
	name, _ := seccomp.ArchX86_64.SyscallName(witness.NR)
	fmt.Println(equal, name)
	// Output:
	// true <nil>
	// false ptrace
}
