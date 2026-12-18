package seccomp_test

import (
	"fmt"

	"github.com/tehmaze/bpf/seccomp"
)

func ExamplePolicy_CompileReport() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "open", Action: seccomp.ActAllow},
			{Syscall: "read", Action: seccomp.ActAllow},
		},
	}
	_, rep, err := p.CompileReport(seccomp.CompileOptions{})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, s := range rep.Skipped {
		fmt.Printf("rule %d (%s) is not enforced on %v\n", s.Rule, s.Syscall, s.Arch)
	}
	for _, d := range rep.Duplicates {
		fmt.Printf("rule %d repeats rule %d on %v\n", d.Rule, d.Other, d.Arch)
	}
	// Output:
	// rule 1 (open) is not enforced on aarch64
	// rule 2 repeats rule 0 on x86_64
	// rule 2 repeats rule 0 on aarch64
}
