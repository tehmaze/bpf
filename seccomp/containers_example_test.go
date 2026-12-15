package seccomp_test

import (
	"fmt"

	"github.com/tehmaze/bpf/seccomp"
)

func ExamplePolicy_MarshalDocker() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "arch_prctl", Action: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchX86_64}},
		},
	}
	data, err := p.MarshalDocker()
	if err != nil {
		fmt.Println(err)
		return
	}
	q, err := seccomp.ParseDocker(data, seccomp.DockerOptions{Arch: seccomp.ArchAARCH64})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(len(q.Rules), "rule on arm64")
	// Output: 1 rule on arm64
}
