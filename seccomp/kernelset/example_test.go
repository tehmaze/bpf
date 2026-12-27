package kernelset_test

import (
	"fmt"

	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/kernelset"
)

func ExampleFeatures() {
	set, err := kernel.Profile("rhel-9.4")
	if err != nil {
		fmt.Println(err)

		return
	}

	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "write", Action: seccomp.ActAllow},
			{Syscall: "cachestat", Action: seccomp.ActAllow},
		},
	}
	opts := seccomp.CompileOptions{
		Features:        kernelset.Features(set),
		UnknownSyscalls: seccomp.UnknownSyscallsErrno,
	}

	if _, err := p.CompileWith(opts); err != nil {
		fmt.Println(err)

		return
	}

	nr, _ := seccomp.ArchX86_64.Syscall("cachestat")

	act, err := p.EvaluateWith(seccomp.ArchX86_64, &seccomp.Data{NR: nr}, opts)
	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Printf("%s: cachestat is %v\n", opts.Features.Name(), act)
	// Output: rhel-9.4: cachestat is ALLOW
}
