package seccomp_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/seccomp"
)

// A rule on a group stands for one rule per member. The policy below is
// valid for both architectures although aarch64 has no dup2: members an
// architecture lacks are skipped there.
func ExampleRule_group() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "@fd", Action: seccomp.ActAllow},
		},
	}

	if _, err := p.Compile(); err != nil {
		log.Fatal(err)
	}

	for _, a := range p.Arches {
		for _, name := range []string{"dup3", "getpid"} {
			nr, _ := a.Syscall(name)
			fmt.Println(a, name, p.Evaluate(a, &seccomp.Data{NR: nr, Arch: a.AuditArch()}))
		}
	}

	// Output:
	// x86_64 dup3 ALLOW
	// x86_64 getpid ERRNO(1)
	// aarch64 dup3 ALLOW
	// aarch64 getpid ERRNO(1)
}

// A call family names one call by every form it has. @call:mkdir covers mkdir
// where an architecture has it and mkdirat where that is the only form.
func ExampleFamilies() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "@call:mkdir", Action: seccomp.ActErrno(1)},
		},
	}

	names, err := seccomp.ExpandGroup("@call:mkdir")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(names)

	for _, a := range p.Arches {
		for _, name := range names {
			if nr, ok := a.Syscall(name); ok {
				fmt.Println(a, name, p.Evaluate(a, &seccomp.Data{NR: nr, Arch: a.AuditArch()}))
			}
		}
	}

	// Output:
	// [mkdir mkdirat]
	// x86_64 mkdir ERRNO(1)
	// x86_64 mkdirat ERRNO(1)
	// aarch64 mkdirat ERRNO(1)
}
