package docexamples_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// verdict compiles the first policy of a file for x86_64 and returns what
// the program of raw BPF output does with the call number nr.
func verdict(path string, nr int32) seccomp.Action {
	f, err := policy.ParseFile(path, policy.ParseOptions{})
	if err != nil {
		log.Fatal(err)
	}

	c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{"x86_64"}})
	if err != nil {
		log.Fatal(err)
	}

	d := &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch()}

	act, err := c.Policy.EvaluateWith(seccomp.ArchX86_64, d, c.Options)
	if err != nil {
		log.Fatal(err)
	}

	return act
}

// A deny list allows what it does not name, and that includes a call number
// that no table knows yet, and unknownSyscallsArgError does not change that:
// the raw BPF program applies it only when the default action denies. An
// allow list denies such a number, with ENOSYS when the option is set.
func Example_unknownCalls() {
	const dir = "../../docs/pages/examples/concepts/"

	mount, _ := seccomp.ArchX86_64.Syscall("mount")
	read, _ := seccomp.ArchX86_64.Syscall("read")

	const future = 9999

	fmt.Printf("deny-list.yaml: mount = %v, read = %v, call %d = %v\n",
		verdict(dir+"deny-list.yaml", mount), verdict(dir+"deny-list.yaml", read), future, verdict(dir+"deny-list.yaml", future))
	fmt.Printf("allow-list.yaml: read = %v, call %d = %v\n",
		verdict(dir+"allow-list.yaml", read), future, verdict(dir+"allow-list.yaml", future))

	// Output:
	// deny-list.yaml: mount = ERRNO(1), read = ALLOW, call 9999 = ALLOW
	// allow-list.yaml: read = ALLOW, call 9999 = ERRNO(38)
}
