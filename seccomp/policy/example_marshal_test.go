package policy_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

func ExampleMarshal() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		Arches:        []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64},
		Rules: []seccomp.Rule{
			{Syscall: "@debug", Action: seccomp.ActErrno(1)},
			{Syscall: "bpf", Action: seccomp.ActErrno(1)},
			{
				Syscall: "socket", Action: seccomp.ActErrno(97),
				Conds: []seccomp.Cond{{Arg: 0, Op: seccomp.OpEqual, Value: 40, Width: 32}},
			},
		},
	}

	out, err := policy.Marshal(p, policy.MarshalOptions{Name: "no-debug"})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Print(string(out))
	// Output:
	// apiVersion: seccomp.maze.io/v1alpha1
	// kind: SeccompPolicy
	// metadata:
	//   name: no-debug
	// spec:
	//   target:
	//     architectures: [x86_64, aarch64]
	//   defaultAction: Allow
	//   rules:
	//     - syscalls: ["@debug", bpf]
	//       action: Errno
	//       argError: EPERM
	//     - syscalls: [socket]
	//       matchArgs:
	//         - index: 0
	//           operator: Equal
	//           values: [40]
	//       action: Errno
	//       argError: EAFNOSUPPORT
}
