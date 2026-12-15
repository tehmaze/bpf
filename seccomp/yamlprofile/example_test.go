package yamlprofile_test

import (
	"fmt"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

func ExampleParseSPO() {
	const doc = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
metadata:
  name: web
spec:
  defaultAction: SCMP_ACT_ERRNO
  architectures: [SCMP_ARCH_X86_64]
  syscalls:
  - action: SCMP_ACT_ALLOW
    names: [read, write, exit_group]
`
	prof, err := yamlprofile.ParseSPO([]byte(doc), yamlprofile.SPOOptions{})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(prof.Name, len(prof.Policy.Rules), prof.Policy.DefaultAction)

	_, err = yamlprofile.ParseSPO([]byte("kind: SeccompProfile\napiVersion: v1\n"), yamlprofile.SPOOptions{})
	fmt.Println(err)
	// Output:
	// web 3 ERRNO(1)
	// 2:13: apiVersion: unsupported apiVersion "v1", expected security-profiles-operator.x-k8s.io/v1
}

func ExampleMarshalGoSeccomp() {
	p := &seccomp.Policy{
		DefaultAction: seccomp.ActErrno(1),
		BadArchAction: seccomp.ActErrno(1),
		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
		Rules: []seccomp.Rule{
			{Syscall: "read", Action: seccomp.ActAllow},
			{Syscall: "ptrace", Action: seccomp.ActKillProcess},
		},
	}
	out, err := yamlprofile.MarshalGoSeccomp(p, yamlprofile.GoSeccompEncodeOptions{Bare: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Print(string(out))
	// Output:
	// default_action: errno
	// syscalls:
	//   - action: kill_process
	//     names:
	//       - ptrace
	//   - action: allow
	//     names:
	//       - read
}
