package docexamples_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/seccomp/policy"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

// Example_kubernetesSPO writes a policy as the SeccompProfile resource of the
// Kubernetes Security Profiles Operator. bpf-seccomp has no output format for
// it: the Go package does.
func Example_kubernetesSPO() {
	f, err := policy.ParseFile("../../website/examples/guides/kubernetes/app.yaml", policy.ParseOptions{})
	if err != nil {
		log.Fatal(err)
	}

	// An empty target compiles for every architecture and the newest kernel.
	c, err := f.Documents[0].Compile(policy.Target{})
	if err != nil {
		log.Fatal(err)
	}

	out, err := yamlprofile.MarshalSPO(c.Policy, "app")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Print(string(out))
	// Output:
	// apiVersion: security-profiles-operator.x-k8s.io/v1
	// kind: SeccompProfile
	// metadata:
	//   name: app
	// spec:
	//   defaultAction: SCMP_ACT_ALLOW
	//   architectures:
	//     - SCMP_ARCH_X86_64
	//     - SCMP_ARCH_X32
	//     - SCMP_ARCH_X86
	//     - SCMP_ARCH_AARCH64
	//     - SCMP_ARCH_ARM
	//     - SCMP_ARCH_RISCV64
	//   syscalls:
	//     - names:
	//         - fsconfig
	//         - fsmount
	//         - fsopen
	//         - fspick
	//         - kexec_file_load
	//         - kexec_load
	//         - listmount
	//         - mount
	//         - mount_setattr
	//         - move_mount
	//         - open_tree
	//         - pivot_root
	//         - reboot
	//         - statmount
	//         - swapoff
	//         - swapon
	//         - umount
	//         - umount2
	//       action: SCMP_ACT_ERRNO
	//     - names:
	//         - personality
	//       action: SCMP_ACT_ERRNO
	//       args:
	//         - index: 0
	//           value: 0
	//           op: SCMP_CMP_NE
}
