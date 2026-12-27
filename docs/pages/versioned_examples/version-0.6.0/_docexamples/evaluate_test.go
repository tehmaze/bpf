package docexamples_test

import (
	"fmt"
	"log"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// Example_evaluate parses a policy, compiles it for x86_64 and asks what the
// filter does with a few calls, without installing anything.
func Example_evaluate() {
	file, err := policy.ParseFile("../../docs/pages/examples/testing/socket-guard.yaml", policy.ParseOptions{})
	if err != nil {
		log.Fatal(err)
	}

	if diags := file.Validate(policy.Target{}); diags.HasErrors() {
		log.Fatal(diags)
	}

	compiled, err := file.Documents[0].Compile(policy.Target{})
	if err != nil {
		log.Fatal(err)
	}

	arch := seccomp.ArchX86_64

	// call asks for the verdict on one call with its arguments.
	call := func(name string, args ...uint64) {
		nr, ok := arch.Syscall(name)
		if !ok {
			log.Fatalf("no system call %q on %s", name, arch)
		}

		d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}
		copy(d.Args[:], args)

		var shown []string
		for _, a := range args {
			shown = append(shown, fmt.Sprintf("%#x", a))
		}

		fmt.Printf("%s(%s) = %v\n", name, strings.Join(shown, ", "), compiled.Policy.Evaluate(arch, d))
	}

	const afPacket, afInet = 17, 2

	call("read", 0)
	call("sethostname")

	// Both sides of the condition on socket's first argument.
	call("socket", afInet)
	call("socket", afPacket)

	// The kernel reads the family as an int and ignores the upper half of
	// the register, so the rule has to catch the same call with bits set
	// there.
	call("socket", 1<<32|afPacket)
	call("socket", 1<<32|afInet)

	// Output:
	// read(0x0) = ALLOW
	// sethostname() = ERRNO(1)
	// socket(0x2) = ALLOW
	// socket(0x11) = ERRNO(97)
	// socket(0x100000011) = ERRNO(97)
	// socket(0x100000002) = ALLOW
}
