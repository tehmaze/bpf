package docexamples_test

import (
	"fmt"
	"log"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// socketVerdict compiles the first policy of a file for x86_64 and returns
// the verdict it gives to socket(family, ...), with the family as the whole
// 64-bit register.
func socketVerdict(path string, family uint64) seccomp.Action {
	f, err := policy.ParseFile(path, policy.ParseOptions{})
	if err != nil {
		log.Fatal(err)
	}

	c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{"x86_64"}})
	if err != nil {
		log.Fatal(err)
	}

	nr, _ := seccomp.ArchX86_64.Syscall("socket")
	d := &seccomp.Data{
		NR:   nr,
		Arch: seccomp.ArchX86_64.AuditArch(),
		Args: [6]uint64{family},
	}

	return c.Policy.Evaluate(seccomp.ArchX86_64, d)
}

// A deny rule on the family of socket compares the 32 bits the kernel reads,
// so socket(0x100000001, ...), which the kernel treats as AF_UNIX, is denied
// too. With width: 64 the rule compares the whole register and lets it
// through.
func Example_widthBypass() {
	const (
		unix       = 1
		unixHidden = 0x1_0000_0001
	)

	for _, path := range []string{
		"../../docs/pages/examples/concepts/width-default.yaml",
		"../../docs/pages/examples/concepts/width-64.yaml",
	} {
		fmt.Printf("%s\n", path[len("../../docs/pages/examples/concepts/"):])
		fmt.Printf("  socket(%#x) = %v\n", uint64(unix), socketVerdict(path, unix))
		fmt.Printf("  socket(%#x) = %v\n", uint64(unixHidden), socketVerdict(path, unixHidden))
	}

	// Output:
	// width-default.yaml
	//   socket(0x1) = ERRNO(97)
	//   socket(0x100000001) = ERRNO(97)
	// width-64.yaml
	//   socket(0x1) = ERRNO(97)
	//   socket(0x100000001) = ALLOW
}
