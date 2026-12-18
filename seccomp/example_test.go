package seccomp_test

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// allowlist allows read(2) (nr 0 on x86-64) and fails every other system
// call with EPERM.
func allowlist() []cbpf.RawInstruction {
	raw, err := cbpf.Assemble([]cbpf.Instruction{
		cbpf.LoadAbsolute{Off: 0, Size: 4}, // seccomp_data.nr
		cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 0, SkipFalse: 1},
		cbpf.RetConstant{Val: uint32(seccomp.ActAllow)},
		cbpf.RetConstant{Val: uint32(seccomp.ActErrno(1))},
	})
	if err != nil {
		panic(err)
	}
	return raw
}

// ValidateFilter applies the kernel's extra rules for seccomp filters: only
// aligned 32-bit loads from the 64-byte seccomp_data are allowed.
func ExampleValidateFilter() {
	fmt.Println(seccomp.ValidateFilter(allowlist()))

	bad, _ := cbpf.Assemble([]cbpf.Instruction{
		cbpf.LoadAbsolute{Off: 0, Size: 2}, // 16-bit load: not allowed
		cbpf.RetConstant{Val: uint32(seccomp.ActAllow)},
	})
	err := seccomp.ValidateFilter(bad)
	fmt.Println(errors.Is(err, bpf.ErrInvalidInstruction))
	// Output:
	// <nil>
	// true
}

func ExampleFilter_Run() {
	f, err := seccomp.NewFilter(allowlist(), binary.LittleEndian)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, nr := range []int32{0, 59} {
		a, _ := f.Run(&seccomp.Data{NR: nr})
		switch a.Kind() {
		case seccomp.ActAllow:
			fmt.Printf("nr %d: allow\n", nr)
		case seccomp.ActErrnoBase:
			fmt.Printf("nr %d: errno %d\n", nr, a.Data())
		}
	}
	// Output:
	// nr 0: allow
	// nr 59: errno 1
}

// ParseOCIStrict catches a misspelt key that ParseOCI ignores. Here "agrs"
// would drop the condition on openat's flags and allow every openat.
func ExampleParseOCIStrict() {
	profile := []byte(`{
	  "defaultAction": "SCMP_ACT_ERRNO",
	  "architectures": ["SCMP_ARCH_X86_64"],
	  "syscalls": [{
	    "names": ["openat"],
	    "action": "SCMP_ACT_ALLOW",
	    "agrs": [{"index": 2, "value": 3, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]
	  }]
	}`)

	p, _ := seccomp.ParseOCI(profile)
	fmt.Println("lenient conditions:", len(p.Rules[0].Conds))

	_, err := seccomp.ParseOCIStrict(profile)
	fmt.Println(err)
	// Output:
	// lenient conditions: 0
	// seccomp: parsing OCI profile: syscalls[0].agrs: unknown key
}
