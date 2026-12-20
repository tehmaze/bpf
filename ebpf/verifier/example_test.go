package verifier_test

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// A program that returns r2 before anything was stored in it passes the
// structural checks of ebpf.New, but the kernel would refuse it. With the
// tracking verifier, ebpf.New refuses it too. A program of a type whose
// rules the verifier does not have yet still loads, and VM.Unverified says
// why it was not judged.
func ExampleChecker() {
	bad := []ebpf.Instruction{ebpf.Mov64Reg(ebpf.R0, ebpf.R2), ebpf.Exit()}
	_, err := ebpf.New(bad, ebpf.WithProgramType(progs.TypeSocketFilter), ebpf.WithVerifier(verifier.New()))
	fmt.Println(err)

	ok := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	vm, err := ebpf.New(ok, ebpf.WithProgramType(progs.TypeRawTracepoint), ebpf.WithVerifier(verifier.New()))
	if err != nil {
		panic(err)
	}
	fmt.Println(errors.Is(vm.Unverified(), ebpf.ErrNotVerified))
	// Output:
	// insn 0: R2 !read_ok
	// true
}
