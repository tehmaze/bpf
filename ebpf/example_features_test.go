package ebpf_test

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/features"
)

// Check a program against the oldest kernel it must run on. WithFeatures
// takes any [features.Set]; Mainline builds the one of a release.
func ExampleWithFeatures() {
	prog := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.AtomicLoadAcq64(ebpf.R1, ebpf.R10, -8), // load-acquire, Linux 6.15
		ebpf.Exit(),
	}
	for _, v := range []string{"6.12", "6.15"} {
		kernel, _ := bpf.ParseKernelVersion(v)
		err := ebpf.Validate(prog, ebpf.WithFeatures(features.Mainline(kernel)))
		fmt.Println(v, errors.Is(err, ebpf.ErrUnsupportedByKernel), err)
	}
	// Output:
	// 6.12 true pc 1: ebpf: unsupported by the target kernel: atomic load-acquire and store-release requires kernel 6.15 (target 6.12)
	// 6.15 false <nil>
}

// A set that a probe or a profile made can answer per program type. Here a
// set that has bpf_ktime_get_ns for kprobes but not for socket filters.
func ExampleWithProgramType() {
	b := features.NewBuilder("custom")
	b.SetProgramType(progs.TypeSocketFilter, features.Present)
	b.SetProgramType(progs.TypeKprobe, features.Present)
	b.SetHelper(ebpf.HelperKtimeGetNS, features.Present)
	b.SetProgramHelper(progs.TypeSocketFilter, ebpf.HelperKtimeGetNS, features.Absent)
	fs := b.Set()

	prog := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.CallImm(ebpf.HelperKtimeGetNS),
		ebpf.Exit(),
	}
	for _, t := range []progs.Type{progs.TypeKprobe, progs.TypeSocketFilter} {
		err := ebpf.Validate(prog, ebpf.WithFeatures(fs), ebpf.WithProgramType(t))
		fmt.Println(t, err)
	}
	// Output:
	// kprobe <nil>
	// socket_filter pc 1: ebpf: unsupported by the target kernel: helper bpf_ktime_get_ns is not callable from socket_filter on custom
}

// WithStrictFeatures also rejects what the set does not know. The helper IDs
// that the tables do not name are Unknown in a mainline set.
func ExampleWithStrictFeatures() {
	kernel, _ := bpf.ParseKernelVersion("6.1")
	fs := features.Mainline(kernel)
	set := ebpf.NewHelperSet()
	set.Register(399, func(*ebpf.Call) (uint64, error) { return 0, nil })
	prog := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.CallImm(399),
		ebpf.Exit(),
	}
	fmt.Println(ebpf.Validate(prog, ebpf.WithHelpers(set), ebpf.WithFeatures(fs)))
	fmt.Println(ebpf.Validate(prog, ebpf.WithHelpers(set), ebpf.WithFeatures(fs), ebpf.WithStrictFeatures()))
	// Output:
	// <nil>
	// pc 1: ebpf: unsupported by the target kernel: helper 399 was not measured on mainline-6.1
}
