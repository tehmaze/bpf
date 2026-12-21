//go:build fixtures

package ebpf

// Regenerate the eBPF fixtures with
//
//	go generate -tags fixtures ./...
//
// run from the module root; see ../gen_fixtures.go. The xdp goldens are
// derived from ../testdata/pcap (the root testdata directory, not this one),
// which the root directive writes first: go generate visits the root package
// before ebpf.
//
// clang and compute need LLVM with the BPF target (found by
// scripts/lib/tools.sh, or set LLVM_BIN, BPF_CC) and a host C compiler; xdp
// also needs tshark; conformance needs network access to fetch its pinned
// commit; opcodes needs llvm-mc and llvm-objdump, and reads the lines that
// gen.go writes; kernel needs network access to the Linux sources and bcc
// (see its gen.sh).
//go:generate sh testdata/clang/gen.sh
//go:generate sh testdata/compute/gen.sh
//go:generate sh testdata/xdp/gen.sh
//go:generate sh testdata/conformance/gen.sh
//go:generate sh testdata/opcodes/gen.sh
//go:generate sh testdata/kernel/gen.sh
//go:generate sh testdata/asm/gen.sh
