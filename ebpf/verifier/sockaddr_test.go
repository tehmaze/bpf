package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSockAddrSocket checks bpf_sock_addr.sk, a socket pointer that is
// never NULL and holds no reference.
func TestSockAddrSocket(t *testing.T) {
	const sk = 64 // offsetof(struct bpf_sock_addr, sk)
	prog := func(body ...ebpf.Instruction) []ebpf.Instruction {
		out := append([]ebpf.Instruction{ebpf.LdxDW(r2, r1, sk)}, body...)
		return append(out, ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	}
	for _, tc := range []struct {
		name   string
		insns  []ebpf.Instruction
		kernel bpf.KernelVersion
		want   string
	}{
		{name: "family read without a NULL check", insns: prog(ebpf.LdxW(r3, r2, 4))},
		{name: "family write", insns: prog(ebpf.StW(r2, 4, 0)), want: "invalid sock access off=4 size=4"},
		{name: "release", insns: prog(ebpf.Mov64Reg(r1, r2), ebpf.CallImm(86)), want: "must be referenced"},
		{name: "Linux 4.19", insns: prog(), kernel: bpf.KernelVersion{Major: 4, Minor: 19},
			want: "invalid bpf_context access off=64 size=8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: tc.insns, Type: progs.TypeCgroupSockAddr,
				AttachType: progs.AttachCgroupInet4Connect, GPL: true}
			var opts []Option
			if tc.kernel.Major != 0 {
				opts = append(opts, WithKernel(tc.kernel))
			}
			_, err := Verify(p, opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
