package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSocketPointers covers the socket pointers that __sk_buff.sk,
// bpf_sk_fullsock and bpf_tcp_sock hand out.
func TestSocketPointers(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	// withSk loads __sk_buff.sk into R6, returns when it is null and runs
	// body otherwise.
	withSk := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, skbSk), ebpf.JneImm(r6, 0, 2), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
			a.Emit(body...)
			a.Emit(ebpf.Mov64Imm(r0, 1), ebpf.Exit())
		}
	}
	// via calls helper h on the socket in R6 and runs body with the
	// null-checked result in R0.
	via := func(h int32, body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return withSk(append([]ebpf.Instruction{ebpf.Mov64Reg(r1, r6), ebpf.CallImm(h),
			ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 1), ebpf.Exit()}, body...)...)
	}
	fullsock := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) { return via(helperSkFullsock, body...) }
	tcpSock := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) { return via(helperTCPSock, body...) }
	// sameSk loads __sk_buff.sk twice, null-checks the second copy and
	// reads through the first where the two are equal.
	sameSk := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r6, r1, skbSk), ebpf.LdxDW(r7, r1, skbSk), ebpf.JneImm(r7, 0, 2), ebpf.Mov64Imm(r0, 1),
			ebpf.Exit(), ebpf.JeqReg(r6, r7, 2), ebpf.Mov64Imm(r0, 1), ebpf.Exit(), ebpf.LdxW(r0, r6, 4), ebpf.Exit())
	}
	// sockMapUpdate stores the socket as the value of key 0 of a sockmap.
	sockMapUpdate := withSk(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 6), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
		ebpf.Mov64Reg(r3, r6), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(2))
	for _, tc := range []struct {
		name   string
		prog   func(a *ebpf.Assembler)
		opts   []Option
		want   string
		unimpl bool
	}{
		{name: "no null check", want: "R6 invalid mem access 'sock_common_or_null'", prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdxDW(r6, r1, skbSk), ebpf.LdxW(r0, r6, 4), ebpf.Exit())
		}},
		{name: "field before 5.1", opts: []Option{v(4, 19)}, want: "invalid bpf_context access off=168", prog: withSk()},
		{name: "family of the common part", prog: withSk(ebpf.LdxW(r2, r6, 4))},
		{name: "type of the common part", want: "R6 invalid sock_common access off=8 size=4", prog: withSk(ebpf.LdxW(r2, r6, 8))},
		{name: "store", want: "R6 cannot write into sock_common",
			prog: withSk(ebpf.Mov64Imm(r2, 0), ebpf.StxW(r6, r2, 4))},
		{name: "arithmetic", want: "pointer arithmetic on sock_common prohibited", prog: withSk(ebpf.Add64Imm(r6, 4))},
		{name: "release", want: "must be referenced", prog: withSk(ebpf.Mov64Reg(r1, r6), ebpf.CallImm(helperSkRelease))},
		{name: "full socket before its null check", want: "R0 invalid mem access 'sock_or_null'",
			prog: withSk(ebpf.Mov64Reg(r1, r6), ebpf.CallImm(helperSkFullsock), ebpf.LdxW(r2, r0, 8))},
		{name: "full socket of a pointer that may be null", want: "R1 type=sock_common_or_null expected=sock_common",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.LdxDW(r1, r1, skbSk), ebpf.CallImm(helperSkFullsock), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
			}},
		{name: "type of a full socket", prog: fullsock(ebpf.LdxW(r2, r0, 8))},
		{name: "narrow load of protocol", prog: fullsock(ebpf.LdxB(r2, r0, 13))},
		{name: "narrow load of an address", prog: fullsock(ebpf.LdxH(r2, r0, 58))},
		{name: "narrow load of mark", unimpl: true, prog: fullsock(ebpf.LdxB(r2, r0, 16))},
		{name: "dst_port", prog: fullsock(ebpf.LdxH(r2, r0, 48))},
		{name: "second byte of dst_port", prog: fullsock(ebpf.LdxB(r2, r0, 49))},
		{name: "word of dst_port", prog: fullsock(ebpf.LdxW(r2, r0, 48))},
		{name: "padding after dst_port", want: "R0 invalid sock access off=50 size=2", prog: fullsock(ebpf.LdxH(r2, r0, 50))},
		{name: "rx_queue_mapping", opts: []Option{v(5, 10)}, prog: fullsock(ebpf.LdxW(r2, r0, 76))},
		{name: "rx_queue_mapping on 5.4", opts: []Option{v(5, 4)}, want: "invalid sock access off=76",
			prog: fullsock(ebpf.LdxW(r2, r0, 76))},
		{name: "past the end", want: "R0 invalid sock access off=80 size=4", prog: fullsock(ebpf.LdxW(r2, r0, 80))},
		{name: "unaligned", want: "R0 invalid sock access off=6 size=4", prog: fullsock(ebpf.LdxW(r2, r0, 6))},
		{name: "snd_cwnd", prog: tcpSock(ebpf.LdxW(r2, r0, 0))},
		{name: "bytes_acked", prog: tcpSock(ebpf.LdxDW(r2, r0, 88))},
		{name: "half of bytes_acked", unimpl: true, prog: tcpSock(ebpf.LdxW(r2, r0, 88))},
		{name: "8 bytes of a 32-bit tcp_sock field", want: "R0 invalid tcp_sock access off=96 size=8",
			prog: tcpSock(ebpf.LdxDW(r2, r0, 96))},
		{name: "tcp_sock field newer than 5.4", opts: []Option{v(5, 4)}, unimpl: true, prog: tcpSock(ebpf.LdxW(r2, r0, 96))},
		{name: "equal to a checked pointer", opts: []Option{v(6, 6)}, prog: sameSk},
		{name: "equal to a checked pointer on 6.1", opts: []Option{v(6, 1)},
			want: "R6 invalid mem access 'sock_common_or_null'", prog: sameSk},
		{name: "socket map value", opts: []Option{v(5, 10)}, prog: sockMapUpdate},
		{name: "socket map value on 5.4", opts: []Option{v(5, 4)}, want: "R3 type=sock_common expected=", prog: sockMapUpdate},
		{name: "socket map value on 7.3", opts: []Option{v(7, 3)}, want: "cannot pass map_type 15 into func map_update_elem#2", prog: sockMapUpdate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := append(testMaps(), MapSpec{Name: "socks", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 8, MaxEntries: 1})
			p := &Program{Instructions: build(t, tc.prog), Type: progs.TypeSchedCLS, Maps: ms, GPL: true}
			_, err := Verify(p, tc.opts...)
			switch {
			case tc.unimpl:
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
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
