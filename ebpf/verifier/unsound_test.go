package verifier

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// unsoundCase is a small program the kernel rejects (or accepts, when want
// is empty) and the walk must judge the same way.
type unsoundCase struct {
	name   string
	typ    progs.Type
	attach progs.AttachType
	kernel string
	flags  uint32
	prog   func(a *ebpf.Assembler)
	maps   []MapSpec
	want   string
	kind   Kind
}

func kernelOf(t *testing.T, s string) bpf.KernelVersion {
	t.Helper()
	var v bpf.KernelVersion
	var maj, min int
	if _, err := fmt.Sscanf(s, "%d.%d", &maj, &min); err != nil {
		t.Fatalf("bad kernel %q", s)
	}
	v.Major, v.Minor = uint16(maj), uint16(min)
	return v
}

func runUnsound(t *testing.T, cases []unsoundCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{
				Instructions: build(t, tc.prog), Type: tc.typ, AttachType: tc.attach,
				Maps: testMaps(), GPL: true, Flags: tc.flags,
			}
			if tc.maps != nil {
				p.Maps = tc.maps
			}
			// The cases test rules of single program types, some of which
			// Verify does not judge as a whole yet.
			opts := []Option{withAnyProgramType()}
			if tc.kernel != "" {
				opts = append(opts, WithKernel(kernelOf(t, tc.kernel)))
			}
			_, err := Verify(p, opts...)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted, want rejection %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, want it to contain %q", err, tc.want)
			}
			var e *Error
			if errors.As(err, &e) && e.Kind != tc.kind {
				t.Fatalf("kind %v, want %v", e.Kind, tc.kind)
			}
		})
	}
}

func retConst(v int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, v), ebpf.Exit()) }
}

func TestReturnValueRange(t *testing.T) {
	retCtx := func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Reg(r0, r1), ebpf.Exit()) }
	retUnknown := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r0, r10, -8), ebpf.Exit())
	}
	retMasked := func(mask int32) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, mask), ebpf.Exit())
		}
	}
	ret := "At program exit the register R0"
	runUnsound(t, []unsoundCase{
		{name: "cgroup_sock returns 1", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate, prog: retConst(1)},
		{name: "cgroup_sock returns 2", typ: progs.TypeCgroupSock, attach: progs.AttachCgroupInetSockCreate, prog: retConst(2),
			want: ret + " has smin=2 smax=2 should have been in [0, 1]", kind: KindReturn},
		{name: "cgroup_sock returns -1", typ: progs.TypeCgroupSock, prog: retConst(-1), want: ret, kind: KindReturn},
		{name: "cgroup_sock returns the context", typ: progs.TypeCgroupSock, prog: retCtx,
			want: ret + " is not a known value (ctx)", kind: KindReturn},
		{name: "cgroup_sock returns an unknown value", typ: progs.TypeCgroupSock, prog: retUnknown, want: ret, kind: KindReturn},
		{name: "cgroup_sock returns a masked value", typ: progs.TypeCgroupSock, prog: retMasked(1)},
		{name: "cgroup_sock returns a value masked to 3", typ: progs.TypeCgroupSock, prog: retMasked(3), want: ret, kind: KindReturn},
		{name: "cgroup_sock returns a value masked to 3 on 5.4", typ: progs.TypeCgroupSock, kernel: "5.4", prog: retMasked(3), want: ret, kind: KindReturn},
		{name: "cgroup_skb ingress returns 2", typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetIngress, prog: retConst(2), want: ret, kind: KindReturn},
		{name: "cgroup_skb egress returns 3 on 6.1", typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetEgress, kernel: "6.1", prog: retConst(3)},
		{name: "cgroup_skb egress returns 4", typ: progs.TypeCgroupSKB, attach: progs.AttachCgroupInetEgress, prog: retConst(4), want: ret, kind: KindReturn},
		{name: "cgroup_sysctl returns 2", typ: progs.TypeCgroupSysctl, prog: retConst(2), want: ret, kind: KindReturn},
		{name: "cgroup_device returns 1", typ: progs.TypeCgroupDevice, prog: retConst(1)},
		{name: "cgroup_sockopt returns 2", typ: progs.TypeCgroupSockopt, prog: retConst(2), want: ret, kind: KindReturn},
		{name: "sk_lookup returns 2", typ: progs.TypeSKLookup, prog: retConst(2), want: ret, kind: KindReturn},
		{name: "netfilter returns 2", typ: progs.TypeNetfilter, prog: retConst(2), want: ret, kind: KindReturn},
		{name: "bind4 returns 3 on 6.1", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Bind, kernel: "6.1", prog: retConst(3)},
		{name: "bind4 returns 3 on 5.10", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Bind, kernel: "5.10", prog: retConst(3),
			want: ret, kind: KindReturn},
		{name: "bind6 returns 4", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Bind, prog: retConst(4),
			want: ret + " has smin=4 smax=4 should have been in [0, 3]", kind: KindReturn},
		{name: "connect4 returns 2", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Connect, prog: retConst(2), want: ret, kind: KindReturn},
		{name: "sendmsg6 returns 0", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP6Sendmsg, prog: retConst(0)},
		{name: "recvmsg4 returns 0", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP4Recvmsg, prog: retConst(0),
			want: ret + " has smin=0 smax=0 should have been in [1, 1]", kind: KindReturn},
		{name: "recvmsg4 returns 1", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupUDP4Recvmsg, prog: retConst(1)},
		{name: "getpeername6 returns 0", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet6Getpeername, prog: retConst(0), want: ret, kind: KindReturn},
		{name: "getsockname4 returns 1", typ: progs.TypeCgroupSockAddr, attach: progs.AttachCgroupInet4Getsockname, prog: retConst(1)},
		{name: "socket filter may return anything", typ: progs.TypeSocketFilter, prog: retConst(1234)},
	})
}

func callHelperThenExit(id int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) { a.Emit(ebpf.CallImm(id), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }
}

func TestHelperRestrictedByProgramType(t *testing.T) {
	const (
		ktimeCoarse = 160
		sockCookie  = 46
	)
	denied := "program of this type cannot use helper"
	runUnsound(t, []unsoundCase{
		{name: "coarse clock in a kprobe", typ: progs.TypeKprobe, prog: callHelperThenExit(ktimeCoarse), want: denied, kind: KindHelper},
		{name: "coarse clock in a tracepoint", typ: progs.TypeTracepoint, prog: callHelperThenExit(ktimeCoarse), want: denied, kind: KindHelper},
		{name: "coarse clock in a raw tracepoint", typ: progs.TypeRawTracepoint, prog: callHelperThenExit(ktimeCoarse), want: denied, kind: KindHelper},
		{name: "coarse clock in a perf event", typ: progs.TypePerfEvent, prog: callHelperThenExit(ktimeCoarse), want: denied, kind: KindHelper},
		{name: "coarse clock in a socket filter", typ: progs.TypeSocketFilter, prog: callHelperThenExit(ktimeCoarse)},
		{name: "socket cookie in cgroup_sock on 5.4", typ: progs.TypeCgroupSock, kernel: "5.4", prog: callHelperThenExit(sockCookie), want: denied, kind: KindHelper},
		{name: "socket cookie in cgroup_sock on 6.1", typ: progs.TypeCgroupSock, kernel: "6.1", prog: callHelperThenExit(sockCookie)},
	})
}

func TestSignExtendingContextLoad(t *testing.T) {
	// A sign-extending load of struct xdp_md.data: the field is a packet
	// pointer, which sign extension would turn into a number.
	ldxsData := func(a *ebpf.Assembler) { a.Emit(ebpf.LdxsW(r2, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }
	ldxData := func(a *ebpf.Assembler) { a.Emit(ebpf.LdxW(r2, r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }
	ldxsIfindex := func(a *ebpf.Assembler) { a.Emit(ebpf.LdxsW(r2, r1, 12), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }
	runUnsound(t, []unsoundCase{
		{name: "xdp data zero-extended", typ: progs.TypeXDP, prog: ldxData},
		{name: "xdp data sign-extended", typ: progs.TypeXDP, prog: ldxsData,
			want: "invalid bpf_context access off=0 size=4", kind: KindContext},
		{name: "xdp scalar field sign-extended", typ: progs.TypeXDP, prog: ldxsIfindex},
	})
}

func TestAlignment(t *testing.T) {
	stackW := func(off int16) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) { a.Emit(ebpf.StW(r10, off, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }
	}
	mapW := func(off int16) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			lookup(a, 0)
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.StW(r0, off, 1))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	xadd := func(off int16) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			lookup(a, 0)
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.Mov64Imm(r1, 1), ebpf.AtomicAdd32(r0, r1, off))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	mis := "misaligned"
	runUnsound(t, []unsoundCase{
		{name: "aligned stack word", typ: progs.TypeSocketFilter, prog: stackW(-8)},
		{name: "misaligned stack word", typ: progs.TypeSocketFilter, prog: stackW(-6), want: mis + " stack access", kind: KindMemAccess},
		{name: "misaligned map value word", typ: progs.TypeSocketFilter, prog: mapW(2)},
		{name: "misaligned map value word, strict", typ: progs.TypeSocketFilter, flags: FlagStrictAlignment, prog: mapW(2), want: mis + " value access", kind: KindMemAccess},
		{name: "misaligned map value word, strict but any", typ: progs.TypeSocketFilter, flags: FlagStrictAlignment | FlagAnyAlignment, prog: mapW(2)},
		{name: "misaligned atomic on a map value", typ: progs.TypeSocketFilter, flags: FlagAnyAlignment, prog: xadd(2), want: mis + " value access", kind: KindMemAccess},
		{name: "aligned atomic on a map value", typ: progs.TypeSocketFilter, prog: xadd(4)},
	})
}

func TestLegacyLoadWithCalls(t *testing.T) {
	ldAbs := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallRel(2), ebpf.LdAbsW(0), ebpf.Exit(), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "ld_abs with a call on 5.4", typ: progs.TypeSocketFilter, kernel: "5.4", prog: ldAbs,
			want: "cannot be mixed with bpf-to-bpf calls", kind: KindOther},
		{name: "ld_abs with a call on 6.1", typ: progs.TypeSocketFilter, kernel: "6.1", prog: ldAbs},
	})
}

func TestHelperPacketArgs(t *testing.T) {
	// bpf_skb_load_bytes into packet memory.
	loadIntoPkt := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r6, r1, 76), ebpf.LdxW(r7, r1, 80), ebpf.Mov64Reg(r3, r6), ebpf.Add64Imm(r6, 8))
		a.Jump(ebpf.JgtReg(r6, r7, 0), "out")
		a.Emit(ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r4, 4), ebpf.CallImm(26))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "skb_load_bytes into the packet", typ: progs.TypeSchedCLS, prog: loadIntoPkt,
			want: "helper access to the packet is not allowed", kind: KindMemAccess},
	})
}

func TestHelperSizeMayBeZero(t *testing.T) {
	load := func(mask int32) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.CallImm(hKtime), ebpf.And64Imm(r0, mask), ebpf.Or64Imm(r0, 0),
				ebpf.Mov64Reg(r4, r0), ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0),
				ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -16), ebpf.CallImm(26),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	runUnsound(t, []unsoundCase{
		{name: "size 0 to 7", typ: progs.TypeSocketFilter, prog: load(7), want: "invalid zero-sized read", kind: KindMemAccess},
		{name: "size 0 or 8", typ: progs.TypeSocketFilter, prog: load(0x8), want: "invalid zero-sized read", kind: KindMemAccess},
	})
}

func TestBackEdgeKinds(t *testing.T) {
	// A loop that is entered in the middle and closes by falling through.
	middle := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Instruction{Op: ebpf.OpJA, Off: 1}, ebpf.Add64Imm(r0, 1), ebpf.JltImm(r0, 4, -2), ebpf.Exit())
	}
	// The usual shape: the loop closes with a conditional jump.
	usual := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Add64Imm(r0, 1), ebpf.JltImm(r0, 4, -2), ebpf.Exit())
	}
	// A loop that is entered in the middle and closes by the fall-through
	// of a conditional jump, insn 3 to 4.
	fallThrough := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Instruction{Op: ebpf.OpJA, Off: 2}, ebpf.Add64Imm(r0, 1), ebpf.JgtImm(r0, 4, 2),
			ebpf.Mov64Reg(r1, r0), ebpf.JltImm(r0, 8, -4), ebpf.Exit())
	}
	// A loop that closes with a goto.
	gotoLoop := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Add64Imm(r0, 1), ebpf.JgtImm(r0, 4, 1), ebpf.Instruction{Op: ebpf.OpJA, Off: -3}, ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "goto loop on 5.4", typ: progs.TypeSocketFilter, kernel: "5.4", prog: gotoLoop},
		{name: "middle entry on 6.1", typ: progs.TypeSocketFilter, kernel: "6.1", prog: middle, want: "back-edge from insn", kind: KindLoop},
		{name: "middle entry on 6.6", typ: progs.TypeSocketFilter, kernel: "6.6", prog: middle},
		{name: "usual loop on 5.4", typ: progs.TypeSocketFilter, kernel: "5.4", prog: usual},
		{name: "usual loop on 4.19", typ: progs.TypeSocketFilter, kernel: "4.19", prog: usual, want: "back-edge from insn", kind: KindLoop},
		{name: "fall-through loop on 6.1", typ: progs.TypeSocketFilter, kernel: "6.1", prog: fallThrough},
		{name: "fall-through loop on 5.10", typ: progs.TypeSocketFilter, kernel: "5.10", prog: fallThrough},
		{name: "fall-through loop on 5.4", typ: progs.TypeSocketFilter, kernel: "5.4", prog: fallThrough},
		{name: "fall-through loop on 4.19", typ: progs.TypeSocketFilter, kernel: "4.19", prog: fallThrough, want: "back-edge from insn", kind: KindLoop},
	})
}

func TestSleepableMaps(t *testing.T) {
	progArray := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	array := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "syscall program with a program array on 7.3", typ: progs.TypeSyscall, kernel: "7.3", prog: progArray},
		{name: "syscall program with a program array", typ: progs.TypeSyscall, kernel: "6.12", prog: progArray, want: "Sleepable programs can only use"},
		{name: "sleepable program with a program array", typ: progs.TypeKprobe, kernel: "6.12", flags: FlagSleepable, prog: progArray, want: "Sleepable programs can only use"},
		{name: "sleepable program with an array", typ: progs.TypeKprobe, flags: FlagSleepable, prog: array},
		{name: "plain program with a program array", typ: progs.TypeSocketFilter, prog: progArray},
	})
}

func TestRingbufReservationOffset(t *testing.T) {
	reserve := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapFD(r1, 3), ebpf.Mov64Imm(r2, 16), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hRingReserv))
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
	}
	tail := func(a *ebpf.Assembler) {
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	moved := func(a *ebpf.Assembler) {
		reserve(a)
		a.Emit(ebpf.Add64Imm(r0, 8), ebpf.LdxW(r1, r0, 0))
		tail(a)
	}
	release := func(off int32) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			reserve(a)
			a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.Add64Imm(r1, off), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingSubmit))
			tail(a)
		}
	}
	runUnsound(t, []unsoundCase{
		{name: "load through a moved reservation", typ: progs.TypeSocketFilter, prog: moved, want: "dereference of modified alloc_mem ptr", kind: KindMemAccess},
		{name: "submit a moved reservation", typ: progs.TypeSocketFilter, prog: release(8), want: "must have zero offset when passed to release func", kind: KindMemAccess},
		{name: "submit the reservation", typ: progs.TypeSocketFilter, prog: release(0)},
	})
}

func TestZeroSizedVariableStackArg(t *testing.T) {
	// probe_read of size zero into a stack pointer whose offset may point
	// above the frame, from a kprobe, which may call probe_read.
	prog := func(mask int32) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.LdxW(r1, r1, 0), ebpf.And64Imm(r1, mask),
				ebpf.Add64Imm(r1, -16), ebpf.Add64Reg(r1, r10), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0),
				ebpf.CallImm(hProbeRead), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	runUnsound(t, []unsoundCase{
		{name: "offset reaches above the frame", typ: progs.TypeKprobe, prog: prog(0x3f),
			want: "invalid variable-offset", kind: KindMemAccess},
		{name: "offset stays in the frame", typ: progs.TypeKprobe, prog: prog(0x7)},
	})
}
