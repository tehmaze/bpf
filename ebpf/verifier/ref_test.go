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

// Helper IDs of the socket lookups and of the ring buffer discard.
const (
	hSkLookupTCP = 84
	hRingDiscard = 133
)

// TestReferences covers the references that socket lookups and ring buffer
// reservations take, and their release.
func TestReferences(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	lookupSk := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r1, r6),
			ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16), ebpf.Mov64Imm(r3, 12), ebpf.Mov64Imm(r4, 0),
			ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hSkLookupTCP), ebpf.Mov64Reg(r7, r0))
	}
	// withSock looks up a socket into R7, returns when there is none and
	// runs body otherwise.
	withSock := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			lookupSk(a)
			a.Emit(ebpf.JneImm(r7, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			a.Emit(body...)
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	release := []ebpf.Instruction{ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease)}
	then := func(a []ebpf.Instruction, b ...ebpf.Instruction) []ebpf.Instruction {
		return append(append([]ebpf.Instruction(nil), a...), b...)
	}
	// reserve reserves 8 bytes of the ring buffer into R0, returns when
	// that fails and runs body otherwise.
	reserve := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.LdMapFD(r1, 3), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hRingReserv),
				ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			a.Emit(body...)
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	// sockMapLookup looks up key 0 of the socket map, returns when it is
	// absent and runs body with the socket in R0 otherwise.
	sockMapLookup := func(body ...ebpf.Instruction) func(a *ebpf.Assembler) {
		return func(a *ebpf.Assembler) {
			a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 6), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
				ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			a.Emit(body...)
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
	}
	for _, tc := range []struct {
		name   string
		prog   func(a *ebpf.Assembler)
		opts   []Option
		typ    progs.Type
		want   string
		unimpl bool
	}{
		{name: "release", prog: withSock(release...)},
		// An unprivileged program has nothing readable left of a pointer
		// it released.
		{name: "returned after release", typ: progs.TypeSocketFilter, opts: []Option{WithUnprivileged()},
			want: "R6 !read_ok", prog: reserve(ebpf.Mov64Reg(r6, r0), ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0),
				ebpf.CallImm(hRingSubmit), ebpf.Mov64Reg(r0, r6))},
		{name: "leak", want: "Unreleased reference", prog: withSock()},
		// A socket that passed its null check is not null again.
		{name: "second null check", opts: []Option{v(5, 10)},
			prog: withSock(ebpf.JeqImm(r7, 0, 2), ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease))},
		{name: "second null check on 5.4", opts: []Option{v(5, 4)}, want: "Unreleased reference",
			prog: withSock(ebpf.JeqImm(r7, 0, 2), ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease))},
		{name: "release before the null check", want: "R1 type=sock_or_null expected=sock_common",
			prog: func(a *ebpf.Assembler) {
				lookupSk(a)
				a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkRelease), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			}},
		{name: "release twice", want: "R1 type=scalar expected=sock_common", prog: withSock(then(release, release...)...)},
		{name: "use after release", want: "R7 invalid mem access 'scalar'",
			prog: withSock(then(release, ebpf.LdxW(r2, r7, 4))...)},
		{name: "spilled copy after release", want: "R2 invalid mem access 'scalar'",
			prog: withSock(then(append([]ebpf.Instruction{ebpf.StxDW(r10, r7, -24)}, release...),
				ebpf.LdxDW(r2, r10, -24), ebpf.LdxW(r3, r2, 4))...)},
		{name: "release through a cast", prog: withSock(ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperTCPSock),
			ebpf.JeqImm(r0, 0, 3), ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkRelease), ebpf.JA(2),
			ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease))},
		{name: "cast that finds nothing", want: "Unreleased reference", prog: withSock(ebpf.Mov64Reg(r1, r7),
			ebpf.CallImm(helperTCPSock), ebpf.JeqImm(r0, 0, 2), ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkRelease))},
		{name: "listener of a referenced socket", want: "must be referenced", prog: withSock(ebpf.Mov64Reg(r1, r7),
			ebpf.CallImm(helperGetListenerSock), ebpf.JeqImm(r0, 0, 2), ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkRelease))},
		{name: "tail call", want: "tail_call would lead to reference leak",
			prog: withSock(ebpf.Mov64Reg(r1, r6), ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall))},
		{name: "legacy packet load", want: "cannot be mixed with socket references", prog: withSock(ebpf.LdAbsB(0))},
		// The subprogram reads a register it never set, which matters only
		// if the call is followed.
		{name: "call", unimpl: true, prog: func(a *ebpf.Assembler) {
			withSock(ebpf.CallRel(2))(a)
			a.Emit(ebpf.Mov64Reg(r0, r9), ebpf.Exit())
		}},
		{name: "subprogram returns a reference", unimpl: true, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			lookupSk(a)
			a.Emit(ebpf.Exit())
		}},
		// Two paths meet with R8 holding the looked-up socket on one and an
		// unreferenced full socket on the other; only the first may be
		// released, so the second must not be pruned.
		{name: "paths that differ in a reference", want: "must be referenced", prog: withSock(
			ebpf.CallImm(hKtime), ebpf.JeqImm(r0, 0, 2), ebpf.Mov64Reg(r8, r7), ebpf.JA(14),
			ebpf.LdxDW(r1, r6, skbSk), ebpf.JneImm(r1, 0, 4),
			ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.CallImm(helperSkFullsock), ebpf.JneImm(r0, 0, 4),
			ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Reg(r8, r0), ebpf.Mov64Imm(r0, 0),
			ebpf.Mov64Reg(r1, r8), ebpf.CallImm(helperSkRelease))},
		{name: "ring buffer submit", prog: reserve(ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingSubmit))},
		{name: "ring buffer discard", prog: reserve(ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingDiscard))},
		{name: "ring buffer leak", want: "Unreleased reference", prog: reserve()},
		{name: "ring buffer submit twice", want: "R1 type=scalar", prog: reserve(ebpf.Mov64Reg(r6, r0),
			ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingSubmit),
			ebpf.Mov64Reg(r1, r6), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(hRingSubmit))},
		{name: "socket map lookup", opts: []Option{v(5, 10)},
			prog: sockMapLookup(ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkRelease))},
		{name: "socket map lookup leak", opts: []Option{v(5, 10)}, want: "Unreleased reference", prog: sockMapLookup()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := append(testMaps(), MapSpec{Name: "socks", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 8, MaxEntries: 1})
			typ := tc.typ
			if typ == progs.TypeUnspec {
				typ = progs.TypeSchedCLS
			}
			p := &Program{Instructions: build(t, tc.prog), Type: typ, Maps: ms, GPL: true}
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
