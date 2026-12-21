package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Helper IDs of the socket program types.
const (
	hGetsockopt        = 57
	hSetsockopt        = 49
	hSockMapUpdate     = 53
	hSockHashUpdate    = 70
	hSkSelectReuseport = 82
	hSkRelease         = 86
	hMapDeleteSock     = 3
)

// socketMaps are the maps of the socket cases: a socket map, a socket hash,
// a reuseport socket array, an array with a 4-byte value and a hash.
const (
	mSockMap = iota
	mSockHash
	mReuseport
	mArray
	mHash
)

func socketMaps() []MapSpec {
	return []MapSpec{
		{Name: "sockmap", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		{Name: "sockhash", Type: maps.TypeSockHash, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		{Name: "reuseport", Type: maps.TypeReusePortSockArray, KeySize: 4, ValueSize: 8, MaxEntries: 1},
		{Name: "array", Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1},
	}
}

// socketCase is a program of a socket program type, the kernel it is judged
// for and the verdict wanted: empty for an accepted program, "not
// implemented" for one that is not judged, else a part of the message.
type socketCase struct {
	name   string
	typ    progs.Type
	attach progs.AttachType
	kernel string
	insns  []ebpf.Instruction
	want   string
}

func runSocketCases(t *testing.T, cases []socketCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: tc.insns, Type: tc.typ, AttachType: tc.attach, Maps: socketMaps(), GPL: true}
			var opts []Option
			if tc.kernel != "" {
				opts = append(opts, WithKernel(kernelOf(t, tc.kernel)))
			}
			_, err := Verify(p, opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil:
				t.Fatalf("accepted, want %q", tc.want)
			case tc.want == "not implemented":
				if !errors.Is(err, ErrNotImplemented) {
					t.Fatalf("got %v, want ErrNotImplemented", err)
				}
			case errors.Is(err, ErrNotImplemented):
				t.Fatalf("not judged (%v), want %q", err, tc.want)
			case !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// ldx loads size bytes at off of the context into r2 and returns.
func ldx(size int, off int16) []ebpf.Instruction {
	load := map[int]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{
		1: ebpf.LdxB, 2: ebpf.LdxH, 4: ebpf.LdxW, 8: ebpf.LdxDW,
	}[size]
	return []ebpf.Instruction{load(r2, r1, off), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
}

// stx stores r2 at off of the context.
func stx(off int16) []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Imm(r2, 0), ebpf.StxW(r1, r2, off), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
}

// concat joins instruction lists.
func concat(parts ...[]ebpf.Instruction) []ebpf.Instruction {
	var out []ebpf.Instruction
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// key stores the key 0 on the stack at fp-4 and points r2 to it.
func key() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.StW(r10, -4, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4)}
}

// mapCall calls helper id with the map m in r1 and the key at fp-4 in r2; r3
// and r4 are 0, or r6 for r3 when withSock is set.
func mapCall(id int32, m int32, withSock bool) []ebpf.Instruction {
	out := append(key(), ebpf.LdMapFD(r1, m))
	if withSock {
		out = append(out, ebpf.Mov64Reg(r3, r6))
	} else {
		out = append(out, ebpf.Mov64Imm(r3, 0))
	}
	return append(out, ebpf.Mov64Imm(r4, 0), ebpf.CallImm(id))
}

// ctrl returns r0 = 0 and exit.
func ctrl() []ebpf.Instruction { return []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()} }

// sockFromCtx loads the socket pointer at off of the context into r6 and,
// when null is set, leaves the program when it is NULL.
func sockFromCtx(off int16, null bool) []ebpf.Instruction {
	out := []ebpf.Instruction{ebpf.LdxDW(r6, r1, off)}
	if null {
		out = append(out, ebpf.JneImm(r6, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	return out
}

func TestSockSKSKB(t *testing.T) {
	sk := progs.TypeSKSKB
	// packetRead bounds-checks one byte at data and reads it.
	packetRead := []ebpf.Instruction{
		ebpf.LdxW(r2, r1, 76), ebpf.LdxW(r3, r1, 80), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
		ebpf.JgtReg(r4, r3, 1), ebpf.LdxB(r5, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	}
	packetWrite := []ebpf.Instruction{
		ebpf.LdxW(r2, r1, 76), ebpf.LdxW(r3, r1, 80), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
		ebpf.JgtReg(r4, r3, 1), ebpf.StB(r2, 0, 7), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	}
	// lookupRelease is the field_bpf_sk_release selftest: a lookup in a
	// socket map, a read of the socket and its release.
	lookupRelease := func(m int32) []ebpf.Instruction {
		return concat(key(), []ebpf.Instruction{
			ebpf.LdMapFD(r1, m), ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 1), ebpf.Exit(),
			ebpf.Mov64Reg(r1, r0), ebpf.LdxW(r0, r0, 8), ebpf.CallImm(hSkRelease), ebpf.Exit(),
		})
	}
	lookupLeak := concat(key(), []ebpf.Instruction{
		ebpf.LdMapFD(r1, mSockMap), ebpf.CallImm(hMapLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	})
	runSocketCases(t, []socketCase{
		{name: "sk_skb reads the ip6 selftest words", typ: sk, insns: concat([]ebpf.Instruction{
			ebpf.LdxW(r0, r1, 28), ebpf.LdxW(r0, r1, 32), ebpf.LdxW(r0, r1, 36), ebpf.LdxW(r0, r1, 40),
			ebpf.LdxW(r0, r1, 44), ebpf.LdxW(r0, r1, 48), ebpf.LdxW(r0, r1, 52), ebpf.LdxW(r0, r1, 56), ebpf.Exit()})},
		{name: "sk_skb reads len and hash", typ: sk, insns: concat([]ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.LdxW(r2, r1, 68)}, ctrl())},
		{name: "sk_skb stores cb", typ: sk, insns: stx(48), want: "invalid bpf_context access off=48 size=4"},
		{name: "sk_skb reads the family", typ: sk, kernel: "4.19", insns: ldx(4, 88)},
		{name: "sk_skb reads napi_id", typ: sk, kernel: "4.19", insns: ldx(4, 84)},
		{name: "sk_skb reads the family byte", typ: sk, kernel: "7.3", insns: ldx(1, 91)},
		{name: "sk_skb reads the napi_id half", typ: sk, kernel: "6.1", insns: ldx(2, 86)},
		{name: "sk_skb reads remote_ip4", typ: sk, kernel: "4.19", insns: ldx(4, 92)},
		{name: "sk_skb reads local_ip4", typ: sk, kernel: "7.3", insns: ldx(4, 96)},
		{name: "sk_skb reads an ip6 word", typ: sk, kernel: "5.4", insns: ldx(4, 128)},
		{name: "sk_skb reads remote_port", typ: sk, kernel: "4.19", insns: ldx(4, 132)},
		{name: "sk_skb reads local_port half", typ: sk, kernel: "4.19", insns: ldx(2, 138)},
		{name: "sk_skb reads local_port byte", typ: sk, kernel: "7.3", insns: ldx(1, 139)},
		{name: "sk_skb reads a byte of remote_ip4", typ: sk, kernel: "7.3", insns: ldx(1, 92), want: "invalid bpf_context access off=92 size=1"},
		{name: "sk_skb reads a half of local_ip4", typ: sk, kernel: "7.3", insns: ldx(2, 96), want: "invalid bpf_context access off=96 size=2"},
		{name: "sk_skb reads a half of an ip6 word", typ: sk, kernel: "7.3", insns: ldx(2, 100), want: "invalid bpf_context access off=100 size=2"},
		{name: "sk_skb reads a double of an ip6 address", typ: sk, kernel: "7.3", insns: ldx(8, 104), want: "invalid bpf_context access off=104 size=8"},
		{name: "sk_skb reads a double of the ports", typ: sk, kernel: "7.3", insns: ldx(8, 132), want: "invalid bpf_context access off=132 size=8"},
		{name: "sk_skb reads gso_segs on 5.4", typ: sk, kernel: "5.4", insns: ldx(4, 164)},
		{name: "sk_skb reads a gso_segs byte on 6.1", typ: sk, kernel: "6.1", insns: ldx(1, 166)},
		{name: "sk_skb reads gso_segs on 4.19", typ: sk, kernel: "4.19", insns: ldx(4, 164), want: "invalid bpf_context access off=164 size=4"},
		{name: "sk_skb reads gso_size on 5.10", typ: sk, kernel: "5.10", insns: ldx(4, 176)},
		{name: "sk_skb reads a gso_size half on 7.3", typ: sk, kernel: "7.3", insns: ldx(2, 178)},
		{name: "sk_skb reads gso_size on 5.4", typ: sk, kernel: "5.4", insns: ldx(4, 176), want: "invalid bpf_context access off=176 size=4"},
		{name: "sk_skb reads the sk pointer", typ: sk, kernel: "7.3", insns: ldx(8, 168), want: "invalid bpf_context access off=168 size=8"},
		{name: "sk_skb stores the family", typ: sk, kernel: "7.3", insns: stx(88), want: "invalid bpf_context access off=88 size=4"},
		{name: "sk_skb stores gso_size", typ: sk, kernel: "7.3", insns: stx(176), want: "invalid bpf_context access off=176 size=4"},
		{name: "sk_skb reads tc_classid", typ: sk, insns: ldx(4, 72), want: "invalid bpf_context access off=72 size=4"},
		{name: "sk_skb reads data_meta", typ: sk, insns: ldx(4, 140), want: "invalid bpf_context access off=140 size=4"},
		{name: "sk_skb narrow load", typ: sk, insns: ldx(2, 28)},
		{name: "sk_skb byte load of cb", typ: sk, insns: ldx(1, 51)},
		{name: "sk_skb double load of cb", typ: sk, insns: ldx(8, 56)},
		{name: "sk_skb narrow load of mark", typ: sk, insns: ldx(2, 8), want: "invalid bpf_context access off=8 size=2"},
		{name: "sk_skb narrow load of data", typ: sk, insns: ldx(2, 76), want: "invalid bpf_context access off=76 size=2"},
		{name: "sk_skb double load across cb", typ: sk, insns: ldx(8, 64), want: "invalid bpf_context access off=64 size=8"},
		{name: "sk_skb byte store to priority", typ: sk, insns: []ebpf.Instruction{ebpf.Mov64Imm(r2, 0), ebpf.StxB(r1, r2, 32), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			want: "invalid bpf_context access off=32 size=1"},
		{name: "sk_skb stores priority", typ: sk, insns: stx(32)},
		{name: "sk_skb stores tc_index", typ: sk, insns: stx(44)},
		{name: "sk_skb stream parser", typ: sk, attach: progs.AttachSKSKBStreamParser, insns: ldx(4, 0)},
		{name: "sk_skb reads the packet", typ: sk, insns: packetRead},
		{name: "sk_skb packet read without a bounds check", typ: sk, insns: concat([]ebpf.Instruction{
			ebpf.LdxW(r2, r1, 76), ebpf.LdxB(r3, r2, 0)}, ctrl()), want: "invalid access to packet"},
		{name: "sk_skb writes the packet", typ: sk, insns: packetWrite, want: "not implemented"},
		{name: "sk_skb calls an unmodelled helper", typ: sk, insns: concat([]ebpf.Instruction{ebpf.CallImm(hSkbLoadBytes)}, ctrl()),
			want: "not implemented"},
		{name: "sk_skb calls a helper the kernel lacks", typ: sk, kernel: "6.1", insns: concat([]ebpf.Instruction{ebpf.CallImm(hProbeRead)}, ctrl()),
			want: "program of this type cannot use helper"},
		{name: "sk_skb calls the clock", typ: sk, insns: concat([]ebpf.Instruction{ebpf.CallImm(hKtime)}, ctrl())},
		{name: "sk_skb socket map lookup on 5.4", typ: sk, kernel: "5.4", insns: lookupRelease(mSockMap), want: "cannot pass map_type"},
		{name: "sk_skb socket map lookup on 5.10", typ: sk, kernel: "5.10", insns: lookupRelease(mSockMap)},
		{name: "sk_skb socket hash lookup on 7.3", typ: sk, kernel: "7.3", insns: lookupRelease(mSockHash)},
		{name: "sk_skb socket map lookup leaks the reference", typ: sk, kernel: "6.1", insns: lookupLeak, want: "Unreleased reference"},
		{name: "sk_skb socket map update", typ: sk, kernel: "6.1", insns: concat([]ebpf.Instruction{ebpf.Mov64Reg(r6, r1)},
			mapCall(hMapUpdate, mSockMap, true), ctrl()), want: "not implemented"},
		{name: "sk_skb socket map delete", typ: sk, kernel: "6.1", insns: concat(mapCall(hMapDeleteSock, mSockMap, false), ctrl()),
			want: "not implemented"},
	})
}

func TestSockSKMsg(t *testing.T) {
	msg := progs.TypeSKMsg
	packetRead := []ebpf.Instruction{
		ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r1, 8), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 8),
		ebpf.JgtReg(r4, r3, 1), ebpf.LdxB(r5, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	}
	packetWrite := []ebpf.Instruction{
		ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r1, 8), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 8),
		ebpf.JgtReg(r4, r3, 1), ebpf.StxB(r2, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	}
	// A scalar that the program returns as it loaded it: the kernel does
	// not range-check the verdict of an sk_msg program.
	retLoaded := func(off int16) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.LdxW(r0, r1, off), ebpf.Exit()}
	}
	runSocketCases(t, []socketCase{
		{name: "sk_msg family", typ: msg, insns: retLoaded(16)},
		{name: "sk_msg remote_ip4", typ: msg, insns: retLoaded(20)},
		{name: "sk_msg local_ip4", typ: msg, insns: retLoaded(24)},
		{name: "sk_msg remote_ip6", typ: msg, insns: retLoaded(40)},
		{name: "sk_msg local_ip6", typ: msg, insns: retLoaded(56)},
		{name: "sk_msg remote_port", typ: msg, insns: retLoaded(60)},
		{name: "sk_msg local_port", typ: msg, insns: retLoaded(64)},
		{name: "sk_msg size", typ: msg, kernel: "5.4", insns: retLoaded(68)},
		{name: "sk_msg size on 4.19", typ: msg, kernel: "4.19", insns: retLoaded(68), want: "invalid bpf_context access off=68 size=4"},
		{name: "sk_msg size as a double word", typ: msg, insns: concat([]ebpf.Instruction{ebpf.LdxDW(r2, r1, 68)}, ctrl()),
			want: "invalid bpf_context access off=68 size=8"},
		{name: "sk_msg past the end", typ: msg, insns: concat([]ebpf.Instruction{ebpf.LdxW(r2, r1, 72)}, ctrl()),
			want: "invalid bpf_context access off=72 size=4"},
		{name: "sk_msg unaligned", typ: msg, insns: concat([]ebpf.Instruction{ebpf.LdxW(r2, r1, 17)}, ctrl()),
			want: "invalid bpf_context access off=17 size=4"},
		{name: "sk_msg store", typ: msg, insns: stx(16), want: "invalid bpf_context access off=16 size=4"},
		{name: "sk_msg hook", typ: msg, attach: progs.AttachSKMsgVerdict, insns: retLoaded(16)},
		{name: "sk_msg reads the message", typ: msg, insns: packetRead},
		{name: "sk_msg writes the message", typ: msg, insns: packetWrite},
		{name: "sk_msg reads the message without a bounds check", typ: msg, insns: concat([]ebpf.Instruction{
			ebpf.LdxDW(r2, r1, 0), ebpf.LdxB(r3, r2, 0)}, ctrl()), want: "invalid access to packet"},
		{name: "sk_msg unmodelled helper", typ: msg, insns: concat([]ebpf.Instruction{ebpf.CallImm(hSkbLoadBytes)}, ctrl()),
			want: "program of this type cannot use helper"},
		{name: "sk_msg socket map lookup", typ: msg, kernel: "6.1", insns: concat(key(), []ebpf.Instruction{
			ebpf.LdMapFD(r1, mSockMap), ebpf.CallImm(hMapLookup)}, ctrl()), want: "not implemented"},
		{name: "sk_msg socket map delete", typ: msg, kernel: "6.1", insns: concat(mapCall(hMapDeleteSock, mSockMap, false), ctrl()),
			want: "not implemented"},
		{name: "sk_msg socket map update", typ: msg, kernel: "6.1", insns: concat([]ebpf.Instruction{ebpf.Mov64Reg(r6, r1)},
			mapCall(hMapUpdate, mSockMap, true), ctrl()), want: "not implemented"},
		{name: "sk_msg array lookup", typ: msg, kernel: "6.1", insns: concat(key(), []ebpf.Instruction{
			ebpf.LdMapFD(r1, mArray), ebpf.CallImm(hMapLookup)}, ctrl())},
	})
}

func TestSockSKReuseport(t *testing.T) {
	rp := progs.TypeSKReuseport
	sel := progs.AttachSKReuseportSelect
	selectKey := func(m int32) []ebpf.Instruction {
		return concat(key(), []ebpf.Instruction{ebpf.Mov64Reg(r6, r1), ebpf.Mov64Reg(r1, r6), ebpf.LdMapFD(r2, m),
			ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -4), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(hSkSelectReuseport), ebpf.Exit()})
	}
	updateSock := func(id int32, m int32) []ebpf.Instruction {
		return concat(sockFromCtx(40, false), key(), []ebpf.Instruction{ebpf.LdMapFD(r1, m), ebpf.Mov64Reg(r3, r6),
			ebpf.Mov64Imm(r4, 0), ebpf.CallImm(id)}, ctrl())
	}
	runSocketCases(t, []socketCase{
		{name: "reuseport len", typ: rp, insns: ldx(4, 16)},
		{name: "reuseport hash", typ: rp, insns: ldx(4, 32)},
		{name: "reuseport len byte", typ: rp, kernel: "4.19", insns: ldx(1, 17)},
		{name: "reuseport ip_protocol half", typ: rp, kernel: "7.3", insns: ldx(2, 26)},
		{name: "reuseport eth_protocol half", typ: rp, insns: ldx(2, 22)},
		{name: "reuseport eth_protocol byte", typ: rp, insns: ldx(1, 20), want: "invalid bpf_context access off=20 size=1"},
		{name: "reuseport hash half", typ: rp, insns: ldx(2, 32), want: "invalid bpf_context access off=32 size=2"},
		{name: "reuseport padding", typ: rp, insns: ldx(4, 36), want: "invalid bpf_context access off=36 size=4"},
		{name: "reuseport store", typ: rp, insns: stx(16), want: "invalid bpf_context access off=16 size=4"},
		{name: "reuseport sk on 5.15", typ: rp, attach: sel, kernel: "5.15", insns: ldx(8, 40)},
		{name: "reuseport sk on 5.10", typ: rp, attach: sel, kernel: "5.10", insns: ldx(8, 40),
			want: "invalid bpf_context access off=40 size=8"},
		{name: "reuseport sk, narrow", typ: rp, attach: sel, kernel: "6.1", insns: ldx(4, 40),
			want: "invalid bpf_context access off=40 size=4"},
		{name: "reuseport reads the socket without a NULL check", typ: rp, attach: sel, kernel: "6.1",
			insns: concat(sockFromCtx(40, false), []ebpf.Instruction{ebpf.LdxW(r2, r6, 4)}, ctrl())},
		{name: "reuseport writes the socket", typ: rp, attach: sel, kernel: "6.1",
			insns: concat(sockFromCtx(40, false), []ebpf.Instruction{ebpf.StW(r6, 4, 1)}, ctrl()), want: "cannot write into sock"},
		{name: "reuseport has no sk_release", typ: rp, attach: sel, kernel: "6.1",
			insns: concat(sockFromCtx(40, false), []ebpf.Instruction{ebpf.Mov64Reg(r1, r6), ebpf.CallImm(hSkRelease)}, ctrl()),
			want:  "program of this type cannot use helper"},
		{name: "reuseport load-acquire from the socket", typ: rp, attach: sel, kernel: "7.3",
			insns: concat(sockFromCtx(40, false), []ebpf.Instruction{ebpf.AtomicLoadAcq8(r0, r6, 4), ebpf.Exit()}),
			want:  "invalid mem access 'sock'"},
		{name: "reuseport store-release to the socket", typ: rp, attach: sel, kernel: "7.3",
			insns: concat(sockFromCtx(40, false), []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.AtomicStoreRel8(r6, r0, 0), ebpf.Exit()}),
			want:  "invalid mem access 'sock'"},
		{name: "reuseport reads the packet", typ: rp, insns: []ebpf.Instruction{
			ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r1, 8), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
			ebpf.JgtReg(r4, r3, 1), ebpf.LdxB(r5, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}},
		{name: "reuseport writes the packet", typ: rp, insns: []ebpf.Instruction{
			ebpf.LdxDW(r2, r1, 0), ebpf.LdxDW(r3, r1, 8), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
			ebpf.JgtReg(r4, r3, 1), ebpf.StB(r2, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}, want: "cannot write into packet"},
		{name: "select from a reuseport array", typ: rp, attach: sel, kernel: "4.19", insns: selectKey(mReuseport)},
		{name: "select from a socket map on 5.4", typ: rp, attach: sel, kernel: "5.4", insns: selectKey(mSockMap),
			want: "cannot pass map_type"},
		{name: "select from a socket map on 5.10", typ: rp, attach: sel, kernel: "5.10", insns: selectKey(mSockMap)},
		{name: "select from a socket hash on 5.4", typ: rp, attach: sel, kernel: "5.4", insns: selectKey(mSockHash),
			want: "cannot pass map_type"},
		{name: "select from a socket hash on 7.3", typ: rp, attach: sel, kernel: "7.3", insns: selectKey(mSockHash)},
		{name: "select from a hash", typ: rp, attach: sel, kernel: "6.1", insns: selectKey(mHash), want: "not implemented"},
		{name: "reuseport updates a socket map on 5.15", typ: rp, attach: sel, kernel: "5.15", insns: updateSock(hMapUpdate, mSockMap)},
		{name: "reuseport updates a socket hash on 7.3", typ: rp, attach: sel, kernel: "7.3", insns: updateSock(hMapUpdate, mSockHash)},
		{name: "reuseport deletes from a socket map", typ: rp, attach: sel, kernel: "7.3", insns: concat(mapCall(hMapDeleteSock, mSockMap, false), ctrl())},
		{name: "reuseport looks up a socket map", typ: rp, attach: sel, kernel: "6.1",
			insns: concat(key(), []ebpf.Instruction{ebpf.LdMapFD(r1, mSockMap), ebpf.CallImm(hMapLookup)}, ctrl()), want: "not implemented"},
		{name: "reuseport calls the dedicated update", typ: rp, attach: sel, kernel: "6.1",
			insns: concat([]ebpf.Instruction{ebpf.CallImm(hSockMapUpdate)}, ctrl()), want: "program of this type cannot use helper"},
		{name: "select_reuseport in sk_skb", typ: progs.TypeSKSKB, kernel: "6.1",
			insns: concat([]ebpf.Instruction{ebpf.CallImm(hSkSelectReuseport)}, ctrl()), want: "program of this type cannot use helper"},
	})
}

func TestSockSKLookup(t *testing.T) {
	lk := progs.TypeSKLookup
	at := progs.AttachSKLookup
	updateSock := func(id int32, m int32, null bool) []ebpf.Instruction {
		return concat(sockFromCtx(0, null), key(), []ebpf.Instruction{ebpf.LdMapFD(r1, m), ebpf.Mov64Reg(r3, r6),
			ebpf.Mov64Imm(r4, 0), ebpf.CallImm(id)}, ctrl())
	}
	runSocketCases(t, []socketCase{
		{name: "sk_lookup without its hook", typ: lk, insns: ldx(8, 0), want: "not implemented"},
		{name: "sk_lookup sk", typ: lk, attach: at, insns: ldx(8, 0)},
		{name: "sk_lookup padding half", typ: lk, attach: at, kernel: "5.10", insns: ldx(2, 38)},
		{name: "sk_lookup remote_port", typ: lk, attach: at, insns: ldx(4, 36)},
		{name: "sk_lookup local_port", typ: lk, attach: at, insns: ldx(4, 60)},
		{name: "sk_lookup family byte", typ: lk, attach: at, kernel: "5.10", insns: ldx(1, 11)},
		{name: "sk_lookup remote_ip6 half", typ: lk, attach: at, kernel: "7.3", insns: ldx(2, 34)},
		{name: "sk_lookup local_port byte", typ: lk, attach: at, insns: ldx(1, 63)},
		{name: "sk_lookup byte of sk", typ: lk, attach: at, insns: ldx(1, 0), want: "invalid bpf_context access off=0 size=1"},
		{name: "sk_lookup tail padding", typ: lk, attach: at, insns: ldx(4, 68), want: "invalid bpf_context access off=68 size=4"},
		{name: "sk_lookup past the end", typ: lk, attach: at, insns: ldx(4, 72), want: "invalid bpf_context access off=72 size=4"},
		{name: "sk_lookup ingress_ifindex", typ: lk, attach: at, kernel: "6.1", insns: ldx(4, 64)},
		{name: "sk_lookup ingress_ifindex byte", typ: lk, attach: at, kernel: "7.3", insns: ldx(1, 65)},
		{name: "sk_lookup ingress_ifindex half", typ: lk, attach: at, kernel: "6.6", insns: ldx(2, 66)},
		{name: "sk_lookup ingress_ifindex on 5.15", typ: lk, attach: at, kernel: "5.15", insns: ldx(4, 64),
			want: "invalid bpf_context access off=64 size=4"},
		{name: "sk_lookup ingress_ifindex store", typ: lk, attach: at, kernel: "7.3", insns: stx(64),
			want: "invalid bpf_context access off=64 size=4"},
		{name: "sk_lookup store", typ: lk, attach: at, insns: stx(8), want: "invalid bpf_context access off=8 size=4"},
		{name: "sk_lookup sk narrow", typ: lk, attach: at, insns: ldx(4, 0), want: "invalid bpf_context access off=0 size=4"},
		{name: "sk_lookup reads sk without a NULL check", typ: lk, attach: at, kernel: "6.1",
			insns: concat(sockFromCtx(0, false), []ebpf.Instruction{ebpf.LdxW(r2, r6, 4)}, ctrl()), want: "sock_or_null"},
		{name: "sk_lookup reads sk after a NULL check", typ: lk, attach: at, kernel: "6.1",
			insns: concat(sockFromCtx(0, true), []ebpf.Instruction{ebpf.LdxW(r2, r6, 4)}, ctrl())},
		{name: "sk_lookup updates a socket map on 5.10", typ: lk, attach: at, kernel: "5.10", insns: updateSock(hMapUpdate, mSockMap, true)},
		{name: "sk_lookup updates a socket hash on 6.1", typ: lk, attach: at, kernel: "6.1", insns: updateSock(hMapUpdate, mSockHash, true)},
		{name: "sk_lookup updates a socket map on 7.3", typ: lk, attach: at, kernel: "7.3", insns: updateSock(hMapUpdate, mSockMap, true)},
		{name: "sk_lookup updates with a socket that may be NULL", typ: lk, attach: at, kernel: "6.1",
			insns: updateSock(hMapUpdate, mSockMap, false), want: "sock_or_null"},
		{name: "sk_lookup deletes from a socket map on 7.3", typ: lk, attach: at, kernel: "7.3",
			insns: concat(mapCall(hMapDeleteSock, mSockMap, false), ctrl())},
		{name: "sk_lookup releases the context's socket", typ: lk, attach: at, kernel: "6.1",
			insns: concat(sockFromCtx(0, true), []ebpf.Instruction{ebpf.Mov64Reg(r1, r6), ebpf.CallImm(hSkRelease)}, ctrl()),
			want:  "must be referenced"},
		{name: "sk_lookup returns 2", typ: lk, attach: at, insns: []ebpf.Instruction{ebpf.Mov64Imm(r0, 2), ebpf.Exit()},
			want: "At program exit the register R0"},
		{name: "sk_lookup looks up a socket map", typ: lk, attach: at, kernel: "6.1",
			insns: concat(key(), []ebpf.Instruction{ebpf.LdMapFD(r1, mSockMap), ebpf.CallImm(hMapLookup)}, ctrl()), want: "Unreleased reference"},
		{name: "sk_lookup looks up a socket hash", typ: lk, attach: at, kernel: "6.1",
			insns: concat(key(), []ebpf.Instruction{ebpf.LdMapFD(r1, mSockHash), ebpf.CallImm(hMapLookup)}, ctrl()), want: "not implemented"},
		{name: "sk_lookup assigns NULL", typ: lk, attach: at, kernel: "5.10", insns: assign(ebpf.Mov64Imm(r2, 0))},
		{name: "sk_lookup assigns a number", typ: lk, attach: at, kernel: "5.10", insns: assign(ebpf.Mov64Imm(r2, 1)), want: "R2 type=scalar expected=sock"},
		{name: "sk_lookup assigns the context", typ: lk, attach: at, kernel: "6.1", insns: assign(ebpf.Mov64Reg(r2, r1)), want: "R2 type=ctx expected=sock"},
		{name: "sk_lookup assigns ctx->sk unchecked on 5.10", typ: lk, attach: at, kernel: "5.10", insns: assign(ebpf.LdxDW(r2, r1, 0)), want: "R2 type=sock_or_null expected=sock"},
		{name: "sk_lookup assigns ctx->sk unchecked on 5.15", typ: lk, attach: at, kernel: "5.15", insns: assign(ebpf.LdxDW(r2, r1, 0))},
		{name: "sk_lookup assigns from a map", typ: lk, attach: at, kernel: "5.10", insns: assignFromMap(true)},
		{name: "sk_lookup assigns from a map unchecked on 7.2", typ: lk, attach: at, kernel: "7.2", insns: assignFromMap(false), want: "R2 type=sock_or_null expected=sock"},
		{name: "sk_lookup assigns from a map unchecked on 7.3", typ: lk, attach: at, kernel: "7.3", insns: assignFromMap(false)},
	})
}

// assign calls bpf_sk_assign with the socket that sk puts in R2.
func assign(sk ...ebpf.Instruction) []ebpf.Instruction {
	return concat(sk, []ebpf.Instruction{ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperSkAssign)}, ctrl())
}

// assignFromMap looks a socket up in the sockmap, passes it to bpf_sk_assign,
// after a check for NULL when checked, and releases it.
func assignFromMap(checked bool) []ebpf.Instruction {
	check := []ebpf.Instruction{ebpf.JneImm(r7, 0, 2), ebpf.Mov64Imm(r0, 1), ebpf.Exit()}
	call := []ebpf.Instruction{ebpf.Mov64Reg(r1, r6), ebpf.Mov64Reg(r2, r7), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperSkAssign)}
	release := []ebpf.Instruction{ebpf.Mov64Reg(r1, r7), ebpf.CallImm(hSkRelease)}
	lookup := concat([]ebpf.Instruction{ebpf.Mov64Reg(r6, r1)}, key(),
		[]ebpf.Instruction{ebpf.LdMapFD(r1, mSockMap), ebpf.CallImm(hMapLookup), ebpf.Mov64Reg(r7, r0)})
	if checked {
		return concat(lookup, check, call, release, ctrl())
	}
	return concat(lookup, call, check, release, ctrl())
}

func TestSockSockOps(t *testing.T) {
	so := progs.TypeSockOps
	at := progs.AttachCgroupSockOps
	retCtx := func(off int16, size int) []ebpf.Instruction {
		return concat(ldx(size, off)[:1], []ebpf.Instruction{ebpf.Mov64Imm(r0, 1), ebpf.Exit()})
	}
	// unboundedGetsockopt is the variable_offset_stack_access_unbounded
	// selftest: the buffer of bpf_getsockopt is at a variable offset
	// that the program never bounded.
	unboundedGetsockopt := []ebpf.Instruction{
		ebpf.Mov64Imm(r2, 6), ebpf.Mov64Imm(r3, 0x1c), ebpf.Mov64Imm(r4, 0), ebpf.StxDW(r10, r4, -16),
		ebpf.Mov64Imm(r4, 0), ebpf.StxDW(r10, r4, -8), ebpf.LdxDW(r4, r1, 168), ebpf.JsltImm(r4, 0, 4),
		ebpf.Sub64Imm(r4, 16), ebpf.Add64Reg(r4, r10), ebpf.Mov64Imm(r5, 8), ebpf.CallImm(hGetsockopt),
		ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	}
	boundedGetsockopt := []ebpf.Instruction{
		ebpf.Mov64Imm(r2, 6), ebpf.Mov64Imm(r3, 1), ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -8), ebpf.Mov64Imm(r5, 8),
		ebpf.CallImm(hGetsockopt), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
	}
	dedicated := func(id int32, m int32) []ebpf.Instruction {
		return concat([]ebpf.Instruction{ebpf.Mov64Reg(r6, r1)}, key(), []ebpf.Instruction{ebpf.Mov64Reg(r1, r6),
			ebpf.LdMapFD(r2, m), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, -4), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(id)}, ctrl())
	}
	updateSk := func(id int32, m int32) []ebpf.Instruction {
		return concat(sockFromCtx(184, true), key(), []ebpf.Instruction{ebpf.LdMapFD(r1, m), ebpf.Mov64Reg(r3, r6),
			ebpf.Mov64Imm(r4, 0), ebpf.CallImm(id)}, []ebpf.Instruction{ebpf.Mov64Imm(r0, 1), ebpf.Exit()})
	}
	runSocketCases(t, []socketCase{
		{name: "sock_ops op", typ: so, insns: retCtx(0, 4)},
		{name: "sock_ops hook", typ: so, attach: at, insns: retCtx(0, 4)},
		{name: "sock_ops local_ip6", typ: so, insns: retCtx(60, 4)},
		{name: "sock_ops bytes_received", typ: so, kernel: "4.19", insns: retCtx(168, 8)},
		{name: "sock_ops bytes_received, narrow", typ: so, insns: retCtx(168, 4), want: "invalid bpf_context access off=168 size=4"},
		{name: "sock_ops sk on 5.4", typ: so, kernel: "5.4", insns: retCtx(184, 8)},
		{name: "sock_ops sk on 4.19", typ: so, kernel: "4.19", insns: retCtx(184, 8), want: "invalid bpf_context access off=184 size=8"},
		{name: "invalid_narrow_loadbpf_sock_opssk", typ: so, insns: retCtx(188, 4), want: "invalid bpf_context access off=188 size=4"},
		{name: "invalid_narrow_loadbpf_sock_opsskb_data", typ: so, insns: retCtx(196, 4), want: "invalid bpf_context access off=196 size=4"},
		{name: "invalid_narrow_loadbpf_sock_opsskb_data_end", typ: so, insns: retCtx(204, 4), want: "invalid bpf_context access off=204 size=4"},
		{name: "invalid_narrow_loadbpf_sock_opsskb_hwtstamp", typ: so, insns: retCtx(220, 4), want: "invalid bpf_context access off=220 size=4"},
		{name: "sock_ops stores reply", typ: so, kernel: "4.19", insns: stx(4)},
		{name: "sock_ops stores reply on 7.3", typ: so, kernel: "7.3", insns: stx(4)},
		{name: "sock_ops stores sk_txhash", typ: so, kernel: "5.4", insns: stx(164)},
		{name: "sock_ops stores sk_txhash on 7.3", typ: so, kernel: "7.3", insns: stx(164)},
		{name: "sock_ops stores an immediate to reply on 7.3", typ: so, kernel: "7.3",
			insns: []ebpf.Instruction{ebpf.StW(r1, 4, 1), ebpf.Mov64Imm(r0, 1), ebpf.Exit()}},
		{name: "sock_ops stores an immediate to sk_txhash on 6.6", typ: so, kernel: "6.6",
			insns: []ebpf.Instruction{ebpf.StW(r1, 164, 1), ebpf.Mov64Imm(r0, 1), ebpf.Exit()}},
		{name: "sock_ops stores to args[1]", typ: so, insns: stx(8), want: "invalid bpf_context access off=8 size=4"},
		{name: "sock_ops stores to snd_cwnd", typ: so, insns: stx(76), want: "invalid bpf_context access off=76 size=4"},
		{name: "sock_ops skb_len", typ: so, kernel: "5.10", insns: retCtx(208, 4)},
		{name: "sock_ops skb_len on 5.4", typ: so, kernel: "5.4", insns: retCtx(208, 4), want: "invalid bpf_context access off=208 size=4"},
		{name: "sock_ops skb_tcp_flags byte", typ: so, kernel: "5.10", insns: retCtx(212, 1)},
		{name: "sock_ops skb_tcp_flags half", typ: so, kernel: "7.3", insns: retCtx(212, 2)},
		{name: "sock_ops skb_tcp_flags second byte", typ: so, kernel: "7.3", insns: retCtx(213, 1), want: "invalid bpf_context access off=213 size=1"},
		{name: "sock_ops skb_hwtstamp", typ: so, kernel: "6.6", insns: retCtx(216, 8)},
		{name: "sock_ops skb_hwtstamp on 6.1", typ: so, kernel: "6.1", insns: retCtx(216, 8), want: "invalid bpf_context access off=216 size=8"},
		{name: "sock_ops skb_data on 5.4", typ: so, kernel: "5.4", insns: retCtx(192, 8), want: "invalid bpf_context access off=192 size=8"},
		{name: "sock_ops skb_data_end on 5.4", typ: so, kernel: "5.4", insns: retCtx(200, 8), want: "invalid bpf_context access off=200 size=8"},
		{name: "sock_ops returns 1", typ: so, insns: []ebpf.Instruction{ebpf.Mov64Imm(r0, 1), ebpf.Exit()}},
		{name: "sock_ops returns 2", typ: so, insns: []ebpf.Instruction{ebpf.Mov64Imm(r0, 2), ebpf.Exit()}, want: "not implemented"},
		{name: "sock_ops returns an unknown value", typ: so, insns: []ebpf.Instruction{ebpf.LdxW(r0, r1, 0), ebpf.Exit()}, want: "not implemented"},
		{name: "sock_ops updates a socket map with map_update_elem on 5.10", typ: so, attach: at, kernel: "5.10",
			insns: updateSk(hMapUpdate, mSockMap), want: "cannot update sockmap in this context"},
		{name: "sock_ops updates a socket hash with map_update_elem on 7.3", typ: so, attach: at, kernel: "7.3",
			insns: updateSk(hMapUpdate, mSockHash), want: "cannot update sockmap in this context"},
		{name: "sock_ops updates a socket map with map_update_elem on 5.4", typ: so, attach: at, kernel: "5.4",
			insns: updateSk(hMapUpdate, mSockMap), want: "R3 type=sock"},
		{name: "sock_ops deletes from a socket map", typ: so, attach: at, kernel: "5.4", insns: concat(mapCall(hMapDeleteSock, mSockMap, false), []ebpf.Instruction{ebpf.Mov64Imm(r0, 1), ebpf.Exit()})},
		{name: "sock_ops deletes from a socket hash on 7.3", typ: so, attach: at, kernel: "7.3", insns: concat(mapCall(hMapDeleteSock, mSockHash, false), []ebpf.Instruction{ebpf.Mov64Imm(r0, 1), ebpf.Exit()})},
		{name: "sock_ops looks up a socket map", typ: so, attach: at, kernel: "6.1",
			insns: concat(key(), []ebpf.Instruction{ebpf.LdMapFD(r1, mSockMap), ebpf.CallImm(hMapLookup)}, ctrl()), want: "not implemented"},
		{name: "sock_ops sock_map_update", typ: so, attach: at, kernel: "5.4", insns: dedicated(hSockMapUpdate, mSockMap)},
		{name: "sock_ops sock_hash_update", typ: so, attach: at, kernel: "7.3", insns: dedicated(hSockHashUpdate, mSockHash)},
		{name: "sock_ops sock_map_update with a socket hash", typ: so, attach: at, kernel: "6.1", insns: dedicated(hSockMapUpdate, mSockHash),
			want: "not implemented"},
		{name: "sock_ops sock_hash_update with a socket map", typ: so, attach: at, kernel: "6.1", insns: dedicated(hSockHashUpdate, mSockMap),
			want: "not implemented"},
		{name: "sock_ops sock_map_update with an array", typ: so, attach: at, kernel: "6.1", insns: dedicated(hSockMapUpdate, mArray),
			want: "not implemented"},
		{name: "sock_map_update in sk_msg", typ: progs.TypeSKMsg, kernel: "6.1", insns: dedicated(hSockMapUpdate, mSockMap),
			want: "program of this type cannot use helper"},
		{name: "sock_ops getsockopt at an unbounded offset", typ: so, attach: at, insns: unboundedGetsockopt, want: "unbounded"},
		{name: "sock_ops getsockopt at an unbounded offset on 4.19", typ: so, attach: at, kernel: "4.19", insns: unboundedGetsockopt, want: "unbounded"},
		{name: "sock_ops getsockopt is not accepted", typ: so, attach: at, insns: boundedGetsockopt, want: "not implemented"},
		{name: "sock_ops setsockopt", typ: so, attach: at, insns: concat([]ebpf.Instruction{ebpf.CallImm(hSetsockopt)}, ctrl()),
			want: "not implemented"},
	})
}

// TestSockSKSKBRuns checks that an sk_skb program that the verifier accepts
// runs on the interpreter's __sk_buff without a fault: it reads every field
// that the layout lists and the first byte of the packet.
func TestSockSKSKBRuns(t *testing.T) {
	var insns []ebpf.Instruction
	for off := int16(0); off < 68; off += 4 {
		if off == 8 {
			continue // mark, which sk_skb programs may not read
		}
		insns = append(insns, ebpf.LdxW(r2, r1, off))
	}
	// The narrow loads that the layout takes: every byte and half of the
	// scalar words, and the double words of the control buffer.
	for off := int16(0); off < 72; off++ {
		if off >= 8 && off < 12 {
			continue // mark
		}
		insns = append(insns, ebpf.LdxB(r2, r1, off))
		if off%2 == 0 {
			insns = append(insns, ebpf.LdxH(r2, r1, off))
		}
	}
	insns = append(insns, ebpf.LdxDW(r2, r1, 48), ebpf.LdxDW(r2, r1, 56))
	// The socket fields, from napi_id to local_port (offsets 84 to 139):
	// every word, the bytes and halves of the 8-byte stretch at 84 and of
	// the ports, then gso_segs and gso_size, whole and narrow.
	for off := int16(84); off < 140; off += 4 {
		insns = append(insns, ebpf.LdxW(r2, r1, off))
	}
	for _, off := range []int16{84, 85, 86, 87, 88, 89, 90, 91, 132, 133, 134, 135, 136, 137, 138, 139, 164, 165, 166, 167, 176, 177, 178, 179} {
		insns = append(insns, ebpf.LdxB(r2, r1, off))
		if off%2 == 0 {
			insns = append(insns, ebpf.LdxH(r2, r1, off))
		}
	}
	insns = append(insns, ebpf.LdxW(r2, r1, 164), ebpf.LdxW(r2, r1, 176))
	insns = append(insns, ebpf.Mov64Imm(r2, 5), ebpf.StxW(r1, r2, 32), ebpf.StxW(r1, r2, 44))
	insns = append(insns,
		ebpf.LdxW(r2, r1, 68), ebpf.LdxW(r2, r1, 76), ebpf.LdxW(r3, r1, 80), ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1),
		ebpf.JgtReg(r4, r3, 1), ebpf.LdxB(r5, r2, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	p := &Program{Instructions: insns, Type: progs.TypeSKSKB, GPL: true}
	if _, err := Verify(p); err != nil {
		t.Fatalf("rejected: %v", err)
	}
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSKSKB))
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 64)
	for i := range frame {
		frame[i] = byte(i)
	}
	if _, err := vm.RunContext(ctx.NewSKB(progs.TypeSKSKB, frame), nil); err != nil {
		t.Fatalf("run: %v", err)
	}
}

// TestSockSKSKBSocketFields records what ctx.SKB answers for the socket
// fields that sk_skb programs read. The verifier accepts the loads, and the
// context returns the value that its SKB field holds: zero for a field that
// the host did not set, which for the addresses, the ports, napi_id and the
// gso fields is every field of a new context, and the family of the frame's
// EtherType (2 for IPv4) from Linux 5.10. These are not the values of a
// socket, so a program that decides on them runs on zeros.
func TestSockSKSKBSocketFields(t *testing.T) {
	frame := make([]byte, 64)
	frame[12], frame[13] = 0x08, 0x00
	fields := []struct {
		name string
		off  int16
		size int
		set  func(*ctx.SKB)
		want uint64 // after set
		zero uint64 // in a new context
	}{
		{"napi_id", 84, 4, func(s *ctx.SKB) { s.NapiID = 7 }, 7, 0},
		{"family", 88, 4, func(s *ctx.SKB) { s.Family = 10 }, 10, 2},
		{"remote_ip4", 92, 4, func(s *ctx.SKB) { s.RemoteIP4 = 0x0a0b0c0d }, 0x0a0b0c0d, 0},
		{"local_ip4", 96, 4, func(s *ctx.SKB) { s.LocalIP4 = 0x01020304 }, 0x01020304, 0},
		{"remote_ip6[0]", 100, 4, func(s *ctx.SKB) { s.RemoteIP6[0] = 1 }, 1, 0},
		{"remote_ip6[3]", 112, 4, func(s *ctx.SKB) { s.RemoteIP6[3] = 4 }, 4, 0},
		{"local_ip6[0]", 116, 4, func(s *ctx.SKB) { s.LocalIP6[0] = 5 }, 5, 0},
		{"local_ip6[3]", 128, 4, func(s *ctx.SKB) { s.LocalIP6[3] = 8 }, 8, 0},
		{"remote_port", 132, 4, func(s *ctx.SKB) { s.RemotePort = 0x5000 }, 0x5000, 0},
		{"local_port", 136, 4, func(s *ctx.SKB) { s.LocalPort = 443 }, 443, 0},
		{"local_port high byte", 137, 1, func(s *ctx.SKB) { s.LocalPort = 0x0100 }, 1, 0},
		{"gso_segs", 164, 4, func(s *ctx.SKB) { s.GSOSegs = 3 }, 3, 0},
		{"gso_size", 176, 4, func(s *ctx.SKB) { s.GSOSize = 1448 }, 1448, 0},
	}
	for _, f := range fields {
		t.Run(f.name, func(t *testing.T) {
			load := map[int]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{1: ebpf.LdxB, 4: ebpf.LdxW}[f.size]
			insns := []ebpf.Instruction{load(r0, r1, f.off), ebpf.Exit()}
			vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSKSKB))
			if err != nil {
				t.Fatal(err)
			}
			s := ctx.NewSKB(progs.TypeSKSKB, frame)
			got, err := vm.RunContext(s, nil)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if got != f.zero {
				t.Errorf("a new context gives %d, want %d", got, f.zero)
			}
			f.set(s)
			if got, err = vm.RunContext(s, nil); err != nil || got != f.want {
				t.Errorf("after the host set it: %d, %v, want %d", got, err, f.want)
			}
		})
	}
}

// TestSockScalarFieldsRun checks, for the socket types that have no
// interpreter context, that a program reading each scalar field of the
// layout is accepted and runs on a raw buffer of the struct's size without a
// fault. The pointer fields need a context that the interpreter has no model
// of, so programs that follow them are not run.
func TestSockScalarFieldsRun(t *testing.T) {
	for _, tc := range []struct {
		typ    progs.Type
		attach progs.AttachType
		kernel string
	}{
		{progs.TypeSKMsg, 0, "7.3"},
		{progs.TypeSKReuseport, progs.AttachSKReuseportSelect, "7.3"},
		{progs.TypeSKLookup, progs.AttachSKLookup, "7.3"},
		{progs.TypeSockOps, progs.AttachCgroupSockOps, "7.3"},
	} {
		t.Run(tc.typ.String(), func(t *testing.T) {
			l, ok := ctx.Lookup(tc.typ, tc.attach)
			if !ok {
				t.Fatal("no layout")
			}
			var insns []ebpf.Instruction
			for _, f := range l.Fields {
				if f.Kind != ctx.KindScalar {
					continue
				}
				switch {
				case f.Size == 8:
					insns = append(insns, ebpf.LdxDW(r2, r1, int16(f.Off)))
				case f.Narrow&(1<<4) != 0:
					for off := f.Off; off < f.Off+f.Size; off += 4 {
						insns = append(insns, ebpf.LdxW(r2, r1, int16(off)))
					}
				default:
					insns = append(insns, ebpf.LdxW(r2, r1, int16(f.Off)))
				}
			}
			// The narrow loads of every scalar field that takes them: each
			// byte and each half.
			for _, f := range l.Fields {
				if f.Kind != ctx.KindScalar || f.Size == 8 {
					continue
				}
				for off := f.Off; off < f.Off+f.Size; off++ {
					if f.Low && off != f.Off {
						continue // the narrow loads start at the field
					}
					if f.Narrow&(1<<1) != 0 {
						insns = append(insns, ebpf.LdxB(r2, r1, int16(off)))
					}
					if f.Narrow&(1<<2) != 0 && off%2 == 0 {
						insns = append(insns, ebpf.LdxH(r2, r1, int16(off)))
					}
				}
			}
			insns = append(insns, ebpf.Mov64Imm(r0, 1), ebpf.Exit())
			p := &Program{Instructions: insns, Type: tc.typ, AttachType: tc.attach, GPL: true}
			if _, err := Verify(p, WithKernel(kernelOf(t, tc.kernel))); err != nil {
				t.Fatalf("rejected: %v", err)
			}
			vm, err := ebpf.New(insns)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vm.RunRaw(make([]byte, l.Size), nil); err != nil {
				t.Fatalf("run: %v", err)
			}
		})
	}
}

// TestSockWritableFieldsRun checks that a sock_ops program that stores a
// register and then an immediate to every writable field of the layout is
// accepted at 7.3, runs on a raw buffer, and leaves the stored words in it.
func TestSockWritableFieldsRun(t *testing.T) {
	l, ok := ctx.Lookup(progs.TypeSockOps, progs.AttachCgroupSockOps)
	if !ok {
		t.Fatal("no layout")
	}
	var offs []int16
	for _, f := range l.Fields {
		if f.Write {
			offs = append(offs, int16(f.Off))
		}
	}
	if len(offs) != 2 || offs[0] != 4 || offs[1] != 164 {
		t.Fatalf("writable fields at %v, want [4 164]", offs)
	}
	for _, tc := range []struct {
		name  string
		store func(off int16) ebpf.Instruction
		want  byte
	}{
		{"register", func(off int16) ebpf.Instruction { return ebpf.StxW(r1, r2, off) }, 0x34},
		{"immediate", func(off int16) ebpf.Instruction { return ebpf.StW(r1, off, 0x55) }, 0x55},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := []ebpf.Instruction{ebpf.Mov64Imm(r2, 0x1234)}
			for _, off := range offs {
				insns = append(insns, tc.store(off))
			}
			insns = append(insns, ebpf.Mov64Imm(r0, 1), ebpf.Exit())
			p := &Program{Instructions: insns, Type: progs.TypeSockOps, AttachType: progs.AttachCgroupSockOps, GPL: true}
			if _, err := Verify(p, WithKernel(kernelOf(t, "7.3"))); err != nil {
				t.Fatalf("rejected: %v", err)
			}
			vm, err := ebpf.New(insns)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, l.Size)
			if _, err := vm.RunRaw(buf, nil); err != nil {
				t.Fatalf("run: %v", err)
			}
			for _, off := range offs {
				if buf[off] != tc.want {
					t.Errorf("byte at %d is %#x, want %#x", off, buf[off], tc.want)
				}
			}
			if buf[8] != 0 || buf[168] != 0 {
				t.Errorf("a store reached a read-only field: %#x %#x", buf[8], buf[168])
			}
		})
	}
}

// TestSocketTypeHelper checks the helper lists by program type, whatever the
// kernel's own table says.
func TestSocketTypeHelper(t *testing.T) {
	for _, tc := range []struct {
		typ progs.Type
		id  int32
		ok  bool
	}{
		{progs.TypeSockOps, hSockMapUpdate, true},
		{progs.TypeSockOps, hSockHashUpdate, true},
		{progs.TypeSockOps, hGetsockopt, true},
		{progs.TypeSockOps, hSkSelectReuseport, false},
		{progs.TypeSKMsg, hSockMapUpdate, false},
		{progs.TypeSKSKB, hSockHashUpdate, false},
		{progs.TypeSKLookup, hSockMapUpdate, false},
		{progs.TypeSKReuseport, hSkSelectReuseport, true},
		{progs.TypeSKReuseport, hSockMapUpdate, false},
		{progs.TypeSKReuseport, hSkRelease, true},
		{progs.TypeSKMsg, hSkbLoadBytes, false},
		{progs.TypeSKSKB, hMapLookup, true},
		{progs.TypeSKMsg, hKtime, true},
		{progs.TypeSocketFilter, hSockMapUpdate, true},
	} {
		err := socketTypeHelper(tc.typ, tc.id)
		if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrNotImplemented) {
			t.Errorf("socketTypeHelper(%v, %d) = %v, want ok=%v", tc.typ, tc.id, err, tc.ok)
		}
	}
}
