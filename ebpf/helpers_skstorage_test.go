package ebpf

import (
	"net/netip"
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

var (
	skListener = func() *ctx.Socket {
		return tcpSock("127.0.0.1", 8080, "", 0, ctx.TCPListen)
	}
	skListenerTuple = tcpArgs(v4Tuple("10.0.0.2", 40000, "127.0.0.1", 8080))
)

// skGet looks the listener up (or leaves r0 NULL when none is found), calls
// bpf_sk_storage_get(map 0, sk, init, flags) and returns the first word of
// the value, or -1 for NULL. With init zero the value pointer is NULL.
func skGet(helper int32, init, flags int32) []Instruction {
	setInit := movK(R3, 0)
	if init != 0 {
		setInit = movX(R3, R10)
	}
	return prog(
		lookup(helper, skListenerTuple),
		movX(R2, R0),
		st(SizeW, R10, -60, init),
		ldMap(R1, 0),
		setInit,
		alu64K(ALUAdd, R3, -60*boolInt(init != 0)),
		movK(R4, flags),
		callH(HelperSkStorageGet),
		jmpK(JumpNE, R0, 0, 2),
		movK(R0, -1),
		exit(),
		ldx(SizeW, R0, R0, 0),
		exit(),
	)
}

func skDelete(helper int32) []Instruction {
	return prog(
		lookup(helper, skListenerTuple),
		movX(R2, R0),
		ldMap(R1, 0),
		callH(HelperSkStorageDelete),
		exit(),
	)
}

func TestSkStorageGet(t *testing.T) {
	for _, tc := range []struct {
		name    string
		helper  int32
		noSock  bool
		state   uint32
		init    int32
		flags   int32
		pre     []byte
		want    uint64
		wantLen int
	}{
		{"absent without create", HelperSkLookupTCP, false, ctx.TCPListen, 0, 0, nil, sockNull, 0},
		{"create with zero value", HelperSkLookupTCP, false, ctx.TCPListen, 0, 1, nil, 0, 1},
		{"create with initial value", HelperSkLookupTCP, false, ctx.TCPListen, 9, 1, nil, 9, 1},
		{"existing value is kept", HelperSkLookupTCP, false, ctx.TCPListen, 9, 1, []byte{5, 0, 0, 0}, 5, 1},
		{"existing without create", HelperSkLookupTCP, false, ctx.TCPListen, 0, 0, []byte{5, 0, 0, 0}, 5, 1},
		{"unknown flag", HelperSkLookupTCP, false, ctx.TCPListen, 0, 2, []byte{5, 0, 0, 0}, sockNull, 1},
		{"create and unknown flag", HelperSkLookupTCP, false, ctx.TCPListen, 0, 3, nil, sockNull, 0},
		{"NULL socket", HelperSkLookupTCP, true, ctx.TCPListen, 0, 1, nil, sockNull, 0},
		{"time-wait socket", HelperSkcLookupTCP, false, ctx.TCPTimeWait, 0, 1, nil, sockNull, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sk := skListener()
			sk.State = tc.state
			if tc.state == ctx.TCPTimeWait {
				sk.RemoteIP, sk.RemotePort = skListenerTuple2()
			}
			m := maps.NewSkStorage(4)
			if tc.pre != nil {
				if err := m.Set(sk, tc.pre, maps.UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			socks := []*ctx.Socket{sk}
			if tc.noSock {
				socks = nil
			}
			insns := skGet(tc.helper, tc.init, tc.flags)
			got := runWith(t, insns, ctx.NewRawTracepoint(), &ctx.Env{Sockets: socks}, m)
			if got != tc.want {
				t.Errorf("= %#x, want %#x", got, tc.want)
			}
			if m.Len() != tc.wantLen {
				t.Errorf("map holds %d values, want %d", m.Len(), tc.wantLen)
			}
		})
	}
}

// skListenerTuple2 is the peer of the time-wait variant of the socket.
func skListenerTuple2() (addr netip.Addr, port uint16) {
	return netip.MustParseAddr("10.0.0.2"), 40000
}

func TestSkStorageGetWritesThrough(t *testing.T) {
	sk := skListener()
	m := maps.NewSkStorage(4)
	insns := prog(
		lookup(HelperSkLookupTCP, skListenerTuple),
		movX(R2, R0),
		ldMap(R1, 0),
		movK(R3, 0),
		movK(R4, 1),
		callH(HelperSkStorageGet),
		jmpK(JumpEQ, R0, 0, 1),
		st(SizeW, R0, 0, 0x1234),
		movK(R0, 0),
		exit(),
	)
	runWith(t, insns, ctx.NewRawTracepoint(), &ctx.Env{Sockets: []*ctx.Socket{sk}}, m)
	if v := m.Get(sk); len(v) != 4 || v[0] != 0x34 || v[1] != 0x12 {
		t.Errorf("value after the run = %v", v)
	}
}

func TestSkStorageDelete(t *testing.T) {
	enoent, einval := negErrno(eNOENT), negErrno(eINVAL)
	for _, tc := range []struct {
		name   string
		helper int32
		noSock bool
		state  uint32
		has    bool
		want   uint64
	}{
		{"no value", HelperSkLookupTCP, false, ctx.TCPListen, false, enoent},
		{"with a value", HelperSkLookupTCP, false, ctx.TCPListen, true, 0},
		{"NULL socket", HelperSkLookupTCP, true, ctx.TCPListen, true, einval},
		{"time-wait socket", HelperSkcLookupTCP, false, ctx.TCPTimeWait, true, einval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sk := skListener()
			sk.State = tc.state
			if tc.state == ctx.TCPTimeWait {
				sk.RemoteIP, sk.RemotePort = skListenerTuple2()
			}
			m := maps.NewSkStorage(4)
			if tc.has {
				m.GetOrCreate(sk, nil)
			}
			socks := []*ctx.Socket{sk}
			if tc.noSock {
				socks = nil
			}
			got := runWith(t, skDelete(tc.helper), ctx.NewRawTracepoint(), &ctx.Env{Sockets: socks}, m)
			if got != tc.want {
				t.Errorf("= %#x, want %#x", got, tc.want)
			}
			if tc.want == 0 && m.Len() != 0 {
				t.Error("value still there after delete")
			}
		})
	}
}

func TestSkStorageIsPerSocket(t *testing.T) {
	a, b := skListener(), tcpSock("127.0.0.1", 9090, "", 0, ctx.TCPListen)
	m := maps.NewSkStorage(4)
	m.GetOrCreate(a, []byte{5})
	// The program asks for socket b, which has no value.
	insns := prog(
		lookup(HelperSkLookupTCP, tcpArgs(v4Tuple("10.0.0.2", 40000, "127.0.0.1", 9090))),
		movX(R2, R0),
		ldMap(R1, 0),
		movK(R3, 0),
		movK(R4, 0),
		callH(HelperSkStorageGet),
		exit(),
	)
	if got := runWith(t, insns, ctx.NewRawTracepoint(), &ctx.Env{Sockets: []*ctx.Socket{a, b}}, m); got != 0 {
		t.Errorf("socket b has the value of socket a: %#x", got)
	}
}

func TestSkStoragePrototypes(t *testing.T) {
	p, ok := HelperPrototype(HelperSkStorageGet)
	if !ok || p.Name != "sk_storage_get" || p.Ret != RetPtrToMapValueOrNull || p.Args[0] != ArgConstMapPtr {
		t.Errorf("sk_storage_get: %+v, %v", p, ok)
	}
	if p, ok := HelperPrototype(HelperSkStorageDelete); !ok || p.Name != "sk_storage_delete" {
		t.Errorf("sk_storage_delete: %+v, %v", p, ok)
	}
}

// The time-wait cases above only mean something if the lookup finds the
// socket: bpf_skc_lookup_tcp does, with state TCP_TIME_WAIT.
func TestSkStorageTimeWaitIsFound(t *testing.T) {
	sk := skListener()
	sk.State = ctx.TCPTimeWait
	sk.RemoteIP, sk.RemotePort = skListenerTuple2()
	got := runSock(t, prog(lookup(HelperSkcLookupTCP, skListenerTuple), field(SizeW, 72)), sk)
	if got != uint64(ctx.TCPTimeWait) {
		t.Errorf("state = %d, want %d", got, ctx.TCPTimeWait)
	}
}
