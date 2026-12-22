package verifier

import (
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Offsets and sizes in struct bpf_sock and struct bpf_tcp_sock, from the
// UAPI header.
const (
	sockBoundDevIf     = 0
	sockFamily         = 4
	sockType           = 8
	sockProtocol       = 12
	sockMark           = 16
	sockPriority       = 20
	sockSrcIP4         = 24
	sockSrcIP6         = 28
	sockSrcPort        = 44
	sockDstPort        = 48
	sockDstIP4         = 52
	sockDstIP6         = 56
	sockState          = 72
	sockRxQueueMapping = 76
	sockSize           = 80

	tcpSockBytesReceived = 80
	tcpSockBytesAcked    = 88
	tcpSockDsackDups     = 96
	tcpSockSize          = 112
)

// sockAccess is what the verifier makes of a load through a socket pointer.
type sockAccess uint8

const (
	sockRefuse sockAccess = iota
	sockAllow
	sockUnknown
)

// checkSock checks a load or store through a pointer to a socket. Such
// pointers allow no arithmetic, so the offset is the instruction's. Rules
// that the oracle runs do not pin down are left unjudged rather than
// guessed.
func (w *walker) checkSock(regno int, r *regState, insnOff, size int, write bool) error {
	name := typeName(r)
	off := int(r.Off) + insnOff
	if c, ok := r.Var.IsConst(); !ok || c != 0 {
		return notImpl("access through %s at a variable offset", name)
	}
	if write {
		return errf(KindContext, "R%d cannot write into %s", regno, name)
	}
	var a sockAccess
	switch r.Type {
	case PtrToTCPSock:
		a = w.tcpSockAccess(off, size)
	case PtrToSockCommon:
		a = w.sockCommonAccess(off, size)
	default:
		a = w.sockFieldAccess(off, size)
	}
	switch a {
	case sockUnknown:
		return notImpl("load of %d bytes at offset %d of %s", size, off, name)
	case sockRefuse:
		return errf(KindContext, "R%d invalid %s access off=%d size=%d", regno, name, off, size)
	}
	return nil
}

// sockFieldAccess judges a load from struct bpf_sock through a pointer to
// a full socket.
func (w *walker) sockFieldAccess(off, size int) sockAccess {
	end := sockSize
	if !w.c.since(5, 10) {
		// rx_queue_mapping is newer.
		end = sockRxQueueMapping
	}
	switch {
	case off < 0 || off+size > end:
		return sockRefuse
	case size != 1 && size != 2 && size != 4 && size != 8:
		return sockRefuse
	case off%size != 0:
		return sockRefuse
	case off >= sockDstPort && off < sockDstIP4:
		// dst_port is a 16-bit field followed by two bytes of padding.
		// A load of the field or of either byte works, and so does a
		// 4-byte load of the whole word, kept for older programs.
		switch {
		case off == sockDstPort && size <= 4:
			return sockAllow
		case off == sockDstPort+1 && size == 1:
			return sockAllow
		}
		return sockRefuse
	case size == 8:
		return sockRefuse
	case size == 4:
		return sockAllow
	}
	// Narrow loads of the 32-bit fields: the oracle runs show them for
	// type, protocol, state and rx_queue_mapping only.
	switch {
	case off&^3 == sockType, off&^3 == sockProtocol, off&^3 == sockState, off&^3 == sockRxQueueMapping:
		return sockAllow
	case off >= sockDstIP6 && off < sockState:
		return sockAllow
	}
	return sockUnknown
}

// sockCommonAccess judges a load from struct bpf_sock through a pointer to
// the common part of a socket, which lacks the fields of a full socket.
func (w *walker) sockCommonAccess(off, size int) sockAccess {
	switch {
	case off == 0 && size == 4:
		return sockAllow // bound_dev_if
	case off < sockFamily:
		return sockUnknown
	case off < sockSrcIP4:
		if off < sockFamily+4 {
			return w.sockFieldAccess(off, size)
		}
		// type, protocol, mark and priority need a full socket.
		return sockRefuse
	case off >= sockRxQueueMapping && off < sockSize && !w.c.since(5, 10):
		return sockRefuse
	}
	return w.sockFieldAccess(off, size)
}

// tcpSockAccess judges a load from struct bpf_tcp_sock. The 64-bit
// counters take 8-byte loads, every other field 4-byte ones.
func (w *walker) tcpSockAccess(off, size int) sockAccess {
	switch {
	case off < 0 || off+size > tcpSockSize || size <= 0 || off%size != 0:
		return sockRefuse
	case size == 8 && off != tcpSockBytesReceived && off != tcpSockBytesAcked:
		return sockRefuse
	case off >= tcpSockDsackDups && !w.c.since(5, 10):
		// The fields from dsack_dups on are newer.
		return sockUnknown
	case off == tcpSockBytesReceived || off == tcpSockBytesAcked:
		if size == 8 {
			return sockAllow
		}
		return sockUnknown
	case off > tcpSockBytesReceived && off < tcpSockBytesAcked+8:
		return sockUnknown
	case size == 4:
		return sockAllow
	}
	return sockUnknown
}

// sockMapValue reports whether r may stand for the value of map m, which
// it can when m holds sockets and r points to one: Linux 5.10 to 7.2 take
// a socket for the value of a socket map update. Linux 7.3 refuses such
// updates from most program types: only sk_lookup and sk_reuseport programs
// still make them, and the others are refused, which is not modelled further.
func (w *walker) sockMapValue(m *MapSpec, r *regState) bool {
	if m == nil || (m.Type != maps.TypeSockMap && m.Type != maps.TypeSockHash) {
		return false
	}
	switch r.Type {
	case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		if w.p.Type == progs.TypeSKLookup || w.p.Type == progs.TypeSKReuseport {
			return w.c.since(5, 10)
		}
		return w.c.since(5, 10) && !w.c.since(7, 3)
	}
	return false
}

// Helpers that take or give socket pointers.
const (
	helperSkRelease       = 86
	helperSkFullsock      = 95
	helperTCPSock         = 96
	helperGetListenerSock = 98
	helperSkAssign        = 124

	helperSkcToTCPSock        = 137
	helperSkcToTCPRequestSock = 139
)

// The BTF types of the socket casts. Without the kernel's BTF the verifier
// cannot know their IDs, so it marks the pointers with values that no
// kernel gives out; nothing reads through them, as every access through a
// BTF pointer is left unjudged.
const (
	btfTCPSock        uint32 = 1<<32 - 1
	btfTCPRequestSock uint32 = 1<<32 - 2
)

// sockHelper runs the helpers of socket pointers that hand out no
// references: bpf_sk_fullsock, bpf_tcp_sock, bpf_get_listener_sock and the
// casts bpf_skc_to_tcp_sock and bpf_skc_to_tcp_request_sock. It also checks
// bpf_sk_release and bpf_sk_assign. The bool reports whether the call was
// one of these.
func (w *walker) sockHelper(st *verifierState, id int32) (bool, error) {
	var ret ValueType
	var btfID uint32
	switch id {
	case helperSkAssign:
		return true, w.skAssign(st)
	case helperSkcToTCPSock:
		ret, btfID = PtrToBTFIDOrNull, btfTCPSock
	case helperSkcToTCPRequestSock:
		ret, btfID = PtrToBTFIDOrNull, btfTCPRequestSock
	case helperSkFullsock, helperGetListenerSock:
		ret = PtrToSocketOrNull
	case helperTCPSock:
		ret = PtrToTCPSockOrNull
	case helperSkRelease:
		if err := st.checkRegRead(1); err != nil {
			return true, err
		}
		f := st.cur()
		r := f.Regs[1]
		switch r.Type {
		case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		case PtrToBTFID:
			// Linux 5.10 takes the result of a socket cast. Only a cast
			// gives a BTF pointer that holds a reference, which the
			// release needs.
			c, ok := r.Var.IsConst()
			if !w.c.since(5, 10) || !ok || c != 0 || r.Off != 0 {
				return true, notImpl("socket release of R1 of type %s", typeName(&r))
			}
		case PtrToBTFIDOrNull:
			return true, notImpl("socket release of R1 of type %s", typeName(&r))
		default:
			return true, typeMismatch(1, &r, "sock_common")
		}
		if r.Ref == 0 || !st.holds(r.Ref) {
			return true, errf(KindHelper, "R1 must be referenced when passed to release function")
		}
		st.release(r.Ref, w.c.privileged)
		for i := 1; i <= 5; i++ {
			f.Regs[i] = notInit()
		}
		f.Regs[0] = unknownScalar()
		return true, nil
	default:
		return false, nil
	}
	if err := st.checkRegRead(1); err != nil {
		return true, err
	}
	f := st.cur()
	r := &f.Regs[1]
	switch r.Type {
	case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
	case PtrToBTFID, PtrToBTFIDOrNull:
		return true, notImpl("socket helper %s on a BTF pointer", helperLabel(id))
	default:
		return true, typeMismatch(1, r, "sock_common")
	}
	// bpf_sk_fullsock, bpf_tcp_sock and the bpf_skc_to casts cast the
	// socket they get, so their result holds the argument's reference:
	// releasing either ends both.
	// bpf_get_listener_sock finds another socket and holds none.
	ref := r.Ref
	if id == helperGetListenerSock {
		ref = 0
	}
	for i := 1; i <= 5; i++ {
		f.Regs[i] = notInit()
	}
	p := newPtr(ret, 0)
	p.ID = w.newID()
	p.Ref = ref
	p.BTFID = btfID
	f.Regs[0] = p
	return true, nil
}

// skAssign runs bpf_sk_assign(ctx, sk, flags), which picks the socket that a
// packet goes to. The socket stays the program's: a reference it holds must
// still be released.
//
// A tc program passes a socket it checked for NULL. An sk_lookup program
// passes a full socket or NULL: from Linux 5.15 also ctx->sk without a check,
// and from 7.3 also the result of a socket map lookup without one.
func (w *walker) skAssign(st *verifierState) error {
	for regno := 1; regno <= 3; regno++ {
		if err := st.checkRegRead(regno); err != nil {
			return err
		}
	}
	f := st.cur()
	if err := checkCtxArg(1, &f.Regs[1]); err != nil {
		return err
	}
	r := &f.Regs[2]
	if w.p.Type == progs.TypeSKLookup {
		switch {
		case isZero(r), r.Type == PtrToSocket:
		case r.Type == PtrToSocketOrNull && w.c.since(5, 15) && (r.Ref == 0 || w.c.since(7, 3)):
		case r.Type == PtrToSockCommon, r.Type == PtrToSockCommonOrNull, r.Type == PtrToTCPSock, r.Type == PtrToTCPSockOrNull,
			r.Type == PtrToBTFID, r.Type == PtrToBTFIDOrNull:
			return notImpl("R2 of type %s passed to bpf_sk_assign in an sk_lookup program", typeName(r))
		default:
			return typeMismatch(2, r, "sock")
		}
	} else {
		switch r.Type {
		case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		case PtrToBTFID:
			return notImpl("BTF pointer passed to bpf_sk_assign")
		default:
			return typeMismatch(2, r, "sock_common, sock, tcp_sock")
		}
	}
	for regno := 1; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	f.Regs[0] = unknownScalar()
	return nil
}

// skStorageArg checks the arguments of bpf_sk_storage_get and
// bpf_sk_storage_delete that their prototypes in package ebpf leave open:
// the socket, which must be a pointer to one, and the initial value, which
// is NULL or value_size readable bytes. It reports whether it checked
// argument regno.
func (w *walker) skStorageArg(st *verifierState, helper string, regno int, m *MapSpec) (bool, error) {
	if helper != "sk_storage_get" && helper != "sk_storage_delete" {
		return false, nil
	}
	r := &st.cur().Regs[regno]
	switch {
	case regno == 2:
		switch r.Type {
		case PtrToSockCommon, PtrToSocket, PtrToTCPSock:
		case PtrToBTFID:
			return true, notImpl("BTF pointer passed to %s", helper)
		default:
			return true, typeMismatch(regno, r, "sock_common, sock, tcp_sock")
		}
		return true, nil
	case regno == 3 && helper == "sk_storage_get":
		if isZero(r) {
			return true, nil
		}
		if m == nil {
			return true, notImpl("initial value of %s without a map", helper)
		}
		if err := packetArg(helper, r); err != nil {
			return true, err
		}
		return true, w.helperMem(st, regno, int(m.ValueSize), false)
	}
	return false, nil
}
