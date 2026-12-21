//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/support/kernel"
)

// skStorageSpec is one BPF_MAP_CREATE of a sk storage map.
type skStorageSpec struct {
	key, value, entries, flags uint32

	// noBTF leaves the BTF key and value type ids out.
	noBTF bool
}

// createSkStorage creates a sk storage map through the raw attribute, as
// createTaskStorage does for task storage: the kernel wants BTF type ids
// for the key and the value. The returned errno is the kernel's answer.
func createSkStorage(t testing.TB, s skStorageSpec) (*kmap, syscall.Errno) {
	t.Helper()
	attr := bpfMapCreateAttr{
		MapType: uint32(maps.TypeSkStorage), KeySize: s.key, ValueSize: s.value,
		MaxEntries: s.entries, MapFlags: s.flags,
	}
	copy(attr.MapName[:], "sk_stor")
	if !s.noBTF {
		b := newBTFBlob()
		intID := b.add("int", kernel.BTFInt, false, 0, 4, 32)
		valID := intID
		if s.value != 4 && s.value != 0 {
			valID = b.add("val", kernel.BTFStruct, false, 1, s.value, b.name("a"), uint32(intID), 0)
		}
		fd, errno, log := loadBTF(b.bytes())
		if errno != 0 {
			t.Skipf("kernel refuses the BTF blob (%v): %s", errno, log)
		}
		defer func() { _ = unix.Close(fd) }()
		attr.BTFFD, attr.BTFKeyType, attr.BTFValType = uint32(fd), uint32(intID), uint32(valID)
	}
	fd, errno := bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errno != 0 {
		return nil, errno
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return &kmap{fd: fd, keySize: s.key, valueSize: s.value}, 0
}

// needSkStorage skips unless the kernel creates sk storage maps.
func needSkStorage(t *testing.T) {
	t.Helper()
	needDisposableMaps(t)
	if _, errno := createSkStorage(t, skStorageSpec{key: 4, value: 4, flags: 1}); errno != 0 {
		t.Skipf("kernel has no sk storage maps: %v", errno)
	}
}

// TestOracleSkStorageCreate compares the creation checks with maps.New: the
// flags, the key and value sizes, max_entries, and the largest value size,
// which is found by bisection on the kernel and must equal
// maps.SkStorageMaxValueSize. A spec without BTF ids is refused by the
// kernel only: the Spec has no way to carry them.
func TestOracleSkStorageCreate(t *testing.T) {
	needSkStorage(t)
	const (
		numa   = 1 << 2
		rdonly = 1 << 3
		wronly = 1 << 4

		rdonlyProg = 1 << 7
		wronlyProg = 1 << 8
		clone      = 1 << 9
		mmap       = 1 << 10
	)
	for _, tc := range []struct {
		name string
		spec skStorageSpec
	}{
		{"valid", skStorageSpec{key: 4, value: 4, flags: 1}},
		{"valid, 16-byte value", skStorageSpec{key: 4, value: 16, flags: 1}},
		{"valid, 4096-byte value", skStorageSpec{key: 4, value: 4096, flags: 1}},
		{"clone", skStorageSpec{key: 4, value: 4, flags: 1 | clone}},
		{"read-only flag", skStorageSpec{key: 4, value: 4, flags: 1 | rdonly}},
		{"write-only flag", skStorageSpec{key: 4, value: 4, flags: 1 | wronly}},
		{"read-only prog flag", skStorageSpec{key: 4, value: 4, flags: 1 | rdonlyProg}},
		{"write-only prog flag", skStorageSpec{key: 4, value: 4, flags: 1 | wronlyProg}},
		{"numa node flag", skStorageSpec{key: 4, value: 4, flags: 1 | numa}},
		{"mmapable flag", skStorageSpec{key: 4, value: 4, flags: 1 | mmap}},
		{"max entries", skStorageSpec{key: 4, value: 4, entries: 1, flags: 1}},
		{"prealloc", skStorageSpec{key: 4, value: 4, flags: 0}},
		{"key size 8", skStorageSpec{key: 8, value: 4, flags: 1}},
		{"key size 0", skStorageSpec{key: 0, value: 4, flags: 1}},
		{"value size 0", skStorageSpec{key: 4, value: 0, flags: 1}},
		{"value size 65535", skStorageSpec{key: 4, value: 65535, flags: 1}},
		{"value size 1 MiB", skStorageSpec{key: 4, value: 1 << 20, flags: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, kerr := createSkStorage(t, tc.spec)
			_, oerr := maps.New(maps.Spec{Type: maps.TypeSkStorage, KeySize: tc.spec.key, ValueSize: tc.spec.value, MaxEntries: tc.spec.entries, Flags: tc.spec.flags})
			if (kerr == 0) != (oerr == nil) {
				t.Errorf("kernel %v, ours %v", kerr, oerr)
			}
			if kerr != 0 && !errors.Is(oerr, maps.ErrInvalidSpec) {
				t.Errorf("kernel %v, ours %v: want ErrInvalidSpec", kerr, oerr)
			}
			t.Logf("kernel: %v", kerr)
		})
	}
	if _, errno := createSkStorage(t, skStorageSpec{key: 4, value: 4, flags: 1, noBTF: true}); errno != unix.EINVAL {
		t.Errorf("without BTF type ids the kernel answers %v, want EINVAL", errno)
	}

	// The largest value size that the kernel accepts.
	lo, hi := uint32(4), uint32(1<<20)
	if _, errno := createSkStorage(t, skStorageSpec{key: 4, value: hi, flags: 1}); errno == 0 {
		t.Fatalf("the kernel accepts a value of %d bytes", hi)
	}
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		if _, errno := createSkStorage(t, skStorageSpec{key: 4, value: mid, flags: 1}); errno == 0 {
			lo = mid
		} else {
			hi = mid
		}
	}
	t.Logf("largest value size of the kernel: %d", lo)
	if lo != maps.SkStorageMaxValueSize {
		t.Errorf("kernel limit %d, maps.SkStorageMaxValueSize %d", lo, maps.SkStorageMaxValueSize)
	}
}

// skSocket opens a TCP socket that is not connected; the kernel keeps its
// storage with the socket and the interpreter keeps it with the ctx.Socket
// that stands for it.
func skSocket(t *testing.T) (int, *ctx.Socket) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd, &ctx.Socket{Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, State: ctx.TCPClose}
}

// TestOracleSkStorageSyscalls runs the same map syscalls on the kernel's map,
// keyed by real socket descriptors, and on maps.SkStorage whose
// WithSocketFD resolver knows those descriptors, and compares the errno and
// the value of every step, including ENOTSOCK for a key that is an open
// file but not a socket.
func TestOracleSkStorageSyscalls(t *testing.T) {
	needSkStorage(t)
	fd1, sk1 := skSocket(t)
	fd2, sk2 := skSocket(t)
	plain, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()

	known := map[uint32]*ctx.Socket{uint32(fd1): sk1, uint32(fd2): sk2}
	ours := maps.NewSkStorage(8, maps.WithSocketFD(skResolve(known)))
	km, kerr := createSkStorage(t, skStorageSpec{key: 4, value: 8, flags: 1})
	if kerr != 0 {
		t.Fatalf("create: %v", kerr)
	}
	key1, key2 := tsKey(uint32(fd1)), tsKey(uint32(fd2))
	v1 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	v2 := []byte{8, 7, 6, 5, 4, 3, 2, 1}

	lookup := func(k []byte) (kv []byte, ke int, ov []byte, oe int) {
		v, e := km.lookup(k, 8)
		ov, oe = skLookupErrno(ours, k)
		return v, int(e), ov, oe
	}
	update := func(k, v []byte, flags uint64) (int, int) {
		return int(km.update(k, v, flags)), maps.Errno(ours.Update(k, v, flags))
	}
	del := func(k []byte) (int, int) { return int(km.delete(k)), maps.Errno(ours.Delete(k)) }

	check := func(name string, ke, oe int) {
		t.Helper()
		if ke != oe {
			t.Errorf("%s: kernel errno %d (%v), ours %d (%v)", name, ke, syscall.Errno(ke), oe, syscall.Errno(oe))
		}
	}
	lookupStep := func(name string, k []byte) {
		t.Helper()
		kv, ke, ov, oe := lookup(k)
		check(name, ke, oe)
		if string(kv) != string(ov) {
			t.Errorf("%s: kernel value %v, ours %v", name, kv, ov)
		}
	}
	updateStep := func(name string, k, v []byte, flags uint64) {
		t.Helper()
		ke, oe := update(k, v, flags)
		check(name, ke, oe)
	}
	deleteStep := func(name string, k []byte) {
		t.Helper()
		ke, oe := del(k)
		check(name, ke, oe)
	}

	lookupStep("lookup of a socket without a value", key1)
	updateStep("update exist on an absent value", key1, v1, maps.UpdateExist)
	deleteStep("delete of an absent value", key1)
	updateStep("update noexist", key1, v1, maps.UpdateNoExist)
	lookupStep("lookup", key1)
	lookupStep("lookup of the other socket", key2)
	updateStep("update noexist on a present value", key1, v2, maps.UpdateNoExist)
	updateStep("update exist", key1, v2, maps.UpdateExist)
	lookupStep("lookup after update", key1)
	updateStep("update with flags 3", key1, v1, 3)
	updateStep("update any on the other socket", key2, v1, maps.UpdateAny)
	lookupStep("lookup of the other socket after update", key2)
	deleteStep("delete", key1)
	deleteStep("delete again", key1)
	lookupStep("other socket keeps its value", key2)
	updateStep("update through a file that is not a socket", tsKey(uint32(plain.Fd())), v1, maps.UpdateAny)
	lookupStep("lookup through a file that is not a socket", tsKey(uint32(plain.Fd())))
	deleteStep("delete through a closed descriptor", tsKey(0x7fffff00))
	lookupStep("lookup through a closed descriptor", tsKey(0x7fffff00))

	// The kernel cannot iterate the map: ENOTSUPP (524).
	_, kn := km.nextKey(nil)
	_, on := ours.NextKey(nil)
	if int(kn) != maps.Errno(on) {
		t.Errorf("get_next_key: kernel errno %d, ours %d", int(kn), maps.Errno(on))
	}
}

// skLookupErrno is Lookup with the errno the kernel gives: ENOENT for a
// missing value, EBADF for a key that is no descriptor.
func skLookupErrno(m *maps.SkStorage, key []byte) ([]byte, int) {
	if v := m.Lookup(key); v != nil {
		return append([]byte(nil), v...), 0
	}
	if err := m.Update(key, make([]byte, m.ValueSize()), maps.UpdateExist); errors.Is(err, maps.ErrBadFD) || errors.Is(err, maps.ErrNotSocket) {
		return nil, maps.Errno(err)
	}
	return nil, int(unix.ENOENT)
}

// Operations of skHelperProg.
const (
	skOpGet = iota
	skOpDelete
)

// skHelperProg is a sched_cls program that looks up the TCP listener on
// 127.0.0.1:port with bpf_sk_lookup_tcp, then calls bpf_sk_storage_get(map
// 0, sk, init, flags) or bpf_sk_storage_delete(map 0, sk), releases the
// socket and returns the first word of the value (0xdead for NULL), or the
// helper's result for the delete. init zero passes a NULL value.
func skHelperProg(port uint16, op int, init, flags int32) []ebpf.Instruction {
	tuple := make([]byte, 48)
	copy(tuple[0:], []byte{10, 0, 0, 2})
	copy(tuple[4:], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(tuple[8:], 40000)
	binary.BigEndian.PutUint16(tuple[10:], port)
	var in []ebpf.Instruction
	in = append(in, ebpf.Mov64Reg(ebpf.R6, ebpf.R1))
	for i := 0; i < 48; i += 4 {
		in = append(in, ebpf.StW(ebpf.R10, int16(-48+i), int32(binary.LittleEndian.Uint32(tuple[i:]))))
	}
	in = append(in,
		ebpf.StW(ebpf.R10, -60, init),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -48),
		ebpf.Mov64Imm(ebpf.R3, 12),
		ebpf.Mov64Imm(ebpf.R4, -1),
		ebpf.Mov64Imm(ebpf.R5, 0),
		ebpf.CallImm(ebpf.HelperSkLookupTCP),
		ebpf.Mov64Reg(ebpf.R7, ebpf.R0),
		ebpf.JneImm(ebpf.R7, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 0xdead01),
		ebpf.Exit(),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R7),
	)
	if op == skOpDelete {
		in = append(in,
			ebpf.CallImm(ebpf.HelperSkStorageDelete),
			ebpf.Mov64Reg(ebpf.R8, ebpf.R0),
			ebpf.Mov64Reg(ebpf.R1, ebpf.R7),
			ebpf.CallImm(ebpf.HelperSkRelease),
			ebpf.Mov64Reg(ebpf.R0, ebpf.R8),
			ebpf.Exit(),
		)
		return in
	}
	if init != 0 {
		in = append(in, ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -60))
	} else {
		in = append(in, ebpf.Mov64Imm(ebpf.R3, 0))
	}
	return append(in,
		ebpf.Mov64Imm(ebpf.R4, flags),
		ebpf.CallImm(ebpf.HelperSkStorageGet),
		ebpf.Mov64Reg(ebpf.R8, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R7),
		ebpf.CallImm(ebpf.HelperSkRelease),
		ebpf.JneImm(ebpf.R8, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 0xdead),
		ebpf.Exit(),
		ebpf.LdxW(ebpf.R0, ebpf.R8, 0),
		ebpf.Exit(),
	)
}

// listenerFD returns the descriptor of a TCP listener on loopback and the
// socket that stands for it in the interpreter.
func listenerFD(t *testing.T) (net.Listener, uint16, int, *ctx.Socket) {
	t.Helper()
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	rc, err := lis.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	fd := -1
	if err := rc.Control(func(f uintptr) { fd = int(f) }); err != nil {
		t.Fatal(err)
	}
	a := lis.Addr().(*net.TCPAddr).AddrPort()
	sk := &ctx.Socket{
		Family: ctx.AFInet, Type: ctx.SockStream, Protocol: ctx.ProtoTCP, State: ctx.TCPListen,
		LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: a.Port(), Addr: 0xffff888000001000,
	}
	return lis, a.Port(), fd, sk
}

// TestOracleSkStorageHelpers runs sched_cls programs that find a loopback
// listener with bpf_sk_lookup_tcp and call bpf_sk_storage_get and
// bpf_sk_storage_delete on it, with BPF_PROG_TEST_RUN, and runs the same
// instructions on the interpreter against a SkStorage and a ctx.Socket for
// that listener, comparing the return values step by step. Between the
// steps the syscall side reads the value on the kernel and through the
// resolver on the map. The kernel's 5.10 to 7.3 runs showed that the value
// the program created is not under the descriptor of the listener that the
// test holds; the test finds the descriptor of this process that the kernel
// does reach it by, and says which in the log. If there is none, the
// syscall-side steps are skipped.
func TestOracleSkStorageHelpers(t *testing.T) {
	needSkStorage(t)
	k, _ := RunningKernel()
	if since, ok := ebpf.HelperSince(ebpf.HelperSkStorageGet); ok && !k.AtLeast(since) {
		t.Skipf("kernel %v has no bpf_sk_storage_get (%v)", k, since)
	}
	upLoopback(t)
	_, port1, fd1, sk1 := listenerFD(t)
	_, port2, fd2, sk2 := listenerFD(t)
	known := map[uint32]*ctx.Socket{uint32(fd1): sk1, uint32(fd2): sk2}
	km, kerr := createSkStorage(t, skStorageSpec{key: 4, value: 4, flags: 1})
	if kerr != 0 {
		t.Fatalf("create: %v", kerr)
	}
	ours := maps.NewSkStorage(4, maps.WithSocketFD(skResolve(known)))
	env := &ctx.Env{Sockets: []*ctx.Socket{sk1, sk2}}
	frame := lsFrame()

	step := func(name string, insns []ebpf.Instruction) {
		t.Helper()
		p := lsLoadProg(t, ProgSchedCLS, insns, km.fd)
		var kret uint32
		var err error
		for range 5 {
			if kret, err = p.TestRun(frame, 1); !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			t.Fatalf("%s: kernel test run: %v", name, err)
		}
		vm, err := ebpf.New(insns, ebpf.WithMaps(ours))
		if err != nil {
			t.Fatal(err)
		}
		oret, err := vm.RunContext(ctx.NewSKB(progs.TypeSchedCLS, frame), env)
		if err != nil {
			t.Fatalf("%s: interpreter: %v", name, err)
		}
		if uint32(oret) != kret {
			t.Errorf("%s: kernel %#x, ours %#x", name, kret, uint32(oret))
		}
	}
	// Observed on 5.4 to 7.3: the socket that bpf_sk_lookup_tcp finds in
	// a test run is not the socket behind the listener's descriptor, and
	// from 5.10 on no descriptor of this process reaches its value. The
	// syscall-side steps run only when the kernel's map holds the value
	// under the listener's own descriptor; otherwise the test logs that and
	// leaves the syscall side to TestOracleSkStorageSyscalls.
	viaFD := map[*ctx.Socket]int{sk1: fd1, sk2: fd2}
	discover := func(name string, sk *ctx.Socket) {
		t.Helper()
		fd, ok := skStorageHolder(t, km)
		if !ok {
			t.Logf("%s: no descriptor of this process reaches the value that the program created", name)
			delete(viaFD, sk)
			return
		}
		if fd != viaFD[sk] {
			t.Logf("%s: the value is under descriptor %d, not %d of the listener; syscall side not compared", name, fd, viaFD[sk])
			delete(viaFD, sk)
			return
		}
		known[uint32(fd)] = sk
	}
	syscallSide := func(name string, sk *ctx.Socket) {
		t.Helper()
		fd, ok := viaFD[sk]
		if !ok {
			return
		}
		kv, ke := km.lookup(tsKey(uint32(fd)), 4)
		ov, oe := skLookupErrno(ours, tsKey(uint32(fd)))
		if int(ke) != oe || string(kv) != string(ov) {
			t.Errorf("%s: syscall lookup kernel %v/%d, ours %v/%d", name, kv, ke, ov, oe)
		}
	}

	step("get without create on an empty map", skHelperProg(port1, skOpGet, 0, 0))
	step("get with unknown flags", skHelperProg(port1, skOpGet, 7, 2))
	step("get with create and unknown flags", skHelperProg(port1, skOpGet, 7, 3))
	syscallSide("after refused gets", sk1)
	step("get with create and no initial value", skHelperProg(port1, skOpGet, 0, 1))
	discover("after create", sk1)
	syscallSide("after create", sk1)
	step("delete", skHelperProg(port1, skOpDelete, 0, 0))
	step("delete again", skHelperProg(port1, skOpDelete, 0, 0))
	step("get with create and an initial value", skHelperProg(port1, skOpGet, 7, 1))
	syscallSide("after create with a value", sk1)
	step("get with create keeps the value", skHelperProg(port1, skOpGet, 9, 1))
	step("get without create", skHelperProg(port1, skOpGet, 0, 0))
	step("other socket has no value", skHelperProg(port2, skOpGet, 0, 0))
	step("other socket gets its own value", skHelperProg(port2, skOpGet, 5, 1))
	step("first socket keeps its value", skHelperProg(port1, skOpGet, 0, 0))
	discover("second socket", sk2)
	syscallSide("second socket", sk2)
	step("delete the second socket's value", skHelperProg(port2, skOpDelete, 0, 0))
	step("first socket still has its value", skHelperProg(port1, skOpGet, 0, 0))
	// Values written by the syscall side are seen by the program.
	if fd, ok := viaFD[sk2]; ok {
		v := []byte{42, 0, 0, 0}
		if e := km.update(tsKey(uint32(fd)), v, maps.UpdateAny); e != 0 {
			t.Fatalf("kernel update: %v", e)
		}
		if err := ours.Update(tsKey(uint32(fd)), v, maps.UpdateAny); err != nil {
			t.Fatal(err)
		}
		step("program reads the value of the syscall side", skHelperProg(port2, skOpGet, 0, 0))
	}
	// A lookup that finds no socket: the helper gets NULL, which both
	// programs report before calling it.
	step("no listener on the port", skHelperProg(1, skOpGet, 0, 1))
}

// skStorageHolder returns the descriptor of this process, among its sockets,
// under which the kernel's map holds a value.
func skStorageHolder(t *testing.T, km *kmap) (int, bool) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd: %v", err)
	}
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if l, err := os.Readlink("/proc/self/fd/" + e.Name()); err != nil || !strings.HasPrefix(l, "socket:") {
			continue
		}
		if _, errno := km.lookup(tsKey(uint32(fd)), 4); errno == 0 {
			return fd, true
		}
	}
	return 0, false
}

// skResolve resolves a sk storage key as the kernel's sockfd_lookup does: a
// socket of known, ENOTSOCK for an open file that is not a socket, EBADF
// otherwise.
func skResolve(known map[uint32]*ctx.Socket) func(uint32) (*ctx.Socket, error) {
	return func(fd uint32) (*ctx.Socket, error) {
		if sk, ok := known[fd]; ok {
			return sk, nil
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(fd), &st); err == nil && st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return nil, maps.ErrNotSocket
		}
		return nil, maps.ErrBadFD
	}
}
