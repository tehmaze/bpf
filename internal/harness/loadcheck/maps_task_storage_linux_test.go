//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/support/kernel"
)

// taskStorageSpec is one BPF_MAP_CREATE of a task storage map.
type taskStorageSpec struct {
	key, value, entries, flags uint32

	// noBTF leaves the BTF key and value type ids out.
	noBTF bool
}

// createTaskStorage creates a task storage map. The kernel wants BTF type
// ids for the key (a 4-byte int) and the value (a struct or int of the value
// size), which loadcheck.MapSpec cannot carry, so the map is created with
// the raw attribute. The returned errno is the kernel's answer.
func createTaskStorage(t testing.TB, s taskStorageSpec) (*kmap, syscall.Errno) {
	t.Helper()
	attr := bpfMapCreateAttr{
		MapType: uint32(maps.TypeTaskStorage), KeySize: s.key, ValueSize: s.value,
		MaxEntries: s.entries, MapFlags: s.flags,
	}
	copy(attr.MapName[:], "task_stor")
	if !s.noBTF {
		// Types: 1 is int (4 bytes, 32 bits); the value is an array of
		// ints that has the value size.
		b := newBTFBlob()
		intID := b.add("int", kernel.BTFInt, false, 0, 4, 32)
		valID := intID
		if s.value != 4 && s.value != 0 {
			// A struct with one member per word: name, type, offset.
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

// needTaskStorage skips unless the kernel creates task storage maps.
func needTaskStorage(t *testing.T) {
	t.Helper()
	needDisposableMaps(t)
	if _, errno := createTaskStorage(t, taskStorageSpec{key: 4, value: 4, flags: 1}); errno != 0 {
		t.Skipf("kernel has no task storage maps: %v", errno)
	}
}

// TestOracleTaskStorageCreate compares the creation checks. The kernel's
// verdict is EINVAL for each refusal; maps.New must refuse the same specs.
// A spec without BTF ids is refused by the kernel only: the Spec has no way
// to carry them.
func TestOracleTaskStorageCreate(t *testing.T) {
	needTaskStorage(t)
	for _, tc := range []struct {
		name string
		spec taskStorageSpec
	}{
		{"valid", taskStorageSpec{key: 4, value: 4, flags: 1}},
		{"valid, 16-byte value", taskStorageSpec{key: 4, value: 16, flags: 1}},
		{"max entries", taskStorageSpec{key: 4, value: 4, entries: 1, flags: 1}},
		{"prealloc", taskStorageSpec{key: 4, value: 4, flags: 0}},
		{"key size 8", taskStorageSpec{key: 8, value: 4, flags: 1}},
		{"key size 0", taskStorageSpec{key: 0, value: 4, flags: 1}},
		{"value size 0", taskStorageSpec{key: 4, value: 0, flags: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, kerr := createTaskStorage(t, tc.spec)
			_, oerr := maps.New(maps.Spec{Type: maps.TypeTaskStorage, KeySize: tc.spec.key, ValueSize: tc.spec.value, MaxEntries: tc.spec.entries, Flags: tc.spec.flags})
			if (kerr == 0) != (oerr == nil) {
				t.Errorf("kernel %v, ours %v", kerr, oerr)
			}
			if kerr != 0 && !errors.Is(oerr, maps.ErrInvalidSpec) {
				t.Errorf("kernel %v, ours %v: want ErrInvalidSpec", kerr, oerr)
			}
			t.Logf("kernel: %v", kerr)
		})
	}
	noBTF := taskStorageSpec{key: 4, value: 4, flags: 1, noBTF: true}
	if _, errno := createTaskStorage(t, noBTF); errno != unix.EINVAL {
		t.Errorf("without BTF type ids the kernel answers %v, want EINVAL", errno)
	}
}

// pidfdOf returns a pidfd of the test process, or skips.
func pidfdOf(t *testing.T) int {
	t.Helper()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func tsKey(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// TestOracleTaskStorageSyscalls runs the same map syscalls on the kernel's
// map, keyed by a pidfd of this process, and on maps.TaskStorage whose
// WithTaskFD resolver knows that pidfd, and compares the errno and the value
// of every step.
func TestOracleTaskStorageSyscalls(t *testing.T) {
	needTaskStorage(t)
	pidfd := pidfdOf(t)
	plain, errno := os.Open("/dev/null")
	if errno != nil {
		t.Fatal(errno)
	}
	defer func() { _ = plain.Close() }()

	const fakeTask = 0xffff888012345678
	ours := maps.NewTaskStorage(8, maps.WithTaskFD(func(fd uint32) (uint64, bool) {
		return fakeTask, fd == uint32(pidfd)
	}))
	km, kerr := createTaskStorage(t, taskStorageSpec{key: 4, value: 8, flags: 1})
	if kerr != 0 {
		t.Fatalf("create: %v", kerr)
	}
	key := tsKey(uint32(pidfd))
	v1 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	v2 := []byte{8, 7, 6, 5, 4, 3, 2, 1}

	kUpdate := func(val []byte, flags uint64) func([]byte) ([]byte, int) {
		return func(k []byte) ([]byte, int) { return nil, int(km.update(k, val, flags)) }
	}
	oUpdate := func(val []byte, flags uint64) func([]byte) ([]byte, int) {
		return func(k []byte) ([]byte, int) { return nil, maps.Errno(ours.Update(k, val, flags)) }
	}
	for _, tc := range []struct {
		name   string
		key    []byte
		kernel func([]byte) ([]byte, int)
		ours   func([]byte) ([]byte, int)
	}{
		{"lookup of a task without a value", key,
			func(k []byte) ([]byte, int) { v, e := km.lookup(k, 8); return v, int(e) },
			func(k []byte) ([]byte, int) { return lookupErrno(ours, k) }},
		{"update exist on an absent value", key,
			kUpdate(v1, maps.UpdateExist),
			oUpdate(v1, maps.UpdateExist)},
		{"delete of an absent value", key,
			func(k []byte) ([]byte, int) { return nil, int(km.delete(k)) },
			func(k []byte) ([]byte, int) { return nil, maps.Errno(ours.Delete(k)) }},
		{"update noexist", key,
			kUpdate(v1, maps.UpdateNoExist),
			oUpdate(v1, maps.UpdateNoExist)},
		{"lookup", key,
			func(k []byte) ([]byte, int) { v, e := km.lookup(k, 8); return v, int(e) },
			func(k []byte) ([]byte, int) { return lookupErrno(ours, k) }},
		{"update noexist on a present value", key,
			kUpdate(v2, maps.UpdateNoExist),
			oUpdate(v2, maps.UpdateNoExist)},
		{"update exist", key,
			kUpdate(v2, maps.UpdateExist),
			oUpdate(v2, maps.UpdateExist)},
		{"lookup after update", key,
			func(k []byte) ([]byte, int) { v, e := km.lookup(k, 8); return v, int(e) },
			func(k []byte) ([]byte, int) { return lookupErrno(ours, k) }},
		{"update with flags 3", key,
			kUpdate(v1, 3),
			oUpdate(v1, 3)},
		{"delete", key,
			func(k []byte) ([]byte, int) { return nil, int(km.delete(k)) },
			func(k []byte) ([]byte, int) { return nil, maps.Errno(ours.Delete(k)) }},
		{"delete again", key,
			func(k []byte) ([]byte, int) { return nil, int(km.delete(k)) },
			func(k []byte) ([]byte, int) { return nil, maps.Errno(ours.Delete(k)) }},
		{"update any", key,
			kUpdate(v1, maps.UpdateAny),
			oUpdate(v1, maps.UpdateAny)},
		{"update through a file that is not a pidfd", tsKey(uint32(plain.Fd())),
			kUpdate(v1, maps.UpdateAny),
			oUpdate(v1, maps.UpdateAny)},
		{"lookup through a file that is not a pidfd", tsKey(uint32(plain.Fd())),
			func(k []byte) ([]byte, int) { v, e := km.lookup(k, 8); return v, int(e) },
			func(k []byte) ([]byte, int) { return lookupErrno(ours, k) }},
		{"delete through a closed descriptor", tsKey(0x7fffff00),
			func(k []byte) ([]byte, int) { return nil, int(km.delete(k)) },
			func(k []byte) ([]byte, int) { return nil, maps.Errno(ours.Delete(k)) }},
	} {
		kv, ke := tc.kernel(tc.key)
		ov, oe := tc.ours(tc.key)
		if ke != oe {
			t.Errorf("%s: kernel errno %d (%v), ours %d (%v)", tc.name, ke, syscall.Errno(ke), oe, syscall.Errno(oe))
		}
		if string(kv) != string(ov) {
			t.Errorf("%s: kernel value %v, ours %v", tc.name, kv, ov)
		}
	}
	// The kernel cannot iterate the map: ENOTSUPP (524).
	_, kn := km.nextKey(nil)
	_, on := ours.NextKey(nil)
	if int(kn) != maps.Errno(on) {
		t.Errorf("get_next_key: kernel errno %d, ours %d", int(kn), maps.Errno(on))
	}
}

// lookupErrno is Lookup with the errno the kernel gives: ENOENT for a
// missing value, EBADF for a key that is not a pidfd.
func lookupErrno(m *maps.TaskStorage, key []byte) ([]byte, int) {
	if v := m.Lookup(key); v != nil {
		return append([]byte(nil), v...), 0
	}
	// Lookup folds both failures into nil; ask Update's resolver through
	// a harmless no-op to tell them apart.
	if err := m.Update(key, make([]byte, m.ValueSize()), maps.UpdateExist); errors.Is(err, maps.ErrBadFD) {
		return nil, maps.Errno(err)
	}
	return nil, int(unix.ENOENT)
}

// rawTracepointProg loads a raw tracepoint program with a map whose
// descriptor replaces map index 0, through the raw attribute so that the
// map can be a task storage map. The program is returned as a Program that
// owns no maps.
func rawTracepointProg(t *testing.T, insns []ebpf.Instruction, mapFD int) *Program {
	t.Helper()
	patched := make([]ebpf.Instruction, len(insns))
	copy(patched, insns)
	for i, in := range patched {
		if in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoMapFD {
			in.Imm = int32(mapFD)
			in.Imm64 = in.Imm64&^0xffffffff | uint64(uint32(mapFD))
			patched[i] = in
		}
	}
	code, err := ebpf.Encode(patched, binary.NativeEndian)
	if err != nil {
		t.Fatal(err)
	}
	lic := append([]byte("GPL"), 0)
	attr := bpfProgLoadAttr{
		ProgType: uint32(ProgRawTracepoint), InsnCnt: uint32(len(code) / ebpf.SlotSize),
		Insns: uint64(uintptr(unsafe.Pointer(&code[0]))), License: uint64(uintptr(unsafe.Pointer(&lic[0]))),
	}
	pl := progLoader{cfg: newConfig(nil), attr: &attr, keep: [][]byte{code, lic}}
	fd, errno, log := pl.load()
	if errno != 0 {
		t.Skipf("kernel does not load the program: %v\n%s", errno, log)
	}
	p := &Program{fd: fd}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// storageProg is get_current_task_btf then bpf_task_storage_get(map 0,
// task, init, flags), returning the first word of the value, 0xdead for NULL.
func storageProg(init *int32, flags int32) []ebpf.Instruction {
	insns := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R2, ebpf.R0)}
	if init != nil {
		insns = append(insns, ebpf.StW(ebpf.R10, -8, *init), ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -8))
	} else {
		insns = append(insns, ebpf.Mov64Imm(ebpf.R3, 0))
	}
	return append(insns,
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Imm(ebpf.R4, flags),
		ebpf.CallImm(ebpf.HelperTaskStorageGet),
		ebpf.JneImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 0xdead),
		ebpf.Exit(),
		ebpf.LdxW(ebpf.R0, ebpf.R0, 0),
		ebpf.Exit(),
	)
}

// TestOracleTaskHelpers runs programs that call the task helpers with
// BPF_PROG_TEST_RUN on a raw tracepoint program (Linux 5.10 and later, the
// helpers need 5.11) and runs the same instructions on the interpreter with
// a TaskStorage map, comparing the return values.
func TestOracleTaskHelpers(t *testing.T) {
	needTaskStorage(t)
	// Task storage belongs to a thread (a task_struct), and a test run
	// executes on the calling thread: stay on one so that every step sees
	// the same task.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	km, kerr := createTaskStorage(t, taskStorageSpec{key: 4, value: 4, flags: 1})
	if kerr != 0 {
		t.Fatalf("create: %v", kerr)
	}
	ours := maps.NewTaskStorage(4)
	const task = 0xffff888000001000
	seven, nine := int32(7), int32(9)
	delProg := []ebpf.Instruction{
		ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF), ebpf.Mov64Reg(ebpf.R2, ebpf.R0),
		ebpf.LdMapFD(ebpf.R1, 0), ebpf.CallImm(ebpf.HelperTaskStorageDelete), ebpf.Exit(),
	}
	steps := []struct {
		name  string
		insns []ebpf.Instruction
	}{
		{"get without create on an empty map", storageProg(nil, 0)},
		{"get with unknown flags", storageProg(&seven, 2)},
		{"get with create and no initial value", storageProg(nil, 1)},
		{"delete", delProg},
		{"delete again", delProg},
		{"get with create and an initial value", storageProg(&seven, 1)},
		{"get with create keeps the value", storageProg(&nine, 1)},
		{"get without create", storageProg(nil, 0)},
		{"delete the value", delProg},
		{"get with create and another initial value", storageProg(&nine, 1)},
	}
	for _, s := range steps {
		p := rawTracepointProg(t, s.insns, km.fd)
		kret, err := p.TestRunWith(TestRunOptions{})
		if err != nil {
			t.Skipf("raw tracepoint programs cannot be test-run here: %v", err)
		}
		vm, err := ebpf.New(s.insns, ebpf.WithMaps(ours))
		if err != nil {
			t.Fatal(err)
		}
		oret, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{Task: &ctx.Task{Addr: task}})
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if uint32(oret) != kret {
			t.Errorf("%s: kernel %#x, ours %#x", s.name, kret, uint32(oret))
		}
	}
}

// TestOracleGetCurrentTaskBTF checks that the helper returns a non-zero
// pointer in a test run, where ours returns the address of Env.Task.
func TestOracleGetCurrentTaskBTF(t *testing.T) {
	needTaskStorage(t)
	km, _ := createTaskStorage(t, taskStorageSpec{key: 4, value: 4, flags: 1})
	insns := []ebpf.Instruction{
		ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF),
		ebpf.JeqImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
	p := rawTracepointProg(t, insns, km.fd)
	kret, err := p.TestRunWith(TestRunOptions{})
	if err != nil {
		t.Skipf("raw tracepoint programs cannot be test-run here: %v", err)
	}
	vm, err := ebpf.New(insns)
	if err != nil {
		t.Fatal(err)
	}
	oret, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{Task: &ctx.Task{Addr: 0xffff888000001000}})
	if err != nil {
		t.Fatal(err)
	}
	if kret != 1 || oret != 1 {
		t.Errorf("non-zero task pointer: kernel %d, ours %d, want 1 and 1", kret, oret)
	}
}

// TestOracleProbeWriteUser writes from a test-run program into an anonymous
// mapping of this process, which is the user memory of the current task, and
// into an address that is not mapped, and compares the return value and the
// memory with the interpreter's.
func TestOracleProbeWriteUser(t *testing.T) {
	needDisposableMaps(t)
	page, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Munmap(page) }()
	base := uint64(uintptr(unsafe.Pointer(&page[0])))
	gone, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	goneAddr := uint64(uintptr(unsafe.Pointer(&gone[0])))
	if err := unix.Munmap(gone); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		dst  uint64
		n    int32
	}{
		{"inside the page", base + 8, 4},
		{"the last bytes of the page", base + 4088, 8},
		{"unmapped page", goneAddr, 4},
		{"NULL", 0, 4},
	} {
		insns := []ebpf.Instruction{
			ebpf.StDW(ebpf.R10, -8, 0x44434241), ebpf.LdImm64(ebpf.R1, tc.dst),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -8),
			ebpf.Mov64Imm(ebpf.R3, min(tc.n, 8)), ebpf.CallImm(ebpf.HelperProbeWriteUser), ebpf.Exit(),
		}
		clear(page)
		p := rawTracepointProg(t, insns, -1)
		kret, err := p.TestRunWith(TestRunOptions{})
		if err != nil {
			t.Skipf("raw tracepoint programs cannot be test-run here: %v", err)
		}
		kmem := append([]byte(nil), page...)

		user := &ctx.Memory{}
		mine := make([]byte, 4096)
		if err := user.Map(base, mine); err != nil {
			t.Fatal(err)
		}
		vm, err := ebpf.New(insns)
		if err != nil {
			t.Fatal(err)
		}
		oret, err := vm.RunContext(ctx.NewRawTracepoint(), &ctx.Env{User: user})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if uint32(oret) != kret {
			t.Errorf("%s: kernel %#x, ours %#x", tc.name, kret, uint32(oret))
		}
		if string(kmem) != string(mine) {
			t.Errorf("%s: the page differs between the kernel and the interpreter", tc.name)
		}
	}
}
