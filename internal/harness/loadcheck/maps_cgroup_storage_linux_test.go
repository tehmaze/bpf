//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// lsMapSpec is one BPF_MAP_CREATE with optional BTF type ids, for the map
// oracles of the cgroup storage and spin lock tests. loadcheck.MapSpec
// cannot carry BTF, so the raw attribute is used.
type lsMapSpec struct {
	typ                        maps.Type
	key, value, entries, flags uint32

	// btf, when not nil, is loaded and its type ids given to the map.
	btf          *btfBlob
	keyID, valID uint32
}

// lsCreateMap creates a map and returns the kernel's errno. A BTF blob that
// the kernel refuses skips the test.
func lsCreateMap(t testing.TB, s lsMapSpec) (*kmap, syscall.Errno) {
	t.Helper()
	attr := bpfMapCreateAttr{
		MapType: uint32(s.typ), KeySize: s.key, ValueSize: s.value,
		MaxEntries: s.entries, MapFlags: s.flags,
	}
	copy(attr.MapName[:], "lsoracle")
	if s.btf != nil {
		fd, errno, log := loadBTF(s.btf.bytes())
		if errno != 0 {
			t.Skipf("kernel refuses the BTF blob (%v): %s", errno, log)
		}
		defer func() { _ = unix.Close(fd) }()
		attr.BTFFD, attr.BTFKeyType, attr.BTFValType = uint32(fd), s.keyID, s.valID
	}
	fd, errno := bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errno != 0 {
		return nil, errno
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return &kmap{fd: fd, keySize: s.key, valueSize: s.value}, 0
}

// lsLoadProg loads a program of type ptype whose map loads name an index of
// fds, and skips the test when the kernel refuses it.
func lsLoadProg(t testing.TB, ptype ProgType, insns []ebpf.Instruction, fds ...int) *Program {
	t.Helper()
	patched := make([]ebpf.Instruction, len(insns))
	copy(patched, insns)
	for i, in := range patched {
		if in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoMapFD {
			fd := fds[in.Imm]
			in.Imm = int32(fd)
			in.Imm64 = in.Imm64&^0xffffffff | uint64(uint32(fd))
			patched[i] = in
		}
	}
	code, err := ebpf.Encode(patched, binary.NativeEndian)
	if err != nil {
		t.Fatal(err)
	}
	lic := append([]byte("GPL"), 0)
	attr := bpfProgLoadAttr{
		ProgType: uint32(ptype), InsnCnt: uint32(len(code) / ebpf.SlotSize),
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

// lsOps is the map syscalls of one side of a comparison. Every function
// returns the errno, 0 on success.
type lsOps struct {
	lookup func(key []byte) ([]byte, int)
	update func(key, value []byte, flags uint64) int
	delete func(key []byte) int
	next   func(key []byte) ([]byte, int)
}

func kernelOps(m *kmap, n int) lsOps {
	return lsOps{
		lookup: func(k []byte) ([]byte, int) { v, e := m.lookup(k, n); return v, int(e) },
		update: func(k, v []byte, f uint64) int { return int(m.update(k, v, f)) },
		delete: func(k []byte) int { return int(m.delete(k)) },
		next:   func(k []byte) ([]byte, int) { v, e := m.nextKey(k); return v, int(e) },
	}
}

// ourOps adapts a map of package maps. The syscall layout of a per-CPU map
// is the one of LookupAll and UpdateAll.
func ourOps(m maps.Map) lsOps {
	type nexter interface {
		NextKey([]byte) ([]byte, error)
	}
	return lsOps{
		lookup: func(k []byte) ([]byte, int) {
			var v []byte
			if p, ok := m.(maps.PerCPU); ok {
				v = p.LookupAll(k)
			} else if v = m.Lookup(k); v != nil {
				v = append([]byte(nil), v...)
			}
			if v == nil {
				return nil, int(unix.ENOENT)
			}
			return v, 0
		},
		update: func(k, v []byte, f uint64) int {
			if p, ok := m.(maps.PerCPU); ok {
				return maps.Errno(p.UpdateAll(k, v, f))
			}
			return maps.Errno(m.Update(k, v, f))
		},
		delete: func(k []byte) int { return maps.Errno(m.Delete(k)) },
		next: func(k []byte) ([]byte, int) {
			v, err := m.(nexter).NextKey(k)
			return v, maps.Errno(err)
		},
	}
}

func lsKey(id uint64, attach uint32) []byte {
	k := make([]byte, 16)
	binary.LittleEndian.PutUint64(k, id)
	binary.LittleEndian.PutUint32(k[8:], attach)
	return k
}

// lsStorageTypes are the two map types of the oracle.
var lsStorageTypes = []struct {
	name   string
	typ    maps.Type
	since  bpf.KernelVersion
	percpu bool
}{
	{"cgroup storage", maps.TypeCgroupStorage, bpf.KernelVersion{Major: 4, Minor: 19}, false},
	{"per-CPU cgroup storage", maps.TypePerCPUCgroupStorage, bpf.KernelVersion{Major: 4, Minor: 20}, true},
}

// needCgroupStorage skips unless the kernel creates maps of the type.
func needCgroupStorage(t *testing.T, typ maps.Type) {
	t.Helper()
	needDisposableMaps(t)
	if _, errno := lsCreateMap(t, lsMapSpec{typ: typ, key: 16, value: 8}); errno != 0 {
		t.Skipf("kernel has no %v maps: %v", typ, errno)
	}
}

// TestOracleCgroupStorageCreate compares the creation checks of both cgroup
// storage types: the kernel creates the map exactly when maps.New does. The
// errno of a refusal is logged.
func TestOracleCgroupStorageCreate(t *testing.T) {
	kv, _ := RunningKernel()
	for _, st := range lsStorageTypes {
		t.Run(st.name, func(t *testing.T) {
			needCgroupStorage(t, st.typ)
			for _, tc := range []struct {
				name string
				spec lsMapSpec
				skip bool
			}{
				{"valid", lsMapSpec{key: 16, value: 8}, false},
				{"key is the cgroup id", lsMapSpec{key: 8, value: 8}, !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 9})},
				{"value size 1", lsMapSpec{key: 16, value: 1}, false},
				{"value size 4096", lsMapSpec{key: 16, value: 4096}, false},
				{"value size 4097", lsMapSpec{key: 16, value: 4097}, false},
				{"value size 8192", lsMapSpec{key: 16, value: 8192}, false},
				{"value size 16384", lsMapSpec{key: 16, value: 16384}, false},
				{"value size 32768", lsMapSpec{key: 16, value: 32768}, false},
				{"value size 32769", lsMapSpec{key: 16, value: 32769}, false},
				{"value size 65535", lsMapSpec{key: 16, value: 65535}, false},
				{"value size 65536", lsMapSpec{key: 16, value: 65536}, false},
				{"value size 0", lsMapSpec{key: 16, value: 0}, false},
				{"key size 4", lsMapSpec{key: 4, value: 8}, false},
				{"key size 12", lsMapSpec{key: 12, value: 8}, false},
				{"key size 24", lsMapSpec{key: 24, value: 8}, false},
				{"key size 0", lsMapSpec{key: 0, value: 8}, false},
				{"max entries 1", lsMapSpec{key: 16, value: 8, entries: 1}, false},
				{"BPF_F_NO_PREALLOC", lsMapSpec{key: 16, value: 8, flags: 1}, false},
				{"BPF_F_NUMA_NODE", lsMapSpec{key: 16, value: 8, flags: 1 << 2}, false},
				{"BPF_F_RDONLY", lsMapSpec{key: 16, value: 8, flags: 1 << 3}, false},
				{"BPF_F_WRONLY", lsMapSpec{key: 16, value: 8, flags: 1 << 4}, false},
				{"BPF_F_RDONLY_PROG", lsMapSpec{key: 16, value: 8, flags: 1 << 7}, !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2})},
				{"BPF_F_WRONLY_PROG", lsMapSpec{key: 16, value: 8, flags: 1 << 8}, !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 2})},
				{"BPF_F_MMAPABLE", lsMapSpec{key: 16, value: 8, flags: 1 << 10}, false},
				{"BPF_F_ZERO_SEED", lsMapSpec{key: 16, value: 8, flags: 1 << 6}, false},
			} {
				if tc.skip {
					continue
				}
				t.Run(tc.name, func(t *testing.T) {
					tc.spec.typ = st.typ
					_, kerr := lsCreateMap(t, tc.spec)
					_, oerr := maps.New(maps.Spec{Type: st.typ, KeySize: tc.spec.key, ValueSize: tc.spec.value, MaxEntries: tc.spec.entries, Flags: tc.spec.flags})
					t.Logf("kernel: %v, ours: %v", kerr, oerr)
					// Linux 4.19 to 5.10 refuse values above 4096 bytes; ours
					// follows the newer kernels, so on the old ones the
					// answer is a documented divergence, not an error.
					if (kerr == 0) != (oerr == nil) {
						if tc.spec.value > 4096 && !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}) {
							t.Logf("documented divergence on Linux before 5.15: kernel %v, ours %v", kerr, oerr)
						} else {
							t.Errorf("kernel %v, ours %v", kerr, oerr)
						}
					}
					if kerr != 0 && oerr != nil && !errors.Is(oerr, maps.ErrInvalidSpec) {
						t.Errorf("ours %v is not ErrInvalidSpec", oerr)
					}
				})
			}
		})
	}
}

// TestOracleCgroupStorageMaxValueSize finds the largest value size that the
// kernel accepts for each type, by bisection between 4096 (accepted on
// every kernel) and 65536 (refused on every kernel), and logs it as "max
// value size N". It fails when the answer differs from the limit of ours on
// a kernel from 5.15; older kernels stop at 4096.
func TestOracleCgroupStorageMaxValueSize(t *testing.T) {
	kv, _ := RunningKernel()
	for _, st := range lsStorageTypes {
		t.Run(st.name, func(t *testing.T) {
			needCgroupStorage(t, st.typ)
			lo, hi := uint32(4096), uint32(65536)
			for hi-lo > 1 {
				mid := lo + (hi-lo)/2
				if _, errno := lsCreateMap(t, lsMapSpec{typ: st.typ, key: 16, value: mid}); errno == 0 {
					lo = mid
				} else {
					hi = mid
				}
			}
			t.Logf("max value size %d", lo)
			ours := uint32(maps.CgroupStorageMaxValueSize)
			if st.percpu {
				ours = maps.PerCPUCgroupStorageMaxValueSize
			}
			switch {
			case !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}):
				if lo != 4096 {
					t.Errorf("max value size %d on a kernel before 5.15, want 4096", lo)
				}
			case lo != ours:
				t.Errorf("kernel max value size %d, ours %d", lo, ours)
			}
		})
	}
}

// TestOracleCgroupStorageSyscalls runs the map syscalls on a storage map
// that no program is attached to: the kernel has no storage then, and every
// syscall that needs one fails. The same calls on a fresh map of ours must
// give the same errno.
func TestOracleCgroupStorageSyscalls(t *testing.T) {
	cpus := 1
	for _, st := range lsStorageTypes {
		t.Run(st.name, func(t *testing.T) {
			needCgroupStorage(t, st.typ)
			if st.percpu {
				cpus = possibleCPUs(t)
			}
			km, errno := lsCreateMap(t, lsMapSpec{typ: st.typ, key: 16, value: 8})
			if errno != 0 {
				t.Fatal(errno)
			}
			n := 8 * cpus
			var ours maps.Map
			if st.percpu {
				ours = maps.NewPerCPUCgroupStorage(16, 8, cpus)
			} else {
				ours = maps.NewCgroupStorage(16, 8)
			}
			lsCompareSteps(t, kernelOps(km, n), ourOps(ours), n, nil)
		})
	}
}

// lsCompareSteps runs the same syscalls on both sides and compares the
// errno and value of each. attach, if not nil, is called once between the
// first group of steps and the second to give both sides a storage for
// cgroup 42 with attach type 1.
func lsCompareSteps(t *testing.T, k, o lsOps, n int, attach func()) {
	t.Helper()
	key := lsKey(42, 1)
	other := lsKey(42, 2)
	v1 := make([]byte, n)
	v2 := make([]byte, n)
	for i := range v1 {
		v1[i], v2[i] = byte(i+1), byte(0xf0+i)
	}
	type step struct {
		name string
		do   func(o lsOps) ([]byte, int)
	}
	group := func(steps []step) {
		for _, s := range steps {
			kv, ke := s.do(k)
			ov, oe := s.do(o)
			if ke != oe {
				t.Errorf("%s: kernel errno %d (%v), ours %d (%v)", s.name, ke, syscall.Errno(ke), oe, syscall.Errno(oe))
			}
			if string(kv) != string(ov) {
				t.Errorf("%s: kernel value %v, ours %v", s.name, kv, ov)
			}
		}
	}
	upd := func(key, v []byte, f uint64) func(lsOps) ([]byte, int) {
		return func(o lsOps) ([]byte, int) { return nil, o.update(key, v, f) }
	}
	look := func(key []byte) func(lsOps) ([]byte, int) {
		return func(o lsOps) ([]byte, int) { return o.lookup(key) }
	}
	del := func(key []byte) func(lsOps) ([]byte, int) {
		return func(o lsOps) ([]byte, int) { return nil, o.delete(key) }
	}
	next := func(key []byte) func(lsOps) ([]byte, int) { return func(o lsOps) ([]byte, int) { return o.next(key) } }

	group([]step{
		{"lookup without storage", look(key)},
		{"update any without storage", upd(key, v1, maps.UpdateAny)},
		{"update exist without storage", upd(key, v1, maps.UpdateExist)},
		{"update noexist without storage", upd(key, v1, maps.UpdateNoExist)},
		{"update with flags 3 without storage", upd(key, v1, 3)},
		{"delete without storage", del(key)},
		{"first key of an empty map", next(nil)},
		{"next key of an absent key", next(key)},
	})
	if attach == nil {
		return
	}
	attach()
	group([]step{
		{"lookup of a new storage", look(key)},
		{"lookup of another attach type", look(other)},
		{"update any", upd(key, v1, maps.UpdateAny)},
		{"lookup after update", look(key)},
		{"update exist", upd(key, v2, maps.UpdateExist)},
		{"lookup after the second update", look(key)},
		{"update noexist on a storage", upd(key, v1, maps.UpdateNoExist)},
		{"update with flags 3", upd(key, v1, 3)},
		{"update another attach type", upd(other, v1, maps.UpdateAny)},
		{"delete a storage", del(key)},
		{"lookup after delete", look(key)},
		{"first key", next(nil)},
		{"next key of an absent key", next(other)},
	})
	// The next key after the last storage is ENOENT. Kernels without
	// upstream commit 5828b9e5b272 ("bpf: fix end-of-list detection in
	// cgroup_storage_get_next_key()", Linux 7.1, backported to 7.0.y and
	// 6.18.y) read a key from the list head instead and answer 0; the
	// interpreter follows the fixed kernels. Of the pinned kernels 4.19.322,
	// 5.4.296 and 6.19.12 lack the fix (4.19, 5.4 and 6.19 are end of
	// life); 5.10, 5.15, 6.1, 6.6 and 6.12 answer ENOENT.
	kv, ke := k.next(key)
	ov, oe := o.next(key)
	switch {
	case ke == 0 && oe == int(syscall.ENOENT):
		t.Logf("next key of the only key: this kernel lacks 5828b9e5b272 (answers 0 with key %x); the interpreter gives ENOENT", kv)
	case ke != oe || string(kv) != string(ov):
		t.Errorf("next key of the only key: kernel errno %d value %v, ours %d value %v", ke, kv, oe, ov)
	}
}

// lsCgroup is a cgroup v2 directory created for a test.
type lsCgroup struct {
	dir string
	fd  int
	id  uint64
}

// lsNewCgroup creates a cgroup below the unified hierarchy and opens it. It
// skips the test when there is none.
func lsNewCgroup(t *testing.T) *lsCgroup {
	t.Helper()
	root := "/sys/fs/cgroup"
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		t.Skipf("no cgroup v2 hierarchy at %s: %v", root, err)
	}
	dir := filepath.Join(root, fmt.Sprintf("loadcheck-cgst-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("cannot create a cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	// The cgroup id is the kernfs id, which name_to_handle_at returns as
	// the first 8 bytes of the handle: the inode number from Linux 5.5 and
	// the inode number with a generation in the high half before that.
	var id uint64
	if h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, dir, 0); err == nil && len(h.Bytes()) >= 8 {
		id = binary.NativeEndian.Uint64(h.Bytes())
	} else {
		var st unix.Stat_t
		if err := unix.Stat(dir, &st); err != nil {
			t.Fatal(err)
		}
		id = st.Ino
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return &lsCgroup{dir: dir, fd: fd, id: id}
}

type lsAttachAttr struct {
	target, prog, attachType, flags uint32
}

// attach attaches p with BPF_CGROUP_INET_EGRESS (attach type 1), and
// detaches it when the test ends; it skips the test when the kernel
// refuses.
func (c *lsCgroup) attach(t *testing.T, p *Program) {
	t.Helper()
	attr := lsAttachAttr{target: uint32(c.fd), prog: uint32(p.fd), attachType: 1}
	if _, errno := bpfSyscall(unix.BPF_PROG_ATTACH, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != 0 {
		t.Skipf("BPF_PROG_ATTACH to a cgroup: %v", errno)
	}
	t.Cleanup(func() { _ = c.detach(p) })
}

func (c *lsCgroup) detach(p *Program) syscall.Errno {
	attr := lsAttachAttr{target: uint32(c.fd), prog: uint32(p.fd), attachType: 1}
	_, errno := bpfSyscall(unix.BPF_PROG_DETACH, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return errno
}

// TestOracleCgroupStorageAttached attaches a cgroup_skb program that uses
// the map to a cgroup, which makes the kernel create the storage, and
// compares lookup, update, delete and get_next_key on it with our map after
// Attach. The storage survives the detach.
func TestOracleCgroupStorageAttached(t *testing.T) {
	for _, st := range lsStorageTypes {
		t.Run(st.name, func(t *testing.T) {
			needCgroupStorage(t, st.typ)
			cpus := 1
			if st.percpu {
				cpus = possibleCPUs(t)
			}
			km, errno := lsCreateMap(t, lsMapSpec{typ: st.typ, key: 16, value: 8})
			if errno != 0 {
				t.Fatal(errno)
			}
			p := lsLoadProg(t, ProgCgroupSKB, lsUseStorageProg(), km.fd)
			cg := lsNewCgroup(t)
			n := 8 * cpus
			var ours maps.Map
			var attachOurs func(cgroup uint64, attach uint32)
			if st.percpu {
				m := maps.NewPerCPUCgroupStorage(16, 8, cpus)
				ours, attachOurs = m, func(c uint64, a uint32) { m.Attach(c, a) }
			} else {
				m := maps.NewCgroupStorage(16, 8)
				ours, attachOurs = m, func(c uint64, a uint32) { m.Attach(c, a) }
			}
			// The steps use cgroup 42; the kernel's cgroup has another id,
			// so map ours to the kernel's key through a translating pair.
			kops := kernelOps(km, n)
			realKey := func(k []byte) []byte {
				if k == nil {
					return nil
				}
				out := append([]byte(nil), k...)
				if binary.LittleEndian.Uint64(out) == 42 {
					binary.LittleEndian.PutUint64(out, cg.id)
				}
				return out
			}
			wrapped := lsOps{
				lookup: func(k []byte) ([]byte, int) { return kops.lookup(realKey(k)) },
				update: func(k, v []byte, f uint64) int { return kops.update(realKey(k), v, f) },
				delete: func(k []byte) int { return kops.delete(realKey(k)) },
				next: func(k []byte) ([]byte, int) {
					v, e := kops.next(realKey(k))
					if v != nil && binary.LittleEndian.Uint64(v) == cg.id {
						binary.LittleEndian.PutUint64(v, 42)
					}
					return v, e
				},
			}
			lsCompareSteps(t, wrapped, ourOps(ours), n, func() {
				cg.attach(t, p)
				attachOurs(42, 1)
			})
			// Linux 5.10 and later keep the storage after the detach, and
			// so do we. 4.19 and 5.4 free it: a documented divergence.
			if errno := cg.detach(p); errno != 0 {
				t.Fatalf("detach: %v", errno)
			}
			_, e := km.lookup(lsKey(cg.id, 1), n)
			kv, _ := RunningKernel()
			if kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
				if e != 0 {
					t.Errorf("lookup after detach: %v, want 0", e)
				}
			} else {
				t.Logf("documented divergence on Linux before 5.10: lookup after detach is %v", e)
				if e != unix.ENOENT {
					t.Errorf("lookup after detach: %v, want ENOENT", e)
				}
			}
		})
	}
}
