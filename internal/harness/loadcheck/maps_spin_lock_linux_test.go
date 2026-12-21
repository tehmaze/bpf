//go:build linux

package loadcheck

import (
	"bytes"
	"fmt"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/support/kernel"
)

// slLockedBTF returns the BTF of a map whose value is
//
//	struct { u8 pad[lockOff]; struct bpf_spin_lock lock; u8 tail[...]; }
//
// laid out as lockOff bytes of u8 members, the lock, and u8 members up to
// size bytes, with a u32 key or the key of a cgroup storage. lockOff 0 and 4
// with size 8 are the plain cases; lockOff 1 is a lock that is not aligned.
func slLockedBTF(storageKey bool, lockOff, size uint32) (b *btfBlob, keyID, valID uint32) {
	b = newBTFBlob()
	u8 := b.add("unsigned char", kernel.BTFInt, false, 0, 1, 8)
	u32 := b.add("unsigned int", kernel.BTFInt, false, 0, 4, 32)
	u64 := b.add("long long unsigned int", kernel.BTFInt, false, 0, 8, 64)
	lock := b.add("bpf_spin_lock", kernel.BTFStruct, false, 1, 4, b.name("val"), u32, 0)
	var members []uint32
	n := uint32(0)
	for i := uint32(0); i < lockOff; i++ {
		members = append(members, b.name(fmt.Sprintf("p%d", i)), u8, i*8)
		n++
	}
	members = append(members, b.name("lock"), lock, lockOff*8)
	n++
	for i := lockOff + 4; i < size; i++ {
		members = append(members, b.name(fmt.Sprintf("t%d", i)), u8, i*8)
		n++
	}
	valID = b.add("slval", kernel.BTFStruct, false, n, size, members...)
	keyID = u32
	if storageKey {
		keyID = b.add("bpf_cgroup_storage_key", kernel.BTFStruct, false, 2, 16,
			b.name("cgroup_inode_id"), u64, 0, b.name("attach_type"), u32, 64)
	}
	return b, keyID, valID
}

// slSide is the map syscalls of one side of the comparison, with flags on
// both. Every function returns the errno, 0 on success.
type slSide struct {
	update func(key, value []byte, flags uint64) int
	lookup func(key []byte, flags uint64) ([]byte, int)
}

func slKernel(m *kmap) slSide {
	return slSide{
		update: func(k, v []byte, f uint64) int { return int(m.update(k, v, f)) },
		lookup: func(k []byte, f uint64) ([]byte, int) {
			v := make([]byte, m.valueSize)
			if e := m.elem(unix.BPF_MAP_LOOKUP_ELEM, k, v, f); e != 0 {
				return nil, int(e)
			}
			return v, 0
		},
	}
}

func slOurs(m maps.Map) slSide {
	return slSide{
		update: func(k, v []byte, f uint64) int { return maps.Errno(m.Update(k, v, f)) },
		lookup: func(k []byte, f uint64) ([]byte, int) {
			v, err := maps.LookupElem(m, k, f)
			return v, maps.Errno(err)
		},
	}
}

// slStep is one syscall, run on both sides: an update, or a lookup when
// value is nil.
type slStep struct {
	name  string
	key   []byte
	value []byte
	flags uint64
}

// slCompare runs the steps on the kernel and on ours and reports every
// difference in the errno and in the value that a lookup returns.
func slCompare(t *testing.T, kernelSide, ours slSide, steps []slStep) {
	t.Helper()
	for _, s := range steps {
		if s.value != nil {
			k, o := kernelSide.update(s.key, s.value, s.flags), ours.update(s.key, s.value, s.flags)
			if k != o {
				t.Errorf("%s: update errno kernel %d (%v), ours %d (%v)", s.name, k, syscall.Errno(k), o, syscall.Errno(o))
			}
			continue
		}
		kv, k := kernelSide.lookup(s.key, s.flags)
		ov, o := ours.lookup(s.key, s.flags)
		if k != o || !bytes.Equal(kv, ov) {
			t.Errorf("%s: lookup kernel %v errno %d (%v), ours %v errno %d (%v)", s.name, kv, k, syscall.Errno(k), ov, o, syscall.Errno(o))
		}
	}
}

// slValue is an 8-byte value with the given lock word and counter.
func slValue(lock, cnt uint32) []byte {
	v := make([]byte, 8)
	copy(v, []byte{byte(lock), 0, 0, 0})
	copy(v[4:], []byte{byte(cnt), 0, 0, 0})
	return v
}

// slSteps is the sequence of syscalls that the oracle runs on each map type.
// key and other are two keys; hash maps start without them, arrays have
// them. The steps hold the same updates for both; the types differ in the
// answers, which the comparison reads off the kernel.
func slSteps(key, other []byte) []slStep {
	return []slStep{
		{"update any, lock word 1", key, slValue(1, 7), maps.UpdateAny},
		{"lookup after lock word 1", key, nil, 0},
		{"lookup BPF_F_LOCK", key, nil, maps.FlagLock},
		{"lookup flag 8", key, nil, 8},
		{"lookup flag 4|8", key, nil, maps.FlagLock | 8},
		{"lookup missing key", other, nil, 0},
		{"update BPF_F_LOCK|any", key, slValue(1, 8), maps.FlagLock | maps.UpdateAny},
		{"lookup after BPF_F_LOCK|any", key, nil, 0},
		{"update BPF_F_LOCK|exist", key, slValue(0, 9), maps.FlagLock | maps.UpdateExist},
		{"lookup after BPF_F_LOCK|exist", key, nil, 0},
		{"update BPF_F_LOCK|noexist, present", key, slValue(0, 10), maps.FlagLock | maps.UpdateNoExist},
		{"update BPF_F_LOCK|exist, other key", other, slValue(0, 11), maps.FlagLock | maps.UpdateExist},
		{"update BPF_F_LOCK|noexist, other key", other, slValue(1, 12), maps.FlagLock | maps.UpdateNoExist},
		{"lookup other key", other, nil, 0},
		{"update BPF_F_LOCK|any, other key", other, slValue(1, 13), maps.FlagLock | maps.UpdateAny},
		{"lookup other key again", other, nil, maps.FlagLock},
		{"update flag 8", key, slValue(0, 1), 8},
		{"update BPF_F_LOCK|3", key, slValue(0, 1), maps.FlagLock | 3},
		{"update noexist, lock word 1", key, slValue(1, 2), maps.UpdateNoExist},
		{"update exist, lock word 1", key, slValue(1, 3), maps.UpdateExist},
		{"lookup at the end", key, nil, 0},
	}
}

// slNeedLock creates the kernel map and skips the test when the kernel
// refuses a spin lock in that type or has no BPF_F_LOCK.
func slNeedLock(t *testing.T, s lsMapSpec) *kmap {
	t.Helper()
	needDisposableMaps(t)
	km, errno := lsCreateMap(t, s)
	if errno != 0 {
		t.Skipf("the kernel refuses a %v with a spin lock: %v", s.typ, errno)
	}
	return km
}

func slKey(i byte) []byte { return []byte{i, 0, 0, 0} }

// TestOracleMapSpinLock compares the syscalls on a map whose value holds a
// struct bpf_spin_lock: updates leave the lock word alone, BPF_F_LOCK is
// accepted with BPF_ANY, BPF_EXIST and BPF_NOEXIST, and lookups return the
// lock word as zero.
func TestOracleMapSpinLock(t *testing.T) {
	needDisposableMaps(t)
	cases := []struct {
		name    string
		typ     maps.Type
		entries uint32
	}{
		{"array", maps.TypeArray, 4},
		{"hash", maps.TypeHash, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, keyID, valID := slLockedBTF(false, 0, 8)
			km := slNeedLock(t, lsMapSpec{typ: c.typ, key: 4, value: 8, entries: c.entries, btf: b, keyID: keyID, valID: valID})
			if errno := km.update(slKey(0), slValue(0, 0), maps.FlagLock); errno == unix.EINVAL {
				t.Skip("the kernel has no BPF_F_LOCK for map updates")
			}
			ours, err := maps.New(maps.Spec{Type: c.typ, KeySize: 4, ValueSize: 8, MaxEntries: c.entries, HasSpinLock: true})
			if err != nil {
				t.Fatal(err)
			}
			// The probe above stored a zero value in the kernel's map: make
			// both maps start the same way.
			if c.typ == maps.TypeHash {
				if errno := km.delete(slKey(0)); errno != 0 {
					t.Fatalf("deleting the probe entry: %v", errno)
				}
			}
			slCompare(t, slKernel(km), slOurs(ours), slSteps(slKey(0), slKey(1)))
		})
	}
	t.Run("map without a lock", func(t *testing.T) {
		for _, c := range cases {
			km, errno := lsCreateMap(t, lsMapSpec{typ: c.typ, key: 4, value: 8, entries: c.entries})
			if errno != 0 {
				t.Fatal(errno)
			}
			ours, err := maps.New(maps.Spec{Type: c.typ, KeySize: 4, ValueSize: 8, MaxEntries: c.entries})
			if err != nil {
				t.Fatal(err)
			}
			slCompare(t, slKernel(km), slOurs(ours), []slStep{
				{c.name + ": update any", slKey(0), slValue(1, 5), maps.UpdateAny},
				{c.name + ": lookup", slKey(0), nil, 0},
				{c.name + ": update BPF_F_LOCK", slKey(0), slValue(0, 6), maps.FlagLock},
				{c.name + ": update BPF_F_LOCK|any", slKey(0), slValue(0, 6), maps.FlagLock | maps.UpdateAny},
				{c.name + ": lookup BPF_F_LOCK", slKey(0), nil, maps.FlagLock},
				{c.name + ": lookup flag 8", slKey(0), nil, 8},
				{c.name + ": lookup after", slKey(0), nil, 0},
			})
		}
	})
}

// TestOracleMapSpinLockCreate compares which maps the kernel accepts with a
// spin lock in the value: the map types, and a lock that is not aligned. The
// kernel's errno differs by case (EINVAL, ENOTSUPP, EOPNOTSUPP, E2BIG, EFAULT)
// and is logged; the comparison is that both refuse, or both accept. A lock
// outside the value cannot be written in BTF, because the BTF struct has to
// be the size of the value, so that case is only in the unit tests.
func TestOracleMapSpinLockCreate(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 1}) {
		t.Skipf("spin locks in map values are in Linux 5.1, this is %v", kv)
	}
	cases := []struct {
		name           string
		typ            maps.Type
		key            uint32
		entries, flags uint32
		lockOff        uint32
	}{
		{"array", maps.TypeArray, 4, 1, 0, 0},
		{"array with the lock at 4", maps.TypeArray, 4, 1, 0, 4},
		{"hash", maps.TypeHash, 4, 1, 0, 0},
		{"hash, no prealloc", maps.TypeHash, 4, 1, 1, 0},
		{"per-CPU array", maps.TypePerCPUArray, 4, 1, 0, 0},
		{"per-CPU hash", maps.TypePerCPUHash, 4, 1, 0, 0},
		{"LRU hash", maps.TypeLRUHash, 4, 4, 0, 0},
		{"LRU per-CPU hash", maps.TypeLRUPerCPUHash, 4, 4, 0, 0},
		{"array with an unaligned lock", maps.TypeArray, 4, 1, 0, 1},
		{"hash with an unaligned lock", maps.TypeHash, 4, 1, 0, 1},
		{"cgroup storage", maps.TypeCgroupStorage, 16, 0, 0, 0},
		{"per-CPU cgroup storage", maps.TypePerCPUCgroupStorage, 16, 0, 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			storage := c.key == 16
			b, keyID, valID := slLockedBTF(storage, c.lockOff, 8)
			_, errno := lsCreateMap(t, lsMapSpec{typ: c.typ, key: c.key, value: 8, entries: c.entries, flags: c.flags, btf: b, keyID: keyID, valID: valID})
			if errno == unix.EINVAL && c.lockOff == 0 && (c.typ == maps.TypeCgroupStorage || c.typ == maps.TypePerCPUCgroupStorage) {
				needCgroupStorage(t, c.typ)
			}
			_, err := maps.New(maps.Spec{Type: c.typ, KeySize: c.key, ValueSize: 8, MaxEntries: c.entries, Flags: c.flags, HasSpinLock: true, SpinLockOff: c.lockOff})
			t.Logf("kernel errno %d (%v), ours %v", int(errno), errno, err)
			if c.lockOff%4 != 0 && errno == 0 && err != nil {
				// Observed: Linux 5.4 to 6.1 accept a lock at an unaligned
				// offset; 6.6 and later refuse such BTF. The interpreter
				// refuses it.
				t.Logf("documented divergence on %v: the kernel accepts an unaligned lock", kv)
				return
			}
			if (errno == 0) != (err == nil) {
				t.Errorf("kernel refuses: %v (errno %d), ours refuses: %v", errno != 0, int(errno), err != nil)
			} else if errno == 524 && maps.Errno(err) == int(unix.EOPNOTSUPP) {
				// Observed: Linux 5.4 to 6.1 answer ENOTSUPP (524) for a
				// lock in a map type without lock support; 6.6 and later
				// answer EOPNOTSUPP, which the interpreter follows.
				t.Logf("documented divergence on %v: the kernel answers ENOTSUPP", kv)
			} else if errno != 0 && int(errno) != maps.Errno(err) {
				t.Errorf("kernel errno %d, ours %d (%v)", int(errno), maps.Errno(err), err)
			}
		})
	}
}

// TestOracleMapSpinLockProgram updates an array value from user space with a
// lock word of 1, then test-runs a program that takes the lock, increments
// the counter and releases it, twice. The kernel ignored the lock word of the
// update, so both runs get the lock and the counter is 2; the map of ours
// must do the same.
func TestOracleMapSpinLockProgram(t *testing.T) {
	needDisposableMaps(t)
	b, keyID, valID := lsLockBTF(false)
	km, errno := lsCreateMap(t, lsMapSpec{typ: maps.TypeArray, key: 4, value: 8, entries: 1, btf: b, keyID: keyID, valID: valID})
	if errno != 0 {
		t.Skipf("the kernel refuses an array with a spin lock: %v", errno)
	}
	out := lsNewOut(t)
	insns := lsCounterProg(lsFromArray, true)
	p := lsLoadProg(t, ProgSchedCLS, insns, km.fd, out.fd)

	ours, err := maps.New(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, HasSpinLock: true})
	if err != nil {
		t.Fatal(err)
	}
	ourOut := maps.NewArray(4, 1)
	key := make([]byte, 4)
	if e := km.update(key, slValue(1, 0), maps.UpdateAny); e != 0 {
		t.Fatalf("kernel update: %v", e)
	}
	if err := ours.Update(key, slValue(1, 0), maps.UpdateAny); err != nil {
		t.Fatalf("our update: %v", err)
	}
	for i := 1; i <= 2; i++ {
		lsRunKernel(t, p, 1)
		lsRunOurs(t, insns, 1, ours, ourOut)
		if k, o := lsOutValue(t, out), lsOurOut(ourOut); k != uint32(i) || o != uint32(i) {
			t.Errorf("run %d: kernel counter %d, ours %d, want %d", i, k, o, i)
		}
	}
	kv, e := km.lookup(key, 8)
	if e != 0 {
		t.Fatalf("kernel lookup: %v", e)
	}
	ov, err := maps.LookupElem(ours, key, 0)
	if err != nil || !bytes.Equal(kv, ov) {
		t.Errorf("value after the runs: kernel %v, ours %v, %v", kv, ov, err)
	}
}
