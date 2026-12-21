//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/support/kernel"
)

// lsFrame is an Ethernet frame of 64 bytes carrying IPv4, the input of the
// BPF_PROG_TEST_RUN of a cgroup_skb or sched_cls program.
func lsFrame() []byte {
	f := make([]byte, 64)
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	return f
}

// lsUseStorageProg only calls bpf_get_local_storage on map 0, which is what
// makes the kernel create the storage when the program is attached.
func lsUseStorageProg() []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Imm(ebpf.R2, 0),
		ebpf.CallImm(ebpf.HelperGetLocalStorage),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
	}
}

// Where lsCounterProg finds the value it counts in.
const (
	lsFromStorage = iota
	lsFromArray
)

// lsCounterProg finds the 8-byte value (a spin lock word, then a u32
// counter) with bpf_get_local_storage on map 0 or by bpf_map_lookup_elem of
// key 0 in map 0, adds 1 to the counter, optionally under bpf_spin_lock, and
// stores the new counter in key 0 of map 1, an array of u32. It returns 1.
func lsCounterProg(from int, lock bool) []ebpf.Instruction {
	var insns []ebpf.Instruction
	if from == lsFromStorage {
		insns = append(insns,
			ebpf.LdMapFD(ebpf.R1, 0),
			ebpf.Mov64Imm(ebpf.R2, 0),
			ebpf.CallImm(ebpf.HelperGetLocalStorage),
		)
	} else {
		insns = append(insns,
			ebpf.StW(ebpf.R10, -4, 0),
			ebpf.LdMapFD(ebpf.R1, 0),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -4),
			ebpf.CallImm(ebpf.HelperMapLookupElem),
			ebpf.JneImm(ebpf.R0, 0, 2),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		)
	}
	insns = append(insns, ebpf.Mov64Reg(ebpf.R6, ebpf.R0))
	if lock {
		insns = append(insns, ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.CallImm(ebpf.HelperSpinLock))
	}
	insns = append(insns,
		ebpf.LdxW(ebpf.R7, ebpf.R6, 4),
		ebpf.Add64Imm(ebpf.R7, 1),
		ebpf.StxW(ebpf.R6, ebpf.R7, 4),
	)
	if lock {
		insns = append(insns, ebpf.Mov64Reg(ebpf.R1, ebpf.R6), ebpf.CallImm(ebpf.HelperSpinUnlock))
	}
	return append(insns,
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.LdMapFD(ebpf.R1, 1),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JeqImm(ebpf.R0, 0, 1),
		ebpf.StxW(ebpf.R0, ebpf.R7, 0),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
	)
}

// lsLockBTF returns the BTF of a map whose value is struct { struct
// bpf_spin_lock lock; u32 cnt; }, with the key type of an array (a u32) or of
// a cgroup storage (struct bpf_cgroup_storage_key).
func lsLockBTF(storageKey bool) (b *btfBlob, keyID, valID uint32) {
	b = newBTFBlob()
	u32 := b.add("unsigned int", kernel.BTFInt, false, 0, 4, 32)
	u64 := b.add("long long unsigned int", kernel.BTFInt, false, 0, 8, 64)
	lock := b.add("bpf_spin_lock", kernel.BTFStruct, false, 1, 4, b.name("val"), u32, 0)
	valID = b.add("lsval", kernel.BTFStruct, false, 2, 8, b.name("lock"), lock, 0, b.name("cnt"), u32, 32)
	keyID = u32
	if storageKey {
		keyID = b.add("bpf_cgroup_storage_key", kernel.BTFStruct, false, 2, 16,
			b.name("cgroup_inode_id"), u64, 0, b.name("attach_type"), u32, 64)
	}
	return b, keyID, valID
}

func lsU32(b []byte) uint32 { return binary.NativeEndian.Uint32(b) }

// lsOutValue reads key 0 of the out array.
func lsOutValue(t *testing.T, out *kmap) uint32 {
	t.Helper()
	v, errno := out.lookup(make([]byte, 4), 4)
	if errno != 0 {
		t.Fatalf("reading the result: %v", errno)
	}
	return lsU32(v)
}

// lsNewOut creates the u32 array that programs write their result to.
func lsNewOut(t *testing.T) *kmap {
	t.Helper()
	out, errno := lsCreateMap(t, lsMapSpec{typ: maps.TypeArray, key: 4, value: 4, entries: 1})
	if errno != 0 {
		t.Fatalf("creating the result map: %v", errno)
	}
	return out
}

// lsRunKernel test-runs p with the frame, repeat times in one call.
func lsRunKernel(t *testing.T, p *Program, repeat int) {
	t.Helper()
	ret, err := p.TestRunWith(TestRunOptions{Data: lsFrame(), DataOutSize: 128, Repeat: repeat})
	if err != nil {
		t.Skipf("the kernel cannot test-run this program type: %v", err)
	}
	if ret != 1 {
		t.Fatalf("the program returned %d, want 1", ret)
	}
}

// lsRunOurs runs insns n times on the interpreter and returns the result.
func lsRunOurs(t *testing.T, insns []ebpf.Instruction, n int, ms ...maps.Map) {
	t.Helper()
	vm, err := ebpf.New(insns, ebpf.WithMaps(ms...))
	if err != nil {
		t.Fatal(err)
	}
	for range n {
		if r, err := vm.Run(nil); err != nil || r != 1 {
			t.Fatalf("interpreter run = %d, %v, want 1", r, err)
		}
	}
}

func lsOurOut(m *maps.Array) uint32 { return lsU32(m.Get(0)) }

// TestOracleGetLocalStorage test-runs a cgroup_skb program that counts in
// the storage of bpf_get_local_storage. BPF_PROG_TEST_RUN gives each call a
// fresh storage and frees it afterwards, and the repetitions of one call
// share it. The interpreter follows that when each call of the kernel gets
// a new map, and when the repetitions are runs on one map.
func TestOracleGetLocalStorage(t *testing.T) {
	for _, st := range lsStorageTypes {
		t.Run(st.name, func(t *testing.T) {
			needCgroupStorage(t, st.typ)
			km, errno := lsCreateMap(t, lsMapSpec{typ: st.typ, key: 16, value: 8})
			if errno != 0 {
				t.Fatal(errno)
			}
			out := lsNewOut(t)
			p := lsLoadProg(t, ProgCgroupSKB, lsCounterProg(lsFromStorage, false), km.fd, out.fd)
			insns := lsCounterProg(lsFromStorage, false)
			newStorage := func() maps.Map {
				if st.percpu {
					return maps.NewPerCPUCgroupStorage(16, 8, 1)
				}
				return maps.NewCgroupStorage(16, 8)
			}
			for _, repeat := range []int{1, 1, 3, 1} {
				lsRunKernel(t, p, repeat)
				ours := maps.NewArray(4, 1)
				lsRunOurs(t, insns, repeat, newStorage(), ours)
				if k, o := lsOutValue(t, out), lsOurOut(ours); k != o {
					t.Errorf("repeat %d: kernel counter %d, ours %d", repeat, k, o)
				}
			}
			// The storage belongs to the test run, not to a cgroup: the
			// map has none afterwards.
			if _, errno := km.lookup(lsKey(0, 0), 8*possibleCPUs(t)); errno != unix.ENOENT {
				t.Errorf("lookup after the test run: %v, want ENOENT", errno)
			}
			if _, errno := km.nextKey(nil); errno != unix.ENOENT {
				t.Errorf("get_next_key after the test run: %v, want ENOENT", errno)
			}
		})
	}
}

// TestOracleSpinLock test-runs programs that increment a counter between
// bpf_spin_lock and bpf_spin_unlock, in an array value (sched_cls) and in a
// cgroup storage (cgroup_skb), and compares the counters and the value that
// the syscall reads afterwards.
func TestOracleSpinLock(t *testing.T) {
	needDisposableMaps(t)
	t.Run("array value", func(t *testing.T) {
		b, keyID, valID := lsLockBTF(false)
		km, errno := lsCreateMap(t, lsMapSpec{typ: maps.TypeArray, key: 4, value: 8, entries: 1, btf: b, keyID: keyID, valID: valID})
		if errno != 0 {
			t.Skipf("the kernel refuses an array with a spin lock: %v", errno)
		}
		out := lsNewOut(t)
		insns := lsCounterProg(lsFromArray, true)
		p := lsLoadProg(t, ProgSchedCLS, insns, km.fd, out.fd)
		ours, ourOut := maps.NewArray(8, 1), maps.NewArray(4, 1)
		for i := 1; i <= 3; i++ {
			lsRunKernel(t, p, 1)
			lsRunOurs(t, insns, 1, ours, ourOut)
			if k, o := lsOutValue(t, out), lsOurOut(ourOut); k != o || k != uint32(i) {
				t.Errorf("run %d: kernel counter %d, ours %d", i, k, o)
			}
		}
		key := make([]byte, 4)
		kv, ke := km.lookup(key, 8)
		if ke != 0 {
			t.Fatalf("lookup: %v", ke)
		}
		if ov := ours.Lookup(key); !bytes.Equal(kv, ov) {
			t.Errorf("value after the runs: kernel %v, ours %v", kv, ov)
		}

		// What user space sees of the lock word. The kernel never shows or
		// stores it; package maps treats the word as data and has no
		// BPF_F_LOCK. These are gaps, logged and not failed.
		word := []byte{1, 0, 0, 0, 9, 0, 0, 0}
		kUpdate := km.update(key, word, maps.UpdateAny)
		oUpdate := maps.Errno(ours.Update(key, word, maps.UpdateAny))
		kLook, _ := km.lookup(key, 8)
		t.Logf("gap check: update with a lock word of 1: kernel errno %d, value after %v; ours errno %d, value after %v",
			int(kUpdate), kLook, oUpdate, ours.Lookup(key))
		kLock := km.update(key, word, 4) // BPF_F_LOCK
		oLock := maps.Errno(ours.Update(key, word, 4))
		t.Logf("gap check: update with BPF_F_LOCK: kernel errno %d, ours %d", int(kLock), oLock)
	})
	t.Run("cgroup storage", func(t *testing.T) {
		needCgroupStorage(t, maps.TypeCgroupStorage)
		b, keyID, valID := lsLockBTF(true)
		km, errno := lsCreateMap(t, lsMapSpec{typ: maps.TypeCgroupStorage, key: 16, value: 8, btf: b, keyID: keyID, valID: valID})
		if errno != 0 {
			t.Skipf("the kernel refuses a cgroup storage with a spin lock: %v", errno)
		}
		out := lsNewOut(t)
		insns := lsCounterProg(lsFromStorage, true)
		p := lsLoadProg(t, ProgCgroupSKB, insns, km.fd, out.fd)
		for _, repeat := range []int{1, 3} {
			lsRunKernel(t, p, repeat)
			ourOut := maps.NewArray(4, 1)
			lsRunOurs(t, insns, repeat, maps.NewCgroupStorage(16, 8), ourOut)
			if k, o := lsOutValue(t, out), lsOurOut(ourOut); k != o || k != uint32(repeat) {
				t.Errorf("repeat %d: kernel counter %d, ours %d", repeat, k, o)
			}
		}
	})
}

// TestOracleKtimeGetCoarse runs a program that returns 1 when
// bpf_ktime_get_coarse_ns is not ahead of bpf_ktime_get_ns and lags it by
// less than 20ms (two ticks at HZ=100). The interpreter's clock satisfies
// the same program.
func TestOracleKtimeGetCoarse(t *testing.T) {
	needDisposableMaps(t)
	if k, _ := RunningKernel(); !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 11}) {
		t.Skipf("bpf_ktime_get_coarse_ns needs Linux 5.11, this is %v", k)
	}
	insns := []ebpf.Instruction{
		ebpf.CallImm(ebpf.HelperKtimeGetCoarseNS),
		ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.CallImm(ebpf.HelperKtimeGetNS),
		ebpf.JgtReg(ebpf.R6, ebpf.R0, 4),
		ebpf.Sub64Reg(ebpf.R0, ebpf.R6),
		ebpf.JgeImm(ebpf.R0, 20_000_000, 2),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
	p := lsLoadProg(t, ProgSchedCLS, insns)
	lsRunKernel(t, p, 1)
	lsRunOurs(t, insns, 3)
}
