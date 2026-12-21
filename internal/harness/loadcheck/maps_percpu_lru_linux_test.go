//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// The oracle tests of the per-CPU and LRU maps run the same operations on a
// kernel map and on the map of package ebpf/maps with the kernel's number of
// possible CPUs, and compare the errno and the value of every step. What the
// LRU maps evict is only compared as properties, see lruCore.

const enotsupp = syscall.Errno(524)

// pair is one kernel map and its model.
type pair struct {
	t    *testing.T
	k    *kmap
	ours maps.Map
	cpus int

	// vlen is the length of the value buffers of the syscall: the value
	// size, or cpus times the value size rounded up to 8 for a per-CPU map.
	vlen int

	// vsize is the size of one value.
	vsize int
}

// newPair creates the kernel map of spec and ours, skipping the test on a
// kernel that does not have the type.
func newPair(t *testing.T, spec MapSpec, ours maps.Map) *pair {
	t.Helper()
	k, errno := newKmap(t, spec)
	switch errno {
	case 0:
	case unix.EINVAL, enotsupp, unix.EPERM, unix.ENOSYS:
		t.Skipf("the kernel cannot create a %v map with flags %#x: %v", spec.Type, spec.Flags, errno)
	default:
		t.Fatalf("creating the %v map: %v", spec.Type, errno)
	}
	p := &pair{t: t, k: k, ours: ours, cpus: 1, vlen: int(spec.ValueSize), vsize: int(spec.ValueSize)}
	if pc, ok := ours.(maps.PerCPU); ok {
		p.cpus = pc.CPUs()
		p.vlen = p.cpus * int(roundUp8(spec.ValueSize))
	}
	return p
}

func roundUp8(n uint32) uint32 { return (n + 7) &^ 7 }

func ukey(i uint32) []byte { return binary.NativeEndian.AppendUint32(nil, i) }

// val is a value buffer of the map's syscall layout whose bytes encode seed
// and position, so that every CPU's slot differs. The padding after each
// slot is zero: Linux 7.0 drops it, earlier kernels store it.
func (p *pair) val(seed byte) []byte {
	b := make([]byte, p.vlen)
	stride := p.vlen / p.cpus
	for i := range b {
		if i%stride < p.vsize {
			b[i] = seed + byte(i)*3
		}
	}
	return b
}

// skipFlags3 reports whether flags 3 (NOEXIST|EXIST) are not compared: Linux
// 7.0 and later accept them on per-CPU maps, with the new BPF_F_CPU flags,
// where earlier kernels fail with EINVAL, and ours follows the earlier
// kernels.
func (p *pair) skipFlags3() bool {
	if _, ok := p.ours.(maps.PerCPU); !ok {
		return false
	}
	if k, _ := RunningKernel(); k.Major >= 7 {
		p.t.Logf("flags 3 on a per-CPU map are not compared on Linux %d.%d", k.Major, k.Minor)
		return true
	}
	return false
}

func (p *pair) updateOurs(key, v []byte, flags uint64) int {
	if pc, ok := p.ours.(maps.PerCPU); ok {
		return maps.Errno(pc.UpdateAll(key, v, flags))
	}
	return maps.Errno(p.ours.Update(key, v, flags))
}

func (p *pair) lookupOurs(key []byte) ([]byte, int) {
	var v []byte
	if pc, ok := p.ours.(maps.PerCPU); ok {
		v = pc.LookupAll(key)
	} else if pk, ok := p.ours.(interface{ Peek([]byte) []byte }); ok {
		v = pk.Peek(key) // the syscall does not refresh LRU elements
	} else if v = p.ours.Lookup(key); v != nil {
		v = bytes.Clone(v)
	}
	if v == nil {
		return nil, int(unix.ENOENT)
	}
	return v, 0
}

func (p *pair) keysOurs() [][]byte {
	if k, ok := p.ours.(interface{ Keys() [][]byte }); ok {
		return k.Keys()
	}
	var out [][]byte
	for k := range p.ours.(interface {
		All() iter.Seq2[[]byte, []byte]
	}).All() {
		out = append(out, k)
	}
	return out
}

// update runs BPF_MAP_UPDATE_ELEM on both and compares the errnos.
func (p *pair) update(name string, key, v []byte, flags uint64) {
	p.t.Helper()
	kerr := p.k.update(key, v, flags)
	oerr := p.updateOurs(key, v, flags)
	if int(kerr) != oerr {
		p.t.Errorf("%s: update key %x flags %d: kernel errno %v (%d), ours %d", name, key, flags, kerr, int(kerr), oerr)
	}
}

// lookup runs BPF_MAP_LOOKUP_ELEM on both and compares errno and value.
func (p *pair) lookup(name string, key []byte) {
	p.t.Helper()
	kv, kerr := p.k.lookup(key, p.vlen)
	ov, oerr := p.lookupOurs(key)
	if int(kerr) != oerr {
		p.t.Errorf("%s: lookup key %x: kernel errno %v, ours %d", name, key, kerr, oerr)
		return
	}
	if kerr == 0 && !bytes.Equal(kv, ov) {
		p.t.Errorf("%s: lookup key %x:\n kernel %x\n ours   %x", name, key, kv, ov)
	}
}

func (p *pair) delete(name string, key []byte) {
	p.t.Helper()
	kerr := p.k.delete(key)
	oerr := maps.Errno(p.ours.Delete(key))
	if int(kerr) != oerr {
		p.t.Errorf("%s: delete key %x: kernel errno %v, ours %d", name, key, kerr, oerr)
	}
}

func sorted(keys [][]byte) [][]byte {
	out := slices.Clone(keys)
	slices.SortFunc(out, bytes.Compare)
	return out
}

// walk compares the keys of the BPF_MAP_GET_NEXT_KEY walk with ours as sets.
func (p *pair) walk(name string) {
	p.t.Helper()
	kk, errno := p.k.keys()
	if errno != 0 {
		p.t.Errorf("%s: get_next_key: %v", name, errno)
		return
	}
	got, want := sorted(kk), sorted(p.keysOurs())
	if !slices.EqualFunc(got, want, bytes.Equal) {
		p.t.Errorf("%s: keys\n kernel %x\n ours   %x", name, got, want)
	}
}

// arrayScript is the script of the per-CPU array: the errno of every flag on
// an index that always exists, the capacity and an array that cannot delete.
func arrayScript(p *pair, max uint32) {
	p.lookup("fresh element", ukey(0))
	p.lookup("last element", ukey(max-1))
	p.lookup("beyond the capacity", ukey(max))
	p.update("any", ukey(1), p.val(1), maps.UpdateAny)
	p.lookup("after any", ukey(1))
	p.update("noexist", ukey(1), p.val(2), maps.UpdateNoExist)
	p.update("noexist on an untouched index", ukey(2), p.val(2), maps.UpdateNoExist)
	p.update("exist", ukey(1), p.val(3), maps.UpdateExist)
	p.update("exist on an untouched index", ukey(2), p.val(4), maps.UpdateExist)
	p.lookup("after exist", ukey(1))
	p.lookup("untouched", ukey(3))
	p.update("beyond the capacity", ukey(max), p.val(5), maps.UpdateAny)
	p.update("beyond the capacity, noexist", ukey(max), p.val(5), maps.UpdateNoExist)
	p.update("beyond the capacity, exist", ukey(max), p.val(5), maps.UpdateExist)
	p.update("far beyond the capacity", ukey(1<<31), p.val(5), maps.UpdateAny)
	if !p.skipFlags3() {
		p.update("flags 3", ukey(1), p.val(6), 3)
		p.update("flags 3 beyond the capacity", ukey(max), p.val(6), 3)
	}
	p.delete("delete", ukey(1))
	p.lookup("after the failed delete", ukey(1))
	p.walk("walk")
}

// hashScript is the script of the hashes with a fixed capacity; when the
// map evicts, full is false and the capacity errors are not expected.
func hashScript(p *pair, max uint32, evicts bool) {
	p.update("exist on an empty map", ukey(1), p.val(1), maps.UpdateExist)
	p.lookup("empty map", ukey(1))
	p.delete("delete on an empty map", ukey(1))
	p.update("noexist", ukey(1), p.val(1), maps.UpdateNoExist)
	p.lookup("after noexist", ukey(1))
	p.update("noexist again", ukey(1), p.val(2), maps.UpdateNoExist)
	p.update("exist", ukey(1), p.val(3), maps.UpdateExist)
	p.lookup("after exist", ukey(1))
	p.update("any on a present key", ukey(1), p.val(4), maps.UpdateAny)
	p.update("any", ukey(2), p.val(5), maps.UpdateAny)
	if !p.skipFlags3() {
		p.update("flags 3", ukey(2), p.val(6), 3)
	}
	p.lookup("second key", ukey(2))
	p.delete("delete", ukey(2))
	p.delete("delete again", ukey(2))
	p.lookup("after delete", ukey(2))
	p.walk("walk")
	if evicts {
		return
	}
	for i := uint32(10); i < 10+max; i++ { // the map has max-1 free slots
		want := 0
		if p.cur() >= int(max) {
			want = int(unix.E2BIG)
		}
		kerr := p.k.update(ukey(i), p.val(byte(i)), maps.UpdateAny)
		oerr := p.updateOurs(ukey(i), p.val(byte(i)), maps.UpdateAny)
		if int(kerr) != oerr || oerr != want {
			p.t.Errorf("fill key %d: kernel errno %v, ours %d, expected %d", i, kerr, oerr, want)
		}
	}
	p.update("full, existing key", ukey(1), p.val(7), maps.UpdateAny)
	p.update("full, noexist existing", ukey(1), p.val(7), maps.UpdateNoExist)
	p.update("full, exist on absent", ukey(99), p.val(7), maps.UpdateExist)
	p.walk("full walk")
	p.delete("make room", ukey(1))
	p.update("room again", ukey(99), p.val(8), maps.UpdateAny)
	p.walk("final walk")
}

func (p *pair) cur() int {
	kk, _ := p.k.keys()
	return len(kk)
}

func TestOraclePerCPUArray(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	const max = 4
	// 12 bytes: the syscall layout pads each CPU's value to 16.
	p := newPair(t, MapSpec{Type: maps.TypePerCPUArray, KeySize: 4, ValueSize: 12, MaxEntries: max},
		maps.NewPerCPUArray(12, max, cpus))
	arrayScript(p, max)
}

func TestOraclePerCPUHash(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	const max = 4
	p := newPair(t, MapSpec{Type: maps.TypePerCPUHash, KeySize: 4, ValueSize: 12, MaxEntries: max},
		maps.NewPerCPUHash(4, 12, max, cpus))
	hashScript(p, max, false)
}

func lruSpecs(cpus int) map[string]struct {
	flags uint32
	max   uint32
} {
	return map[string]struct {
		flags uint32
		max   uint32
	}{
		"common":   {0, 8},
		"nocommon": {maps.FlagNoCommonLRU, uint32(8 * cpus)},
	}
}

func TestOracleLRUHash(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	for name, s := range lruSpecs(cpus) {
		t.Run(name, func(t *testing.T) {
			p := newPair(t, MapSpec{Type: maps.TypeLRUHash, KeySize: 4, ValueSize: 12, MaxEntries: s.max, Flags: s.flags},
				maps.NewLRUHash(4, 12, s.max, s.flags, cpus))
			hashScript(p, s.max, true)
			lruFill(p, s.max)
		})
	}
}

func TestOracleLRUPerCPUHash(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	for name, s := range lruSpecs(cpus) {
		t.Run(name, func(t *testing.T) {
			p := newPair(t, MapSpec{Type: maps.TypeLRUPerCPUHash, KeySize: 4, ValueSize: 12, MaxEntries: s.max, Flags: s.flags},
				maps.NewLRUPerCPUHash(4, 12, s.max, s.flags, cpus))
			hashScript(p, s.max, true)
			lruFill(p, s.max)
		})
	}
}

// lruFill inserts three times the capacity. Neither map may fail, grow
// beyond max_entries or lose the key it just stored. Which older keys the
// kernel keeps differs: it frees elements in batches.
func lruFill(p *pair, max uint32) {
	p.t.Helper()
	for i := uint32(1000); i < 1000+3*max; i++ {
		v := p.val(byte(i))
		if kerr := p.k.update(ukey(i), v, maps.UpdateAny); kerr != 0 {
			p.t.Fatalf("kernel: insert %d into a full LRU map: %v", i, kerr)
		}
		if oerr := p.updateOurs(ukey(i), v, maps.UpdateAny); oerr != 0 {
			p.t.Fatalf("ours: insert %d into a full LRU map: errno %d", i, oerr)
		}
		kk, errno := p.k.keys()
		if errno != 0 {
			p.t.Fatalf("get_next_key: %v", errno)
		}
		ok := p.keysOurs()
		eff := int(p.ours.MaxEntries())
		if len(kk) > eff || len(ok) > eff {
			p.t.Fatalf("after insert %d: %d kernel keys, %d of ours, max_entries %d", i, len(kk), len(ok), eff)
		}
		p.lookup(fmt.Sprintf("the newest key %d", i), ukey(i))
	}
	kk, _ := p.k.keys()
	p.t.Logf("after %d inserts the kernel holds %d of %d entries, ours %d", 3*max, len(kk), p.ours.MaxEntries(), len(p.keysOurs()))
}

// TestOracleLRURefresh checks that an element that was updated since it was
// inserted outlives the next insertion into a full map in ours whenever it
// does in the kernel. The kernel frees in batches and may drop it with the
// others, which the log shows.
func TestOracleLRURefresh(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	const max = 8
	for _, typ := range []maps.Type{maps.TypeLRUHash, maps.TypeLRUPerCPUHash} {
		t.Run(typ.String(), func(t *testing.T) {
			kernelKept, lost := 0, 0
			for j := uint32(0); j < max; j++ {
				var ours maps.Map = maps.NewLRUHash(4, 12, max, 0, cpus)
				if typ == maps.TypeLRUPerCPUHash {
					ours = maps.NewLRUPerCPUHash(4, 12, max, 0, cpus)
				}
				p := newPair(t, MapSpec{Type: typ, KeySize: 4, ValueSize: 12, MaxEntries: max}, ours)
				for i := range uint32(max) {
					p.update("fill", ukey(i), p.val(byte(i)), maps.UpdateAny)
				}
				// The kernel may have evicted the key already, even before the
				// map was full; ours holds all of them.
				kerr := p.k.update(ukey(j), p.val(99), maps.UpdateExist)
				if kerr != 0 && kerr != unix.ENOENT {
					t.Fatalf("refresh: kernel errno %v", kerr)
				}
				if err := p.updateOurs(ukey(j), p.val(99), maps.UpdateExist); err != 0 {
					t.Fatalf("refresh: ours errno %d", err)
				}
				if kerr != 0 {
					lost++
					continue
				}
				p.update("insert into a full map", ukey(100), p.val(100), maps.UpdateAny)
				kk, _ := p.k.keys()
				inKernel := slices.ContainsFunc(kk, func(k []byte) bool { return bytes.Equal(k, ukey(j)) })
				inOurs := slices.ContainsFunc(p.keysOurs(), func(k []byte) bool { return bytes.Equal(k, ukey(j)) })
				if inKernel {
					kernelKept++
				}
				if inKernel && !inOurs {
					t.Errorf("key %d, refreshed, survives in the kernel but not in ours", j)
				}
			}
			t.Logf("the kernel kept %d of %d refreshed keys, and had evicted %d before the refresh", kernelKept, max, lost)
		})
	}
}

// op is one helper call of an oracle program.
type op struct {
	kind  string // "update" or "lookup": lookup adds 7 to the value
	key   int32
	val   int32
	flags int32
}

// opProgram builds a socket filter that runs the ops on map 0 and returns the
// 5 low bits of each helper result, packed, for at most six helper calls.
// The lookup of a key that is absent counts as 0 and one that is present as 1.
func opProgram(ops []op) []ebpf.Instruction {
	insns := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R6, 0)}
	for _, o := range ops {
		insns = append(insns,
			ebpf.StW(ebpf.R10, -4, o.key),
			ebpf.StDW(ebpf.R10, -16, o.val),
			ebpf.LdMapFD(ebpf.R1, 0),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -4),
		)
		switch o.kind {
		case "update":
			insns = append(insns,
				ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -16),
				ebpf.Mov64Imm(ebpf.R4, o.flags),
				ebpf.CallImm(ebpf.HelperMapUpdateElem),
				ebpf.And64Imm(ebpf.R0, 31),
			)
		case "lookup":
			insns = append(insns,
				ebpf.CallImm(ebpf.HelperMapLookupElem),
				ebpf.JeqImm(ebpf.R0, 0, 4),
				ebpf.LdxDW(ebpf.R1, ebpf.R0, 0),
				ebpf.Add64Imm(ebpf.R1, 7),
				ebpf.StxDW(ebpf.R0, ebpf.R1, 0),
				ebpf.Mov64Imm(ebpf.R0, 1),
			)
			// A missing key leaves r0 at 0 and skips the four above.
		default:
			panic(o.kind)
		}
		insns = append(insns, ebpf.Lsh64Imm(ebpf.R6, 5), ebpf.Or64Reg(ebpf.R6, ebpf.R0))
	}
	return append(insns, ebpf.Mov64Reg(ebpf.R0, ebpf.R6), ebpf.Exit())
}

// runProgram loads the program in the kernel and runs it once, and runs it
// in ours on the map of ours, returning both results.
func runProgram(t *testing.T, spec MapSpec, ours maps.Map, ops []op) (kern *kmap, kret, oret uint32) {
	t.Helper()
	insns := opProgram(ops)
	prog, res, err := LoadProgram(ProgramSpec{Type: ProgSocketFilter, Instructions: insns, Maps: []MapSpec{spec}})
	if err != nil || !res.Loaded {
		var me *MapError
		if asMapError(err, &me) {
			t.Skipf("the kernel cannot create the map: %v", err)
		}
		t.Skipf("the kernel did not load the program (loaded %v): %v\n%s", res.Loaded, err, res.Log)
	}
	t.Cleanup(func() { _ = prog.Close() })
	kret, err = prog.TestRunWith(TestRunOptions{Data: make([]byte, 64), DataOutSize: 128, Repeat: 1})
	if err != nil {
		if errnoIs(err, unix.EINVAL, unix.EOPNOTSUPP, enotsupp, unix.ENOTSUP) {
			t.Skipf("the kernel cannot test-run a socket filter: %v", err)
		}
		t.Fatalf("test run: %v", err)
	}
	vm, err := ebpf.New(insns, ebpf.WithMaps(ours))
	if err != nil {
		t.Fatalf("ebpf.New: %v", err)
	}
	r, err := vm.Run(make([]byte, 64))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return &kmap{fd: prog.maps[0], keySize: spec.KeySize, valueSize: spec.ValueSize}, kret, uint32(r)
}

func asMapError(err error, target **MapError) bool { return errors.As(err, target) }

func errnoIs(err error, errnos ...syscall.Errno) bool {
	var e syscall.Errno
	return errors.As(err, &e) && slices.Contains(errnos, e)
}

// cpuSlots splits a syscall-layout value into the values of the CPUs.
func cpuSlots(t *testing.T, buf []byte, cpus int, valueSize uint32) [][]byte {
	t.Helper()
	stride := int(roundUp8(valueSize))
	out := make([][]byte, cpus)
	for c := range cpus {
		out[c] = buf[c*stride : c*stride+int(valueSize)]
	}
	return out
}

func isZero(b []byte) bool { return !slices.ContainsFunc(b, func(x byte) bool { return x != 0 }) }

// compareCPU checks that one run of the kernel on some CPU left what ours
// left on CPU 0 for key: the same values in the slot of the run's CPU and
// zeros on the other CPUs. cpu is the kernel's CPU, -1 to find it.
func compareCPU(t *testing.T, name string, kern *kmap, ours maps.PerCPU, key []byte, cpus int, cpu *int) {
	t.Helper()
	kb, errno := kern.lookup(key, cpus*int(roundUp8(kern.valueSize)))
	ob := ours.LookupAll(key)
	if errno != 0 || ob == nil {
		if (errno == unix.ENOENT) != (ob == nil) {
			t.Errorf("%s: key %x: kernel errno %v, ours present %v", name, key, errno, ob != nil)
		}
		return
	}
	ks, os := cpuSlots(t, kb, cpus, kern.valueSize), cpuSlots(t, ob, cpus, kern.valueSize)
	if *cpu < 0 {
		for c, s := range ks {
			if !isZero(s) {
				*cpu = c
				break
			}
		}
		if *cpu < 0 {
			*cpu = 0
		}
	}
	for c := range cpus {
		if c != *cpu && !isZero(ks[c]) {
			t.Errorf("%s: key %x: kernel CPU %d is not zero but the run was on CPU %d: %x", name, key, c, *cpu, ks[c])
		}
		if c != 0 && !isZero(os[c]) {
			t.Errorf("%s: key %x: our CPU %d is not zero: %x", name, key, c, os[c])
		}
	}
	if !bytes.Equal(ks[*cpu], os[0]) {
		t.Errorf("%s: key %x: slot of CPU %d in the kernel %x, ours (CPU 0) %x", name, key, *cpu, ks[*cpu], os[0])
	}
}

// TestOracleProgramPerCPU runs a program that updates and looks up a
// per-CPU map in the kernel and in ours. The kernel runs it on some CPU, so
// the one slot it wrote is compared with the slot of ours.
func TestOracleProgramPerCPU(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	ops := []op{
		{"update", 0, 1000, 0},
		{"update", 1, 2000, int32(maps.UpdateNoExist)},
		{"update", 1, 2001, int32(maps.UpdateNoExist)},
		{"update", 2, 3000, int32(maps.UpdateExist)},
		{"lookup", 0, 0, 0},
		{"lookup", 3, 0, 0},
	}
	const max = 4
	for _, typ := range []maps.Type{maps.TypePerCPUArray, maps.TypePerCPUHash, maps.TypeLRUPerCPUHash} {
		t.Run(typ.String(), func(t *testing.T) {
			var ours maps.PerCPU
			switch typ {
			case maps.TypePerCPUArray:
				ours = maps.NewPerCPUArray(8, max, cpus)
			case maps.TypePerCPUHash:
				ours = maps.NewPerCPUHash(4, 8, max, cpus)
			default:
				ours = maps.NewLRUPerCPUHash(4, 8, max, 0, cpus)
			}
			spec := MapSpec{Type: typ, KeySize: 4, ValueSize: 8, MaxEntries: max}
			kern, kret, oret := runProgram(t, spec, ours, ops)
			if kret != oret {
				t.Errorf("program results: kernel %#x, ours %#x", kret, oret)
			}
			cpu := -1
			for k := range uint32(max) {
				compareCPU(t, fmt.Sprintf("key %d", k), kern, ours, ukey(k), cpus, &cpu)
			}
			t.Logf("the kernel ran the program on CPU %d of %d", cpu, cpus)
		})
	}
}

// TestOracleProgramLRU runs a program that fills an LRU map, looks the
// oldest key up and inserts one more, in the kernel and in ours: results are
// equal, and a looked-up key that survives in the kernel survives in ours.
func TestOracleProgramLRU(t *testing.T) {
	needDisposableMaps(t)
	cpus := possibleCPUs(t)
	const max = 4
	ops := []op{
		{"update", 0, 10, 0}, {"update", 1, 11, 0}, {"update", 2, 12, 0}, {"update", 3, 13, 0},
		{"lookup", 0, 0, 0},
		{"update", 100, 110, 0},
	}
	for _, typ := range []maps.Type{maps.TypeLRUHash, maps.TypeLRUPerCPUHash} {
		t.Run(typ.String(), func(t *testing.T) {
			var ours maps.Map = maps.NewLRUHash(4, 8, max, 0, cpus)
			if typ == maps.TypeLRUPerCPUHash {
				ours = maps.NewLRUPerCPUHash(4, 8, max, 0, cpus)
			}
			spec := MapSpec{Type: typ, KeySize: 4, ValueSize: 8, MaxEntries: max}
			kern, kret, oret := runProgram(t, spec, ours, ops)
			if kret != oret {
				t.Errorf("program results: kernel %#x, ours %#x", kret, oret)
			}
			kk, errno := kern.keys()
			if errno != 0 {
				t.Fatal(errno)
			}
			ok := ours.(interface{ Keys() [][]byte }).Keys()
			has := func(keys [][]byte, i uint32) bool {
				return slices.ContainsFunc(keys, func(k []byte) bool { return bytes.Equal(k, ukey(i)) })
			}
			if !has(kk, 100) || !has(ok, 100) {
				t.Errorf("the newest key is missing: kernel %v, ours %v", has(kk, 100), has(ok, 100))
			}
			if has(kk, 0) && !has(ok, 0) {
				t.Error("the looked-up key survives in the kernel but not in ours")
			}
			t.Logf("kernel keys %x, ours %x", sorted(kk), sorted(ok))
		})
	}
}
