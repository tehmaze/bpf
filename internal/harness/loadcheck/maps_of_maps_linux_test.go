//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// oursSpec converts the spec of a kernel map, with its template, to the spec
// of ours.
func oursSpec(m MapSpec) maps.Spec {
	s := maps.Spec{Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags, MapExtra: m.MapExtra}
	if m.Inner != nil {
		in := oursSpec(*m.Inner)
		s.Inner = &in
	}
	return s
}

func momTemplate() MapSpec {
	return MapSpec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 2}
}

// momOuter is a map of maps of the given type over the template.
func momOuter(t maps.Type) MapSpec {
	in := momTemplate()
	m := MapSpec{Type: t, KeySize: 4, ValueSize: 4, MaxEntries: 3, Inner: &in}
	return m
}

// newMapOfMapsOrSkip creates the kernel map of maps, skipping the test on a
// kernel that does not have the type.
func newMapOfMapsOrSkip(t *testing.T, spec MapSpec) *kmap {
	t.Helper()
	m, errno := newKmap(t, spec)
	switch errno {
	case 0:
		return m
	case unix.EINVAL, unix.ENOTSUP, syscall.Errno(524):
		t.Skipf("this kernel has no %v map (create: %v)", spec.Type, errno)
	default:
		t.Fatalf("creating %v map: %v", spec.Type, errno)
	}
	return nil
}

// TestOracleMapOfMapsCreate compares which specs the kernel accepts for a
// map of maps with the specs New accepts: the sizes of the outer map, the
// presence and the type of the template, and BPF_F_INNER_MAP.
func TestOracleMapOfMapsCreate(t *testing.T) {
	needDisposableMaps(t)
	kernel, _ := RunningKernel()
	with := func(base MapSpec, f func(*MapSpec)) MapSpec { f(&base); return base }
	inner := func(typ maps.Type, key, value, max, flags uint32) *MapSpec {
		return &MapSpec{Type: typ, KeySize: key, ValueSize: value, MaxEntries: max, Flags: flags}
	}
	array, hash := momOuter(maps.TypeArrayOfMaps), momOuter(maps.TypeHashOfMaps)
	cases := []struct {
		name string
		spec MapSpec
	}{
		{"array", array},
		{"hash", hash},
		{"array key 8", with(array, func(m *MapSpec) { m.KeySize = 8 })},
		{"array key 0", with(array, func(m *MapSpec) { m.KeySize = 0 })},
		{"hash key 8", with(hash, func(m *MapSpec) { m.KeySize = 8 })},
		{"hash key 0", with(hash, func(m *MapSpec) { m.KeySize = 0 })},
		{"array value 8", with(array, func(m *MapSpec) { m.ValueSize = 8 })},
		{"hash value 0", with(hash, func(m *MapSpec) { m.ValueSize = 0 })},
		{"array no entries", with(array, func(m *MapSpec) { m.MaxEntries = 0 })},
		{"hash no entries", with(hash, func(m *MapSpec) { m.MaxEntries = 0 })},
		{"inner hash", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeHash, 4, 8, 4, 0) })},
		{"inner lru hash", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeLRUHash, 4, 8, 4, 0) })},
		{"inner percpu array", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypePerCPUArray, 4, 8, 4, 0) })},
		{"inner percpu hash", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypePerCPUHash, 4, 8, 4, 0) })},
		{"inner queue", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeQueue, 0, 8, 4, 0) })},
		{"inner stack", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeStack, 0, 8, 4, 0) })},
		{"inner lpm trie", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeLPMTrie, 8, 8, 4, maps.LPMNoPrealloc) })},
		{"inner bloom filter", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeBloomFilter, 0, 8, 4, 0) })},
		{"inner ringbuf", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeRingBuf, 0, 0, 4096, 0) })},
		{"inner prog array", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeProgArray, 4, 4, 4, 0) })},
		{"inner perf event array", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypePerfEventArray, 4, 4, 4, 0) })},
		{"inner map of maps", with(array, func(m *MapSpec) { m.Inner = &array })},
		{"inner map flags", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeArray, 4, 8, 2, 1<<3) })}, // BPF_F_RDONLY_PROG
		{"outer flag inner map", with(array, func(m *MapSpec) { m.Flags = maps.FlagInnerMap })},
		{"template flag inner map", with(array, func(m *MapSpec) { m.Inner = inner(maps.TypeArray, 4, 8, 2, maps.FlagInnerMap) })},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if (tt.spec.Flags|tt.spec.Inner.Flags)&maps.FlagInnerMap != 0 && !kernel.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
				t.Skip("BPF_F_INNER_MAP needs Linux 5.10")
			}
			_ = newMapOfMapsOrSkip(t, array) // the type exists
			if tt.spec.Inner != nil && tt.spec.Inner.Type != maps.TypeArray {
				// A kernel that lacks the type of the template cannot create it
				// at all: not a verdict on maps of maps.
				if _, errno := newKmap(t, *tt.spec.Inner); errno != 0 && tt.spec.Inner.Type != maps.TypeArrayOfMaps && tt.spec.Inner.Type != maps.TypeProgArray {
					t.Skipf("this kernel has no %v map (create: %v)", tt.spec.Inner.Type, errno)
				}
			}
			_, kerr := newKmap(t, tt.spec)
			o, oerr := maps.New(oursSpec(tt.spec))
			if (kerr == 0) != (oerr == nil) {
				t.Errorf("kernel errno %d (%v), ours %v", int(kerr), kerr, oerr)
			}
			if oerr == nil && o.Type() != tt.spec.Type {
				t.Errorf("type %v, want %v", o.Type(), tt.spec.Type)
			}
			t.Logf("kernel: %v", kerr)
		})
	}
	t.Run("no template", func(t *testing.T) {
		_ = newMapOfMapsOrSkip(t, array)
		spec := array
		spec.Inner = nil
		_, kerr := newKmap(t, spec)
		_, oerr := maps.New(oursSpec(spec))
		if kerr == 0 || oerr == nil {
			t.Errorf("a map of maps without a template: kernel errno %v, ours %v", kerr, oerr)
		}
	})
}

// momKernelInner creates a kernel map of the shape and returns it with the
// map of ours of the same shape.
type momInner struct {
	name  string
	k     *kmap
	ours  maps.Map
	match bool // matches the template
}

func newMomInner(t *testing.T, name string, spec MapSpec, match bool, ours maps.Map) momInner {
	t.Helper()
	k, errno := newKmap(t, spec)
	if errno != 0 {
		t.Fatalf("creating the %s map: %v", name, errno)
	}
	return momInner{name: name, k: k, ours: ours, match: match}
}

// TestOracleMapOfMapsSyscalls runs one script of map syscalls on a kernel
// map of maps and on ours, comparing the errno of every step, the identity of
// the IDs that lookup returns, and the walk of get_next_key.
func TestOracleMapOfMapsSyscalls(t *testing.T) {
	needDisposableMaps(t)
	for _, outerType := range []maps.Type{maps.TypeArrayOfMaps, maps.TypeHashOfMaps} {
		t.Run(outerType.String(), func(t *testing.T) {
			spec := momOuter(outerType)
			k := newMapOfMapsOrSkip(t, spec)
			o, err := maps.New(oursSpec(spec))
			if err != nil {
				t.Fatal(err)
			}
			mom := o.(*maps.MapOfMaps)
			tmpl := momTemplate()
			a := newMomInner(t, "a", tmpl, true, maps.NewArray(8, 2))
			b := newMomInner(t, "b", tmpl, true, maps.NewArray(8, 2))
			wrongValue := newMomInner(t, "value size", with(tmpl, func(m *MapSpec) { m.ValueSize = 16 }), false, maps.NewArray(16, 2))
			wrongMax := newMomInner(t, "max entries", with(tmpl, func(m *MapSpec) { m.MaxEntries = 3 }), false, maps.NewArray(8, 3))
			wrongType := newMomInner(t, "type", MapSpec{Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 2}, false, maps.NewHash(4, 8, 2))
			wrongKey := newMomInner(t, "key size", MapSpec{Type: maps.TypeHash, KeySize: 8, ValueSize: 8, MaxEntries: 2}, false, maps.NewHash(8, 8, 2))
			key := func(n uint32) []byte { return val4(n) }

			put := func(step string, kkey []byte, in momInner, flags uint64) {
				t.Helper()
				kerr := k.update(kkey, val4(uint32(in.k.fd)), flags)
				sameErrno(t, step, kerr, mom.Put(kkey, in.ours, flags))
			}
			lookup := func(step string, kkey []byte) (kid []byte, oid []byte) {
				t.Helper()
				kid, kerr := k.lookup(kkey, 4)
				oid = mom.Lookup(kkey)
				var oerr error
				if oid == nil {
					oerr = maps.ErrKeyNotExist
				}
				sameErrno(t, step, kerr, oerr)
				return kid, oid
			}

			lookup("lookup empty", key(0))
			put("set 0 a", key(0), a, 0)
			put("set 2 b", key(2), b, 0)
			put("replace 0 with a", key(0), a, 0)
			put("noexist on a filled slot", key(0), b, uint64(maps.UpdateNoExist))
			put("noexist on an empty slot", key(1), b, uint64(maps.UpdateNoExist))
			put("exist on a filled slot", key(0), b, uint64(maps.UpdateExist))
			put("exist on an empty slot", key(1), a, uint64(maps.UpdateExist))
			put("flags 3", key(0), a, 3)
			put("flags 4", key(0), a, 4)
			for _, bad := range []momInner{wrongValue, wrongMax, wrongType, wrongKey} {
				put("mismatching "+bad.name, key(1), bad, 0)
			}
			put("beyond max entries", key(3), a, 0)
			put("far beyond max entries", key(1<<20), a, 0)
			sameErrno(t, "update with a bad fd", k.update(key(0), val4(9999), 0), mom.Update(key(0), val4(9999), 0))

			put("restore 0 a", key(0), a, 0)
			put("fill 1 a", key(1), a, 0)

			// The IDs: equal for slots that hold the same map.
			k0, o0 := lookup("lookup 0", key(0))
			k1, o1 := lookup("lookup 1", key(1))
			k2, o2 := lookup("lookup 2", key(2))
			if k0 == nil || k1 == nil || k2 == nil || o0 == nil || o1 == nil || o2 == nil {
				t.Fatalf("lookups returned nothing: kernel %x %x %x, ours %x %x %x", k0, k1, k2, o0, o1, o2)
			}
			if bytes.Equal(k0, k1) != bytes.Equal(o0, o1) || bytes.Equal(k0, k2) != bytes.Equal(o0, o2) {
				t.Errorf("same-map pattern differs: kernel %x %x %x, ours %x %x %x", k0, k1, k2, o0, o1, o2)
			}
			if bytes.Equal(k0, k2) {
				t.Errorf("two different maps share the ID %x", k0)
			}
			_, kerr := k.lookup(key(3), 4)
			sameErrno(t, "lookup beyond max entries", kerr, errIf(mom.Lookup(key(3)) == nil, maps.ErrKeyNotExist))

			// Keys.
			kkeys, kerr := k.keys()
			var okeys [][]byte
			for kk, err := mom.NextKey(nil); err == nil; kk, err = mom.NextKey(kk) {
				okeys = append(okeys, kk)
			}
			if kerr != 0 {
				t.Errorf("get_next_key: %v", kerr)
			}
			slices.SortFunc(kkeys, bytes.Compare)
			slices.SortFunc(okeys, bytes.Compare)
			if !slices.EqualFunc(kkeys, okeys, bytes.Equal) {
				t.Errorf("keys: kernel %x, ours %x", kkeys, okeys)
			}
			_, kerr = k.nextKey(key(1 << 20))
			_, oerr := mom.NextKey(key(1 << 20))
			sameErrno(t, "next key of an unknown key", kerr, oerr)
			if outerType == maps.TypeArrayOfMaps {
				// The order of a hash is the kernel's own, and the last key of it
				// is not ours.
				_, kerr = k.nextKey(key(2))
				_, oerr = mom.NextKey(key(2))
				sameErrno(t, "next key of the last key", kerr, oerr)
			}

			// Delete.
			sameErrno(t, "delete 0", k.delete(key(0)), mom.Delete(key(0)))
			sameErrno(t, "delete 0 again", k.delete(key(0)), mom.Delete(key(0)))
			sameErrno(t, "delete empty 1", k.delete(key(1)), mom.Delete(key(1)))
			sameErrno(t, "delete beyond max entries", k.delete(key(3)), mom.Delete(key(3)))
			lookup("lookup after delete", key(0))

			// A full table.
			if outerType == maps.TypeHashOfMaps {
				for i := uint32(10); i < 14; i++ {
					put(fmt.Sprintf("fill %d", i), key(i), a, 0)
				}
			}
		})
	}
}

func with(base MapSpec, f func(*MapSpec)) MapSpec { f(&base); return base }

func errIf(cond bool, err error) error {
	if cond {
		return err
	}
	return nil
}

// TestOracleMapOfMapsInnerMapFlag checks that BPF_F_INNER_MAP lets the inner
// maps differ in max_entries only.
func TestOracleMapOfMapsInnerMapFlag(t *testing.T) {
	needDisposableMaps(t)
	if k, _ := RunningKernel(); !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skip("BPF_F_INNER_MAP needs Linux 5.10")
	}
	spec := momOuter(maps.TypeArrayOfMaps)
	spec.Inner.Flags = maps.FlagInnerMap
	k := newMapOfMapsOrSkip(t, spec)
	o, err := maps.New(oursSpec(spec))
	if err != nil {
		t.Fatal(err)
	}
	mom := o.(*maps.MapOfMaps)
	// The kernel compares the map flags exactly: the inner maps carry the
	// flag of the template too.
	tmpl := momTemplate()
	tmpl.Flags = maps.FlagInnerMap
	for _, c := range []struct {
		name string
		spec MapSpec
	}{
		{"bigger", with(tmpl, func(m *MapSpec) { m.MaxEntries = 9 })},
		{"same", tmpl},
		{"other value size", with(tmpl, func(m *MapSpec) { m.ValueSize = 16 })},
		{"without the flag", with(tmpl, func(m *MapSpec) { m.Flags = 0 })},
		{"with another flag", with(tmpl, func(m *MapSpec) { m.Flags |= maps.FlagRdonlyProg })},
	} {
		ours, err := maps.New(ourMapSpec(c.spec))
		if err != nil {
			t.Fatal(err)
		}
		in := newMomInner(t, c.name, c.spec, false, ours)
		kerr := k.update(val4(0), val4(uint32(in.k.fd)), 0)
		sameErrno(t, c.name, kerr, mom.Set(val4(0), ours))
	}
}

// momProgram is a socket filter that looks up the key in the map of maps
// (map 0) and then key 0 in the inner map, adds 1 to the first u64 of that
// value and returns the new value. It returns 255 if the outer slot is
// empty.
func momProgram(outerKey int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.StW(ebpf.R10, -4, outerKey),
		ebpf.StW(ebpf.R10, -8, 0),
		ebpf.LdMapFD(ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JneImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 255),
		ebpf.Exit(),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -8),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JneImm(ebpf.R0, 0, 2),
		ebpf.Mov64Imm(ebpf.R0, 254),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R1, 1),
		ebpf.AtomicAdd64(ebpf.R0, ebpf.R1, 0),
		ebpf.LdxDW(ebpf.R0, ebpf.R0, 0),
		ebpf.Exit(),
	}
}

// TestOracleMapOfMapsProgram runs a program that goes through a map of maps
// in the kernel (BPF_PROG_TEST_RUN) and in ours: the return values and the
// contents of the inner map must agree.
func TestOracleMapOfMapsProgram(t *testing.T) {
	needDisposableMaps(t)
	for _, outerType := range []maps.Type{maps.TypeArrayOfMaps, maps.TypeHashOfMaps} {
		t.Run(outerType.String(), func(t *testing.T) {
			outer := momOuter(outerType)
			outer.Slots = []MapSlot{{Index: 1, Map: 1}}
			inner := momTemplate()
			insns := func(key int32) []ebpf.Instruction { return momProgram(key) }

			ourOuter, err := maps.New(oursSpec(outer))
			if err != nil {
				t.Fatal(err)
			}
			ourInner := maps.NewArray(8, 2)
			if err := ourOuter.(*maps.MapOfMaps).Set(val4(1), ourInner); err != nil {
				t.Fatal(err)
			}

			for _, key := range []int32{1, 0} { // filled, empty
				prog, res, err := LoadProgram(ProgramSpec{Type: ProgSocketFilter, Instructions: insns(key), Maps: []MapSpec{outer, inner}})
				if err != nil || !res.Loaded {
					var me *MapError
					if asMapError(err, &me) {
						t.Skipf("the kernel cannot create the map: %v", err)
					}
					t.Skipf("the kernel did not load the program (loaded %v): %v\n%s", res.Loaded, err, res.Log)
				}
				t.Cleanup(func() { _ = prog.Close() })
				kinner := &kmap{fd: prog.maps[1], keySize: 4, valueSize: 8}
				vm, err := ebpf.New(insns(key), ebpf.WithMaps(ourOuter))
				if err != nil {
					t.Fatalf("ebpf.New: %v", err)
				}
				for run := range 3 {
					kret, err := prog.TestRunWith(TestRunOptions{Data: make([]byte, 64), DataOutSize: 128, Repeat: 1})
					if err != nil {
						if errnoIs(err, unix.EINVAL, unix.EOPNOTSUPP, enotsupp, unix.ENOTSUP) {
							t.Skipf("the kernel cannot test-run a socket filter: %v", err)
						}
						t.Fatalf("test run: %v", err)
					}
					oret, err := vm.Run(make([]byte, 64))
					if err != nil {
						t.Fatalf("run: %v", err)
					}
					if uint32(oret) != kret {
						t.Errorf("key %d run %d: kernel returned %d, ours %d", key, run, kret, uint32(oret))
					}
				}
				kv, errno := kinner.lookup(val4(0), 8)
				if errno != 0 {
					t.Fatalf("reading the inner map: %v", errno)
				}
				want := uint64(0)
				if key == 1 {
					want = binary.NativeEndian.Uint64(ourInner.Get(0))
				}
				if got := binary.NativeEndian.Uint64(kv); got != want {
					t.Errorf("key %d: inner counter: kernel %d, ours %d", key, got, want)
				}
			}
		})
	}
}
