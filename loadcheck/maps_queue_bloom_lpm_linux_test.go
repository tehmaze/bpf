//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// oursErrno is the errno of an error of package maps, as the kernel would
// report it.
func oursErrno(err error) syscall.Errno { return syscall.Errno(maps.Errno(err)) }

// sameErrno fails the test when the kernel and our map answered a step with
// different errnos.
func sameErrno(t *testing.T, step string, kernel syscall.Errno, ours error) bool {
	t.Helper()
	if got := oursErrno(ours); got != kernel {
		t.Errorf("%s: kernel errno %d (%v), ours %d (%v)", step, int(kernel), kernel, int(got), ours)
		return false
	}
	return true
}

// newKmapOrSkip creates a kernel map, skipping the test on a kernel that does
// not know the map type (EINVAL) or does not allow the map (EPERM, ENOSYS).
func newKmapOrSkip(t *testing.T, spec MapSpec) *kmap {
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

func val4(n uint32) []byte { return binary.NativeEndian.AppendUint32(nil, n) }

// TestOracleMapQueueStack runs one script of syscalls on a kernel queue or
// stack and on ours, comparing the errno of every step and the value that
// peek and pop return.
func TestOracleMapQueueStack(t *testing.T) {
	needDisposableMaps(t)
	for _, tt := range []struct {
		name string
		typ  maps.Type
		ours func() interface {
			maps.Map
			Push([]byte, uint64) error
			Pop() ([]byte, error)
			Peek() ([]byte, error)
		}
	}{
		{"queue", maps.TypeQueue, func() interface {
			maps.Map
			Push([]byte, uint64) error
			Pop() ([]byte, error)
			Peek() ([]byte, error)
		} {
			return maps.NewQueue(4, 3)
		}},
		{"stack", maps.TypeStack, func() interface {
			maps.Map
			Push([]byte, uint64) error
			Pop() ([]byte, error)
			Peek() ([]byte, error)
		} {
			return maps.NewStack(4, 3)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k := newKmapOrSkip(t, MapSpec{Type: tt.typ, KeySize: 0, ValueSize: 4, MaxEntries: 3})
			o := tt.ours()

			push := func(n uint32, flags uint64) {
				t.Helper()
				sameErrno(t, fmt.Sprintf("push %d flags %d", n, flags), k.update(nil, val4(n), flags), o.Push(val4(n), flags))
			}
			take := func(step string, kernel func() ([]byte, syscall.Errno), ours func() ([]byte, error)) {
				t.Helper()
				kv, kerr := kernel()
				ov, oerr := ours()
				if sameErrno(t, step, kerr, oerr) && kerr == 0 && !bytes.Equal(kv, ov) {
					t.Errorf("%s: kernel value %v, ours %v", step, kv, ov)
				}
			}
			peek := func() {
				t.Helper()
				take("peek", func() ([]byte, syscall.Errno) { return k.lookup(nil, 4) }, o.Peek)
			}
			pop := func() {
				t.Helper()
				take("pop", func() ([]byte, syscall.Errno) { return k.lookupAndDelete(nil, 4) }, o.Pop)
			}

			peek()
			pop()
			push(1, 0)
			push(2, 0)
			peek()
			push(3, 0)
			push(4, 0)                          // full: E2BIG
			push(4, uint64(maps.UpdateNoExist)) // BPF_NOEXIST: EINVAL
			push(4, 3)                          // BPF_EXIST|BPF_NOEXIST: EINVAL
			push(4, 4)                          // unknown flag: EINVAL
			peek()
			push(5, uint64(maps.UpdateExist)) // full, replaces the oldest
			peek()
			sameErrno(t, "delete", k.delete(nil), o.Delete(nil))
			_, kerr := k.nextKey(nil)
			sameErrno(t, "get_next_key", kerr, maps.ErrInvalidOperation)
			pop()
			pop()
			pop()
			pop() // empty: ENOENT
			peek()
			push(6, uint64(maps.UpdateExist)) // not full: plain push
			peek()
		})
	}
}

// TestOracleMapBloomFilter compares the syscall surface of a Bloom filter
// with ours.
//
// The two filters hash differently, so they disagree on some values that were
// never added. A value that was added must be present in both, and that is
// the only exact comparison of presence. For values never added either
// answer is legitimate: the kernel's must be 0 or ENOENT (nothing else), and
// the false positive rates of both are checked against a loose bound that
// catches a filter that answers "present" for everything or whose bit array
// is far too small. The test logs how often the two agree.
func TestOracleMapBloomFilter(t *testing.T) {
	needDisposableMaps(t)
	const entries, valueSize = 100, 8
	spec := func(extra uint64) MapSpec {
		return MapSpec{Type: maps.TypeBloomFilter, KeySize: 0, ValueSize: valueSize, MaxEntries: entries, MapExtra: extra}
	}
	// A kernel without Bloom filters (before 5.16) fails here.
	newKmapOrSkip(t, spec(0))

	t.Run("create", func(t *testing.T) {
		for _, extra := range []uint64{0, 3, 15, 16, 0x13, 1 << 40} {
			_, kerr := newKmap(t, spec(extra))
			_, oerr := maps.NewBloomFilter(valueSize, entries, extra)
			if (kerr == 0) != (oerr == nil) {
				t.Errorf("map_extra %#x: kernel errno %v, ours %v", extra, kerr, oerr)
			}
		}
		bad := spec(0)
		bad.KeySize = 4
		if _, errno := newKmap(t, bad); errno != unix.EINVAL {
			t.Errorf("a key size of 4: kernel errno %v, want EINVAL", errno)
		}
	})

	value := func(i int) []byte { return binary.LittleEndian.AppendUint64(nil, uint64(i)*0x9e3779b97f4a7c15+1) }
	for _, extra := range []uint64{0, 3, 15} {
		t.Run(fmt.Sprintf("map_extra_%d", extra), func(t *testing.T) {
			k := newKmapOrSkip(t, spec(extra))
			o, err := maps.NewBloomFilter(valueSize, entries, extra)
			if err != nil {
				t.Fatal(err)
			}
			kpeek := func(v []byte) syscall.Errno {
				buf := bytes.Clone(v)
				return k.elem(unix.BPF_MAP_LOOKUP_ELEM, nil, buf, 0)
			}

			for i := range entries {
				if errno := k.update(nil, value(i), 0); errno != 0 {
					t.Fatalf("kernel push %d: %v", i, errno)
				}
				if err := o.Update(nil, value(i), 0); err != nil {
					t.Fatalf("our push %d: %v", i, err)
				}
			}
			for i := range entries {
				if errno := kpeek(value(i)); errno != 0 {
					t.Errorf("added value %d: kernel errno %v", i, errno)
				}
				if err := o.Peek(value(i)); err != nil {
					t.Errorf("added value %d: ours %v", i, err)
				}
			}

			const probes = 2000
			var kfp, ofp, agree int
			for i := entries; i < entries+probes; i++ {
				kerrno := kpeek(value(i))
				if kerrno != 0 && kerrno != unix.ENOENT {
					t.Fatalf("absent value %d: kernel errno %v, want 0 or ENOENT", i, kerrno)
				}
				operr := o.Peek(value(i))
				if operr != nil && !errors.Is(operr, maps.ErrKeyNotExist) {
					t.Fatalf("absent value %d: ours %v", i, operr)
				}
				if kerrno == 0 {
					kfp++
				}
				if operr == nil {
					ofp++
				}
				if (kerrno == 0) == (operr == nil) {
					agree++
				}
			}
			// With 100 values and at least 3 hashes both filters should
			// stay far below half.
			if kfp > probes/2 || ofp > probes/2 {
				t.Errorf("false positives: kernel %d, ours %d of %d", kfp, ofp, probes)
			}
			t.Logf("map_extra %d: false positives kernel %d, ours %d of %d; the filters agree on %d", extra, kfp, ofp, probes, agree)

			// The other operations.
			for _, flags := range []uint64{1, 2, 3} {
				sameErrno(t, fmt.Sprintf("push flags %d", flags), k.update(nil, value(0), flags), o.Push(value(0), flags))
			}
			_, kerr := k.lookupAndDelete(nil, valueSize)
			_, oerr := o.Pop()
			sameErrno(t, "pop", kerr, oerr)
			sameErrno(t, "delete", k.delete(nil), o.Delete(nil))
			_, kerr = k.nextKey(nil)
			sameErrno(t, "get_next_key", kerr, maps.ErrNotSupported)
		})
	}
}

// lpmPair is an LPM trie in the kernel and ours, with every operation checked
// against both.
type lpmPair struct {
	t *testing.T
	k *kmap
	o *maps.LPMTrie
}

func newLPMPair(t *testing.T, dataSize, entries uint32) *lpmPair {
	t.Helper()
	k := newKmapOrSkip(t, MapSpec{
		Type: maps.TypeLPMTrie, KeySize: 4 + dataSize, ValueSize: 4, MaxEntries: entries, Flags: maps.LPMNoPrealloc,
	})
	return &lpmPair{t: t, k: k, o: maps.NewLPMTrie(4+dataSize, 4, entries)}
}

func (p *lpmPair) update(step string, key []byte, v uint32, flags uint64) {
	p.t.Helper()
	sameErrno(p.t, step, p.k.update(key, val4(v), flags), p.o.Update(key, val4(v), flags))
}

func (p *lpmPair) delete(step string, key []byte) {
	p.t.Helper()
	sameErrno(p.t, step, p.k.delete(key), p.o.Delete(key))
}

func (p *lpmPair) lookup(step string, key []byte) {
	p.t.Helper()
	kv, kerr := p.k.lookup(key, 4)
	ov := p.o.Lookup(key)
	oerr := error(nil)
	if ov == nil {
		oerr = maps.ErrKeyNotExist
	}
	if sameErrno(p.t, step, kerr, oerr) && kerr == 0 && !bytes.Equal(kv, ov) {
		p.t.Errorf("%s: kernel value %v, ours %v", step, kv, ov)
	}
}

func (p *lpmPair) next(step string, key []byte) {
	p.t.Helper()
	kn, kerr := p.k.nextKey(key)
	on, oerr := p.o.NextKey(key)
	if sameErrno(p.t, step, kerr, oerr) && kerr == 0 && !bytes.Equal(kn, on) {
		p.t.Errorf("%s: kernel key %v, ours %v", step, kn, on)
	}
}

// walk compares the whole walk, key by key.
func (p *lpmPair) walk(step string) {
	p.t.Helper()
	kkeys, errno := p.k.keys()
	if errno != 0 {
		p.t.Errorf("%s: kernel walk: %v", step, errno)
		return
	}
	okeys := p.o.Keys()
	if len(kkeys) != len(okeys) {
		p.t.Errorf("%s: kernel walked %d keys, ours %d", step, len(kkeys), len(okeys))
		return
	}
	for i := range kkeys {
		if !bytes.Equal(kkeys[i], okeys[i]) {
			p.t.Errorf("%s: key %d: kernel %v, ours %v", step, i, kkeys[i], okeys[i])
		}
	}
}

func lpm4(s string) []byte {
	pf := netip.MustParsePrefix(s)
	a := pf.Addr().As4()
	return maps.LPMKey(uint32(pf.Bits()), a[:])
}

func lpm6(s string) []byte {
	pf := netip.MustParsePrefix(s)
	a := pf.Addr().As16()
	return maps.LPMKey(uint32(pf.Bits()), a[:])
}

// TestOracleMapLPMTrie compares IPv4 and IPv6 tries with overlapping
// prefixes, the full-map errno, deletion, the lookups and the order of the
// get_next_key walk.
func TestOracleMapLPMTrie(t *testing.T) {
	needDisposableMaps(t)

	t.Run("create", func(t *testing.T) {
		spec := MapSpec{Type: maps.TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4}
		if _, errno := newKmap(t, spec); errno != unix.EINVAL {
			t.Errorf("without BPF_F_NO_PREALLOC: errno %v, want EINVAL", errno)
		}
		for _, ks := range []uint32{4, 261} {
			spec.Flags, spec.KeySize = maps.LPMNoPrealloc, ks
			if _, errno := newKmap(t, spec); errno != unix.EINVAL {
				t.Errorf("key size %d: errno %v, want EINVAL", ks, errno)
			}
		}
	})

	t.Run("ipv4", func(t *testing.T) {
		p := newLPMPair(t, 4, 6)
		for i, s := range []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "0.0.0.0/0", "192.168.0.0/16", "192.168.1.0/24"} {
			p.update("insert "+s, lpm4(s), uint32(i+1), 0)
		}
		p.walk("walk")
		for _, s := range []string{
			"10.1.2.3/32", "10.1.3.3/32", "10.9.9.9/32", "11.0.0.0/32", "192.168.1.9/32", "192.168.2.9/32",
			"10.1.2.3/24", "10.1.2.3/16", "10.1.2.3/8", "10.1.2.3/0", "10.1.2.3/23",
		} {
			p.lookup("lookup "+s, lpm4(s))
		}
		p.lookup("lookup prefix length 40", maps.LPMKey(40, []byte{10, 1, 2, 3}))

		p.update("insert into full map", lpm4("172.16.0.0/12"), 7, 0)
		p.update("replace in full map", lpm4("10.0.0.0/8"), 8, 0)
		p.update("noexist on stored prefix", lpm4("10.0.0.0/8"), 9, uint64(maps.UpdateNoExist))
		p.update("exist on missing prefix", lpm4("172.16.0.0/12"), 9, uint64(maps.UpdateExist))
		p.update("flags 3", lpm4("10.0.0.0/8"), 9, 3)
		p.update("prefix length 33", maps.LPMKey(33, []byte{1, 2, 3, 4}), 1, 0)
		p.delete("delete prefix length 33", maps.LPMKey(33, []byte{1, 2, 3, 4}))
		p.delete("delete missing", lpm4("11.0.0.0/8"))
		p.delete("delete a covering prefix, not stored", lpm4("10.0.0.0/9"))
		p.lookup("lookup after replace", lpm4("10.200.0.1/32"))

		p.next("next of nil", nil)
		p.next("next of the first", p.o.Keys()[0])
		p.next("next of the last", p.o.Keys()[len(p.o.Keys())-1])
		p.next("next of an unknown key", lpm4("1.2.3.4/32"))
		p.next("next of an unknown prefix length", maps.LPMKey(99, []byte{10, 0, 0, 0}))

		p.delete("delete 10.1.0.0/16", lpm4("10.1.0.0/16"))
		p.walk("walk after delete")
		p.lookup("lookup after delete", lpm4("10.1.9.9/32"))

		// The bits of the data past the prefix length.
		p.update("dirty bits replace", maps.LPMKey(8, []byte{10, 7, 7, 7}), 11, 0)
		p.walk("walk after dirty replace")
		p.delete("delete with dirty bits", maps.LPMKey(24, []byte{10, 1, 2, 99}))
		p.walk("walk after dirty delete")

		for _, s := range p.o.Keys() {
			p.delete("drain", s)
		}
		p.next("next of an empty trie", nil)
		p.lookup("lookup of an empty trie", lpm4("10.1.2.3/32"))
	})

	t.Run("ipv6", func(t *testing.T) {
		p := newLPMPair(t, 16, 8)
		for i, s := range []string{
			"2001:db8::/32", "2001:db8:1::/48", "2001:db8:1:2::/64", "2001:db8:8000::/33", "::/0", "fe80::/10", "::1/128",
		} {
			p.update("insert "+s, lpm6(s), uint32(i+1), 0)
		}
		p.walk("walk")
		for _, s := range []string{
			"2001:db8:1:2::5/128", "2001:db8:1:3::5/128", "2001:db8:9000::1/128", "2001:db8:2::1/128",
			"fe80::1/128", "::1/128", "::2/128", "ff02::1/128", "2001:db8:1:2::5/64", "2001:db8:1:2::5/63",
		} {
			p.lookup("lookup "+s, lpm6(s))
		}
		p.update("prefix length 129", maps.LPMKey(129, make([]byte, 16)), 1, 0)
		p.update("fill", lpm6("2001:db9::/32"), 9, 0)
		p.update("full", lpm6("2001:dba::/32"), 10, 0)
		p.delete("delete", lpm6("2001:db8:1::/48"))
		p.walk("walk after delete")
		p.next("next of an unknown key", lpm6("2001:dbb::/32"))
	})
}

// queueProgram pushes 7 and 8, pops one element and peeks the next, and
// returns pop<<8 | peek.
func queueProgram() []ebpf.Instruction {
	r0, r1, r2, r3, r6, r10 := ebpf.R0, ebpf.R1, ebpf.R2, ebpf.R3, ebpf.R6, ebpf.R10
	push := func(v int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.StW(r10, -4, v),
			ebpf.LdMapFD(r1, 0),
			ebpf.Mov64Reg(r2, r10),
			ebpf.Add64Imm(r2, -4),
			ebpf.Mov64Imm(r3, 0),
			ebpf.CallImm(87), // bpf_map_push_elem
		}
	}
	var p []ebpf.Instruction
	p = append(p, push(7)...)
	p = append(p, push(8)...)
	p = append(p,
		ebpf.StW(r10, -8, 0),
		ebpf.LdMapFD(r1, 0),
		ebpf.Mov64Reg(r2, r10),
		ebpf.Add64Imm(r2, -8),
		ebpf.CallImm(88), // bpf_map_pop_elem
		ebpf.StW(r10, -12, 0),
		ebpf.LdMapFD(r1, 0),
		ebpf.Mov64Reg(r2, r10),
		ebpf.Add64Imm(r2, -12),
		ebpf.CallImm(89), // bpf_map_peek_elem
		ebpf.LdxW(r6, r10, -8),
		ebpf.Lsh64Imm(r6, 8),
		ebpf.LdxW(r0, r10, -12),
		ebpf.Or64Reg(r0, r6),
		ebpf.Exit(),
	)
	return p
}

// TestOracleMapQueueProgram runs the same program, which uses the push, pop
// and peek helpers, in the kernel (BPF_PROG_TEST_RUN) and in our VM.
func TestOracleMapQueueProgram(t *testing.T) {
	needDisposableMaps(t)
	for _, tt := range []struct {
		name string
		typ  maps.Type
		ours maps.Map
	}{
		{"queue", maps.TypeQueue, maps.NewQueue(4, 4)},
		{"stack", maps.TypeStack, maps.NewStack(4, 4)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			insns := queueProgram()
			prog, res, err := LoadProgram(ProgramSpec{
				Type:         ProgSocketFilter,
				Name:         "queue_prog",
				Instructions: insns,
				Maps:         []MapSpec{{Name: "q", Type: tt.typ, KeySize: 0, ValueSize: 4, MaxEntries: 4}},
			})
			var merr *MapError
			if errors.As(err, &merr) && (merr.Errno == unix.EINVAL || merr.Errno == unix.ENOTSUP) {
				t.Skipf("this kernel has no %v map: %v", tt.typ, err)
			}
			if err != nil {
				t.Fatal(err)
			}
			if prog == nil {
				t.Fatalf("the kernel rejected the program: %v\n%s", res.Errno, res.Log)
			}
			defer func() { _ = prog.Close() }()
			want, err := prog.TestRun(make([]byte, 64), 1)
			if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EINVAL) {
				t.Skipf("BPF_PROG_TEST_RUN is not available for socket filters here: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}

			vm, err := ebpf.New(insns, ebpf.WithMaps(tt.ours))
			if err != nil {
				t.Fatal(err)
			}
			got, err := vm.Run(make([]byte, 64))
			if err != nil {
				t.Fatal(err)
			}
			if got != uint64(want) {
				t.Errorf("our VM returned %#x, the kernel %#x", got, want)
			}
		})
	}
}
