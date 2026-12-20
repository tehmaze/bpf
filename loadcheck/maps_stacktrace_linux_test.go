//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// stackRawTP is a raw tracepoint program that calls a stack helper and
// reduces the answer to something the two worlds can share: 1 when the call
// succeeded (the ids and the byte counts depend on the real stack), and for
// an error the low 16 bits of the errno with the first byte of the buffer in
// bits 16 to 23. The buffer is the 64 bytes at fp-64, filled with 0xff first,
// so that byte tells whether the helper cleared it.
func stackRawTP(call ...ebpf.Instruction) []ebpf.Instruction {
	var p []ebpf.Instruction
	for i := range 8 {
		p = append(p, ebpf.StDW(ebpf.R10, int16(-64+8*i), -1))
	}
	p = append(p, call...)
	return append(p,
		ebpf.JsgeImm(ebpf.R0, 0, 5),
		ebpf.And64Imm(ebpf.R0, 0xffff),
		ebpf.LdxB(ebpf.R7, ebpf.R10, -64),
		ebpf.Lsh64Imm(ebpf.R7, 16),
		ebpf.Or64Reg(ebpf.R0, ebpf.R7),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
	)
}

func stackIDCall(flags int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.LdMapFD(ebpf.R2, 0), ebpf.Mov64Imm(ebpf.R3, flags), ebpf.CallImm(ebpf.HelperGetStackID),
	}
}

func stackCall(size, flags int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -64),
		ebpf.Mov64Imm(ebpf.R3, size), ebpf.Mov64Imm(ebpf.R4, flags), ebpf.CallImm(ebpf.HelperGetStack),
	}
}

// kernelStackRun loads insns as a raw tracepoint program with the stack map
// spec (when it has a type), test-runs it once and returns the retval.
func kernelStackRun(t *testing.T, insns []ebpf.Instruction, spec *MapSpec) (uint32, *Program) {
	t.Helper()
	ps := ProgramSpec{Type: ProgRawTracepoint, Name: "stack", Instructions: insns}
	if spec != nil {
		ps.Maps = []MapSpec{*spec}
	}
	prog, res, err := LoadProgram(ps)
	if err != nil {
		t.Skipf("the kernel cannot create the map: %v", err)
	}
	if !res.Loaded {
		t.Skipf("the kernel rejected the program: %s", lastLogLine(res.Log))
	}
	t.Cleanup(func() { _ = prog.Close() })
	// A raw tracepoint test run takes no repetitions, data or duration.
	ret, err := prog.TestRunWith(TestRunOptions{})
	if err != nil {
		skipStackTestRun(t, err)
		t.Fatalf("kernel test run: %v", err)
	}
	return ret, prog
}

// skipStackTestRun skips when the kernel cannot test-run a raw tracepoint
// program: ENOTSUPP (524) before 5.10, as well as the errnos of skipTestRun.
func skipStackTestRun(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.Errno(524)) {
		t.Skipf("BPF_PROG_TEST_RUN does not run raw tracepoint programs here: %v", err)
	}
	skipTestRun(t, err)
}

func stackEnv() *ctx.Env {
	frames := func(base uint64, n int) []uint64 {
		s := make([]uint64, n)
		for i := range s {
			s[i] = base + uint64(i)
		}
		return s
	}
	return &ctx.Env{KernelStack: frames(0xffffffff81000000, 16), UserStack: frames(0x400000, 8)}
}

func oursStackRun(t *testing.T, insns []ebpf.Instruction, m maps.Map) uint32 {
	t.Helper()
	var opts []ebpf.Option
	if m != nil {
		opts = append(opts, ebpf.WithMaps(m))
	}
	vm, err := ebpf.New(insns, opts...)
	if err != nil {
		t.Fatalf("the interpreter rejected the program: %v", err)
	}
	ret, err := vm.RunContext(ctx.NewRawTracepoint(), stackEnv())
	if err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	return uint32(ret)
}

// TestOracleStackHelpers compares what bpf_get_stackid and bpf_get_stack
// return in the kernel and in the interpreter, for the flag and size
// combinations that decide between success and each errno. Only whether the
// call succeeded and the errors are compared: the addresses and the ids come
// from the stack of the machine and the hash of the kernel.
func TestOracleStackHelpers(t *testing.T) {
	needDisposableMaps(t)
	const (
		user  = 1 << 8
		fast  = 1 << 9
		reuse = 1 << 10
		build = 1 << 11
	)
	t.Run("get_stackid", func(t *testing.T) {
		spec := MapSpec{Name: "stacks", Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 1024}
		for _, flags := range []int32{
			0, 1, 3, 254, 255, user, user | 1, user | 255, fast, reuse, fast | reuse, user | reuse,
			build, user | build, 1 << 12, 1 << 16, 1 << 30,
		} {
			t.Run(fmt.Sprintf("flags_%#x", flags), func(t *testing.T) {
				insns := stackRawTP(stackIDCall(flags)...)
				kernel, _ := kernelStackRun(t, insns, &spec)
				m, err := maps.NewStackTrace(spec.ValueSize, spec.MaxEntries, 0)
				if err != nil {
					t.Fatal(err)
				}
				if ours := oursStackRun(t, insns, m); ours != kernel {
					t.Errorf("flags %#x: kernel %#x, ours %#x", flags, kernel, ours)
				}
			})
		}
	})
	t.Run("get_stack", func(t *testing.T) {
		for _, tc := range []struct{ size, flags int32 }{
			{64, 0}, {8, 0}, {0, 0}, {4, 0}, {12, 0}, {63, 0}, {64, 1}, {64, 3}, {64, 255}, {0, 5},
			{64, user}, {64, user | 1}, {64, user | 255},
			{64, user | build}, {32, user | build}, {40, user | build}, {0, user | build}, {64, build}, {32, build},
			{64, fast}, {64, reuse}, {64, 1 << 12}, {12, 1 << 12}, {64, 1 << 30}, {12, build}, {4, fast},
		} {
			t.Run(fmt.Sprintf("size_%d_flags_%#x", tc.size, tc.flags), func(t *testing.T) {
				insns := stackRawTP(stackCall(tc.size, tc.flags)...)
				kernel, _ := kernelStackRun(t, insns, nil)
				if ours := oursStackRun(t, insns, nil); ours != kernel {
					t.Errorf("size %d flags %#x: kernel %#x, ours %#x", tc.size, tc.flags, kernel, ours)
				}
			})
		}
	})
}

// TestOracleMapStackTrace compares the creation checks and the syscalls on a
// stack trace map with ours; the stack that fills the map comes from a raw
// tracepoint program that calls bpf_get_stackid in the kernel.
func TestOracleMapStackTrace(t *testing.T) {
	needDisposableMaps(t)
	spec := func(value, entries, flags uint32) MapSpec {
		return MapSpec{Type: maps.TypeStackTrace, KeySize: 4, ValueSize: value, MaxEntries: entries, Flags: flags}
	}
	newKmapOrSkip(t, spec(24, 8, 0))

	t.Run("create", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			spec  MapSpec
			key   uint32
			value uint32
		}{
			{"one frame", spec(8, 1, 0), 4, 8},
			{"three frames", spec(24, 8, 0), 4, 24},
			{"127 frames", spec(1016, 4, 0), 4, 1016},
			{"128 frames", spec(1024, 4, 0), 4, 1024},
			{"zero value", spec(0, 4, 0), 4, 0},
			{"value 4", spec(4, 4, 0), 4, 4},
			{"value 12", spec(12, 4, 0), 4, 12},
			{"value 20", spec(20, 4, 0), 4, 20},
			{"no entries", spec(16, 0, 0), 4, 16},
			{"five entries", spec(16, 5, 0), 4, 16},
			{"key 8", func() MapSpec { s := spec(16, 4, 0); s.KeySize = 8; return s }(), 8, 16},
			{"key 0", func() MapSpec { s := spec(16, 4, 0); s.KeySize = 0; return s }(), 0, 16},
			{"build id 64", spec(64, 4, maps.StackBuildID), 4, 64},
			{"build id 32", spec(32, 4, maps.StackBuildID), 4, 32},
			{"build id 8", spec(8, 4, maps.StackBuildID), 4, 8},
			{"build id 40", spec(40, 4, maps.StackBuildID), 4, 40},
			{"build id 4064", spec(4064, 4, maps.StackBuildID), 4, 4064},
			{"127 frames, 1016", spec(1016, 4, 0), 4, 1016},
			{"build id 4096", spec(4096, 4, maps.StackBuildID), 4, 4096},
			{"no prealloc flag", spec(16, 4, 1), 4, 16},
			{"rdonly", spec(16, 4, 1<<3), 4, 16},
			{"wronly", spec(16, 4, 1<<4), 4, 16},
			{"unknown flag", spec(16, 4, 1<<9), 4, 16},
		} {
			_, kerr := newKmap(t, tc.spec)
			var oerr error
			if tc.key != 4 {
				oerr = fmt.Errorf("key size %d", tc.key)
			} else {
				_, oerr = maps.NewStackTrace(tc.value, tc.spec.MaxEntries, tc.spec.Flags)
			}
			if (kerr == 0) != (oerr == nil) {
				t.Errorf("%s: kernel errno %v, ours %v", tc.name, kerr, oerr)
			}
		}
	})

	t.Run("syscalls", func(t *testing.T) {
		const value, entries = 24, 8
		k := newKmapOrSkip(t, spec(value, entries, 0))
		o, err := maps.NewStackTrace(value, entries, 0)
		if err != nil {
			t.Fatal(err)
		}
		lookup := func(step string, kid, oid uint32) {
			t.Helper()
			_, kerr := k.lookup(val4(kid), value)
			var oerr error
			if o.Lookup(val4(oid)) == nil {
				oerr = maps.ErrKeyNotExist
			}
			sameErrno(t, step, kerr, oerr)
		}
		next := func(step string, kkey, okey []byte) {
			t.Helper()
			_, kerr := k.nextKey(kkey)
			_, oerr := o.NextKey(okey)
			sameErrno(t, step, kerr, oerr)
		}

		lookup("lookup of an empty bucket", 0, 0)
		lookup("lookup of an id past the buckets", 99, 99)
		lookup("lookup of the last id", 7, 7)
		lookup("lookup of an id past max_entries rounded up", 8, 8)
		sameErrno(t, "update", k.update(val4(0), make([]byte, value), 0), o.Update(val4(0), make([]byte, value), 0))
		sameErrno(t, "update noexist", k.update(val4(0), make([]byte, value), 1), o.Update(val4(0), make([]byte, value), 1))
		sameErrno(t, "delete of an empty bucket", k.delete(val4(0)), o.Delete(val4(0)))
		sameErrno(t, "delete past the buckets", k.delete(val4(99)), o.Delete(val4(99)))
		next("get_next_key of an empty map", nil, nil)
		next("get_next_key after id 5 of an empty map", val4(5), val4(5))

		fill := []ebpf.Instruction{
			ebpf.LdMapFD(ebpf.R2, 0), ebpf.Mov64Imm(ebpf.R3, 0), ebpf.CallImm(ebpf.HelperGetStackID), ebpf.Exit(),
		}
		ps := ProgramSpec{Type: ProgRawTracepoint, Name: "stackfill", Instructions: fill, Maps: []MapSpec{spec(value, entries, 0)}}
		prog, res, err := LoadProgram(ps)
		if err != nil || !res.Loaded {
			t.Skipf("cannot load the stack filling program: %v %s", err, lastLogLine(res.Log))
		}
		t.Cleanup(func() { _ = prog.Close() })
		kid, err := prog.TestRunWith(TestRunOptions{})
		if err != nil {
			skipStackTestRun(t, err)
			t.Fatalf("kernel test run: %v", err)
		}
		if kid&0x80000000 != 0 {
			t.Fatalf("bpf_get_stackid failed: errno %d", -int32(kid))
		}
		km := kmap{fd: prog.maps[0], keySize: 4, valueSize: value}
		oid, err := o.Put([]uint64{0x1000, 0x2000, 0x3000}, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		if kid >= 8 || oid >= 8 {
			t.Errorf("ids past the 8 buckets: kernel %d, ours %d", kid, oid)
		}

		// The same steps on the map the program filled.
		kv, kerr := km.lookup(val4(kid), value)
		if kerr != 0 {
			t.Fatalf("lookup of the stored stack: %v", kerr)
		}
		for i := 0; i < value; i += 8 {
			if binary.LittleEndian.Uint64(kv[i:]) == 0 {
				t.Errorf("kernel stack %x has a zero frame at %d", kv, i)
			}
		}
		if ov := o.Lookup(val4(oid)); len(ov) != len(kv) || bytes.Contains(ov, make([]byte, 8)) {
			t.Errorf("our stack %x, kernel %x", ov, kv)
		}
		var kfirst, ofirst []byte
		kfirst, kerr = km.nextKey(nil)
		ofirst, oerr := o.NextKey(nil)
		if sameErrno(t, "get_next_key from the start", kerr, oerr) && (!bytes.Equal(kfirst, val4(kid)) || !bytes.Equal(ofirst, val4(oid))) {
			t.Errorf("first key: kernel %v (id %d), ours %v (id %d)", kfirst, kid, ofirst, oid)
		}
		_, kerr = km.nextKey(val4(kid))
		_, oerr = o.NextKey(val4(oid))
		sameErrno(t, "get_next_key after the only id", kerr, oerr)
		var kwrap []byte
		kwrap, kerr = km.nextKey(val4(99))
		_, oerr = o.NextKey(val4(99))
		if sameErrno(t, "get_next_key after an id past the buckets", kerr, oerr) && !bytes.Equal(kwrap, val4(kid)) {
			t.Errorf("get_next_key of an unknown id gave %v, want the first id %d", kwrap, kid)
		}
		sameErrno(t, "delete", km.delete(val4(kid)), o.Delete(val4(oid)))
		sameErrno(t, "delete again", km.delete(val4(kid)), o.Delete(val4(oid)))
		_, kerr = km.lookup(val4(kid), value)
		var oerr2 error
		if o.Lookup(val4(oid)) == nil {
			oerr2 = maps.ErrKeyNotExist
		}
		sameErrno(t, "lookup after delete", kerr, oerr2)
		_, kerr = km.nextKey(nil)
		_, oerr = o.NextKey(nil)
		sameErrno(t, "get_next_key after delete", kerr, oerr)
	})
}
