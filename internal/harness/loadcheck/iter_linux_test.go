//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// The oracle tests of this file run BPF iterator programs, SEC("iter/<target>")
// of type tracing with the attach type BPF_TRACE_ITER, in the kernel and in
// the interpreter on a ctx.Iter built from the kernel's own BTF, and compare
// what the programs wrote to the seq_file.
//
// A program cannot tell the iterator more than 0 or 1 through its return
// value, so its answers travel in the output: fixed-size binary records of
// bpf_seq_write, and for bpf_seq_printf the text followed by the helper's
// result. The test process's id is a constant of the program rather than a
// map value, which keeps the programs the same instructions in both worlds.

const (
	// iterStopMarker is the first word of the record that the programs of
	// this file write on the stop call, the one with the object NULL.
	iterStopMarker = 0xdead

	// iterRecWords is the size of a record in 8-byte words.
	iterRecWords = 4
)

// needIter skips unless the kernel can load an iterator program for target,
// and returns the kernel's BTF and the BTF id of the iterator function.
func needIter(t *testing.T, target string, since bpf.KernelVersion) (*btf.Spec, uint32) {
	t.Helper()
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(since) {
		t.Skipf("iterator programs for %s need Linux %v, this is %v", target, since, kv)
	}
	spec := kernelBTF(t)
	id, err := VmlinuxFuncID("bpf_iter_" + target)
	if err != nil {
		t.Skipf("%v", err)
	}
	return spec, id
}

// needHostPIDNamespace skips when the test runs in a nested pid namespace,
// where the ids that the task iterator shows differ from os.Getpid.
func needHostPIDNamespace(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skipf("no /proc/self/status: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f, ok := strings.CutPrefix(line, "NSpid:"); ok && len(strings.Fields(f)) > 1 {
			t.Skipf("the test runs in a nested pid namespace (NSpid:%s)", f)
		}
	}
}

// iterOffset returns the offset of the member at path of the struct typ,
// descending into anonymous unions, as the CO-RE relocations of a program
// built for this kernel would.
func iterOffset(t *testing.T, spec *btf.Spec, typ, path string) int16 {
	t.Helper()
	o, err := ctx.NewKernel(spec).Alloc(typ)
	if err != nil {
		t.Skipf("%v", err)
	}
	off, err := o.Offset(path)
	if err != nil {
		t.Skipf("%v", err)
	}
	return int16(off) //nolint:gosec // an offset in a small struct
}

// iterKernelRun loads insns as an iterator program for the iterator function
// id and reads what it writes. A program that the verifier refuses fails the
// test with its log.
func iterKernelRun(t *testing.T, id uint32, insns []ebpf.Instruction, specs ...MapSpec) []byte {
	t.Helper()
	p, res, err := LoadProgram(ProgramSpec{
		Type: ProgTracing, AttachType: attachTraceIter, AttachBTFID: id, Name: "iter_oracle",
		Instructions: insns, Maps: specs,
	}, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("the kernel refuses the program: %v\n%s", res.Errno, res.Log)
	}
	t.Cleanup(func() { _ = p.Close() })
	out, err := p.IterRead()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.Errno(524)) {
		t.Skipf("this kernel cannot run the iterator: %v", err)
	}
	if err != nil {
		t.Fatalf("iterator: %v", err)
	}
	return out
}

// iterOurRun walks objs (built in the Kernel that the callback receives) with
// the program on a ctx.Iter for target and returns what it wrote to the
// seq_file, and the Iter for the state it ended in.
func iterOurRun(t *testing.T, spec *btf.Spec, target string, insns []ebpf.Instruction, opts []ebpf.Option, env *ctx.Env, objs func(k *ctx.Kernel) []uint64) []byte {
	t.Helper()
	k := ctx.NewKernel(spec)
	it, err := ctx.NewIter(k, spec, target)
	if err != nil {
		t.Skipf("the kernel's BTF has no iterator context for %s: %v", target, err)
	}
	vm, err := ebpf.New(insns, opts...)
	if err != nil {
		t.Fatalf("the interpreter rejected the program: %v", err)
	}
	var seq bytes.Buffer
	env.Kernel, env.Seq = k.Memory(), &seq
	list := objs(k)
	kv, _ := RunningKernel()
	it.SetKernelVersion(kv)
	if err := vm.RunIter(it, env, it.Members()[0], list); err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	if got := it.SeqNum(); got != uint64(len(list)) {
		t.Errorf("seq_num after the walk = %d, want %d", got, len(list))
	}
	return seq.Bytes()
}

// iterRecords splits the output of the programs of this file into records of
// iterRecWords words.
func iterRecords(t *testing.T, b []byte) [][iterRecWords]uint64 {
	t.Helper()
	if len(b)%(8*iterRecWords) != 0 {
		t.Fatalf("the output is %d bytes, not a whole number of records", len(b))
	}
	var recs [][iterRecWords]uint64
	for ; len(b) > 0; b = b[8*iterRecWords:] {
		var r [iterRecWords]uint64
		for i := range r {
			r[i] = binary.NativeEndian.Uint64(b[8*i:])
		}
		recs = append(recs, r)
	}
	return recs
}

// iterWriteSeq appends the call bpf_seq_write(meta->seq, fp-off, size) with
// meta in r9.
func iterWriteSeq(a *ebpf.Assembler, seqOff int16, off, size int32) {
	a.Emit(
		ebpf.LdxDW(ebpf.R1, ebpf.R9, seqOff),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -off),
		ebpf.Mov64Imm(ebpf.R3, size),
		ebpf.CallImm(ebpf.HelperSeqWrite),
	)
}

// iterTaskProg is an iter/task program that writes a record of four words
// for the thread group leader of process tgid: tgid, pid, 1 when
// meta->seq_num is not 0, and meta->seq_num. On the stop call it writes the
// marker, two zeros and meta->seq_num.
func iterTaskProg(t *testing.T, spec *btf.Spec, tgid int32) []ebpf.Instruction {
	seqNum := iterOffset(t, spec, "bpf_iter_meta", "seq_num")
	seq := iterOffset(t, spec, "bpf_iter_meta", "seq")
	pid := iterOffset(t, spec, "task_struct", "pid")
	tg := iterOffset(t, spec, "task_struct", "tgid")
	var a ebpf.Assembler
	a.Emit(
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.LdxDW(ebpf.R9, ebpf.R6, 0), // meta
		ebpf.LdxDW(ebpf.R7, ebpf.R9, seqNum),
		ebpf.LdxDW(ebpf.R2, ebpf.R6, 8), // task
	)
	a.Jump(ebpf.JeqImm(ebpf.R2, 0, 0), "stop")
	a.Emit(ebpf.LdxW(ebpf.R3, ebpf.R2, pid))
	a.Jump(ebpf.JneImm(ebpf.R3, tgid, 0), "done")
	a.Emit(ebpf.LdxW(ebpf.R4, ebpf.R2, tg))
	a.Jump(ebpf.JneImm(ebpf.R4, tgid, 0), "done")
	a.Emit(
		ebpf.StxDW(ebpf.R10, ebpf.R4, -32),
		ebpf.StxDW(ebpf.R10, ebpf.R3, -24),
		ebpf.Mov64Imm(ebpf.R8, 0),
	)
	a.Jump(ebpf.JeqImm(ebpf.R7, 0, 0), "first")
	a.Emit(ebpf.Mov64Imm(ebpf.R8, 1))
	a.Label("first")
	a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R8, -16))
	a.Jump(ebpf.JA(0), "write")
	a.Label("stop")
	a.Emit(
		ebpf.StDW(ebpf.R10, -32, iterStopMarker),
		ebpf.StDW(ebpf.R10, -24, 0),
		ebpf.StDW(ebpf.R10, -16, 0),
	)
	a.Label("write")
	a.Emit(ebpf.StxDW(ebpf.R10, ebpf.R7, -8))
	iterWriteSeq(&a, seq, 32, 32)
	a.Label("done")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns
}

// TestOracleIterTask runs an iter/task program for the test process in the
// kernel and over a list of modelled tasks in the interpreter, the test
// process's last, and compares the record of the test process's thread group
// leader and the stop record. meta->seq_num of the kernel's walk depends on
// how many tasks the machine has, so only that it is not 0 for the test
// process and that the stop record carries the count is checked; the values
// are logged.
func TestOracleIterTask(t *testing.T) {
	spec, id := needIter(t, "task", bpf.KernelVersion{Major: 5, Minor: 8})
	needHostPIDNamespace(t)
	tgid := int32(os.Getpid()) //nolint:gosec // a pid
	insns := iterTaskProg(t, spec, tgid)

	kern := iterRecords(t, iterKernelRun(t, id, insns))
	ours := iterRecords(t, iterOurRun(t, spec, "task", insns, nil, &ctx.Env{}, func(k *ctx.Kernel) []uint64 {
		var objs []uint64
		for _, pid := range []uint32{1, 2, 77, uint32(tgid)} {
			o, err := k.Task(&ctx.Task{PID: pid, TGID: pid, Comm: "oracle"})
			if err != nil {
				t.Fatal(err)
			}
			objs = append(objs, o.Addr())
		}
		return objs
	}))

	split := func(who string, recs [][iterRecWords]uint64) (task, stop [iterRecWords]uint64) {
		t.Helper()
		var found int
		for i, r := range recs {
			switch {
			case r[0] == uint64(tgid):
				task, found = r, found+1
			case r[0] == iterStopMarker && i == len(recs)-1:
				stop = r
			default:
				t.Errorf("%s: unexpected record %v", who, r)
			}
		}
		if found != 1 {
			t.Fatalf("%s: %d records for the test process in %v", who, found, recs)
		}
		if stop[0] != iterStopMarker {
			t.Fatalf("%s: the last record is not the stop record: %v", who, recs)
		}
		return task, stop
	}
	kt, ks := split("kernel", kern)
	ot, os_ := split("interpreter", ours)
	t.Logf("test process: kernel seq_num %d, interpreter %d; stop: kernel seq_num %d, interpreter %d", kt[3], ot[3], ks[3], os_[3])
	if kt[0] != ot[0] || kt[1] != ot[1] || kt[2] != ot[2] {
		t.Errorf("record of the test process: kernel %v, interpreter %v", kt[:3], ot[:3])
	}
	if kt[2] != 1 {
		t.Errorf("the kernel's seq_num of the test process is 0, want it to count the tasks shown before")
	}
	if ks[1] != os_[1] || ks[2] != os_[2] {
		t.Errorf("stop record: kernel %v, interpreter %v", ks, os_)
	}
	if ks[3] < kt[3]+1 {
		t.Errorf("the kernel's stop seq_num %d does not come after the test process's %d", ks[3], kt[3])
	}
	if os_[3] != 4 || ot[3] != 3 {
		t.Errorf("interpreter seq_num: test process %d, stop %d; want 3 and 4", ot[3], os_[3])
	}
}

// pfArg is an argument of bpf_seq_printf: a number, or when str is set a
// pointer to that string on the stack.
type pfArg struct {
	n   uint64
	str string
}

// pfCase is one call of bpf_seq_printf.
type pfCase struct {
	name string
	fmt  string
	args []pfArg

	// fmtSize overrides len(fmt)+1.
	fmtSize int32

	// dataLen overrides 8*len(args).
	dataLen int32
}

const (
	pfRoSize = 128

	// Stack layout of the programs: data words at fp-104, strings at
	// fp-232, the result at fp-160.
	pfData   = 104
	pfStr    = 232
	pfResult = 160
)

// pfProg is an iter/task program that, for the thread group leader of tgid,
// calls bpf_seq_printf(meta->seq, rodata, fmt_size, data, data_len) for the
// case and writes the result as one word after the text.
func pfProg(t *testing.T, spec *btf.Spec, tgid int32, c pfCase) []ebpf.Instruction {
	seq := iterOffset(t, spec, "bpf_iter_meta", "seq")
	pid := iterOffset(t, spec, "task_struct", "pid")
	var a ebpf.Assembler
	a.Emit(
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.LdxDW(ebpf.R2, ebpf.R6, 8),
	)
	a.Jump(ebpf.JeqImm(ebpf.R2, 0, 0), "done")
	a.Emit(ebpf.LdxW(ebpf.R3, ebpf.R2, pid))
	a.Jump(ebpf.JneImm(ebpf.R3, tgid, 0), "done")
	a.Emit(ebpf.LdxDW(ebpf.R9, ebpf.R6, 0))
	for i := range 13 {
		a.Emit(ebpf.StDW(ebpf.R10, int16(-pfData+8*i), 0))
	}
	nstr := 0
	for i, arg := range c.args {
		off := int16(-pfData + 8*i)
		if arg.str == "" {
			a.Emit(ebpf.LdImm64(ebpf.R1, arg.n), ebpf.StxDW(ebpf.R10, ebpf.R1, off))
			continue
		}
		base := int16(-pfStr + 16*nstr)
		nstr++
		for j := range len(arg.str) + 1 {
			var b int32
			if j < len(arg.str) {
				b = int32(arg.str[j])
			}
			a.Emit(ebpf.StB(ebpf.R10, base+int16(j), b))
		}
		a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, int32(base)), ebpf.StxDW(ebpf.R10, ebpf.R1, off))
	}
	fmtSize := int32(len(c.fmt) + 1)
	if c.fmtSize != 0 {
		fmtSize = c.fmtSize
	}
	dataLen := int32(8 * len(c.args))
	if c.dataLen != 0 {
		dataLen = c.dataLen
	}
	a.Emit(
		ebpf.LdxDW(ebpf.R1, ebpf.R9, seq),
		ebpf.LdMapValue(ebpf.R2, 0, 0),
		ebpf.Mov64Imm(ebpf.R3, fmtSize),
		ebpf.Mov64Imm(ebpf.R4, 0),
	)
	if dataLen != 0 {
		a.Emit(ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -pfData))
	}
	a.Emit(
		ebpf.Mov64Imm(ebpf.R5, dataLen),
		ebpf.CallImm(ebpf.HelperSeqPrintf),
		ebpf.StxDW(ebpf.R10, ebpf.R0, -pfResult),
	)
	iterWriteSeq(&a, seq, pfResult, 8)
	a.Label("done")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return insns
}

// TestOracleSeqPrintf compares bpf_seq_printf of an iter/task program for the
// test process in the kernel and the interpreter: the text that reaches the
// seq_file and the helper's result, which follows the text in the output.
func TestOracleSeqPrintf(t *testing.T) {
	spec, id := needIter(t, "task", bpf.KernelVersion{Major: 5, Minor: 8})
	needHostPIDNamespace(t)
	tgid := int32(os.Getpid()) //nolint:gosec // a pid
	neg := func(v int64) uint64 { return uint64(v) }
	cases := []pfCase{
		{name: "integers and a string", fmt: "%d %u %x %s %%\n", args: []pfArg{{n: neg(-42)}, {n: 7}, {n: 255}, {str: "init"}}},
		{name: "upper case hex and i", fmt: "%X %i|", args: []pfArg{{n: 0xbeef}, {n: neg(-3)}}},
		{name: "long long", fmt: "%llu %lld %llx\n", args: []pfArg{{n: 1 << 40}, {n: neg(-1 << 40)}, {n: 1 << 40}}},
		{name: "32-bit argument", fmt: "%d %u\n", args: []pfArg{{n: 1<<32 | 5}, {n: neg(-1)}}},
		{name: "width and flags", fmt: "[%5d][%-5d][%05d][%+d]", args: []pfArg{{n: 42}, {n: 42}, {n: 42}, {n: 42}}},
		{name: "no arguments", fmt: "plain text\n"},
		{name: "empty format", fmt: ""},
		{name: "two strings", fmt: "%s/%s", args: []pfArg{{str: "ab"}, {str: "cde"}}},
		{name: "more arguments than conversions", fmt: "%d", args: []pfArg{{n: 1}, {n: 2}}},
		{name: "unknown conversion", fmt: "%q", args: []pfArg{{n: 1}}},
		{name: "too few arguments", fmt: "%d %d", args: []pfArg{{n: 1}}},
		{name: "data_len not a multiple of 8", fmt: "%d", args: []pfArg{{n: 1}}, dataLen: 12},
		{name: "data_len above 96 (5.10 accepts it)", fmt: "x", args: []pfArg{{n: 1}}, dataLen: 104},
		{name: "format without NUL in fmt_size", fmt: "ab", fmtSize: 2},
		{name: "format with a control byte", fmt: "a\x01b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ro := make([]byte, pfRoSize)
			copy(ro, c.fmt)
			insns := pfProg(t, spec, tgid, c)
			kern := iterKernelRun(t, id, insns, MapSpec{
				Name: "rodata", Type: maps.TypeArray, KeySize: 4, ValueSize: pfRoSize, MaxEntries: 1,
				Flags: hsRdonlyProg, Init: ro, Freeze: true,
			})
			rom := maps.NewArray(pfRoSize, 1)
			if err := rom.Set(0, ro); err != nil {
				t.Fatal(err)
			}
			ours := iterOurRun(t, spec, "task", insns, []ebpf.Option{ebpf.WithMaps(rom)}, &ctx.Env{}, func(k *ctx.Kernel) []uint64 {
				var objs []uint64
				for _, pid := range []uint32{1, uint32(tgid)} {
					o, err := k.Task(&ctx.Task{PID: pid, TGID: pid})
					if err != nil {
						t.Fatal(err)
					}
					objs = append(objs, o.Addr())
				}
				return objs
			})
			if len(kern) < 8 || len(ours) < 8 {
				t.Fatalf("output too short: kernel %q, interpreter %q", kern, ours)
			}
			kt, kr := kern[:len(kern)-8], int64(binary.NativeEndian.Uint64(kern[len(kern)-8:]))
			ot, or_ := ours[:len(ours)-8], int64(binary.NativeEndian.Uint64(ours[len(ours)-8:]))
			if kr != or_ {
				t.Errorf("result: kernel %d, interpreter %d", kr, or_)
			}
			if !bytes.Equal(kt, ot) {
				t.Errorf("text: kernel %q, interpreter %q", kt, ot)
			}
			t.Logf("result %d, text %q", kr, kt)
		})
	}
}

// soCookie is SO_COOKIE.
const soCookie = 57

// TestOracleSockDestroy runs an iter/tcp program that calls bpf_sock_destroy
// on the client end of a connection over loopback, in the kernel, and over
// modelled sockets in the interpreter. The kernel's client sees ECONNABORTED
// (or ECONNRESET) on its next read, the server end of the connection a reset;
// the interpreter returns the same result from the kfunc and marks the
// socket destroyed. The program writes the kfunc's result for each socket it
// destroys, which is only the client's, followed by the cookie that
// bpf_get_socket_cookie gave for it.
func TestOracleSockDestroy(t *testing.T) {
	spec, iterID := needIter(t, "tcp", bpf.KernelVersion{Major: 6, Minor: 5})
	kfunc := spec.Func("bpf_sock_destroy")
	if kfunc == nil {
		t.Skip("the kernel's BTF has no bpf_sock_destroy kfunc")
	}

	upLoopback(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback TCP: %v", err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()
	server, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	defer func() { _ = server.Close() }()
	port := client.LocalAddr().(*net.TCPAddr).Port
	listenPort := ln.Addr().(*net.TCPAddr).Port

	skcNum := iterOffset(t, spec, "sock_common", "skc_num")
	seq := iterOffset(t, spec, "bpf_iter_meta", "seq")
	prog := func(call ebpf.Instruction) []ebpf.Instruction {
		var a ebpf.Assembler
		a.Emit(
			ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
			ebpf.LdxDW(ebpf.R7, ebpf.R6, 8), // sk_common
		)
		a.Jump(ebpf.JeqImm(ebpf.R7, 0, 0), "done")
		a.Emit(ebpf.LdxH(ebpf.R2, ebpf.R7, skcNum))
		a.Jump(ebpf.JneImm(ebpf.R2, int32(port), 0), "done")
		a.Emit(
			ebpf.Mov64Reg(ebpf.R1, ebpf.R7),
			ebpf.CallImm(ebpf.HelperGetSocketCookie),
			ebpf.StxDW(ebpf.R10, ebpf.R0, -8),
			ebpf.Mov64Reg(ebpf.R1, ebpf.R7),
			call,
			ebpf.StxDW(ebpf.R10, ebpf.R0, -16),
			ebpf.LdxDW(ebpf.R9, ebpf.R6, 0),
		)
		iterWriteSeq(&a, seq, 16, 16)
		a.Label("done")
		a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
		insns, err := a.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		return insns
	}

	// The interpreter first, on modelled sockets: the listener, the client
	// and an unrelated one.
	env := &ctx.Env{}
	ourOut := iterOurRun(t, spec, "tcp", prog(ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: 0}),
		[]ebpf.Option{ebpf.WithExterns([]ebpf.Extern{{Name: "bpf_sock_destroy", Kind: ebpf.ExternKfunc}})},
		env, func(k *ctx.Kernel) []uint64 {
			var objs []uint64
			for _, p := range []int{listenPort, port, 1} {
				o, err := k.Alloc("sock_common")
				if err != nil {
					t.Fatal(err)
				}
				if err := o.Set("skc_num", uint64(p)); err != nil { //nolint:gosec // a port
					t.Fatal(err)
				}
				env.Sockets = append(env.Sockets, &ctx.Socket{Protocol: ctx.ProtoTCP, LocalPort: uint16(p), Addr: o.Addr(), Cookie: 0xc00c1e00 + uint64(p)}) //nolint:gosec // a port
				objs = append(objs, o.Addr())
			}
			return objs
		})
	if len(ourOut) != 16 || binary.NativeEndian.Uint64(ourOut) != 0 || binary.NativeEndian.Uint64(ourOut[8:]) != 0xc00c1e00+uint64(port) { //nolint:gosec // a port
		t.Errorf("interpreter output = %x, want a result of 0 and the cookie of the socket", ourOut)
	}
	for _, s := range env.Sockets {
		if want := int(s.LocalPort) == port; s.Destroyed() != want {
			t.Errorf("interpreter: socket on port %d: Destroyed = %v, want %v", s.LocalPort, s.Destroyed(), want)
		}
	}

	// The kernel. The kfunc is called by the BTF id of its FUNC in vmlinux.
	kern := iterKernelRun(t, iterID, prog(ebpf.Instruction{Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: int32(kfunc.ID)})) //nolint:gosec // a BTF id
	if len(kern) != 16 {
		t.Fatalf("kernel output = %x, want a result and a cookie", kern)
	}
	if got := int64(binary.NativeEndian.Uint64(kern)); got != 0 {
		t.Errorf("bpf_sock_destroy returned %d in the kernel, want 0", got)
	}
	// The cookie the program saw is SO_COOKIE of the client's socket.
	var cookie uint64
	rc, err := client.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		n := uint32(8)
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, soCookie,
			uintptr(unsafe.Pointer(&cookie)), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil {
		t.Fatal(err)
	}
	if errno != 0 {
		t.Fatalf("SO_COOKIE: %v", errno)
	}
	if got := binary.NativeEndian.Uint64(kern[8:]); got != cookie {
		t.Errorf("bpf_get_socket_cookie in the program = %#x, SO_COOKIE = %#x", got, cookie)
	}

	// The owner of the destroyed socket and its peer.
	read := func(c net.Conn) error {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Read(make([]byte, 1))
		return err
	}
	cerr := read(client)
	switch {
	case errors.Is(cerr, syscall.ECONNABORTED):
		t.Logf("the owner's read fails with ECONNABORTED")
	case errors.Is(cerr, syscall.ECONNRESET):
		t.Logf("the owner's read fails with ECONNRESET, not ECONNABORTED")
	default:
		t.Errorf("the owner's read fails with %v, want ECONNABORTED", cerr)
	}
	t.Logf("the peer's read: %v", read(server))
}
