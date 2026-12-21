//go:build linux

package ciliumdiff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// bpf(2) attribute layouts, up to the fields the harness uses.
type (
	elemAttr struct {
		MapFD uint32
		_     uint32
		Key   uint64
		Value uint64 // value, or next_key for BPF_MAP_GET_NEXT_KEY
		Flags uint64
	}
	progLoadAttr struct {
		ProgType, InsnCnt uint32
		Insns, License    uint64
		LogLevel, LogSize uint32
		LogBuf            uint64
		KernVersion       uint32
		ProgFlags         uint32
		ProgName          [16]byte
	}
	testRunAttr struct {
		ProgFD, Retval, DataSizeIn, DataSizeOut uint32
		DataIn, DataOut                         uint64
		Repeat, Duration                        uint32
		CtxSizeIn, CtxSizeOut                   uint32
		CtxIn, CtxOut                           uint64
	}
)

func bpfCall(cmd int, attr unsafe.Pointer, size uintptr) syscall.Errno {
	_, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	return e
}

func addr(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

func possibleCPUs() int {
	b, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return 1
	}
	n := 0
	for _, part := range strings.Split(strings.TrimSpace(string(b)), ",") {
		lo, hi, ok := strings.Cut(part, "-")
		a, _ := strconv.Atoi(lo)
		if !ok {
			n++
			continue
		}
		z, _ := strconv.Atoi(hi)
		n += z - a + 1
	}
	return max(n, 1)
}

func loadKernelProgram(name, license string, insns []ebpf.Instruction) (int, error) {
	code, err := ebpf.Encode(insns, binary.NativeEndian)
	if err != nil {
		return -1, fmt.Errorf("program %s: %w", name, err)
	}
	if license == "" {
		license = "GPL"
	}
	lic := append([]byte(license), 0)
	attr := progLoadAttr{ProgType: unix.BPF_PROG_TYPE_SCHED_CLS, InsnCnt: uint32(len(code) / ebpf.SlotSize), Insns: addr(code), License: addr(lic)}
	copy(attr.ProgName[:15], name)
	fd, _, e := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_LOAD, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	runtime.KeepAlive(code)
	runtime.KeepAlive(lic)
	if e != 0 {
		return -1, fmt.Errorf("program %s: the kernel refused it: %w", name, e)
	}
	return int(fd), nil
}

// struct __sk_buff offsets of the fields BPF_PROG_TEST_RUN takes and returns.
const (
	skbMark         = 8
	skbQueueMapping = 12
	skbPriority     = 32
	skbTCIndex      = 44
	skbCB           = 48
	skbTstamp       = 152
	ctxInSize       = skbCB + 5*4
)

// kernelCtxOutSize finds the ctx_size_out that the running kernel accepts:
// sizeof(struct __sk_buff). The kernel answers EINVAL to a size above it and
// ENOSPC to one below, so a program that does nothing is run with growing
// sizes.
func kernelCtxOutSize() (int, error) {
	fd, err := loadKernelProgram("ctxsize", "GPL", []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()})
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	frame := make([]byte, 64)
	for size := ctxInSize; size <= 512; size += 4 {
		in := make([]byte, ctxInSize)
		out := make([]byte, size)
		attr := testRunAttr{ProgFD: uint32(fd), Repeat: 1, DataSizeIn: uint32(len(frame)), DataIn: addr(frame),
			CtxSizeIn: uint32(len(in)), CtxIn: addr(in), CtxSizeOut: uint32(len(out)), CtxOut: addr(out)}
		if e := testRunSyscall(&attr); e == 0 {
			return size, nil
		}
	}
	return 0, errors.New("the kernel's test run takes no ctx_in for sched_cls")
}

func testRunSyscall(attr *testRunAttr) syscall.Errno {
	var e syscall.Errno
	for range 10 {
		// Some kernels interrupt a test run now and then.
		if e = bpfCall(unix.BPF_PROG_TEST_RUN, unsafe.Pointer(attr), unsafe.Sizeof(*attr)); e != unix.EINTR {
			break
		}
	}
	return e
}

// RunKernel runs the scenario in the running kernel: it loads the object at
// path, sets the scenario's variables, loads the entry program and the
// programs of the program arrays against one set of maps, fills the maps and
// the arrays, runs the entry program once with BPF_PROG_TEST_RUN and dumps
// the maps.
func RunKernel(path string, sc *Scenario) (*Result, error) {
	coll, err := object.LoadFile(path, objectOptions()...)
	if err != nil {
		return nil, err
	}
	CapEntries(coll)
	if err := sc.Config.Apply(coll); err != nil {
		return nil, err
	}
	tails, err := Tails(coll)
	if err != nil {
		return nil, err
	}
	arrays := slices.Clone(tails)
	for _, sl := range sc.Slots {
		arrays = append(arrays, Tail{Program: sl.Program, Map: sl.Map, Index: sl.Index})
	}
	names := []string{sc.Entry}
	for _, t := range arrays {
		if !slices.Contains(names, t.Program) {
			names = append(names, t.Program)
		}
	}
	ko, err := loadcheck.LoadCollection(coll, names)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ko.Close() }()
	for _, name := range names {
		if r := ko.Results[name]; !r.Loaded {
			return nil, fmt.Errorf("the kernel refused %s: %w\n%s", name, r.Errno, tailLines([]byte(r.Log), 12))
		}
	}

	ncpu := possibleCPUs()
	for _, f := range sc.Fills {
		key, value, err := encodeFill(coll, f)
		if err != nil {
			return nil, err
		}
		if perCPU(coll.Map(f.Map).Type) {
			// Every CPU gets the value, as the interpreter's Update does.
			one := append(value, make([]byte, round8(uint32(len(value)))-uint32(len(value)))...)
			value = bytes.Repeat(one, ncpu)
		}
		if err := ko.UpdateMap(f.Map, key, value); err != nil {
			return nil, fmt.Errorf("fill %s: %w", f.Map, err)
		}
	}
	for _, t := range arrays {
		val := binary.NativeEndian.AppendUint32(nil, uint32(ko.ProgramFD(t.Program)))
		if err := ko.UpdateMap(t.Map, binary.NativeEndian.AppendUint32(nil, t.Index), val); err != nil {
			return nil, fmt.Errorf("program array %s[%d] = %s: %w", t.Map, t.Index, t.Program, err)
		}
	}

	ctxOutSize, err := kernelCtxOutSize()
	if err != nil {
		return nil, err
	}
	res := &Result{Before: dumpKernel(coll, ko.Maps)}
	in := make([]byte, ctxInSize)
	binary.NativeEndian.PutUint32(in[skbMark:], sc.Ctx.Mark)
	binary.NativeEndian.PutUint32(in[skbPriority:], sc.Ctx.Priority)
	binary.NativeEndian.PutUint32(in[skbTCIndex:], sc.Ctx.TCIndex)
	for i, v := range sc.Ctx.CB {
		binary.NativeEndian.PutUint32(in[skbCB+4*i:], v)
	}
	out := make([]byte, ctxOutSize)
	data := slices.Clone(sc.Frame)
	dout := make([]byte, 64<<10)
	attr := testRunAttr{
		ProgFD: uint32(ko.ProgramFD(sc.Entry)), Repeat: 1,
		DataSizeIn: uint32(len(data)), DataIn: addr(data), DataSizeOut: uint32(len(dout)), DataOut: addr(dout),
		CtxSizeIn: uint32(len(in)), CtxIn: addr(in), CtxSizeOut: uint32(len(out)), CtxOut: addr(out),
	}
	now0 := monotonicSeconds()
	e := testRunSyscall(&attr)
	res.Now = [2]uint64{now0, monotonicSeconds()}
	runtime.KeepAlive(data)
	runtime.KeepAlive(dout)
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	if e != 0 {
		return nil, fmt.Errorf("BPF_PROG_TEST_RUN: %w", e)
	}
	res.Ret = attr.Retval
	res.DataOut = dout[:min(int(attr.DataSizeOut), len(dout))]
	out = out[:min(int(attr.CtxSizeOut), len(out))]
	field := func(off int) uint32 {
		if off+4 > len(out) {
			return 0
		}
		return binary.NativeEndian.Uint32(out[off:])
	}
	res.Ctx = CtxOut{Mark: field(skbMark), QueueMapping: field(skbQueueMapping), Priority: field(skbPriority), TCIndex: field(skbTCIndex)}
	for i := range res.Ctx.CB {
		res.Ctx.CB[i] = field(skbCB + 4*i)
	}
	if skbTstamp+8 <= len(out) {
		res.Ctx.Tstamp = binary.NativeEndian.Uint64(out[skbTstamp:])
	}
	res.After = dumpKernel(coll, ko.Maps)
	return res, nil
}

// dumpKernel lists the contents of every dumpable map of the kernel object.
func dumpKernel(coll *object.Collection, fds map[string]int) Dump {
	ncpu := possibleCPUs()
	d := Dump{}
	for _, spec := range coll.Maps {
		if !dumpable(spec.Type) {
			continue
		}
		fd := fds[spec.Name]
		md := &MapDump{Name: spec.Name, PerCPU: perCPU(spec.Type)}
		vsize := int(spec.ValueSize)
		if md.PerCPU {
			vsize = int(round8(spec.ValueSize)) * ncpu
		}
		var key []byte // nil asks for the first key
		for {
			next := make([]byte, spec.KeySize)
			attr := elemAttr{MapFD: uint32(fd), Key: addr(key), Value: addr(next)}
			e := bpfCall(unix.BPF_MAP_GET_NEXT_KEY, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
			runtime.KeepAlive(key)
			if e != 0 {
				break
			}
			key = next
			val := make([]byte, vsize)
			la := elemAttr{MapFD: uint32(fd), Key: addr(key), Value: addr(val)}
			if e := bpfCall(unix.BPF_MAP_LOOKUP_ELEM, unsafe.Pointer(&la), unsafe.Sizeof(la)); e != 0 {
				continue // gone since the walk reached it, as an LRU entry can be
			}
			runtime.KeepAlive(val)
			ent := Entry{Key: slices.Clone(key)}
			if md.PerCPU {
				ent.Values = splitCPUs(val, spec.ValueSize)
			} else {
				ent.Values = [][]byte{val}
			}
			md.Entries = append(md.Entries, ent)
		}
		d[spec.Name] = md
	}
	d.Sort()
	return d
}

// tailLines returns the last n lines of a verifier log.
func tailLines(log []byte, n int) string {
	if i := bytes.IndexByte(log, 0); i >= 0 {
		log = log[:i]
	}
	lines := strings.Split(strings.TrimRight(string(log), "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// monotonicSeconds is the whole seconds of CLOCK_MONOTONIC, the clock of
// bpf_ktime_get_ns.
func monotonicSeconds() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)
}

// KernelReportsQueueMapping asks the running kernel whether its test run
// copies the queue_mapping of the skb back in ctx_out: a program stores 5 in
// the field and returns 0, and the answer is the value in ctx_out. A run that
// does not report the field leaves it 0, so the comparison of a program that
// sets the field is not meaningful and the differ drops it.
func KernelReportsQueueMapping() (reported bool, got uint32, err error) {
	// The verifier refuses an immediate store (BPF_ST) into the context, so
	// the value goes through a register.
	fd, err := loadKernelProgram("qmap", "GPL", []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R2, 5), ebpf.StxW(ebpf.R1, ebpf.R2, skbQueueMapping),
		ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit(),
	})
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	size, err := kernelCtxOutSize()
	if err != nil {
		return false, 0, err
	}
	frame, in, out := make([]byte, 64), make([]byte, ctxInSize), make([]byte, size)
	attr := testRunAttr{ProgFD: uint32(fd), Repeat: 1, DataSizeIn: uint32(len(frame)), DataIn: addr(frame),
		CtxSizeIn: uint32(len(in)), CtxIn: addr(in), CtxSizeOut: uint32(len(out)), CtxOut: addr(out)}
	e := testRunSyscall(&attr)
	runtime.KeepAlive(frame)
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	if e != 0 {
		return false, 0, fmt.Errorf("BPF_PROG_TEST_RUN: %w", e)
	}
	got = binary.NativeEndian.Uint32(out[skbQueueMapping:])
	return got == 5, got, nil
}
