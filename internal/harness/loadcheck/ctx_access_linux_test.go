//go:build linux

package loadcheck

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// ctxProgType is a program type whose context layout the oracle checks.
type ctxProgType struct {
	name   string
	typ    progs.Type
	attach progs.AttachType

	// loadAttach is the expected_attach_type of the load.
	loadAttach uint32

	// since is the first release that loads the type with loadAttach, when
	// the kernel has the program type but not the attach type before it.
	since bpf.KernelVersion

	// fn is the kernel function a trampoline program (fentry, fexit, lsm)
	// attaches to, without the "bpf_lsm_" prefix of an lsm hook; the cell
	// loads with its BTF ID and builds the layout from its prototype with
	// ctx.NewTracingFunc. btfID is the resolved ID.
	fn    string
	btfID uint32

	// narrower marks a layout that refuses some accesses the kernel takes,
	// on purpose: the cell logs those and fails only where the layout
	// accepts what the kernel refuses.
	narrower bool
}

var ctxProgTypes = []ctxProgType{
	{name: "socket_filter", typ: progs.TypeSocketFilter},
	{name: "sched_cls", typ: progs.TypeSchedCLS},
	{name: "sched_act", typ: progs.TypeSchedACT},
	{name: "cgroup_skb", typ: progs.TypeCgroupSKB},
	{name: "lwt_in", typ: progs.TypeLWTIn},
	{name: "lwt_out", typ: progs.TypeLWTOut},
	{name: "lwt_xmit", typ: progs.TypeLWTXmit},
	{name: "xdp", typ: progs.TypeXDP},
	{name: "xdp_devmap", typ: progs.TypeXDP, attach: progs.AttachXDPDevMap, loadAttach: uint32(progs.AttachXDPDevMap),
		since: bpf.KernelVersion{Major: 5, Minor: 8}},
	{name: "cgroup_device", typ: progs.TypeCgroupDevice},
	{name: "cgroup_sysctl", typ: progs.TypeCgroupSysctl},
	{name: "cgroup_getsockopt", typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupGetsockopt,
		loadAttach: uint32(progs.AttachCgroupGetsockopt)},
	{name: "cgroup_setsockopt", typ: progs.TypeCgroupSockopt, attach: progs.AttachCgroupSetsockopt,
		loadAttach: uint32(progs.AttachCgroupSetsockopt)},

	// Trampoline contexts: argument slots of the target, narrow loads of
	// integer and pointer arguments at offsets 0 and 4 of a slot. The
	// targets are bpf_fentry_test1 (int), bpf_fentry_test2 (int, u64),
	// bpf_fentry_test6 (u64, void *, short, int, void *, u64), vfs_read
	// (struct file *, char *, size_t, loff_t *) and the lsm hooks file_open
	// (struct file *) and file_fcntl (struct file *, unsigned int, unsigned
	// long). Without vmlinux BTF or the function the cell is skipped.
	{name: "fentry_int_arg", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, loadAttach: attachTraceFentry,
		fn: "bpf_fentry_test1", since: bpf.KernelVersion{Major: 5, Minor: 5}},
	{name: "fentry_int_u64_args", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, loadAttach: attachTraceFentry,
		fn: "bpf_fentry_test2", since: bpf.KernelVersion{Major: 5, Minor: 5}},
	{name: "fentry_mixed_args", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, loadAttach: attachTraceFentry,
		fn: "bpf_fentry_test6", since: bpf.KernelVersion{Major: 5, Minor: 5}},
	{name: "fentry_ptr_arg", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, loadAttach: attachTraceFentry,
		fn: "vfs_read", since: bpf.KernelVersion{Major: 5, Minor: 5}},
	{name: "fexit_int_arg_and_ret", typ: progs.TypeTracing, attach: progs.AttachTraceFexit, loadAttach: attachTraceFexit,
		fn: "bpf_fentry_test1", since: bpf.KernelVersion{Major: 5, Minor: 5}},
	{name: "lsm_ptr_arg_and_ret", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, loadAttach: attachLSMMac,
		fn: "file_open", since: bpf.KernelVersion{Major: 5, Minor: 7}},
	{name: "lsm_ptr_int_ulong_args", typ: progs.TypeLSM, attach: progs.AttachLSMMAC, loadAttach: attachLSMMac,
		fn: "file_fcntl", since: bpf.KernelVersion{Major: 5, Minor: 7}},

	// The socket program types. Their layouts are narrower than the
	// kernel: sock_ops leaves out the stores of args and sk_txhash, and
	// the others leave out fields the kernel reads, such as the socket
	// addresses and ports of sk_skb and the sk pointers.
	{name: "sock_ops", typ: progs.TypeSockOps, narrower: true},
	{name: "sk_skb", typ: progs.TypeSKSKB, narrower: true},
	{name: "sk_msg", typ: progs.TypeSKMsg, narrower: true},
	{name: "sk_reuseport", typ: progs.TypeSKReuseport, narrower: true},
	{name: "sk_lookup", typ: progs.TypeSKLookup, attach: progs.AttachSKLookup, loadAttach: uint32(progs.AttachSKLookup),
		since: bpf.KernelVersion{Major: 5, Minor: 9}, narrower: true},
}

// ctxLayoutFor returns the layout the cell checks, and for a trampoline cell
// resolves its BTF ID into pt.btfID and builds the layout from the
// prototype in the running kernel's BTF. It skips the test when the kernel
// lacks the target.
func ctxLayoutFor(t *testing.T, pt *ctxProgType) *ctx.Layout {
	t.Helper()
	if pt.fn == "" {
		l, ok := ctx.Lookup(pt.typ, pt.attach)
		if !ok {
			t.Fatalf("no layout for %s", pt.name)
		}
		return l
	}
	kfn := pt.fn
	if pt.typ == progs.TypeLSM {
		kfn = "bpf_lsm_" + pt.fn
	}
	id, err := VmlinuxFuncID(kfn)
	if err != nil {
		t.Skipf("%v", err)
	}
	pt.btfID = id
	s := kernelBTF(t)
	for n := 0; n <= 12; n++ {
		tc, err := ctx.NewTracingFunc(s, pt.attach, pt.fn, make([]uint64, n)...)
		if errors.Is(err, ctx.ErrArgCount) {
			continue
		}
		if err != nil {
			t.Fatalf("NewTracingFunc(%q): %v", pt.fn, err)
		}
		return tc.Layout()
	}
	t.Fatalf("NewTracingFunc(%q): no argument count fits", pt.fn)
	return nil
}

// ctxForm is the way a program touches the context.
type ctxForm int

const (
	ctxLoad     ctxForm = iota // r0 = *(size *)(r1 + off)
	ctxStoreReg                // *(size *)(r1 + off) = r2
	ctxStoreImm                // *(size *)(r1 + off) = 0
)

func (f ctxForm) String() string {
	return [...]string{"load", "store-reg", "store-imm"}[f]
}

// ctxAccessProgram is the smallest program that makes one access through r1
// and then returns 0.
func ctxAccessProgram(form ctxForm, off int16, size uint32) []ebpf.Instruction {
	var access []ebpf.Instruction
	switch form {
	case ctxLoad:
		access = []ebpf.Instruction{[...]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{1: ebpf.LdxB, 2: ebpf.LdxH, 4: ebpf.LdxW, 8: ebpf.LdxDW}[size](ebpf.R0, ebpf.R1, off)}
	case ctxStoreReg:
		access = []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R2, 0),
			[...]func(ebpf.Register, ebpf.Register, int16) ebpf.Instruction{1: ebpf.StxB, 2: ebpf.StxH, 4: ebpf.StxW, 8: ebpf.StxDW}[size](ebpf.R1, ebpf.R2, off),
		}
	case ctxStoreImm:
		access = []ebpf.Instruction{[...]func(ebpf.Register, int16, int32) ebpf.Instruction{1: ebpf.StB, 2: ebpf.StH, 4: ebpf.StW, 8: ebpf.StDW}[size](ebpf.R1, off, 0)}
	}
	return append(access, ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
}

// ctxKernelAccepts loads prog and reports whether the verifier accepted it.
// Any other failure than the verifier's EACCES ends the test.
func ctxKernelAccepts(t *testing.T, pt ctxProgType, prog []ebpf.Instruction) bool {
	t.Helper()
	p, res, err := LoadProgram(ProgramSpec{Type: pt.typ, AttachType: pt.loadAttach, AttachBTFID: pt.btfID, Instructions: prog}, WithLogLevel(0))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p != nil {
		_ = p.Close()
		return true
	}
	// Old kernels (5.4 to 5.15) answer some invalid context accesses with
	// EINVAL instead of EACCES; both are a refusal.
	if res.Errno != syscall.EACCES && res.Errno != syscall.EINVAL {
		t.Fatalf("load failed with %v, want the verifier's EACCES or EINVAL", res.Errno)
	}
	return false
}

// TestOracleCtxAccess compares the accept/reject decision of the kernel's
// verifier for every access through r1 (each offset from 0 to the end of the
// context plus 8, sizes 1, 2, 4 and 8, as a load, a store of a register and a
// store of an immediate) with ctx.Layout.Access and AccessImm at the running
// kernel's release. A disagreement is reported as one line per type, form,
// size and field. The test runs as root, so the packet pointers of cgroup
// skb programs (which need CAP_BPF) and the privileged tstamp stores are
// seen as privileged.
func TestOracleCtxAccess(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, pt := range ctxProgTypes {
		t.Run(pt.name, func(t *testing.T) {
			if !pt.since.IsZero() && !k.AtLeast(pt.since) {
				t.Skipf("attach type %d needs Linux %v", pt.loadAttach, pt.since)
			}
			l := ctxLayoutFor(t, &pt)
			p, res, err := LoadProgram(ProgramSpec{Type: pt.typ, AttachType: pt.loadAttach, AttachBTFID: pt.btfID,
				Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}}, WithLogLevel(0))
			if err != nil {
				t.Fatalf("baseline load: %v", err)
			}
			if p == nil {
				t.Skipf("kernel %v cannot load a %s program at all: %v", k, pt.name, res.Errno)
			}
			_ = p.Close()

			// Disagreements, keyed by the line to print, with the offsets.
			diffs := map[string][]uint32{}
			for off := uint32(0); off < l.Size+8; off++ {
				for _, size := range []uint32{1, 2, 4, 8} {
					for _, form := range []ctxForm{ctxLoad, ctxStoreReg, ctxStoreImm} {
						var err error
						if form == ctxStoreImm {
							_, err = l.AccessImm(off, size, k)
						} else {
							_, err = l.Access(off, size, form == ctxStoreReg, k)
						}
						want := err == nil
						got := ctxKernelAccepts(t, pt, ctxAccessProgram(form, int16(off), size))
						if got == want {
							continue
						}
						name := "(no field)"
						if f, ok := l.FieldAt(off); ok {
							name = f.Name
						}
						verdict := "kernel accepts, layout refuses"
						if want {
							verdict = "kernel refuses, layout accepts"
						}
						key := fmt.Sprintf("%s %s size %d, field %s: %s", pt.name, form, size, name, verdict)
						diffs[key] = append(diffs[key], off)
					}
				}
			}
			keys := make([]string, 0, len(diffs))
			for key := range diffs {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if pt.narrower && strings.HasSuffix(key, "kernel accepts, layout refuses") {
					t.Logf("kernel %v: %s at offsets %v", k, key, diffs[key])
					continue
				}
				t.Errorf("kernel %v: %s at offsets %v", k, key, diffs[key])
			}
		})
	}
}

// testRunOut is Program.TestRunWith that also returns the packet the program
// leaves behind.
func testRunOut(p *Program, data []byte) (retval uint32, out []byte, err error) {
	out = make([]byte, 8192)
	attr := bpfTestRunAttr{
		ProgFD: uint32(p.fd), Repeat: 1,
		DataSizeIn: uint32(len(data)), DataIn: uint64(uintptr(unsafe.Pointer(&data[0]))),
		DataSizeOut: uint32(len(out)), DataOut: uint64(uintptr(unsafe.Pointer(&out[0]))),
	}
	var errno syscall.Errno
	for range 10 {
		// Old kernels (5.4) interrupt the run now and then.
		if _, errno = bpfSyscall(unix.BPF_PROG_TEST_RUN, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != syscall.EINTR {
			break
		}
	}
	if errno != 0 {
		return 0, nil, fmt.Errorf("BPF_PROG_TEST_RUN: %w", errno)
	}
	return attr.Retval, out[:min(int(attr.DataSizeOut), len(out))], nil
}

// ctxOracleFrame is an Ethernet frame of n bytes with the given destination
// address and an IPv4 EtherType.
func ctxOracleFrame(n int, dst [6]byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	copy(b, dst[:])
	copy(b[6:], []byte{2, 0, 0, 0, 0, 1, 0x08, 0x00})
	return b
}

// ctxLoadKernel loads prog for the type and skips the test when the kernel
// cannot run it.
func ctxLoadKernel(t *testing.T, typ progs.Type, prog []ebpf.Instruction) *Program {
	t.Helper()
	p, res, err := LoadProgram(ProgramSpec{Type: typ, Instructions: prog}, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Skipf("kernel does not load the program: %v\n%s", res.Errno, res.Log)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// ctxAdjustProgram calls the XDP adjust helpers in turn, stops at the first
// failure and returns its result, or the packet length in the low 16 bits
// and the metadata length above.
func ctxAdjustProgram(steps ...[2]int32) []ebpf.Instruction {
	p := []ebpf.Instruction{ebpf.Mov64Reg(ebpf.R6, ebpf.R1)}
	var jumps []int
	for _, s := range steps {
		p = append(p,
			ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
			ebpf.Mov64Imm(ebpf.R2, s[1]),
			ebpf.CallImm(s[0]),
			ebpf.JneImm(ebpf.R0, 0, 0),
		)
		jumps = append(jumps, len(p)-1)
	}
	p = append(p,
		ebpf.LdxW(ebpf.R2, ebpf.R6, 0),
		ebpf.LdxW(ebpf.R3, ebpf.R6, 4),
		ebpf.LdxW(ebpf.R4, ebpf.R6, 8),
		ebpf.Sub64Reg(ebpf.R3, ebpf.R2),
		ebpf.Sub64Reg(ebpf.R2, ebpf.R4),
		ebpf.Lsh64Imm(ebpf.R2, 16),
		ebpf.Or64Reg(ebpf.R3, ebpf.R2),
		ebpf.Mov64Reg(ebpf.R0, ebpf.R3),
		ebpf.Exit(),
		ebpf.Exit(),
	)
	end := len(p) - 1
	for _, j := range jumps {
		p[j] = ebpf.JneImm(ebpf.R0, 0, int16(end-j-1))
	}
	return p
}

// ctxCompareXDP runs prog on the kernel and on the interpreter with the same
// packet and reports the differences in the return value and, when out is
// set, in the packet left behind.
func ctxCompareXDP(t *testing.T, k bpf.KernelVersion, prog []ebpf.Instruction, pkt []byte) {
	t.Helper()
	kp := ctxLoadKernel(t, progs.TypeXDP, prog)
	kret, kout, err := testRunOut(kp, slices.Clone(pkt))
	if err != nil {
		t.Skipf("kernel cannot test-run XDP programs: %v", err)
	}
	vm, err := ebpf.New(prog)
	if err != nil {
		t.Fatal(err)
	}
	x := ctx.NewXDP(pkt)
	x.Kernel = k
	ret, err := vm.RunContext(x, nil)
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	if uint32(ret) != kret {
		t.Errorf("kernel %v: return value kernel %#x, interpreter %#x", k, kret, uint32(ret))
	}
	if out := x.Output(); !bytes.Equal(kout, out) {
		t.Errorf("kernel %v: packet out differs: kernel %d bytes, interpreter %d bytes", k, len(kout), len(out))
	}
}

// TestOracleXDPAdjust compares the three XDP adjust helpers, run in the
// kernel's BPF_PROG_TEST_RUN and in the interpreter, on a table of deltas
// that straddle every errno rule.
func TestOracleXDPAdjust(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	head, meta, tail := ebpf.HelperXDPAdjustHead, ebpf.HelperXDPAdjustMeta, ebpf.HelperXDPAdjustTail
	var cases [][][2]int32
	for _, d := range []int32{0, 1, -1, 4, -4, 13, 14, 20, 49, 50, 51, 64, 100, -8, -100, -200, -215, -216, -217, -218, -223, -224, -225, -232, -240, -255, -256, -257, -1 << 20, 1 << 20} {
		cases = append(cases, [][2]int32{{head, d}}, [][2]int32{{tail, d}})
	}
	for _, d := range []int32{0, -4, -8, -32, -36, -3, -1, -5, 4, 8, -208, -216, -220, -224, -256, -300} {
		cases = append(cases, [][2]int32{{meta, d}})
	}
	for _, d := range []int32{3000, 3456, 3457, 3519, 3520, 3521, 4000, 5000} {
		cases = append(cases, [][2]int32{{tail, d}})
	}
	cases = append(cases,
		[][2]int32{{meta, -8}, {head, 10}},
		[][2]int32{{meta, -8}, {head, -200}},
		[][2]int32{{meta, -8}, {head, -208}},
		[][2]int32{{meta, -8}, {head, -209}},
		[][2]int32{{head, 20}, {meta, -4}, {tail, -10}},
		[][2]int32{{tail, -20}, {tail, 20}},
	)
	for _, steps := range cases {
		t.Run(fmt.Sprint(steps), func(t *testing.T) {
			ctxCompareXDP(t, k, ctxAdjustProgram(steps...), ctxOracleFrame(64, [6]byte{}))
		})
	}
}

// ctxCsumProgram calls bpf_csum_diff on stack buffers filled from from and
// to and returns its result.
func ctxCsumProgram(from, to []byte, seed int32) []ebpf.Instruction {
	var p []ebpf.Instruction
	// Whole words, the last one zero-padded: the stack the helper reads
	// must be initialised.
	put := func(base int16, b []byte) {
		for i := 0; i < len(b); i += 4 {
			var w [4]byte
			copy(w[:], b[i:])
			p = append(p, ebpf.StW(ebpf.R10, base+int16(i), int32(uint32(w[0])|uint32(w[1])<<8|uint32(w[2])<<16|uint32(w[3])<<24)))
		}
	}
	put(-512, from)
	put(-256, to)
	return append(p,
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -512), ebpf.Mov64Imm(ebpf.R2, int32(len(from))),
		ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -256), ebpf.Mov64Imm(ebpf.R4, int32(len(to))),
		ebpf.Mov64Imm(ebpf.R5, seed),
		ebpf.CallImm(ebpf.HelperCsumDiff),
		ebpf.Exit(),
	)
}

// TestOracleCsumDiff compares bpf_csum_diff. Up to Linux 6.12 the kernel
// returns the 32-bit end-around sum of the words and refuses sizes that are
// not a multiple of 4; from 6.18 it returns the sum folded to 16 bits and
// accepts other sizes. The arithmetic for those odd sizes is a guess, so a
// difference there is logged, not an error.
func TestOracleCsumDiff(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	buf := func(n int, salt byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)*37 + salt
		}
		return b
	}
	tests := []struct {
		name     string
		from, to []byte
		seed     int32
		odd      bool
	}{
		{"push", nil, buf(20, 1), 0, false},
		{"pull", buf(20, 2), nil, 0x1234, false},
		{"diff", buf(16, 3), buf(16, 4), 0, false},
		{"diff of different sizes", buf(8, 5), buf(28, 6), 99, false},
		{"seed all ones", nil, buf(8, 7), -1, false},
		{"empty", nil, nil, 77, false},
		{"large", buf(240, 8), buf(248, 9), 5, false},
		{"carry out of the words", nil, bytes.Repeat([]byte{0xff}, 64), 0x7fffffff, false},
		{"from not a multiple of 4", buf(6, 1), nil, 0, true},
		{"to not a multiple of 4", nil, buf(2, 1), 0, true},
		{"sizes 3 and 1", buf(3, 1), buf(1, 1), 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prog := ctxCsumProgram(tt.from, tt.to, tt.seed)
			kp := ctxLoadKernel(t, progs.TypeXDP, prog)
			kret, _, err := testRunOut(kp, ctxOracleFrame(64, [6]byte{}))
			if err != nil {
				t.Skipf("kernel cannot test-run XDP programs: %v", err)
			}
			vm, err := ebpf.New(prog)
			if err != nil {
				t.Fatal(err)
			}
			x := ctx.NewXDP(ctxOracleFrame(64, [6]byte{}))
			x.Kernel = k
			ret, err := vm.RunContext(x, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := uint32(ret); got != kret {
				if tt.odd && k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 18}) {
					t.Logf("kernel %v: odd sizes, kernel %#x, interpreter %#x (from %x to %x seed %d)", k, kret, got, tt.from, tt.to, tt.seed)
					return
				}
				t.Errorf("kernel %v: kernel %#x, interpreter %#x", k, kret, got)
			}
		})
	}
}

// ctxEqWrapper replaces the final exit of prog, which returns a value in r0,
// by a check that r0 is want and returns 1 or 0. Socket filters and cgroup
// skb programs may only return 0 or 1, so the oracle compares the value that
// the interpreter computed with the one the kernel computes this way.
func ctxEqWrapper(prog []ebpf.Instruction, want uint32) []ebpf.Instruction {
	out := slices.Clone(prog[:len(prog)-1])
	// A 64-bit compare: JMP32 needs Linux 5.1.
	return append(out,
		ebpf.Mov32Reg(ebpf.R0, ebpf.R0),
		ebpf.LdImm64(ebpf.R1, uint64(want)),
		ebpf.JeqReg(ebpf.R0, ebpf.R1, 2),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
	)
}

// ctxNeedsBool says that the program type must return 0 or 1.
func ctxNeedsBool(t progs.Type) bool {
	return t == progs.TypeSocketFilter || t == progs.TypeCgroupSKB
}

// TestOracleSKBHelpers compares bpf_skb_load_bytes and bpf_skb_store_bytes in
// a tc program, and the load helper in a socket filter and a cgroup skb
// program, in the kernel and in the interpreter.
func TestOracleSKBHelpers(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	load := func(off, n int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R2, off),
			ebpf.Mov64Reg(ebpf.R3, ebpf.R10),
			ebpf.Add64Imm(ebpf.R3, -64),
			ebpf.Mov64Imm(ebpf.R4, n),
			ebpf.CallImm(ebpf.HelperSkbLoadBytes),
			ebpf.LdxB(ebpf.R2, ebpf.R10, -64),
			ebpf.Lsh64Imm(ebpf.R2, 8),
			ebpf.Xor64Reg(ebpf.R0, ebpf.R2),
			ebpf.Exit(),
		}
	}
	store := func(off, n, flags int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.LdImm64(ebpf.R7, 0x8877665544332211),
			ebpf.StxDW(ebpf.R10, ebpf.R7, -64),
			ebpf.StxDW(ebpf.R10, ebpf.R7, -56),
			ebpf.StxDW(ebpf.R10, ebpf.R7, -48),
			ebpf.StxDW(ebpf.R10, ebpf.R7, -40),
			ebpf.Mov64Imm(ebpf.R2, off),
			ebpf.Mov64Reg(ebpf.R3, ebpf.R10),
			ebpf.Add64Imm(ebpf.R3, -64),
			ebpf.Mov64Imm(ebpf.R4, n),
			ebpf.Mov64Imm(ebpf.R5, flags),
			ebpf.CallImm(ebpf.HelperSkbStoreBytes),
			ebpf.Exit(),
		}
	}
	frame := ctxOracleFrame(60, [6]byte{})
	type run struct {
		name string
		typ  progs.Type
		prog []ebpf.Instruction

		// packet says whether the packet that the program leaves behind is
		// compared (the kernel appends a zeroed Ethernet header for the
		// types whose data starts after it).
		packet bool
	}
	var runs []run
	for _, c := range [][2]int32{{0, 8}, {12, 4}, {14, 16}, {52, 8}, {53, 8}, {59, 1}, {60, 1}, {-1, 4}, {1 << 20, 4}, {0, 32}, {40, 21}, {40, 20}, {0, 60}, {0, 61}} {
		for _, pt := range []progs.Type{progs.TypeSchedCLS, progs.TypeSocketFilter, progs.TypeCgroupSKB} {
			runs = append(runs, run{fmt.Sprintf("load %v off %d len %d", pt, c[0], c[1]), pt, load(c[0], c[1]), false})
		}
	}
	for _, c := range [][3]int32{{0, 8, 0}, {20, 8, 0}, {20, 8, 1}, {20, 8, 2}, {20, 8, 3}, {20, 8, 4}, {20, 8, 8}, {52, 8, 0}, {53, 8, 0}, {59, 1, 0}, {60, 1, 0}, {-4, 8, 0}, {0, 32, 0}, {40, 21, 0}} {
		runs = append(runs, run{fmt.Sprintf("store off %d len %d flags %d", c[0], c[1], c[2]), progs.TypeSchedCLS, store(c[0], c[1], c[2]), true})
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			vm, err := ebpf.New(r.prog)
			if err != nil {
				t.Fatal(err)
			}
			s := ctx.NewSKB(r.typ, frame)
			s.Kernel = k
			ret, err := vm.RunContext(s, nil)
			if err != nil {
				t.Fatalf("interpreter: %v", err)
			}
			prog, want := r.prog, uint32(ret)
			if ctxNeedsBool(r.typ) {
				prog, want = ctxEqWrapper(r.prog, want), 1
			}
			kp := ctxLoadKernel(t, r.typ, prog)
			kret, kout, err := testRunOut(kp, slices.Clone(frame))
			if err != nil {
				t.Skipf("kernel cannot test-run %v programs: %v", r.typ, err)
			}
			if kret != want {
				t.Errorf("kernel %v: return value kernel %#x, interpreter %#x", k, kret, uint32(ret))
			}
			if r.packet && !bytes.Equal(kout, s.Data()) {
				t.Errorf("kernel %v: packet out differs\n kernel %x\n ours   %x", k, kout, s.Data())
			}
		})
	}
}

// TestOracleSKBFields compares the values that NewSKB gives the scalar
// fields of __sk_buff with what the kernel's BPF_PROG_TEST_RUN gives, for
// each program type and a few destination addresses.
func TestOracleSKBFields(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	fields := []struct {
		name string
		off  int16
	}{
		{"len", 0}, {"pkt_type", 4}, {"mark", 8}, {"queue_mapping", 12}, {"protocol", 16},
		{"vlan_present", 20}, {"vlan_tci", 24}, {"vlan_proto", 28}, {"priority", 32},
		{"ingress_ifindex", 36}, {"ifindex", 40}, {"tc_index", 44}, {"hash", 68},
		{"napi_id", 84}, {"family", 88}, {"wire_len", 160}, {"gso_segs", 164}, {"gso_size", 176},
	}
	dsts := map[string][6]byte{
		"host":      {},
		"other":     {2, 0, 0, 0, 0, 9},
		"broadcast": {0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"multicast": {1, 0, 0x5e, 0, 0, 1},
	}
	for _, pt := range []progs.Type{progs.TypeSchedCLS, progs.TypeSocketFilter, progs.TypeCgroupSKB} {
		l, _ := ctx.Lookup(pt, 0)
		for dn, dst := range dsts {
			frame := ctxOracleFrame(60, dst)
			for _, f := range fields {
				if _, err := l.Access(uint32(f.off), 4, false, k); err != nil {
					continue
				}
				t.Run(fmt.Sprintf("%v/%s/%s", pt, dn, f.name), func(t *testing.T) {
					prog := []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, f.off), ebpf.Exit()}
					vm, err := ebpf.New(prog)
					if err != nil {
						t.Fatal(err)
					}
					s := ctx.NewSKB(pt, frame)
					s.Kernel = k
					ret, err := vm.RunContext(s, nil)
					if err != nil {
						t.Fatal(err)
					}
					want := uint32(ret)
					kprog := prog
					if ctxNeedsBool(pt) {
						kprog, want = ctxEqWrapper(prog, want), 1
					}
					kp := ctxLoadKernel(t, pt, kprog)
					kret, _, err := testRunOut(kp, slices.Clone(frame))
					if err != nil {
						t.Skipf("kernel cannot test-run: %v", err)
					}
					if kret != want {
						t.Errorf("kernel %v: %s kernel %#x, NewSKB %#x", k, f.name, kret, uint32(ret))
					}
				})
			}
		}
	}
}

// TestOracleXDPFields compares the xdp_md fields of the interpreter's
// default context with the kernel's test run.
func TestOracleXDPFields(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, f := range []struct {
		name string
		off  int16
	}{{"ingress_ifindex", 12}, {"rx_queue_index", 16}} {
		t.Run(f.name, func(t *testing.T) {
			prog := []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, f.off), ebpf.Exit()}
			ctxCompareXDP(t, k, prog, ctxOracleFrame(64, [6]byte{}))
		})
	}
	t.Run("data_end-data", func(t *testing.T) {
		prog := []ebpf.Instruction{
			ebpf.LdxW(ebpf.R2, ebpf.R1, 0), ebpf.LdxW(ebpf.R0, ebpf.R1, 4), ebpf.Sub64Reg(ebpf.R0, ebpf.R2), ebpf.Exit(),
		}
		ctxCompareXDP(t, k, prog, ctxOracleFrame(77, [6]byte{}))
	})
}
