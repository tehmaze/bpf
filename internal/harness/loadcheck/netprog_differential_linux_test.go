//go:build linux

package loadcheck

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	ebpfmaps "github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/pcaptest"
)

// The skb fields that the tc program reads and rewrites, given to the
// kernel as ctx_in and to the interpreter's context.
const (
	npMarkIn     = 0x1234abcd
	npPriorityIn = 7

	// npMaxFrames caps the frames per program: the captures hold 44 frames
	// and the synthetic ones add 6, so the cap only guards against a growing
	// corpus. 10 programs of 64 frames take well under 30 s on a kernel.
	npMaxFrames = 64

	// Offsets in struct __sk_buff of the fields that the test run accepts in
	// ctx_in and returns in ctx_out.
	npSKBMark     = 8
	npSKBPriority = 32
	npSKBCtxIn    = 36 // bytes of ctx_in: up to the end of priority
)

// npCtxSize returns sizeof(struct __sk_buff) as the running kernel defines it,
// or 0 when its test run does not take a ctx_in. The kernel refuses (EINVAL) a
// ctx_size_out above that size and answers ENOSPC to one below it, so the size
// is found with a program that does nothing, trying ctx_size_out upwards: the
// first size the run accepts is the kernel's. Probing with the real program
// would run it once per try.
var npCtxSize = sync.OnceValue(func() int {
	p, _, err := LoadProgram(ProgramSpec{Type: progs.TypeSchedCLS, Name: "ctxsize",
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}}, WithLogLevel(0))
	if err != nil || p == nil {
		return 0
	}
	defer func() { _ = p.Close() }()
	frame := make([]byte, 64)
	for size := npSKBCtxIn; size <= 512; size += 4 {
		in := make([]byte, npSKBCtxIn)
		binary.NativeEndian.PutUint32(in[npSKBMark:], npMarkIn)
		binary.NativeEndian.PutUint32(in[npSKBPriority:], npPriorityIn)
		if _, err := npTestRun(p, frame, in, size); err == nil {
			return size
		}
	}
	return 0
})

// npProgram is one program of the netprog fixtures.
type npProgram struct {
	object string
	name   string
	typ    progs.Type

	// packetOut says that the packet the kernel hands back is compared. The
	// kernel's socket filter run does not return a packet the way the
	// interpreter's context holds it, so socket_filter leaves it out.
	packetOut bool
}

var npPrograms = []npProgram{
	{"xdp_parse", "xdp_parse", progs.TypeXDP, true},
	{"xdp_rewrite", "xdp_ttl_diff", progs.TypeXDP, true},
	{"xdp_rewrite", "xdp_ttl_manual", progs.TypeXDP, true},
	{"xdp_encap", "xdp_push", progs.TypeXDP, true},
	{"xdp_encap", "xdp_roundtrip", progs.TypeXDP, true},
	{"xdp_tail", "xdp_tail_shrink", progs.TypeXDP, true},
	{"xdp_tail", "xdp_tail_grow", progs.TypeXDP, true},
	{"xdp_tail", "xdp_tail_grow_raw", progs.TypeXDP, true},
	{"tc_classify", "tc_classify", progs.TypeSchedCLS, true},
	{"socket_filter", "socket_filter", progs.TypeSocketFilter, false},
}

// TestOracleNetprog runs the clang-built programs of ebpf/testdata/netprog
// over every frame of testdata/pcap (plus a few synthetic frames) with
// BPF_PROG_TEST_RUN in the kernel and in the interpreter, and compares for
// every frame the return value, the packet the program leaves behind (XDP:
// data_out, which starts at data_meta from Linux 5.15; tc: the frame) and,
// for tc, the mark and priority of ctx_out; and after every frame the whole
// contents of every map of the object. Per-CPU maps are compared as the sum
// over all possible CPUs: the kernel runs the program on whichever CPU the
// test run happens to be on, the interpreter on CPU 0, so the sum is the
// only value both can agree on.
//
// Each program and capture gets fresh maps, and the frames of a capture run
// in order, so map state carries from frame to frame in both worlds. The
// interpreter models the running kernel through ebpf.WithKernel and the
// Kernel field of its contexts. A program the kernel's verifier refuses is
// skipped with the verifier's last lines (prefix "VERIFIER:"), as that is a
// fact about the kernel; a program the kernel loads and the interpreter
// refuses for that kernel is an error.
//
// Run with: go test ./loadcheck -run TestOracleNetprog
func TestOracleNetprog(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	caps := npCaptures(t)
	for _, np := range npPrograms {
		t.Run(np.name, func(t *testing.T) {
			for _, c := range caps {
				t.Run(c.name, func(t *testing.T) { npCompare(t, k, np, c) })
			}
		})
	}
}

// npCompare is the differential run of one program over one capture.
func npCompare(t *testing.T, k bpf.KernelVersion, np npProgram, c npCapture) {
	coll, err := object.LoadFile(npRepoPath("ebpf", "testdata", "netprog", np.object+".o"))
	if err != nil {
		t.Fatal(err)
	}
	prog := coll.Program(np.name)
	if prog == nil || prog.Err != nil {
		t.Fatalf("object %s: program %s: %+v", np.object, np.name, prog)
	}

	spec := ProgramSpec{Type: np.typ, Name: np.name, Instructions: prog.Instructions}
	for _, m := range coll.Maps {
		spec.Maps = append(spec.Maps, MapSpec{
			Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize,
			MaxEntries: m.MaxEntries, Flags: m.Flags,
		})
	}
	// retvalMap is the index of the map that holds the program's return
	// value when it has to be read back (see npCaptureRetval), or -1.
	retvalMap := -1
	kp, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if kp == nil && np.typ == progs.TypeSocketFilter && npReturnRange.MatchString(res.Log) {
		// This kernel restricts what a socket filter may return. Run the
		// program with a tail that stores r0 in a map and returns 1.
		spec.Instructions, spec.Maps = npCaptureRetval(prog.Instructions, spec.Maps)
		retvalMap = len(spec.Maps) - 1
		kp, res, err = LoadProgram(spec, WithLogLevel(1))
		if err != nil {
			t.Fatalf("load: %v", err)
		}
	}
	if kp == nil {
		t.Skipf("VERIFIER: kernel %v rejects %s with %v:\n%s", k, np.name, res.Errno, npTail(res.Log, 4))
	}
	t.Cleanup(func() { _ = kp.Close() })

	// The interpreter's side. A fresh set of maps, in the object's order.
	ours := npMaps(t, coll)
	vm, err := ebpf.New(prog.Instructions, ebpf.WithMaps(ours...), ebpf.WithKernel(k), ebpf.WithProgramType(np.typ))
	if err != nil {
		t.Errorf("kernel %v loads %s, the interpreter refuses it for that kernel: %v", k, np.name, err)
		return
	}

	ncpu := possibleCPUs(t)
	ctxSize := 0
	if np.typ == progs.TypeSchedCLS {
		if ctxSize = npCtxSize(); ctxSize == 0 {
			t.Logf("kernel %v: no ctx_in for %v test runs, mark and priority are not compared", k, np.typ)
		}
	}
	useCtx := ctxSize > 0
	reported, compared := 0, 0
	var skipped []string
	defer func() {
		t.Logf("kernel %v %s/%s: %d frames compared, %d refused by the kernel's test run %v", k, np.name, c.name, compared, len(skipped), skipped)
		if compared == 0 {
			t.Skipf("the kernel's test run refused every frame")
		}
	}()
	for i, frame := range c.frames[:min(len(c.frames), npMaxFrames)] {
		var ctxIn []byte
		if useCtx {
			ctxIn = make([]byte, npSKBCtxIn)
			binary.NativeEndian.PutUint32(ctxIn[npSKBMark:], npMarkIn)
			binary.NativeEndian.PutUint32(ctxIn[npSKBPriority:], npPriorityIn)
		}
		kr, err := npTestRun(kp, frame, ctxIn, ctxSize)
		if err != nil {
			// The kernel's test run refuses some frames (shorter than an
			// Ethernet header, or ones it cannot build an skb from). The
			// program did not run, so neither side's maps change: skip the
			// frame, say which, and go on.
			skipped = append(skipped, fmt.Sprintf("#%d(%d bytes: %v)", i+1, len(frame), err))
			continue
		}
		compared++
		kRet := uint64(kr.retval)
		if retvalMap >= 0 {
			m := &kmap{fd: kp.maps[retvalMap], keySize: 4, valueSize: 8}
			v, errno := m.lookup(make([]byte, 4), 8)
			if errno != 0 {
				t.Fatalf("reading the return value: %v", errno)
			}
			kRet = binary.LittleEndian.Uint64(v)
		}

		var oRet uint64
		var oOut []byte
		var oMark, oPrio uint32
		switch np.typ {
		case progs.TypeXDP:
			x := ctx.NewXDP(frame)
			x.Kernel = k
			oRet, err = vm.RunContext(x, nil)
			oOut = x.Output()
		default:
			s := ctx.NewSKB(np.typ, frame)
			s.Kernel = k
			if useCtx {
				s.Mark, s.Priority = npMarkIn, npPriorityIn
			}
			oRet, err = vm.RunContext(s, nil)
			oOut, oMark, oPrio = s.Data(), s.Mark, s.Priority
		}
		if err != nil {
			t.Fatalf("kernel %v frame %d: interpreter: %v", k, i+1, err)
		}

		var diffs []string
		// Return values are 32 bits wide in the kernel (XDP, tc) or the
		// length a filter keeps (socket filter, in the low 32 bits).
		if uint32(kRet) != uint32(oRet) {
			diffs = append(diffs, fmt.Sprintf("return value: kernel %d, interpreter %d", uint32(kRet), uint32(oRet)))
		}
		if np.packetOut && !bytes.Equal(kr.data, oOut) {
			diffs = append(diffs, fmt.Sprintf("packet out: kernel %d bytes, interpreter %d bytes\n  kernel %x\n  ours   %x", len(kr.data), len(oOut), npClip(kr.data), npClip(oOut)))
		}
		if useCtx && len(kr.ctx) >= npSKBPriority+4 {
			km := binary.NativeEndian.Uint32(kr.ctx[npSKBMark:])
			kpri := binary.NativeEndian.Uint32(kr.ctx[npSKBPriority:])
			if km != oMark || kpri != oPrio {
				diffs = append(diffs, fmt.Sprintf("ctx_out: kernel mark %#x priority %d, interpreter mark %#x priority %d", km, kpri, oMark, oPrio))
			}
		}
		kMaps := npKernelMaps(t, kp, coll.Maps, ncpu, retvalMap)
		oMaps := npOurMaps(t, coll.Maps, ours)
		for _, ms := range coll.Maps {
			kd, od := kMaps[ms.Name], oMaps[ms.Name]
			if maps.Equal(kd, od) {
				continue
			}
			keys := slices.Sorted(maps.Keys(kd))
			for key := range od {
				if _, ok := kd[key]; !ok {
					keys = append(keys, key)
				}
			}
			slices.Sort(keys)
			for _, key := range slices.Compact(keys) {
				kv, kok := kd[key]
				ov, ook := od[key]
				if kv != ov || kok != ook {
					diffs = append(diffs, fmt.Sprintf("map %s key %s: kernel %d (present %v), interpreter %d (present %v)", ms.Name, key, kv, kok, ov, ook))
				}
			}
		}
		if len(diffs) > 0 {
			t.Errorf("kernel %v %s/%s frame %d (%d bytes):\n %s", k, np.name, c.name, i+1, len(frame), strings.Join(diffs, "\n "))
			// One bad frame drags the map state of the rest with it; stop
			// at the third to keep the report readable.
			if reported++; reported >= 3 {
				return
			}
		}
	}
}

// npRepoPath is a path in the repository: LOADCHECK_ROOT (set by the qemu
// runner) or the parent of the package directory.
func npRepoPath(rel ...string) string {
	root := os.Getenv("LOADCHECK_ROOT")
	if root == "" {
		root = ".."
	}
	return filepath.Join(append([]string{root}, rel...)...)
}

// npReturnRange matches the verifier's refusal of a return value that the
// program type does not allow.
var npReturnRange = regexp.MustCompile(`register R0 has value|R0 has value|At program exit`)

func npTail(log string, n int) string {
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

func npClip(b []byte) []byte {
	const limit = 96
	if len(b) > limit {
		return b[:limit]
	}
	return b
}

// npResult is what BPF_PROG_TEST_RUN returned.
type npResult struct {
	retval uint32
	data   []byte
	ctx    []byte
}

// npTestRun runs kp once on data, with ctxIn as ctx_in when it is not nil,
// and returns the return value, data_out and ctx_out.
func npTestRun(kp *Program, data, ctxIn []byte, ctxOutSize int) (npResult, error) {
	out := make([]byte, 8192)
	attr := bpfTestRunAttr{
		ProgFD: uint32(kp.fd), Repeat: 1,
		DataSizeIn: uint32(len(data)), DataIn: ptr(data),
		DataSizeOut: uint32(len(out)), DataOut: ptr(out),
	}
	var ctxOut []byte
	if ctxIn != nil {
		ctxOut = make([]byte, ctxOutSize)
		attr.CtxSizeIn, attr.CtxIn = uint32(len(ctxIn)), ptr(ctxIn)
		attr.CtxSizeOut, attr.CtxOut = uint32(len(ctxOut)), ptr(ctxOut)
	}
	var errno syscall.Errno
	for range 10 {
		// Old kernels (5.4) interrupt the run now and then.
		if _, errno = bpfSyscall(unix.BPF_PROG_TEST_RUN, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != syscall.EINTR {
			break
		}
	}
	runtime.KeepAlive(data)
	runtime.KeepAlive(out)
	runtime.KeepAlive(ctxIn)
	runtime.KeepAlive(ctxOut)
	if errno != 0 {
		return npResult{}, fmt.Errorf("BPF_PROG_TEST_RUN: %w", errno)
	}
	r := npResult{retval: attr.Retval, data: out[:min(int(attr.DataSizeOut), len(out))]}
	if ctxIn != nil {
		r.ctx = ctxOut[:min(int(attr.CtxSizeOut), len(ctxOut))]
	}
	return r, nil
}

// npCaptureRetval returns prog with every exit replaced by a jump to a tail
// that stores r0 under key 0 of a new array map (the last of the returned
// specs) and returns 1, for the program types whose return value the kernel
// restricts. The program must not have subprograms.
func npCaptureRetval(prog []ebpf.Instruction, specs []MapSpec) ([]ebpf.Instruction, []MapSpec) {
	slots := 0
	for _, in := range prog {
		slots += in.Slots()
	}
	idx := int32(len(specs))
	out := make([]ebpf.Instruction, 0, len(prog)+12)
	slot := 0
	for _, in := range prog {
		if in.Op == ebpf.OpExit {
			// The tail starts at slot "slots": jump over what is left.
			in = ebpf.JA(int16(slots - slot - 1))
		}
		slot += in.Slots()
		out = append(out, in)
	}
	out = append(out,
		ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
		ebpf.StW(ebpf.R10, -4, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),
		ebpf.LdMapFD(ebpf.R1, idx),
		ebpf.CallImm(ebpf.HelperMapLookupElem),
		ebpf.JeqImm(ebpf.R0, 0, 1),
		ebpf.StxDW(ebpf.R0, ebpf.R6, 0),
		ebpf.Mov64Imm(ebpf.R0, 1),
		ebpf.Exit(),
	)
	return out, append(slices.Clone(specs), MapSpec{Name: "retval", Type: ebpfmaps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1})
}

// npMaps creates the interpreter's maps for the object, per-CPU arrays
// included (Collection.NewMaps does not make those).
func npMaps(t testing.TB, c *object.Collection) []ebpfmaps.Map {
	t.Helper()
	var ms []ebpfmaps.Map
	for _, s := range c.Maps {
		switch s.Type {
		case ebpfmaps.TypeArray:
			ms = append(ms, ebpfmaps.NewArray(s.ValueSize, s.MaxEntries))
		case ebpfmaps.TypeHash:
			ms = append(ms, ebpfmaps.NewHash(s.KeySize, s.ValueSize, s.MaxEntries))
		case ebpfmaps.TypePerCPUArray:
			ms = append(ms, ebpfmaps.NewPerCPUArray(s.ValueSize, s.MaxEntries, 4))
		default:
			t.Fatalf("map %s: type %v", s.Name, s.Type)
		}
	}
	return ms
}

// npOurMaps dumps the interpreter's maps: map name, key hex, u64 value (the
// sum over the CPUs of a per-CPU map).
func npOurMaps(t testing.TB, specs []*object.MapSpec, ms []ebpfmaps.Map) map[string]map[string]uint64 {
	t.Helper()
	out := map[string]map[string]uint64{}
	for i, s := range specs {
		d := map[string]uint64{}
		switch m := ms[i].(type) {
		case *ebpfmaps.Array:
			for k, v := range m.All() {
				d[hex.EncodeToString(k)] = binary.LittleEndian.Uint64(v)
			}
		case *ebpfmaps.Hash:
			for k, v := range m.All() {
				d[hex.EncodeToString(k)] = binary.LittleEndian.Uint64(v)
			}
		case *ebpfmaps.PerCPUArray:
			for idx := uint32(0); idx < m.MaxEntries(); idx++ {
				k := binary.LittleEndian.AppendUint32(nil, idx)
				all := m.LookupAll(k)
				var sum uint64
				for c := 0; c < m.CPUs(); c++ {
					sum += binary.LittleEndian.Uint64(all[c*8:])
				}
				d[hex.EncodeToString(k)] = sum
			}
		default:
			t.Fatalf("cannot dump %T", m)
		}
		out[s.Name] = d
	}
	return out
}

// npKernelMaps dumps the kernel's maps the same way as npOurMaps. skip is the
// index of a helper map to leave out (-1 for none).
func npKernelMaps(t testing.TB, kp *Program, specs []*object.MapSpec, ncpu, skip int) map[string]map[string]uint64 {
	t.Helper()
	out := map[string]map[string]uint64{}
	for i, s := range specs {
		if i == skip {
			continue
		}
		m := &kmap{fd: kp.maps[i], keySize: s.KeySize, valueSize: s.ValueSize}
		d := map[string]uint64{}
		get := func(key []byte, n int) {
			v, errno := m.lookup(key, n)
			if errno != 0 {
				t.Fatalf("map %s: lookup %x: %v", s.Name, key, errno)
			}
			var sum uint64
			if s.Type == ebpfmaps.TypePerCPUArray {
				for c := 0; c < ncpu; c++ {
					sum += binary.LittleEndian.Uint64(v[c*8:])
				}
			} else {
				sum = binary.LittleEndian.Uint64(v)
			}
			d[hex.EncodeToString(key)] = sum
		}
		switch s.Type {
		case ebpfmaps.TypeArray:
			for idx := uint32(0); idx < s.MaxEntries; idx++ {
				get(binary.LittleEndian.AppendUint32(nil, idx), int(s.ValueSize))
			}
		case ebpfmaps.TypePerCPUArray:
			for idx := uint32(0); idx < s.MaxEntries; idx++ {
				get(binary.LittleEndian.AppendUint32(nil, idx), ncpu*int((s.ValueSize+7)&^7))
			}
		case ebpfmaps.TypeHash:
			keys, errno := m.keys()
			if errno != 0 {
				t.Fatalf("map %s: keys: %v", s.Name, errno)
			}
			for _, key := range keys {
				get(key, int(s.ValueSize))
			}
		default:
			t.Fatalf("map %s: type %v", s.Name, s.Type)
		}
		out[s.Name] = d
	}
	return out
}

// npCapture is a named list of frames.
type npCapture struct {
	name   string
	frames [][]byte
}

// npCaptures reads the pcaps and adds a "synthetic" capture of frames made
// from their first frames that the captures do not have: an expiring TTL and
// hop limit, a TTL of 2, a frame with only the Ethernet header, a long frame
// and a UDP port 53 query inside an 802.1Q tag. The host test of ebpf/object
// builds the same frames.
func npCaptures(t testing.TB) []npCapture {
	t.Helper()
	pcaps, err := filepath.Glob(npRepoPath("testdata", "pcap", "*.pcap"))
	if err != nil || len(pcaps) == 0 {
		t.Skipf("no pcaps in testdata/pcap: %v", err)
	}
	var caps []npCapture
	first := map[string][]byte{}
	for _, pcap := range pcaps {
		pkts, err := pcaptest.ReadFile(pcap)
		if err != nil {
			t.Fatal(err)
		}
		c := npCapture{name: strings.TrimSuffix(filepath.Base(pcap), ".pcap")}
		for _, p := range pkts {
			c.frames = append(c.frames, p.Data)
		}
		first[c.name] = c.frames[0]
		caps = append(caps, c)
	}
	tcp, udp, v6 := first["ip4_tcp"], first["ip4_udp_icmp"], first["ip6"]
	if tcp == nil || udp == nil || v6 == nil {
		t.Fatalf("testdata/pcap lacks ip4_tcp, ip4_udp_icmp or ip6")
	}
	ttl1, ttl2, hop1 := bytes.Clone(tcp), bytes.Clone(tcp), bytes.Clone(v6)
	ttl1[22], ttl2[22], hop1[21] = 1, 2, 1
	long := append(bytes.Clone(tcp), bytes.Repeat([]byte{0x5a}, 1400-len(tcp))...)
	vlan := append(append(bytes.Clone(udp[:12]), 0x81, 0x00, 0x00, 0x64), udp[12:]...)
	return append(caps, npCapture{"synthetic", [][]byte{ttl1, ttl2, hop1, bytes.Clone(tcp[:14]), long, vlan}})
}
