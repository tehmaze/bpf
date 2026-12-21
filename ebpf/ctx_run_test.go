package ebpf_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/pcaptest"
	"github.com/tehmaze/bpf/internal/testelf"
)

// xdpMDPrologue turns the entry contract of the XDP fixtures, r1 = pointer
// to the bytes and r2 = their length, into a program for struct xdp_md: it
// loads data and data_end from the context.
func xdpMDPrologue() []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.LdxW(ebpf.R2, ebpf.R1, 0),
		ebpf.LdxW(ebpf.R3, ebpf.R1, 4),
		ebpf.Sub64Reg(ebpf.R3, ebpf.R2),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R2),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R3),
	}
}

// TestRunContextXDPFixtures runs the clang-built XDP programs of TestXDPFixtures
// on struct xdp_md, with a prologue that reads data and data_end, and
// compares the maps with the same goldens.
func TestRunContextXDPFixtures(t *testing.T) {
	pcaps, err := filepath.Glob("../testdata/pcap/*.pcap")
	if err != nil || len(pcaps) == 0 {
		t.Fatalf("no pcaps: %v", err)
	}
	tests := []struct {
		golden string
		object string
		mapIdx int
		skip   int
	}{
		{"protocount", "protocount.o", 0, -1},
		{"ipbytes", "ipbytes.o", 0, -1},
		{"dispatch", "dispatch.o", 1, -1},
		{"dispatchnoudp", "dispatch.o", 1, 1},
	}
	for _, tt := range tests {
		for _, pcap := range pcaps {
			name := strings.TrimSuffix(filepath.Base(pcap), ".pcap")
			t.Run(tt.golden+"/"+name, func(t *testing.T) {
				obj, err := testelf.Load(filepath.Join("testdata/xdp", tt.object))
				if err != nil {
					t.Fatal(err)
				}
				ms := makeMaps(t, obj.Maps)
				// Only the entry program reads its arguments; the tail
				// call targets ignore them.
				entry := newVM(t, slices.Concat(xdpMDPrologue(), obj.Programs["prog"]), ms)
				for _, m := range ms {
					pa, ok := m.(*maps.ProgArray)
					if !ok {
						continue
					}
					for i, sec := range []string{"tcp", "udp", "other"} {
						if i == tt.skip {
							continue
						}
						if err := pa.Set(uint32(i), newVM(t, obj.Programs[sec], ms)); err != nil {
							t.Fatal(err)
						}
					}
				}
				pkts, err := pcaptest.ReadFile(pcap)
				if err != nil {
					t.Fatal(err)
				}
				for i, p := range pkts {
					if _, err := entry.RunContext(ctx.NewXDP(p.Data), nil); err != nil {
						t.Fatalf("frame %d: %v", i+1, err)
					}
				}
				got := dumpMap(t, ms[tt.mapIdx])
				want := readGolden(t, filepath.Join("testdata/xdp", tt.golden+"__"+name+".golden"))
				if !slices.Equal(got, want) {
					t.Errorf("map contents mismatch\n got: %q\nwant: %q", got, want)
				}
			})
		}
	}
}

func newCtxVM(t testing.TB, prog []ebpf.Instruction) *ebpf.VM {
	t.Helper()
	vm, err := ebpf.New(prog)
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

func testFrame(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 3)
	}
	copy(b, []byte{0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0x08, 0x00})
	return b
}

func TestRunContextXDPFields(t *testing.T) {
	prog := []ebpf.Instruction{
		ebpf.LdxW(ebpf.R2, ebpf.R1, 0),  // data
		ebpf.LdxW(ebpf.R3, ebpf.R1, 4),  // data_end
		ebpf.LdxW(ebpf.R4, ebpf.R1, 8),  // data_meta
		ebpf.LdxW(ebpf.R5, ebpf.R1, 12), // ingress_ifindex
		ebpf.LdxW(ebpf.R6, ebpf.R1, 16), // rx_queue_index
		ebpf.Mov64Reg(ebpf.R0, ebpf.R3),
		ebpf.Sub64Reg(ebpf.R0, ebpf.R2), // r0 = packet length
		ebpf.Lsh64Imm(ebpf.R5, 16),
		ebpf.Or64Reg(ebpf.R0, ebpf.R5),
		ebpf.Lsh64Imm(ebpf.R6, 32),
		ebpf.Or64Reg(ebpf.R0, ebpf.R6),
		ebpf.JneReg(ebpf.R2, ebpf.R4, 1), // data_meta == data
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, -1),
		ebpf.Exit(),
	}
	x := ctx.NewXDP(testFrame(60))
	x.IngressIfindex, x.RxQueueIndex = 3, 2
	got, err := newCtxVM(t, prog).RunContext(x, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(2)<<32 | 3<<16 | 60; got != want {
		t.Errorf("RunContext = %#x, want %#x", got, want)
	}
}

func TestRunContextXDPWritesPacket(t *testing.T) {
	// Bounds check as the verifier wants it, then write the first byte and
	// the Ethernet type.
	prog := []ebpf.Instruction{
		ebpf.LdxW(ebpf.R2, ebpf.R1, 0),
		ebpf.LdxW(ebpf.R3, ebpf.R1, 4),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R2),
		ebpf.Add64Imm(ebpf.R4, 14),
		ebpf.JgtReg(ebpf.R4, ebpf.R3, 4),
		ebpf.Mov64Imm(ebpf.R5, 0x77),
		ebpf.StxB(ebpf.R2, ebpf.R5, 0),
		ebpf.StH(ebpf.R2, 12, 0x1234),
		ebpf.LdxB(ebpf.R0, ebpf.R2, 13),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, -1),
		ebpf.Exit(),
	}
	pkt := testFrame(40)
	x := ctx.NewXDP(pkt)
	got, err := newCtxVM(t, prog).RunContext(x, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x12 {
		t.Errorf("RunContext = %#x, want 0x12", got)
	}
	want := slices.Clone(pkt)
	want[0] = 0x77
	want[12], want[13] = 0x34, 0x12
	if !bytes.Equal(x.Data(), want) {
		t.Errorf("packet after the run:\n got %x\nwant %x", x.Data(), want)
	}
	if !bytes.Equal(pkt, testFrame(40)) {
		t.Error("the run modified the caller's packet")
	}
}

func TestRunContextRejectsContextAccess(t *testing.T) {
	tests := []struct {
		name string
		ctx  func() ctx.Context
		prog []ebpf.Instruction
	}{
		{"xdp byte load", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.LdxB(ebpf.R0, ebpf.R1, 0), ebpf.Exit()}},
		{"xdp half load", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.LdxH(ebpf.R0, ebpf.R1, 4), ebpf.Exit()}},
		{"xdp 8-byte load", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 0), ebpf.Exit()}},
		{"xdp load past the struct", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 24), ebpf.Exit()}},
		{"xdp egress_ifindex of a plain program", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 20), ebpf.Exit()}},
		{"xdp store", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R2, 1), ebpf.StxW(ebpf.R1, ebpf.R2, 12), ebpf.Exit()}},
		{"xdp store of an immediate", func() ctx.Context { return ctx.NewXDP(testFrame(20)) }, []ebpf.Instruction{ebpf.StW(ebpf.R1, 12, 1), ebpf.Exit()}},
		{"tc store of an immediate to len", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(20)) }, []ebpf.Instruction{ebpf.StW(ebpf.R1, 0, 1), ebpf.Exit()}},
		{"tc store to len", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(20)) }, []ebpf.Instruction{ebpf.StxW(ebpf.R1, ebpf.R1, 0), ebpf.Exit()}},
		{"socket filter store to mark", func() ctx.Context { return ctx.NewSKB(progs.TypeSocketFilter, testFrame(20)) }, []ebpf.Instruction{ebpf.StxW(ebpf.R1, ebpf.R1, 8), ebpf.Exit()}},
		{"socket filter load of data", func() ctx.Context { return ctx.NewSKB(progs.TypeSocketFilter, testFrame(20)) }, []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 76), ebpf.Exit()}},
		{"tc half load of data_end", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(20)) }, []ebpf.Instruction{ebpf.LdxH(ebpf.R0, ebpf.R1, 80), ebpf.Exit()}},
		{"tc misaligned half load", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(20)) }, []ebpf.Instruction{ebpf.LdxH(ebpf.R0, ebpf.R1, 9), ebpf.Exit()}},
		{"tc load across two fields", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(20)) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 8), ebpf.Exit()}},
		{"tc load of flow_keys", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(20)) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 144), ebpf.Exit()}},
		{"cgroup skb direct packet write", func() ctx.Context { return ctx.NewSKB(progs.TypeCgroupSKB, testFrame(40)) }, []ebpf.Instruction{
			ebpf.LdxW(ebpf.R2, ebpf.R1, 76), ebpf.StB(ebpf.R2, 0, 1), ebpf.Exit(),
		}},
		{"load through a packet pointer past the buffer", func() ctx.Context { return ctx.NewSKB(progs.TypeSchedCLS, testFrame(40)) }, []ebpf.Instruction{
			ebpf.LdxW(ebpf.R2, ebpf.R1, 80), ebpf.LdxB(ebpf.R0, ebpf.R2, 0), ebpf.Exit(),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newCtxVM(t, tt.prog).RunContext(tt.ctx(), nil)
			if !errors.Is(err, bpf.ErrOutOfBounds) {
				t.Fatalf("RunContext error = %v, want one wrapping bpf.ErrOutOfBounds", err)
			}
			var ie *bpf.InstructionError
			if !errors.As(err, &ie) {
				t.Errorf("error %v is not an InstructionError", err)
			}
		})
	}
}

func TestRunContextAccessErrorNamesTheLayout(t *testing.T) {
	vm := newCtxVM(t, []ebpf.Instruction{ebpf.LdxB(ebpf.R0, ebpf.R1, 0), ebpf.Exit()})
	_, err := vm.RunContext(ctx.NewXDP(testFrame(20)), nil)
	if !errors.Is(err, ctx.ErrAccess) {
		t.Errorf("RunContext error = %v, want one wrapping ctx.ErrAccess", err)
	}
}

func TestRunContextSKBFields(t *testing.T) {
	prog := []ebpf.Instruction{
		ebpf.LdxW(ebpf.R2, ebpf.R1, 16), // protocol
		ebpf.StxW(ebpf.R1, ebpf.R2, 8),  // mark = protocol
		ebpf.Mov64Imm(ebpf.R3, 0x1ff),
		ebpf.StxB(ebpf.R1, ebpf.R3, 49), // cb[0] byte 1
		ebpf.StxH(ebpf.R1, ebpf.R3, 54), // cb[1] upper half
		ebpf.StxDW(ebpf.R1, ebpf.R3, 56),
		ebpf.LdxH(ebpf.R0, ebpf.R1, 16), // narrow protocol
		ebpf.LdxB(ebpf.R4, ebpf.R1, 17), // second byte of protocol
		ebpf.Lsh64Imm(ebpf.R4, 32),
		ebpf.Or64Reg(ebpf.R0, ebpf.R4),
		ebpf.LdxW(ebpf.R5, ebpf.R1, 0), // len
		ebpf.Lsh64Imm(ebpf.R5, 40),
		ebpf.Or64Reg(ebpf.R0, ebpf.R5),
		ebpf.Exit(),
	}
	s := ctx.NewSKB(progs.TypeSchedCLS, testFrame(60))
	got, err := newCtxVM(t, prog).RunContext(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(60)<<40 | uint64(0)<<32 | 8; got != want {
		t.Errorf("RunContext = %#x, want %#x", got, want)
	}
	if s.Mark != 8 {
		t.Errorf("mark = %d, want 8", s.Mark)
	}
	if s.CB[0] != 0xff00 || s.CB[1] != 0x01ff0000 || s.CB[2] != 0x1ff || s.CB[3] != 0 {
		t.Errorf("cb = %#x", s.CB)
	}
}

func TestRunContextSKBDirectPacketAccess(t *testing.T) {
	read := []ebpf.Instruction{
		ebpf.LdxW(ebpf.R2, ebpf.R1, 76),
		ebpf.LdxW(ebpf.R3, ebpf.R1, 80),
		ebpf.Mov64Reg(ebpf.R4, ebpf.R2),
		ebpf.Add64Imm(ebpf.R4, 14),
		ebpf.JgtReg(ebpf.R4, ebpf.R3, 3),
		ebpf.LdxB(ebpf.R0, ebpf.R2, 12),
		ebpf.Be(ebpf.R0, 16),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, -1),
		ebpf.Exit(),
	}
	frame := testFrame(40)
	tests := []struct {
		typ  progs.Type
		want uint64 // the byte at data+12, swapped by Be
	}{
		{progs.TypeSchedCLS, uint64(frame[12]) << 8},     // data is the Ethernet header
		{progs.TypeSchedACT, uint64(frame[12]) << 8},     //
		{progs.TypeCgroupSKB, uint64(frame[14+12]) << 8}, // data is the IP header
	}
	for _, tt := range tests {
		t.Run(tt.typ.String(), func(t *testing.T) {
			got, err := newCtxVM(t, read).RunContext(ctx.NewSKB(tt.typ, frame), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("RunContext = %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestRunContextSKBLegacyLoads(t *testing.T) {
	frame := testFrame(60)
	frame[14], frame[15], frame[16] = 0x45, 0x01, 0x02
	const (
		skfNetOff = -0x100000
		skfLLOff  = -0x200000
	)
	tests := []struct {
		name string
		typ  progs.Type
		ins  ebpf.Instruction
		want uint64
	}{
		{"tc abs 0 is the Ethernet header", progs.TypeSchedCLS, ebpf.LdAbsB(0), 0},
		{"tc abs 12 reads the EtherType", progs.TypeSchedCLS, ebpf.LdAbsH(12), 0x0800},
		{"tc abs 14 is the IP header", progs.TypeSchedCLS, ebpf.LdAbsB(14), 0x45},
		{"tc net offset", progs.TypeSchedCLS, ebpf.LdAbsH(skfNetOff + 1), 0x0102},
		{"socket filter abs 0 is the IP header", progs.TypeSocketFilter, ebpf.LdAbsB(0), 0x45},
		{"socket filter abs word", progs.TypeSocketFilter, ebpf.LdAbsW(0), 0x45010200 | uint64(frame[17])},
		{"socket filter net offset", progs.TypeSocketFilter, ebpf.LdAbsH(skfNetOff + 1), 0x0102},
		{"socket filter link offset reads the Ethernet header", progs.TypeSocketFilter, ebpf.LdAbsH(skfLLOff + 12), 0x0800},
		{"cgroup skb abs 1", progs.TypeCgroupSKB, ebpf.LdAbsB(1), 0x01},
		{"socket filter past the end ends the program with 0", progs.TypeSocketFilter, ebpf.LdAbsB(46), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prog := []ebpf.Instruction{tt.ins, ebpf.Exit()}
			got, err := newCtxVM(t, prog).RunContext(ctx.NewSKB(tt.typ, frame), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("RunContext = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// adjustProgram calls the XDP adjust helpers in turn with the given deltas.
// It stops at the first helper that fails and returns its result; otherwise
// it returns the packet length in the low 16 bits and the length of the
// metadata above them.
func adjustProgram(steps ...[2]int32) []ebpf.Instruction {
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

func TestRunContextXDPAdjustHelpers(t *testing.T) {
	head, meta, tail := ebpf.HelperXDPAdjustHead, ebpf.HelperXDPAdjustMeta, ebpf.HelperXDPAdjustTail
	neg := func(e int) uint64 { return uint64(-int64(e)) }
	tests := []struct {
		name  string
		steps [][2]int32
		want  uint64
	}{
		{"head grows into the headroom", [][2]int32{{head, -100}}, 64 + 100},
		{"head too far", [][2]int32{{head, -217}}, neg(22)},
		{"head shrinks", [][2]int32{{head, 20}}, 44},
		{"head cannot leave less than an Ethernet header", [][2]int32{{head, 51}}, neg(22)},
		{"tail shrinks", [][2]int32{{tail, -20}}, 44},
		{"tail grows", [][2]int32{{tail, 1000}}, 1064},
		{"tail grows too far", [][2]int32{{tail, 4000}}, neg(22)},
		{"tail cannot leave less than an Ethernet header", [][2]int32{{tail, -51}}, neg(22)},
		{"meta of 8 bytes", [][2]int32{{meta, -8}}, 8<<16 | 64},
		{"meta of 40 bytes", [][2]int32{{meta, -40}}, 40<<16 | 64},
		{"meta too far", [][2]int32{{meta, -230}}, neg(22)},
		{"meta not a multiple of 4", [][2]int32{{meta, -5}}, neg(13)},
		{"meta after data", [][2]int32{{meta, 4}}, neg(22)},
		{"head after meta keeps the metadata", [][2]int32{{meta, -8}, {head, 10}}, 8<<16 | 54},
		{"all three", [][2]int32{{meta, -4}, {head, -20}, {tail, -10}}, 4<<16 | 74},
		{"a failing step ends the program", [][2]int32{{head, -10}, {tail, 9999}, {head, 5}}, neg(22)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := ctx.NewXDP(testFrame(64))
			got, err := newCtxVM(t, adjustProgram(tt.steps...)).RunContext(x, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("RunContext = %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestRunContextXDPAdjustHeadReloadsPointers(t *testing.T) {
	// data is loaded before and after adjust_head: the pointers differ by
	// the delta.
	prog := []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.LdxW(ebpf.R7, ebpf.R6, 0),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
		ebpf.Mov64Imm(ebpf.R2, -32),
		ebpf.CallImm(ebpf.HelperXDPAdjustHead),
		ebpf.LdxW(ebpf.R8, ebpf.R6, 0),
		ebpf.Mov64Reg(ebpf.R0, ebpf.R7),
		ebpf.Sub64Reg(ebpf.R0, ebpf.R8),
		ebpf.Exit(),
	}
	x := ctx.NewXDP(testFrame(64))
	got, err := newCtxVM(t, prog).RunContext(x, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 32 {
		t.Errorf("old data - new data = %d, want 32", got)
	}
	if len(x.Data()) != 96 {
		t.Errorf("packet is %d bytes, want 96", len(x.Data()))
	}
}

func TestRunContextSkbLoadBytes(t *testing.T) {
	// Copy n bytes at off to the stack, and return the helper's result with
	// the first and last copied byte.
	build := func(off, n int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R2, off),
			ebpf.Mov64Reg(ebpf.R3, ebpf.R10),
			ebpf.Add64Imm(ebpf.R3, -64),
			ebpf.Mov64Imm(ebpf.R4, n),
			ebpf.CallImm(ebpf.HelperSkbLoadBytes),
			ebpf.LdxB(ebpf.R2, ebpf.R10, -64),
			ebpf.Lsh64Imm(ebpf.R2, 8),
			ebpf.Or64Reg(ebpf.R0, ebpf.R2),
			ebpf.Exit(),
		}
	}
	frame := testFrame(60)
	neg := func(e int) uint64 { return uint64(-int64(e)) }
	tests := []struct {
		name string
		typ  progs.Type
		off  int32
		n    int32
		want uint64
	}{
		{"tc from the Ethernet header", progs.TypeSchedCLS, 12, 4, uint64(frame[12]) << 8},
		{"socket filter from the network header", progs.TypeSocketFilter, 2, 8, uint64(frame[16]) << 8},
		{"cgroup skb the whole packet", progs.TypeCgroupSKB, 0, 46, uint64(frame[14]) << 8},
		{"the last byte", progs.TypeSchedCLS, 59, 1, uint64(frame[59]) << 8},
		{"one past the end", progs.TypeSchedCLS, 59, 2, neg(14)},
		{"far past the end", progs.TypeSchedCLS, 1 << 20, 4, neg(14)},
		{"negative offset", progs.TypeSchedCLS, -1, 4, neg(14)},
		{"socket filter cannot see the Ethernet header", progs.TypeSocketFilter, 45, 2, neg(14)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newCtxVM(t, build(tt.off, tt.n)).RunContext(ctx.NewSKB(tt.typ, frame), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("RunContext = %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestRunContextSkbLoadBytesClearsOnError(t *testing.T) {
	prog := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R6, -1),
		ebpf.StxDW(ebpf.R10, ebpf.R6, -16), // dirty the buffer
		ebpf.Mov64Imm(ebpf.R2, 1000),
		ebpf.Mov64Reg(ebpf.R3, ebpf.R10),
		ebpf.Add64Imm(ebpf.R3, -16),
		ebpf.Mov64Imm(ebpf.R4, 8),
		ebpf.CallImm(ebpf.HelperSkbLoadBytes),
		ebpf.LdxDW(ebpf.R0, ebpf.R10, -16),
		ebpf.Exit(),
	}
	got, err := newCtxVM(t, prog).RunContext(ctx.NewSKB(progs.TypeSchedCLS, testFrame(60)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Errorf("destination after a failed load = %#x, want zeroes", got)
	}
}

func TestRunContextSkbStoreBytes(t *testing.T) {
	build := func(off, n int32, flags int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
			ebpf.LdImm64(ebpf.R7, 0x8877665544332211),
			ebpf.StxDW(ebpf.R10, ebpf.R7, -16),
			ebpf.StxDW(ebpf.R10, ebpf.R7, -8),
			ebpf.Mov64Imm(ebpf.R2, off),
			ebpf.Mov64Reg(ebpf.R3, ebpf.R10),
			ebpf.Add64Imm(ebpf.R3, -16),
			ebpf.Mov64Imm(ebpf.R4, n),
			ebpf.Mov64Imm(ebpf.R5, flags),
			ebpf.CallImm(ebpf.HelperSkbStoreBytes),
			ebpf.Exit(),
		}
	}
	neg := func(e int) uint64 { return uint64(-int64(e)) }
	tests := []struct {
		name         string
		off, n, flag int32
		want         uint64
		wrote        bool
	}{
		{"inside", 20, 8, 0, 0, true},
		{"with the checksum flag", 20, 8, 1, 0, true},
		{"with the hash flag", 20, 8, 2, 0, true},
		{"to the very end", 44, 16, 0, 0, true},
		{"past the end", 45, 16, 0, neg(14), false},
		{"offset above INT_MAX", -4, 8, 0, neg(14), false},
		{"unknown flag", 20, 8, 4, neg(22), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frame := testFrame(60)
			s := ctx.NewSKB(progs.TypeSchedCLS, frame)
			s.Hash = 99
			got, err := newCtxVM(t, build(tt.off, tt.n, tt.flag)).RunContext(s, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("RunContext = %#x, want %#x", got, tt.want)
			}
			want := slices.Clone(frame)
			if tt.wrote {
				p := binary.LittleEndian.AppendUint64(nil, 0x8877665544332211)
				p = append(p, p...)
				copy(want[tt.off:], p[:tt.n])
			}
			buf, _ := s.Packet()
			if !bytes.Equal(buf, want) {
				t.Errorf("packet after the run:\n got %x\nwant %x", buf, want)
			}
			if wantHash := map[bool]uint32{true: 0, false: 99}[tt.flag&2 != 0 && tt.wrote]; s.Hash != wantHash {
				t.Errorf("hash = %d, want %d", s.Hash, wantHash)
			}
		})
	}
}

func TestRunContextSkbStoreBytesNeedsTC(t *testing.T) {
	prog := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R2, 0),
		ebpf.Mov64Reg(ebpf.R3, ebpf.R10),
		ebpf.Add64Imm(ebpf.R3, -8),
		ebpf.StxDW(ebpf.R10, ebpf.R2, -8),
		ebpf.Mov64Imm(ebpf.R4, 8),
		ebpf.Mov64Imm(ebpf.R5, 0),
		ebpf.CallImm(ebpf.HelperSkbStoreBytes),
		ebpf.Exit(),
	}
	_, err := newCtxVM(t, prog).RunContext(ctx.NewSKB(progs.TypeSocketFilter, testFrame(60)), nil)
	if !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("error = %v, want one wrapping ErrInvalidProgram", err)
	}
}

func TestRunNetHelpersNeedAContext(t *testing.T) {
	prog := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R2, 0), ebpf.CallImm(ebpf.HelperXDPAdjustHead), ebpf.Exit()}
	_, err := newCtxVM(t, prog).Run(testFrame(60))
	if !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("error = %v, want one wrapping ErrInvalidProgram", err)
	}
}

// csumProgram calls bpf_csum_diff on two stack buffers filled from words.
func csumProgram(from, to []byte, seed int32) []ebpf.Instruction {
	p := []ebpf.Instruction{}
	// from at fp-512, to at fp-256.
	put := func(base int16, b []byte) {
		for i := 0; i+4 <= len(b); i += 4 {
			p = append(p, ebpf.StW(ebpf.R10, base+int16(i), int32(binary.LittleEndian.Uint32(b[i:]))))
		}
	}
	put(-512, from)
	put(-256, to)
	p = append(p,
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -512), ebpf.Mov64Imm(ebpf.R2, int32(len(from))),
		ebpf.Mov64Reg(ebpf.R3, ebpf.R10), ebpf.Add64Imm(ebpf.R3, -256), ebpf.Mov64Imm(ebpf.R4, int32(len(to))),
		ebpf.Mov64Imm(ebpf.R5, seed),
		ebpf.CallImm(ebpf.HelperCsumDiff),
		ebpf.Exit(),
	)
	return p
}

func TestCsumDiff(t *testing.T) {
	// The IPv4 header of RFC 1071 style examples, checksum field zeroed:
	// the ones-complement sum of its words in network order is 0x479e, so
	// the checksum is 0xb861. A little-endian guest sums the bytes as
	// little-endian words, which swaps the result.
	hdr := []byte{0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7}
	neg := func(e int) uint64 { return uint64(-int64(e)) }
	tests := []struct {
		name     string
		from, to []byte
		seed     int32
		want     uint64
		kernel   bpf.KernelVersion
	}{
		{"push data", nil, hdr, 0, 0x9e47, bpf.KernelVersion{}},
		{"pull data cancels the seed", hdr, nil, 0x9e47, 0xffff, bpf.KernelVersion{}},
		{"empty with a seed", nil, nil, 1234, 1234, bpf.KernelVersion{}},
		{"size not a multiple of 4", nil, hdr[:6], 0, neg(22), bpf.KernelVersion{Major: 6, Minor: 12}},
		{"from size not a multiple of 4", hdr[:2], nil, 0, neg(22), bpf.KernelVersion{Major: 6, Minor: 12}},
		{"seed carries around", nil, []byte{1, 0, 0, 0}, -1, 1, bpf.KernelVersion{}},
		{"words are summed to 32 bits before 6.18", nil, []byte{7, 44, 81, 118, 155, 192, 229, 10}, -1, 0x8136eca2, bpf.KernelVersion{Major: 6, Minor: 12}},
		{"all ones with a seed before 6.18", nil, bytes.Repeat([]byte{0xff}, 64), 0x7fffffff, 0x7fffffff, bpf.KernelVersion{Major: 6, Minor: 12}},
		{"all ones with a seed from 6.18", nil, bytes.Repeat([]byte{0xff}, 64), 0x7fffffff, 0x7fff, bpf.KernelVersion{Major: 6, Minor: 18}},
		{"diff of equal data", hdr, hdr, 0, 0xffff, bpf.KernelVersion{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := ctx.NewXDP(testFrame(20))
			x.Kernel = tt.kernel
			got, err := newCtxVM(t, csumProgram(tt.from, tt.to, tt.seed)).RunContext(x, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("csum_diff = %#x, want %#x", got, tt.want)
			}
		})
	}
}
