package ebpf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// packetHelperIDs are the helpers that read, write or resize the packet of a
// tc or XDP program, or that work on its metadata.
var packetHelperIDs = func() []int32 {
	var ids []int32
	h := DefaultHelpers()
	for id := int32(1); id < 256; id++ {
		if h.Has(id) {
			ids = append(ids, id)
		}
	}
	return ids
}()

// FuzzPacketHelpers calls every default helper with the context in r1 and
// fuzzed arguments in r2 to r5, on a tc skb and an XDP buffer built from a
// fuzzed (usually short) packet. A helper may fail the run or return an
// errno, but it must not panic: a program must never be able to crash the
// interpreter, whatever packet it sees. Arguments with the top bit set
// become pointers into a 64-byte stack buffer, so helpers that take a buffer
// see a valid one as well as garbage.
func FuzzPacketHelpers(f *testing.F) {
	frame := metaFrame("10.0.0.1", "10.0.0.2", 1, 2, 4)
	for i := range packetHelperIDs {
		f.Add(frame, uint8(i), uint64(0), uint64(0), uint64(0), uint64(0), false)
		f.Add(frame[:20], uint8(i), uint64(1<<63|8), uint64(8), uint64(0), uint64(0), true)
		f.Add([]byte{}, uint8(i), uint64(0xffffffff), uint64(1<<63), uint64(64), uint64(1), false)
		f.Add(frame[:14], uint8(i), uint64(1<<32-8), uint64(1), uint64(1<<63|16), uint64(48), true)
	}
	f.Fuzz(func(t *testing.T, pkt []byte, which uint8, a, b, c, d uint64, xdp bool) {
		if len(pkt) > 256 {
			pkt = pkt[:256]
		}
		id := packetHelperIDs[int(which)%len(packetHelperIDs)]
		arg := func(r Register, v uint64) []Instruction {
			if v>>63 != 0 {
				return []Instruction{movX(r, R10), alu64K(ALUAdd, r, -64+int32(v&31))}
			}
			return []Instruction{ld64(r, v)}
		}
		var zero []Instruction
		for off := int16(-64); off < 0; off += 8 {
			zero = append(zero, st(SizeDW, R10, off, 0))
		}
		insns := prog(zero, arg(R2, a), arg(R3, b), arg(R4, c), arg(R5, d), callH(id), exit())
		vm, err := New(insns)
		if err != nil {
			t.Skip(err)
		}
		var c0 ctx.Context = ctx.NewSKB(progs.TypeSchedCLS, append([]byte(nil), pkt...))
		if xdp {
			c0 = ctx.NewXDP(append([]byte(nil), pkt...))
		}
		_, _ = vm.RunContext(c0, &ctx.Env{})
	})
}
