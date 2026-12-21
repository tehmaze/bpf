package object

import (
	"debug/elf"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestArenaGlobals loads arena.c: its __arena variables (4 + 5000 bytes, two
// pages) go in the last two of the arena's four pages, and the loads of
// their addresses become map value loads of the arena at that offset.
func TestArenaGlobals(t *testing.T) {
	eachObjectEndian(t, func(t *testing.T, endian string) {
		path := objectDir + "/arena." + endian + ".o"
		c, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		mi := -1
		for i, m := range c.Maps {
			if m.Name == "arena" {
				mi = i
			}
		}
		if mi < 0 {
			t.Fatal("no arena map")
		}
		m := c.Maps[mi]
		if m.Type != maps.TypeArena || m.InitOffset != 2*arenaPage || len(m.Init) < 5004 {
			t.Fatalf("arena: type %v, InitOffset %d, %d bytes of Init", m.Type, m.InitOffset, len(m.Init))
		}

		f, err := elf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		syms, err := f.Symbols()
		if err != nil {
			t.Fatal(err)
		}
		value := map[string]uint64{}
		for _, s := range syms {
			value[s.Name] = s.Value
		}
		if got := c.ByteOrder.Uint32(m.Init[value["arena_counter"]:]); got != 7 {
			t.Errorf("arena_counter is %d in Init, want 7", got)
		}

		p := c.Program("arena_read")
		if p == nil || p.Err != nil {
			t.Fatalf("arena_read: %+v", p)
		}
		// arena_buf is loaded first, then arena_counter.
		want := []uint64{value["arena_buf"], value["arena_counter"]}
		var got []uint64
		for _, in := range p.Instructions {
			if in.Op != ebpf.OpLdImm64 {
				continue
			}
			if in.Src != ebpf.PseudoMapValue || int(in.Imm) != mi || uint32(in.Imm64) != uint32(mi) {
				t.Fatalf("arena_read: %v is not a value load of map %d", in, mi)
			}
			got = append(got, in.Imm64>>32)
		}
		if len(got) != 2 || got[0] != m.InitOffset+want[0] || got[1] != m.InitOffset+want[1] {
			t.Errorf("arena_read: offsets %v, want %d + %v", got, m.InitOffset, want)
		}
		if len(p.Maps) != 1 || p.Maps[0] != mi {
			t.Errorf("arena_read: maps %v, want [%d]", p.Maps, mi)
		}
	})
}
