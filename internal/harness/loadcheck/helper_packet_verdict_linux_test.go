//go:build linux

package loadcheck

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// pktHelper is a helper that reads or fills memory, with one letter per
// argument:
//
//	c  the context
//	m  the map of the helper
//	k  a map key, v a map value (64 bytes)
//	r  memory that the helper reads, w memory that it fills (64 bytes)
//	l  a pointer to eight bytes that the helper fills
//	s  the size of that memory
//	d  a dynptr over a map value
//	0  the number zero
type pktHelper struct {
	name string
	args string

	// key and val are the sizes of the map that m stands for, of type typ.
	typ      maps.Type
	key, val uint32
}

var pktHelpers = []pktHelper{
	{name: "map_lookup_elem", args: "mk", typ: maps.TypeHash, key: 64, val: 64},
	{name: "map_update_elem", args: "mkv0", typ: maps.TypeHash, key: 64, val: 64},
	{name: "map_delete_elem", args: "mk", typ: maps.TypeHash, key: 64, val: 64},
	{name: "map_push_elem", args: "mv0", typ: maps.TypeQueue, val: 64},
	{name: "map_pop_elem", args: "mw", typ: maps.TypeQueue, val: 64},
	{name: "map_peek_elem", args: "mw", typ: maps.TypeQueue, val: 64},
	{name: "map_lookup_percpu_elem", args: "mk0", typ: maps.TypePerCPUHash, key: 64, val: 64},
	{name: "perf_event_output", args: "cm0rs", typ: maps.TypePerfEventArray, key: 4, val: 4},
	{name: "ringbuf_output", args: "mrs0", typ: maps.TypeRingBuf},
	{name: "sk_lookup_tcp", args: "crs00"},
	{name: "sk_lookup_udp", args: "crs00"},
	{name: "skc_lookup_tcp", args: "crs00"},
	{name: "probe_read", args: "ws0"},
	{name: "probe_read_str", args: "ws0"},
	{name: "probe_read_user", args: "ws0"},
	{name: "probe_read_kernel", args: "ws0"},
	{name: "probe_read_user_str", args: "ws0"},
	{name: "probe_read_kernel_str", args: "ws0"},
	{name: "probe_write_user", args: "0rs"},
	{name: "copy_from_user", args: "ws0"},
	{name: "trace_printk", args: "rs000"},
	{name: "get_current_comm", args: "ws"},
	{name: "get_ns_current_pid_tgid", args: "00ws"},
	{name: "skb_store_bytes", args: "c0rs0"},
	{name: "skb_load_bytes", args: "c0ws"},
	{name: "skb_load_bytes_relative", args: "c0ws0"},
	{name: "skb_get_tunnel_key", args: "cws0"},
	{name: "skb_set_tunnel_key", args: "crs0"},
	{name: "skb_get_tunnel_opt", args: "cws"},
	{name: "skb_set_tunnel_opt", args: "crs"},
	{name: "xdp_load_bytes", args: "c0ws"},
	{name: "xdp_store_bytes", args: "c0rs"},
	{name: "fib_lookup", args: "crs0"},
	{name: "check_mtu", args: "c0l00"},
	{name: "csum_diff", args: "rs000"},
	{name: "csum_diff", args: "00rs0"},
	{name: "snprintf", args: "ws000"},
	{name: "strtol", args: "rs0l"},
	{name: "strtoul", args: "rs0l"},
	{name: "sys_bpf", args: "0rs"},
	{name: "btf_find_by_name_kind", args: "rs00"},
	{name: "kallsyms_lookup_name", args: "rs0l"},
	{name: "get_stack", args: "cws0"},
	{name: "dynptr_read", args: "wsd00"},
	{name: "dynptr_write", args: "d0rs0"},
}

// pktEnvs are the program types that have pointers to packet memory.
func pktEnvs() []*cilEnv {
	var out []*cilEnv
	for _, e := range cilEnvs {
		if e.pkt() {
			out = append(out, e)
		}
	}
	return append(out, &cilEnv{name: "sk_reuseport", typ: progs.TypeSKReuseport, data: 0, end: 8})
}

// pktCall builds the call of h with every memory argument on the stack, and
// the one at index pkt in packet memory; a negative index leaves them all on
// the stack.
func pktCall(h pktHelper, id int32, pkt int) *cilCall {
	c := &cilCall{helper: id}
	c.pre = func(b *cilB) {
		for o := int16(-192); o < 0; o += 8 {
			b.emit(ebpf.StDW(cR10, o, 0))
		}
		if pkt >= 0 {
			cilPacketPtr(64)(b)
			b.emit(ebpf.Mov64Reg(cR9, cR7))
		}
	}
	size := int64(64)
	switch h.name {
	case "sk_lookup_tcp", "sk_lookup_udp", "skc_lookup_tcp":
		// The memory is an address and two ports of IPv4, and a socket
		// that the helper finds must be given back.
		size = 12
		c.post = func(b *cilB) {
			b.exitIf(ebpf.JeqImm(cR0, 0, 0))
			b.emit(ebpf.Mov64Reg(cR1, cR0), ebpf.CallImm(ebpf.HelperSkRelease))
		}
	}
	for i, k := range h.args {
		a := cilImm("0", 0)
		switch k {
		case 'c':
			a = cilCtx()
		case 'm':
			a = &cilArg{name: "map", set: func(b *cilB, dst ebpf.Register) { b.emit(ebpf.LdMapFD(dst, 1)) }}
		case 's':
			a = cilImm("size", size)
		case 'd':
			a = cilStack("dynptr", -208, func(b *cilB) {
				cilMapValue(false)(b)
				b.emit(ebpf.Mov64Reg(cR1, cR7), ebpf.Mov64Imm(cR2, 64), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Reg(cR4, cR10),
					ebpf.Add64Imm(cR4, -208), ebpf.CallImm(ebpf.HelperDynptrFromMem))
			})
		case 'k', 'v', 'r', 'w', 'l':
			a = cilStack("stack", int32(-64*(i%3+1)), nil)
			if i == pkt {
				a = cilReg("packet", cR9, nil)
			}
		}
		c.args[i] = a
	}
	return c
}

// TestOracleHelperPacketArguments gives every helper that takes memory a
// pointer to packet memory, one argument at a time, in every program type
// that has such pointers: some helpers work on packets and others refuse
// them, whether they read or write. The call with all of its memory on the
// stack shows whether the program type has the helper at all.
//
// The lines start with CILH and the helper, as those of the other cases do.
func TestOracleHelperPacketArguments(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	for _, h := range pktHelpers {
		id := helperNamed(t, h.name)
		m := []MapSpec{cilArrayMap}
		if h.typ != 0 {
			s := MapSpec{Name: "m", Type: h.typ, KeySize: h.key, ValueSize: h.val, MaxEntries: 4}
			if h.typ == maps.TypeRingBuf {
				s.MaxEntries = 1 << 16
			}
			m = append(m, s)
		}
		for _, e := range pktEnvs() {
			for i := -1; i < len(h.args); i++ {
				where := "stack"
				if i >= 0 {
					switch h.args[i] {
					case 'k', 'v', 'r', 'w', 'l':
					default:
						continue
					}
					where = fmt.Sprintf("packet in R%d (%c)", i+1, h.args[i])
				}
				insns, err := cilProgram(e, pktCall(h, id, i))
				if err != nil {
					t.Fatal(err)
				}
				c := cilCase{helper: h.name, name: where + " " + e.name, env: e, license: "GPL", maps: m, insns: insns}
				t.Run(h.name+" "+c.name, func(t *testing.T) { cilCheck(t, k, rel, c) })
			}
		}
	}
}

// helperNamed returns the ID of the helper called name.
func helperNamed(t *testing.T, name string) int32 {
	t.Helper()
	for id := int32(1); id < 1000; id++ {
		if n, ok := ebpf.HelperName(id); ok && n == name {
			return id
		}
	}
	t.Fatalf("no helper called %s", name)
	return 0
}

// TestOracleCopyFromUserInAnyType calls bpf_copy_from_user, which may sleep,
// in a program of every type that did not ask to sleep.
func TestOracleCopyFromUserInAnyType(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	for _, e := range cilEnvs {
		insns, err := cilProgram(e, pktCall(pktHelper{name: "copy_from_user", args: "ws0"}, ebpf.HelperCopyFromUser, -1))
		if err != nil {
			t.Fatal(err)
		}
		c := cilCase{helper: "copy_from_user", name: "in " + e.name, env: e, license: "GPL", insns: insns}
		t.Run(c.name, func(t *testing.T) { cilCheck(t, k, rel, c) })
	}
}

// TestOracleConstantArrayKey reads the result of an array lookup without a
// check for NULL. From Linux 6.18 that is right when the key is a constant
// below the size of the array, which depends on how the program wrote it.
func TestOracleConstantArrayKey(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	set := func(v int32) ebpf.Instruction { return ebpf.Mov64Imm(cR7, v) }
	for _, c := range []struct {
		name  string
		key   int32
		store []ebpf.Instruction
	}{
		{"word 0", -8, []ebpf.Instruction{ebpf.StW(cR10, -8, 0)}},
		{"word 0 in the upper half", -4, []ebpf.Instruction{ebpf.StW(cR10, -4, 0)}},
		{"word 1 out of range", -8, []ebpf.Instruction{ebpf.StW(cR10, -8, 1)}},
		{"word 0 from a register", -8, []ebpf.Instruction{set(0), ebpf.StxW(cR10, cR7, -8)}},
		{"word 0 from a register in the upper half", -4, []ebpf.Instruction{set(0), ebpf.StxW(cR10, cR7, -4)}},
		{"double word 0", -8, []ebpf.Instruction{ebpf.StDW(cR10, -8, 0)}},
		{"double word 0, upper half", -4, []ebpf.Instruction{ebpf.StDW(cR10, -8, 0)}},
		{"double word 0 from a register", -8, []ebpf.Instruction{set(0), ebpf.StxDW(cR10, cR7, -8)}},
		{"double word 0 in the second slot, upper half", -12, []ebpf.Instruction{ebpf.StDW(cR10, -8, 0), ebpf.StDW(cR10, -16, 0)}},
		{"double word 0 from a register, upper half", -4, []ebpf.Instruction{set(0), ebpf.StxDW(cR10, cR7, -8)}},
		{"double word 1, upper half", -4, []ebpf.Instruction{ebpf.StDW(cR10, -8, 1)}},
		{"word 0 in the upper half over a double word 1", -4, []ebpf.Instruction{ebpf.StDW(cR10, -8, 1), ebpf.StW(cR10, -4, 0)}},
		{"one byte 1 over a double word 0, upper half", -4, []ebpf.Instruction{ebpf.StDW(cR10, -8, 0), ebpf.StB(cR10, -2, 1)}},
		{"a byte below a double word 0, upper half", -4, []ebpf.Instruction{ebpf.StDW(cR10, -8, 0), ebpf.StB(cR10, -8, 1)}},
		{"a byte above a word 0", -8, []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StB(cR10, -3, 1)}},
		{"word 0 twice", -8, []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StW(cR10, -4, 0)}},
		{"word 0 twice, upper half", -4, []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StW(cR10, -4, 0)}},
		{"four bytes 0 in the upper half", -4, []ebpf.Instruction{ebpf.StB(cR10, -4, 0), ebpf.StB(cR10, -3, 0), ebpf.StB(cR10, -2, 0), ebpf.StB(cR10, -1, 0)}},
		{"two half words 0", -8, []ebpf.Instruction{ebpf.StH(cR10, -8, 0), ebpf.StH(cR10, -6, 0)}},
		{"two half words 0 in the upper half", -4, []ebpf.Instruction{ebpf.StH(cR10, -4, 0), ebpf.StH(cR10, -2, 0)}},
		{"half word 0 and half word 1", -8, []ebpf.Instruction{ebpf.StH(cR10, -8, 0), ebpf.StH(cR10, -6, 1)}},
		{"four bytes 0", -8, []ebpf.Instruction{ebpf.StB(cR10, -8, 0), ebpf.StB(cR10, -7, 0), ebpf.StB(cR10, -6, 0), ebpf.StB(cR10, -5, 0)}},
		{"word 0 over a double word 1", -8, []ebpf.Instruction{ebpf.StDW(cR10, -8, 1), ebpf.StW(cR10, -8, 0)}},
		{"one byte 0 over a word 0", -8, []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StB(cR10, -8, 0)}},
		{"one byte 1 over a word 0", -8, []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StB(cR10, -8, 1)}},
		{"two words, key across", -6, []ebpf.Instruction{ebpf.StW(cR10, -8, 0), ebpf.StW(cR10, -4, 0)}},
	} {
		in := append(c.store, ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, c.key),
			ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.LdxB(cR0, cR0, 0), ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
		t.Run(c.name, func(t *testing.T) {
			cilCheck(t, k, rel, cilCase{helper: "map_lookup_elem", name: c.name, env: cilEnvNamed("socket_filter"), license: "GPL",
				maps: []MapSpec{cilArrayMap}, insns: in})
		})
	}
}
