package verifier

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// oneMap is a program with one map and the part of its rejection message to
// expect: "" for accepted, "not implemented" for not judged.
type oneMap struct {
	name   string
	kernel string
	typ    progs.Type
	attach progs.AttachType
	to     string
	flags  uint32
	m      MapSpec
	insns  []ebpf.Instruction
	want   string
}

func (c oneMap) run(t *testing.T) {
	t.Helper()
	p := &Program{Instructions: c.insns, Type: c.typ, AttachType: c.attach, AttachTo: c.to, GPL: true, Flags: c.flags, Maps: []MapSpec{c.m}}
	_, err := Verify(p, WithKernel(kernelOf(t, c.kernel)), WithKernelBTF(kernelBTF()))
	switch {
	case c.want == "":
		if err != nil {
			t.Errorf("want accepted, got %v", err)
		}
	case err == nil:
		t.Errorf("accepted, want %q", c.want)
	case !strings.Contains(err.Error(), c.want):
		t.Errorf("got %q, want %q", err, c.want)
	case errors.Is(err, ErrNotImplemented) != (c.want == "not implemented"):
		t.Errorf("got %v, want %q", err, c.want)
	}
}

// then0 is the instructions of the parts, with return 0 after them.
func then0(parts ...[]ebpf.Instruction) []ebpf.Instruction {
	var out []ebpf.Instruction
	for _, p := range parts {
		out = append(out, p...)
	}
	return append(out, ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}

// TestMapHelperTypes checks which map types the helpers that look up and
// change elements take, as TestOracleMapHelperTypes in the harness shows it.
func TestMapHelperTypes(t *testing.T) {
	keyed := []maps.Type{maps.TypeHash, maps.TypeArray, maps.TypePerCPUHash, maps.TypePerCPUArray, maps.TypeLRUHash, maps.TypeLRUPerCPUHash, maps.TypeLPMTrie}
	takes := map[string][]maps.Type{
		"map_lookup_elem": append([]maps.Type{maps.TypeDevMap, maps.TypeDevMapHash, maps.TypeXSKMap}, keyed...),
		"map_update_elem": keyed,
		"map_delete_elem": keyed,
		"map_push_elem":   {maps.TypeQueue, maps.TypeStack, maps.TypeBloomFilter},
		"map_peek_elem":   {maps.TypeQueue, maps.TypeStack, maps.TypeBloomFilter},
		"map_pop_elem":    {maps.TypeQueue, maps.TypeStack},
		"map_lookup_percpu_elem": {
			maps.TypePerCPUArray, maps.TypePerCPUHash, maps.TypeLRUPerCPUHash,
		},
	}
	probed := append([]maps.Type{
		maps.TypeProgArray, maps.TypePerfEventArray, maps.TypeStackTrace, maps.TypeCgroupArray, maps.TypeDevMap, maps.TypeDevMapHash, maps.TypeCPUMap,
		maps.TypeXSKMap, maps.TypeReusePortSockArray, maps.TypeQueue, maps.TypeStack, maps.TypeBloomFilter, maps.TypeRingBuf, maps.TypeUserRingBuf,
		maps.TypeSkStorage, maps.TypeInodeStorage, maps.TypeTaskStorage, maps.TypeCgrpStorage,
	}, keyed...)
	for helper, ok := range takes {
		for _, typ := range probed {
			want := false
			for _, o := range ok {
				want = want || o == typ
			}
			if got := mapAllowed(helper, typ); got != want {
				t.Errorf("%s in a map of type %v: allowed %v, want %v", helper, typ, got, want)
			}
		}
	}
	hash := func(m MapSpec, id int32) []ebpf.Instruction {
		return then0([]ebpf.Instruction{ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.Mov64Reg(r3, r2), ebpf.Mov64Imm(r4, 0), ebpf.LdMapFD(r1, 0), ebpf.CallImm(id)})
	}
	xsk := MapSpec{Name: "x", Type: maps.TypeXSKMap, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	socks := MapSpec{Name: "s", Type: maps.TypeSockMap, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	del := hash(socks, ebpf.HelperMapDeleteElem)
	for _, c := range []oneMap{
		{name: "xskmap lookup on 4.19", kernel: "4.19", typ: progs.TypeXDP, m: xsk, insns: hash(xsk, ebpf.HelperMapLookupElem), want: "cannot pass map_type 17"},
		{name: "xskmap lookup on 5.4", kernel: "5.4", typ: progs.TypeXDP, m: xsk, insns: hash(xsk, ebpf.HelperMapLookupElem)},
		{name: "number in a socket map", kernel: "6.6", typ: progs.TypeXDP, m: socks, insns: hash(socks, ebpf.HelperMapUpdateElem), want: "R3 type=fp"},
		{name: "delete from tc on 7.2", kernel: "7.2", typ: progs.TypeSchedCLS, m: socks, insns: del},
		{name: "delete from tc on 7.3", kernel: "7.3", typ: progs.TypeSchedCLS, m: socks, insns: del, want: "cannot pass map_type 15"},
		{name: "delete from a cgroup program on 5.4", kernel: "5.4", typ: progs.TypeCgroupSKB, m: socks, insns: del},
		{name: "delete from a cgroup program on 5.10", kernel: "5.10", typ: progs.TypeCgroupSKB, m: socks, insns: del, want: "cannot pass map_type 15"},
	} {
		t.Run(c.name, c.run)
	}
}

// TestSleepableTypes checks the first release that takes a sleepable program
// of each type.
func TestSleepableTypes(t *testing.T) {
	const never, first = "", "5.10"
	refused, unjudged := "cannot be sleepable", "not implemented"
	for _, c := range []struct {
		typ  progs.Type
		want map[string]string
	}{
		{progs.TypeSocketFilter, map[string]string{first: refused, "7.3": refused}},
		{progs.TypeXDP, map[string]string{first: refused, "7.3": refused}},
		{progs.TypeKprobe, map[string]string{first: refused, "5.15": refused, "5.19": unjudged, "6.1": never, "7.3": never}},
		{progs.TypeTracepoint, map[string]string{first: refused, "7.0": refused, "7.1": never}},
		{progs.TypeRawTracepoint, map[string]string{first: refused, "7.0": refused, "7.1": never}},
	} {
		for kernel, want := range c.want {
			t.Run(fmt.Sprintf("%v on %s", c.typ, kernel), oneMap{kernel: kernel, typ: c.typ, flags: FlagSleepable,
				insns: []ebpf.Instruction{ebpf.Mov64Imm(r0, 1), ebpf.Exit()}, want: want}.run)
		}
	}
}
