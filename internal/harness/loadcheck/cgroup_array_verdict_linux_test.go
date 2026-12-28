//go:build linux

package loadcheck

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// TestOracleCgroupArray loads the helpers that take a cgroup array in a
// program of each type, and other uses of such a map.
func TestOracleCgroupArray(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	vmlinux, err := btf.LoadKernel()
	if err != nil {
		t.Logf("no kernel BTF: %v", err)
		vmlinux = nil
	}
	type list = []ebpf.Instruction
	const (
		taskUnder = 37
		skbUnder  = 33
	)
	groups := MapSpec{Name: "groups", Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 2}
	ret1 := list{ebpf.Mov64Imm(cR0, 1), ebpf.Exit()}
	join := func(parts ...list) (out list) {
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	task := join(list{ebpf.LdMapFD(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(taskUnder)}, ret1)
	skb := join(list{ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(skbUnder)}, ret1)

	for _, p := range plainTypes {
		traceProbe{name: p.typ.String() + "; current task", typ: p.typ, attach: p.attach, insns: task, maps: []MapSpec{groups}}.check(t, k, rel, nil)
		traceProbe{name: p.typ.String() + "; socket of a packet", typ: p.typ, attach: p.attach, insns: skb, maps: []MapSpec{groups}}.check(t, k, rel, nil)
	}

	if vmlinux != nil {
		for _, h := range []struct {
			name   string
			typ    progs.Type
			attach progs.AttachType
			target string
		}{
			{"fentry", progs.TypeTracing, progs.AttachTraceFentry, "security_file_open"},
			{"fexit", progs.TypeTracing, progs.AttachTraceFexit, "security_file_open"},
			{"lsm", progs.TypeLSM, progs.AttachLSMMAC, "file_open"},
		} {
			zero := list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}
			traceProbe{name: h.name + "; current task", typ: h.typ, attach: h.attach, target: h.target,
				insns: join(task[:len(task)-2], zero), maps: []MapSpec{groups}}.check(t, k, rel, vmlinux)
			traceProbe{name: h.name + "; socket of a packet", typ: h.typ, attach: h.attach, target: h.target,
				insns: join(skb[:len(skb)-2], zero), maps: []MapSpec{groups}}.check(t, k, rel, vmlinux)
		}
	}

	key := list{ebpf.StDW(cR10, -8, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -8), ebpf.Mov64Reg(cR3, cR2), ebpf.Mov64Imm(cR4, 0), ebpf.LdMapFD(cR1, 0)}
	others := []struct {
		name  string
		insns list
	}{
		{"map_lookup_elem", join(key, list{ebpf.CallImm(ebpf.HelperMapLookupElem)}, ret1)},
		{"map_update_elem", join(key, list{ebpf.CallImm(ebpf.HelperMapUpdateElem)}, ret1)},
		{"map_delete_elem", join(key, list{ebpf.CallImm(ebpf.HelperMapDeleteElem)}, ret1)},
		{"tail_call", join(list{ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperTailCall)}, ret1)},
		{"perf_event_read", join(list{ebpf.LdMapFD(cR1, 0), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(22)}, ret1)},
		{"perf_event_output", join(list{ebpf.StDW(cR10, -8, 0), ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.Mov64Reg(cR4, cR10), ebpf.Add64Imm(cR4, -8), ebpf.Mov64Imm(cR5, 8), ebpf.CallImm(25)}, ret1)},
		{"get_stackid", join(list{ebpf.LdMapFD(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(27)}, ret1)},
		{"value load", join(list{ebpf.LdMapValue(cR1, 0, 0)}, ret1)},
	}
	for _, o := range others {
		traceProbe{name: "kprobe; " + o.name + " of a cgroup array", typ: progs.TypeKprobe, insns: o.insns, maps: []MapSpec{groups}}.check(t, k, rel, nil)
	}
	for _, m := range []MapSpec{
		{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		{Name: "array", Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		{Name: "prog_array", Type: maps.TypeProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		{Name: "perf", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
	} {
		traceProbe{name: "kprobe; current task in " + m.Name, typ: progs.TypeKprobe, insns: task, maps: []MapSpec{m}}.check(t, k, rel, nil)
		traceProbe{name: "sched_cls; socket of a packet in " + m.Name, typ: progs.TypeSchedCLS, insns: skb, maps: []MapSpec{m}}.check(t, k, rel, nil)
	}

	traceProbe{name: "kprobe; current task, sleepable", typ: progs.TypeKprobe, flags: verifier.FlagSleepable,
		insns: task, maps: []MapSpec{groups}}.check(t, k, rel, nil)

	inner := groups
	outer := MapSpec{Name: "outer", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, Inner: &inner}
	if _, err := LoadEBPF(ProgramSpec{Type: progs.TypeKprobe, License: "GPL", Maps: []MapSpec{outer}, Instructions: list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}}); err != nil {
		t.Logf("CILH trace %s [array of cgroup arrays] not created: %v", rel, err)
	} else {
		traceProbe{name: "kprobe; current task in an inner cgroup array", typ: progs.TypeKprobe, maps: []MapSpec{outer},
			insns: join(list{ebpf.StW(cR10, -4, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.LdMapFD(cR1, 0),
				ebpf.CallImm(ebpf.HelperMapLookupElem), ebpf.JneImm(cR0, 0, 1), ebpf.Exit(),
				ebpf.Mov64Reg(cR1, cR0), ebpf.Mov64Imm(cR2, 0), ebpf.CallImm(taskUnder)}, ret1)}.check(t, k, rel, nil)
	}
	// Whether the array of maps can be made at all.
	_, err = maps.New(maps.Spec{Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1,
		Inner: &maps.Spec{Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 2}})
	t.Logf("CILH trace %s [array of cgroup arrays] maps: %v", rel, errOrOK(err))

	for _, c := range []struct {
		name string
		spec MapSpec
	}{
		{"plain", groups},
		{"value of 8", MapSpec{Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 8, MaxEntries: 2}},
		{"key of 8", MapSpec{Type: maps.TypeCgroupArray, KeySize: 8, ValueSize: 4, MaxEntries: 2}},
		{"no entries", MapSpec{Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4}},
		{"read-only for programs", MapSpec{Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 2, Flags: maps.FlagRdonlyProg}},
		{"write-only for programs", MapSpec{Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 2, Flags: maps.FlagWronlyProg}},
	} {
		c.spec.Name = "groups"
		_, kerr := LoadEBPF(ProgramSpec{Type: progs.TypeKprobe, License: "GPL", Maps: []MapSpec{c.spec}, Instructions: list{ebpf.Mov64Imm(cR0, 0), ebpf.Exit()}})
		_, err := maps.New(maps.Spec{Type: c.spec.Type, KeySize: c.spec.KeySize, ValueSize: c.spec.ValueSize, MaxEntries: c.spec.MaxEntries, Flags: c.spec.Flags})
		if (kerr == nil) != (err == nil) && !errors.Is(err, maps.ErrUnsupportedType) {
			t.Errorf("create %s: the kernel says %v, maps.New %v", c.name, errOrOK(kerr), errOrOK(err))
		}
		t.Logf("CILH trace %s [create %s] kernel: %v; maps: %v", rel, c.name, errOrOK(kerr), errOrOK(err))
	}
}
