package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCgroupArray checks the helpers that take a cgroup array, and that
// nothing else does, as TestOracleCgroupArray in the harness shows it.
func TestCgroupArray(t *testing.T) {
	const (
		taskUnder = 37
		skbUnder  = 33
	)
	groups := MapSpec{Name: "groups", Type: maps.TypeCgroupArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	hash := MapSpec{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	task := then0([]ebpf.Instruction{ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(taskUnder)})
	skb := then0([]ebpf.Instruction{ebpf.LdMapFD(r2, 0), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(skbUnder)})
	keyed := func(id int32) []ebpf.Instruction {
		return then0([]ebpf.Instruction{ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.Mov64Reg(r3, r2), ebpf.Mov64Imm(r4, 0), ebpf.LdMapFD(r1, 0), ebpf.CallImm(id)})
	}
	tail := then0([]ebpf.Instruction{ebpf.LdMapFD(r2, 0), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperTailCall)})
	value := then0([]ebpf.Instruction{ebpf.LdMapValue(r1, 0, 0)})
	const cannotUse = "program of this type cannot use helper"
	for _, c := range []oneMap{
		{name: "current task in kprobe on 4.19", kernel: "4.19", typ: progs.TypeKprobe, m: groups, insns: task},
		{name: "current task in kprobe", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: task},
		{name: "current task in tracepoint", kernel: "6.1", typ: progs.TypeTracepoint, m: groups, insns: task},
		{name: "current task in fentry", kernel: "6.1", typ: progs.TypeTracing, attach: progs.AttachTraceFentry, to: "vfs_fn", m: groups, insns: task},
		{name: "current task in tc before 6.18", kernel: "6.12", typ: progs.TypeSchedCLS, m: groups, insns: task, want: cannotUse},
		{name: "current task in tc", kernel: "6.18", typ: progs.TypeSchedCLS, m: groups, insns: task},
		{name: "current task in cgroup_sysctl before 6.12", kernel: "6.6", typ: progs.TypeCgroupSysctl, m: groups, insns: task, want: cannotUse},
		{name: "current task in cgroup_sysctl", kernel: "6.12", typ: progs.TypeCgroupSysctl, m: groups, insns: task},
		{name: "socket of a packet in tc on 4.19", kernel: "4.19", typ: progs.TypeSchedCLS, m: groups, insns: skb},
		{name: "socket of a packet in tc", kernel: "7.4", typ: progs.TypeSchedCLS, m: groups, insns: skb},
		{name: "socket of a packet in kprobe", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: skb, want: cannotUse},
		{name: "current task in a hash", kernel: "7.4", typ: progs.TypeKprobe, m: hash, insns: task, want: "cannot pass map_type 1 into func current_task_under_cgroup#37"},
		{name: "socket of a packet in a hash", kernel: "7.4", typ: progs.TypeSchedCLS, m: hash, insns: skb, want: "cannot pass map_type 1 into func skb_under_cgroup#33"},
		{name: "lookup", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: keyed(ebpf.HelperMapLookupElem), want: "cannot pass map_type 8 into func map_lookup_elem#1"},
		{name: "update", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: keyed(ebpf.HelperMapUpdateElem), want: "cannot pass map_type 8 into func map_update_elem#2"},
		{name: "delete", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: keyed(ebpf.HelperMapDeleteElem), want: "cannot pass map_type 8 into func map_delete_elem#3"},
		{name: "tail call", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: tail, want: "cannot pass map_type 8 into func tail_call#12"},
		{name: "value load", kernel: "7.4", typ: progs.TypeKprobe, m: groups, insns: value, want: "no direct value access support"},
		{name: "sleepable", kernel: "7.4", typ: progs.TypeKprobe, flags: FlagSleepable, m: groups, insns: task, want: "Sleepable programs can only use"},
	} {
		t.Run(c.name, c.run)
	}
}
