package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestIMAHelpers(t *testing.T) {
	type list = []ebpf.Instruction
	const unjudged = "not implemented"
	arg := list{ebpf.LdxDW(r7, r1, 0)}
	via := func(off int16) list { return list{ebpf.LdxDW(r7, r7, off)} }
	move := func(by int32) list { return list{ebpf.Add64Imm(r7, by)} }
	hash := func(id, size int32) list {
		return list{ebpf.Mov64Reg(r1, r7), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -64), ebpf.Mov64Imm(r3, size), ebpf.CallImm(id)}
	}
	file, inode := hash(ebpf.HelperImaFileHash, 64), hash(ebpf.HelperImaInodeHash, 64)
	for _, c := range []struct {
		name, hook string
		insns      list
		want       string

		// on is the release, 7.3 if it is empty.
		on    string
		awake bool
	}{
		{name: "file", hook: "file_open", insns: then0(arg, file)},
		{name: "file on 6.1", hook: "file_open", insns: then0(arg, file), on: "6.1"},
		{name: "file on 5.19", hook: "file_open", insns: then0(arg, file), on: "5.19", want: unjudged},
		{name: "file in a program that may not sleep", hook: "file_open", insns: then0(arg, file), awake: true, want: "might sleep"},
		{name: "file, then the hash", hook: "file_open", insns: then0(arg, file, list{ebpf.LdxDW(r1, r10, -8)})},
		{name: "file, no bytes", hook: "file_open", insns: then0(arg, hash(ebpf.HelperImaFileHash, 0)), want: "R3 invalid zero-sized read"},
		{name: "file, more than the stack", hook: "file_open", insns: then0(arg, hash(ebpf.HelperImaFileHash, 65)), want: "R2"},
		{name: "file moved", hook: "file_open", insns: then0(arg, move(8), file), want: unjudged},
		{name: "file moved back", hook: "file_open", insns: then0(arg, move(8), move(-8), file)},
		{name: "inode for a file", hook: "inode_rename", insns: then0(arg, file), want: unjudged},
		{name: "file for an inode", hook: "file_open", insns: then0(arg, inode), want: unjudged},
		{name: "0", hook: "file_open", insns: then0(list{ebpf.Mov64Imm(r7, 0)}, file), want: "R1 type="},
		{name: "stack", hook: "file_open", insns: then0(list{ebpf.Mov64Reg(r7, r10)}, file), want: "R1 type="},
		{name: "inode", hook: "inode_rename", insns: then0(arg, inode)},
		{name: "inode of a file", hook: "file_open", insns: then0(arg, via(40), inode)},
		{name: "inode of a file on 5.15", hook: "file_open", insns: then0(arg, via(40), inode), on: "5.15"},
		{name: "inode of a file that was moved", hook: "file_open", insns: then0(arg, move(40), via(0), inode)},
		{name: "another inode of a file", hook: "file_open", insns: then0(arg, via(48), inode), want: unjudged},
		{name: "file of a program", hook: "bprm_check_security", insns: then0(arg, via(64), file)},
		{name: "file of a program, checked", hook: "bprm_check_security", insns: then0(arg, via(64), list{ebpf.JeqImm(r7, 0, 5)}, file)},
		{name: "another file of a program", hook: "bprm_check_security", insns: then0(arg, via(56), file), want: unjudged},
		{name: "inode of the file of a program", hook: "bprm_check_security", insns: then0(arg, via(64), via(40), inode), want: unjudged},
		{name: "inode of the file of a program, checked", hook: "bprm_check_security", insns: then0(arg, via(64), list{ebpf.JeqImm(r7, 0, 6)}, via(40), inode)},
		{name: "one path with another file", hook: "bprm_check_security", insns: then0(list{ebpf.Mov64Reg(r6, r1), ebpf.CallImm(ebpf.HelperGetPrandomU32),
			ebpf.LdxDW(r6, r6, 0), ebpf.LdxDW(r7, r6, 64), ebpf.JneImm(r0, 7, 1), ebpf.LdxDW(r7, r6, 56)}, file), want: unjudged},
	} {
		if c.on == "" {
			c.on = "7.3"
		}
		flags := uint32(FlagSleepable)
		if c.awake {
			flags = 0
		}
		t.Run(c.name, oneMap{kernel: c.on, typ: progs.TypeLSM, attach: progs.AttachLSMMAC, to: c.hook, flags: flags,
			m: MapSpec{Name: "a", Type: maps.TypeArray, KeySize: 4, ValueSize: 64, MaxEntries: 1}, insns: c.insns, want: c.want}.run)
	}
}
