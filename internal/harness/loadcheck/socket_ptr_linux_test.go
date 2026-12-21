//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// socketPtrField is a pointer field of a socket program's context.
type socketPtrField struct {
	// name is the label of the field in the log: the program type and the
	// field, as in "sk_skb.sk".
	name string

	typ progs.Type

	// loadAttach is the expected_attach_type of the load, and since the
	// first release that has the program type with it.
	loadAttach uint32
	since      bpf.KernelVersion

	// off is the offset of the field in the context.
	off int16

	// packet is set for the skb_data and skb_data_end pair of sock_ops,
	// which are packet pointers: off is skb_data and off+8 skb_data_end.
	packet bool
}

// socketPtrFields are the pointer fields of the socket program types.
var socketPtrFields = []socketPtrField{
	{name: "sk_skb.sk", typ: progs.TypeSKSKB, off: 168},
	{name: "sk_msg.sk", typ: progs.TypeSKMsg, off: 72},
	{name: "sk_reuseport.sk", typ: progs.TypeSKReuseport, off: 40},
	{name: "sk_reuseport.migrating_sk", typ: progs.TypeSKReuseport, off: 48},
	{name: "sk_lookup.sk", typ: progs.TypeSKLookup, loadAttach: uint32(progs.AttachSKLookup),
		since: bpf.KernelVersion{Major: 5, Minor: 9}, off: 0},
	{name: "sock_ops.sk", typ: progs.TypeSockOps, off: 184},
	{name: "sock_ops.skb_data", typ: progs.TypeSockOps, off: 192, packet: true},
}

// socketPtrProbe is one program of the probe: the question it asks the
// verifier and the program, with the maps and the BTF it needs.
type socketPtrProbe struct {
	question string
	insns    []ebpf.Instruction
	maps     []MapSpec
	btf      []byte
}

// TestOracleSocketPointers records what the kernel's verifier does with the
// pointer fields of the socket program contexts: sk_skb.sk, sk_msg.sk,
// sk_reuseport.sk and migrating_sk, sk_lookup.sk, sock_ops.sk and the packet
// pointers skb_data and skb_data_end of sock_ops. For each field it loads one
// small program per question and logs one line per program:
//
//	PROBE<TAB>field<TAB>question<TAB>accept|refuse<TAB>last line of the log
//
// It fails when package verifier accepts a program that the kernel refuses,
// and logs the programs that only the kernel accepts. The questions of a socket pointer are whether it is NULL checked, which
// 4-byte reads and which store the verifier takes through it, whether it
// can be moved, and which helpers take it. The questions of the packet
// pointers are the usual bounds check followed by a byte read or store.
func TestOracleSocketPointers(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	n := 0
	for _, f := range socketPtrFields {
		if !f.since.IsZero() && !k.AtLeast(f.since) {
			t.Logf("%s: the program type needs Linux %v, this is %v", f.name, f.since, k)
			continue
		}
		probes := socketPtrProbes(f)
		for _, p := range probes {
			verdict, last := socketPtrLoad(t, f, p)
			t.Logf("PROBE\t%s\t%s\t%s\t%s", f.name, p.question, verdict, last)
			switch err := socketPtrVerify(f, p, k); {
			case errors.Is(err, verifier.ErrNotImplemented):
				t.Logf("%s, %s: not judged by the verifier: %v", f.name, p.question, err)
			case err == nil && verdict == "refuse":
				t.Errorf("%s, %s: the kernel refuses it (%s), the verifier accepts", f.name, p.question, last)
			case err != nil && verdict == "accept":
				t.Logf("%s, %s: the kernel accepts it, the verifier refuses: %v", f.name, p.question, err)
			}
			n++
		}
	}
	t.Logf("kernel %v: %d programs", k, n)
}

// socketPtrVerify returns the verdict of package verifier on a probe
// program on kernel k.
func socketPtrVerify(f socketPtrField, p socketPtrProbe, k bpf.KernelVersion) error {
	prog := &verifier.Program{Instructions: p.insns, Type: f.typ, AttachType: progs.AttachType(f.loadAttach), GPL: true}
	for _, m := range p.maps {
		prog.Maps = append(prog.Maps, verifier.MapSpec{Name: m.Name, Type: m.Type, KeySize: m.KeySize,
			ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags})
	}
	_, err := verifier.Verify(prog, verifier.WithKernel(k))
	return err
}

// socketPtrLoad loads one probe program and returns the verdict and the
// last line of the verifier's log.
func socketPtrLoad(t *testing.T, f socketPtrField, p socketPtrProbe) (verdict, last string) {
	t.Helper()
	prog, res, err := LoadProgram(ProgramSpec{
		Type: f.typ, AttachType: f.loadAttach, Name: "sockptr",
		Instructions: p.insns, Maps: p.maps, BTF: p.btf,
	}, WithLogLevel(1))
	if err != nil {
		return "refuse", probeOneLine(fmt.Sprintf("load error: %v", err))
	}
	if prog != nil {
		_ = prog.Close()
		return "accept", probeLogLine(res.Log)
	}
	last = probeLogLine(res.Log)
	if last == "" {
		last = res.Errno.Error()
	}
	return "refuse", last
}

// probeLogLine returns the last line of the verifier log that is a message
// and not a statistic ("processed 12 insns ...").
func probeLogLine(log string) string {
	lines := strings.Split(strings.ReplaceAll(log, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		skip := false
		for _, p := range []string{"processed ", "verification time", "stack depth", "max_states_per_insn", "peak_states", "-- END"} {
			if strings.HasPrefix(l, p) {
				skip = true
				break
			}
		}
		if !skip {
			return probeOneLine(l)
		}
	}
	return ""
}

// probeOneLine replaces what would break the tab-separated line of a record.
func probeOneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
}

// socketPtrExit returns 1, a valid verdict for every socket program type.
func socketPtrExit() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit()}
}

// socketPtrSlots counts the instruction slots of insns, which is what a
// jump offset counts.
func socketPtrSlots(insns []ebpf.Instruction) int {
	n := 0
	for _, in := range insns {
		n += in.Slots()
	}
	return n
}

// socketPtrProgram loads the pointer at off into r2, skips body when the
// pointer is NULL if null is set, runs body and returns 1.
func socketPtrProgram(off int16, null bool, body ...ebpf.Instruction) []ebpf.Instruction {
	p := []ebpf.Instruction{ebpf.LdxDW(ebpf.R2, ebpf.R1, off)}
	if null {
		p = append(p, ebpf.JeqImm(ebpf.R2, 0, int16(socketPtrSlots(body))))
	}
	p = append(p, body...)
	return append(p, socketPtrExit()...)
}

// socketPtrProbes lists the programs of a field.
func socketPtrProbes(f socketPtrField) []socketPtrProbe {
	if f.packet {
		return packetPtrProbes(f.off)
	}
	var out []socketPtrProbe
	add := func(question string, null bool, body ...ebpf.Instruction) {
		out = append(out, socketPtrProbe{question: question, insns: socketPtrProgram(f.off, null, body...)})
	}

	// The control returns without using the pointer.
	add("control", false)

	// A 4-byte read of bpf_sock.family, without and with a NULL check.
	add("read4@4/nocheck", false, ebpf.LdxW(ebpf.R3, ebpf.R2, 4))
	add("read4@4/nullcheck", true, ebpf.LdxW(ebpf.R3, ebpf.R2, 4))

	// A 4-byte read at every word of struct bpf_sock, and one past its end.
	for off := int16(0); off <= 76; off += 4 {
		add(fmt.Sprintf("read4@%d", off), true, ebpf.LdxW(ebpf.R3, ebpf.R2, off))
	}
	add("read4@80", true, ebpf.LdxW(ebpf.R3, ebpf.R2, 80))

	// A 4-byte store to bpf_sock.mark.
	add("store4@16", true, ebpf.Mov64Imm(ebpf.R3, 0), ebpf.StxW(ebpf.R2, ebpf.R3, 16))

	// Pointer arithmetic.
	add("add-const", true, ebpf.Add64Imm(ebpf.R2, 8))

	// The helpers that take a socket.
	add("bpf_sk_fullsock", true, ebpf.Mov64Reg(ebpf.R1, ebpf.R2), ebpf.CallImm(ebpf.HelperSkFullsock))
	add("bpf_tcp_sock", true, ebpf.Mov64Reg(ebpf.R1, ebpf.R2), ebpf.CallImm(ebpf.HelperTCPSock))
	add("bpf_sk_release", true, ebpf.Mov64Reg(ebpf.R1, ebpf.R2), ebpf.CallImm(ebpf.HelperSkRelease))

	// bpf_sk_storage_get(map, sk, NULL, 0) on a socket storage map of one
	// integer, whose BTF the program carries.
	b := newBTFBlob()
	intID := b.add("int", kernel.BTFInt, false, 0, 4, 32)
	out = append(out, socketPtrProbe{
		question: "bpf_sk_storage_get",
		insns: socketPtrProgram(f.off, true, ebpf.LdMapFD(ebpf.R1, 0), ebpf.Mov64Imm(ebpf.R3, 0),
			ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(ebpf.HelperSkStorageGet)),
		maps: []MapSpec{{Name: "sockptr_st", Type: maps.TypeSkStorage, KeySize: 4, ValueSize: 4, Flags: 1,
			BTFKey: intID, BTFValue: intID}},
		btf: b.bytes(),
	})
	return out
}

// packetPtrProbes lists the programs of the packet pointers skb_data (at
// off) and skb_data_end (at off+8).
func packetPtrProbes(off int16) []socketPtrProbe {
	load := []ebpf.Instruction{ebpf.LdxDW(ebpf.R2, ebpf.R1, off), ebpf.LdxDW(ebpf.R3, ebpf.R1, off+8)}
	// check proves that one byte at data is inside the packet.
	check := func(body ...ebpf.Instruction) []ebpf.Instruction {
		p := append([]ebpf.Instruction{}, load...)
		p = append(p, ebpf.Mov64Reg(ebpf.R4, ebpf.R2), ebpf.Add64Imm(ebpf.R4, 1),
			ebpf.JgtReg(ebpf.R4, ebpf.R3, int16(socketPtrSlots(body))))
		return append(append(p, body...), socketPtrExit()...)
	}
	unchecked := func(body ...ebpf.Instruction) []ebpf.Instruction {
		return append(append(append([]ebpf.Instruction{}, load...), body...), socketPtrExit()...)
	}
	return []socketPtrProbe{
		{question: "control", insns: unchecked()},
		{question: "read1-inside", insns: check(ebpf.LdxB(ebpf.R5, ebpf.R2, 0))},
		{question: "read1-past-end", insns: check(ebpf.LdxB(ebpf.R5, ebpf.R2, 1))},
		{question: "read1-nocheck", insns: unchecked(ebpf.LdxB(ebpf.R5, ebpf.R2, 0))},
		{question: "store1-inside", insns: check(ebpf.Mov64Imm(ebpf.R5, 0), ebpf.StxB(ebpf.R2, ebpf.R5, 0))},
	}
}
