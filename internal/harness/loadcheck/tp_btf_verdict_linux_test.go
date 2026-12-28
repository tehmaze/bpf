//go:build linux

package loadcheck

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// tpVerdict loads a tp_btf program on the tracepoint name in the kernel and
// puts it to the verifier. It reports whether the two agree, and counts a
// program that the verifier does not judge under its message.
type tpVerdict struct {
	k        bpf.KernelVersion
	rel      string
	spec     *btf.Spec
	agreed   int
	unjudged map[string]int
}

func newTPVerdict(t *testing.T) *tpVerdict {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
		t.Skipf("tp_btf programs are not judged before Linux 5.10, this is %s", rel)
	}
	spec, err := btf.LoadFile(btf.KernelPath)
	if err != nil {
		t.Skipf("no vmlinux BTF: %v", err)
	}
	return &tpVerdict{k: k, rel: rel, spec: spec, unjudged: map[string]int{}}
}

func (v *tpVerdict) check(t *testing.T, label, name string, insns []ebpf.Instruction, ms []MapSpec) {
	t.Helper()
	id, _, err := VmlinuxAttachID("tp_btf/" + name)
	if err != nil {
		if errors.Is(err, ErrNoAttachTarget) {
			return
		}
		t.Fatal(err)
	}
	p, res, err := LoadProgram(ProgramSpec{Type: ProgTracing, AttachType: uint32(progs.AttachTraceRawTP), AttachBTFID: id,
		Instructions: insns, Maps: ms}, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else {
		why = tailLog(res.Log, 3)
	}
	vp := &verifier.Program{Instructions: insns, Type: progs.TypeTracing, AttachType: progs.AttachTraceRawTP, AttachTo: name, GPL: true}
	for _, m := range ms {
		vp.Maps = append(vp.Maps, verifier.MapSpec{Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries})
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(v.k), verifier.WithKernelBTF(v.spec))
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		msg := err.Error()
		if _, rest, ok := strings.Cut(msg, "not implemented: "); ok {
			msg = rest
		}
		v.unjudged[msg]++
	case (err == nil) != accepts:
		t.Errorf("TPBTF %s %s %s: accepts=%v, the verifier says %v; %s", v.rel, name, label, accepts, errOrOK(err), why)
	default:
		v.agreed++
	}
}

func (v *tpVerdict) report(t *testing.T) {
	msgs := make([]string, 0, len(v.unjudged))
	for m := range v.unjudged {
		msgs = append(msgs, m)
	}
	sort.Strings(msgs)
	n := 0
	for _, m := range msgs {
		n += v.unjudged[m]
		t.Logf("TPBTF %s not judged, %d times: %s", v.rel, v.unjudged[m], m)
	}
	t.Logf("TPBTF %s: %d agreed, %d not judged", v.rel, v.agreed, n)
}

// firstNumber finds a member of the struct id that is a plain integer, and
// returns its offset and size.
func firstNumber(spec *btf.Spec, id uint32, depth int) (int, int, bool) {
	s := spec.Strip(id)
	if s == nil || depth > 4 || s.Kind != btf.KindStruct {
		return 0, 0, false
	}
	for _, m := range s.Members {
		if m.BitfieldSize != 0 || m.Offset%8 != 0 {
			continue
		}
		off, mt := int(m.Offset/8), spec.Strip(m.Type)
		if mt == nil {
			continue
		}
		switch {
		case mt.Kind == btf.KindInt && (mt.Size == 1 || mt.Size == 2 || mt.Size == 4 || mt.Size == 8) && off%int(mt.Size) == 0:
			return off, int(mt.Size), true
		case mt.Kind == btf.KindStruct:
			if in, n, ok := firstNumber(spec, m.Type, depth+1); ok {
				return off + in, n, true
			}
		}
	}
	return 0, 0, false
}

func loadSize(size int, dst, src ebpf.Register, off int16) ebpf.Instruction {
	switch size {
	case 1:
		return ebpf.LdxB(dst, src, off)
	case 2:
		return ebpf.LdxH(dst, src, off)
	case 4:
		return ebpf.LdxW(dst, src, off)
	}
	return ebpf.LdxDW(dst, src, off)
}

// TestTracepointArgsVerdict compares the verifier with the kernel on every
// argument of every tracepoint that the kernel's BTF describes: the load of
// the argument and, for a pointer to a struct, the load of a number through it
// without a null check.
func TestTracepointArgsVerdict(t *testing.T) {
	v := newTPVerdict(t)
	seen := map[string]bool{}
	for i := range v.spec.Types {
		ty := &v.spec.Types[i]
		name, ok := strings.CutPrefix(ty.Name, "btf_trace_")
		if ty.Kind != btf.KindTypedef || !ok || seen[name] {
			continue
		}
		seen[name] = true
		ptr := v.spec.Strip(ty.Ref)
		if ptr == nil || ptr.Kind != btf.KindPtr {
			continue
		}
		proto := v.spec.Strip(ptr.Ref)
		if proto == nil || len(proto.Params) == 0 {
			continue
		}
		for arg, p := range proto.Params[1:] {
			pt := v.spec.Strip(p.Type)
			load := ebpf.LdxDW(ebpf.R2, ebpf.R1, int16(8*arg))
			end := []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
			v.check(t, "load of argument "+strconv.Itoa(arg), name, append([]ebpf.Instruction{load}, end...), nil)
			if pt == nil || pt.Kind != btf.KindPtr {
				continue
			}
			if off, size, ok := firstNumber(v.spec, pt.Ref, 0); ok {
				v.check(t, "read through argument "+strconv.Itoa(arg), name,
					append([]ebpf.Instruction{load, loadSize(size, ebpf.R3, ebpf.R2, int16(off))}, end...), nil)
			}
		}
	}
	v.report(t)
}

// TestTracepointProgramsVerdict compares the verifier with the kernel on small
// tp_btf programs: what they return, the helpers that take their context and
// a null check of an argument.
func TestTracepointProgramsVerdict(t *testing.T) {
	v := newTPVerdict(t)
	const (
		r0  = ebpf.R0
		r1  = ebpf.R1
		r2  = ebpf.R2
		r3  = ebpf.R3
		r4  = ebpf.R4
		r5  = ebpf.R5
		r10 = ebpf.R10
	)
	exit := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	with := func(in ...ebpf.Instruction) []ebpf.Instruction { return append(in, exit...) }
	events := []MapSpec{{Name: "events", Type: maps.TypePerfEventArray, KeySize: 4, ValueSize: 4, MaxEntries: 4}}
	stacks := []MapSpec{{Name: "stacks", Type: maps.TypeStackTrace, KeySize: 4, ValueSize: 64, MaxEntries: 4}}
	for _, c := range []struct {
		name, on string
		insns    []ebpf.Instruction
		maps     []MapSpec
	}{
		{"returns 5", "sched_switch", []ebpf.Instruction{ebpf.Mov64Imm(r0, 5), ebpf.Exit()}, nil},
		{"returns -1", "sched_switch", []ebpf.Instruction{ebpf.Mov64Imm(r0, -1), ebpf.Exit()}, nil},
		{"returns nothing", "sched_switch", []ebpf.Instruction{ebpf.Exit()}, nil},
		{"past the arguments", "sched_switch", with(ebpf.LdxDW(r2, r1, 88)), nil},
		{"half a pointer", "sched_switch", with(ebpf.LdxW(r2, r1, 8)), nil},
		{"inside a slot", "sched_switch", with(ebpf.LdxW(r2, r1, 4)), nil},
		{"stores into the context", "sched_switch", with(ebpf.StDW(r1, 0, 0)), nil},
		{"time", "sched_switch", with(ebpf.CallImm(ebpf.HelperKtimeGetNS)), nil},
		{"current task", "sched_switch", with(ebpf.CallImm(ebpf.HelperGetCurrentTaskBTF)), nil},
		{"event", "sched_switch", with(ebpf.StDW(r10, -8, 0), ebpf.LdMapFD(r2, 0), ebpf.Mov32Imm(r3, -1),
			ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -8), ebpf.Mov64Imm(r5, 8), ebpf.CallImm(ebpf.HelperPerfEventOutput)), events},
		{"stack id", "sched_switch", with(ebpf.LdMapFD(r2, 0), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperGetStackID)), stacks},
		{"null check of a nullable argument", "kfree_skb", with(ebpf.LdxDW(r2, r1, 24), ebpf.JeqImm(r2, 0, 1), ebpf.LdxW(r3, r2, 0)), nil},
		{"number through a nullable argument", "tcp_send_reset", with(ebpf.LdxDW(r2, r1, 0), ebpf.LdxW(r3, r2, 0)), nil},
		{"error number", "signal_generate", with(ebpf.LdxDW(r2, r1, 8), ebpf.LdxW(r3, r2, 0)), nil},
		{"untrusted argument", "neigh_create", with(ebpf.LdxDW(r2, r1, 24), ebpf.LdxW(r3, r2, 0)), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			v.check(t, c.name, c.on, c.insns, c.maps)
		})
	}
	v.report(t)
}
