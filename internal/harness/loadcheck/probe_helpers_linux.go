//go:build linux

package loadcheck

import (
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// helperTypes are the program types a helper is tried in. Between them they
// allow nearly every helper; the tracing, LSM, struct_ops and ext types are
// left out because they need a BTF attach target (targetedProbes covers
// tracing and LSM). The order matters for the
// global probe: it stops at the first type that decides, so the types most
// helpers are allowed in come first.
func helperTypes() []progProbe {
	order := []progs.Type{
		progs.TypeSocketFilter, progs.TypeSchedCLS, progs.TypeXDP, progs.TypeKprobe, progs.TypeTracepoint,
		progs.TypePerfEvent, progs.TypeRawTracepoint, progs.TypeCgroupSKB, progs.TypeCgroupSock,
		progs.TypeCgroupSockAddr, progs.TypeCgroupSockopt, progs.TypeCgroupSysctl, progs.TypeCgroupDevice,
		progs.TypeSockOps, progs.TypeSKSKB, progs.TypeSKMsg, progs.TypeSKReuseport, progs.TypeSKLookup,
		progs.TypeFlowDissector, progs.TypeLWTIn, progs.TypeLWTOut, progs.TypeLWTXmit, progs.TypeLWTSeg6Local,
		progs.TypeLircMode2, progs.TypeSyscall, progs.TypeNetfilter, progs.TypeSchedACT,
		progs.TypeRawTracepointWritable,
	}
	var out []progProbe
	for _, t := range order {
		for _, pp := range progProbes {
			if pp.typ == t {
				out = append(out, pp)
			}
		}
	}
	return out
}

// helperSpec is the program that calls a helper with garbage arguments: the
// verifier looks at the call, and either refuses the helper or the
// arguments.
func helperSpec(pp progProbe, id int32) ProgramSpec {
	return targetedHelperSpec(pp, 0, id)
}

// targetedHelperSpec is helperSpec for a program that attaches to the BTF
// type attachID.
func targetedHelperSpec(pp progProbe, attachID uint32, id int32) ProgramSpec {
	return ProgramSpec{
		Type: pp.typ, AttachType: uint32(pp.attach), Flags: pp.flags, AttachBTFID: attachID,
		Instructions: []ebpf.Instruction{ebpf.CallImm(id), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	}
}

// targetedProbe is a program type that needs a BTF attach target, as a
// section names it: the helpers it allows are probed with a program that
// attaches to that target. Their records are keyed by name, because fentry,
// fexit and tp_btf are one program type; the feature set, which keys helpers
// by program type, does not get them.
type targetedProbe struct {
	name    string
	section string
	probe   progProbe
}

// targetedProbes are the attach-target types whose helpers are probed. Each
// target is in every kernel that has vmlinux BTF and the type:
// bpf_fentry_test1 is the function that BPF_PROG_TEST_RUN calls for
// fentry and fexit programs.
var targetedProbes = []targetedProbe{
	{"fentry", "fentry/bpf_fentry_test1", progProbe{progs.TypeTracing, progs.AttachTraceFentry, 0}},
	{"fexit", "fexit/bpf_fentry_test1", progProbe{progs.TypeTracing, progs.AttachTraceFexit, 0}},
	{"tp_btf", "tp_btf/sched_switch", progProbe{progs.TypeTracing, progs.AttachTraceRawTP, 0}},
	{"lsm", "lsm/file_open", progProbe{progs.TypeLSM, progs.AttachLSMMAC, 0}},
}

// targetedHelperKey names a helper for a targeted probe.
func targetedHelperKey(name string, id int32) string {
	return "helper:" + name + tableKey("helper", since.Helpers, int64(id))[len("helper"):]
}

// resolvedProbe is a targeted probe with its attach target found.
type resolvedProbe struct {
	targetedProbe
	attachID uint32
}

// resolveTargets returns the targeted probes whose program type the kernel
// has and whose target its vmlinux BTF describes.
func (p *prober) resolveTargets() []resolvedProbe {
	var out []resolvedProbe
	for _, tp := range targetedProbes {
		if p.state[progKey(tp.probe.typ)] != kernel.Present {
			continue
		}
		id, ok, err := VmlinuxAttachID(tp.section)
		if err != nil || !ok {
			continue
		}
		out = append(out, resolvedProbe{tp, id})
	}
	return out
}

// helperKey names a helper, for one program type when typ is not zero.
func helperKey(typ progs.Type, id int32) string {
	name := tableKey("helper", since.Helpers, int64(id))
	if typ == 0 {
		return name
	}
	t := tableKey("prog", since.ProgTypes, int64(typ))[len("prog:"):]
	return "helper:" + t + name[len("helper"):]
}

// helperGlobal finds out whether the kernel has a helper ID: from the first
// program type whose verifier gets to the call and says something. It returns
// the record of the probe, with the attempts up to the deciding one, and the
// same attempts by type for the per-type probes.
func (p *prober) helperGlobal(key string, id int32, types []progProbe) (probeRecord, map[progs.Type]probeObs, error) {
	tried := map[progs.Type]probeObs{}
	rec := probeRecord{Key: key, Kind: kindHelper}
	for _, pp := range types {
		o, err := p.loadObs(helperSpec(pp, id))
		if err != nil {
			return rec, nil, err
		}
		tried[pp.typ] = o
		rec.Obs = append(rec.Obs, namedObs{pp.typ.String(), o})
		if classify(rec).State != kernel.Unknown {
			break
		}
	}
	return rec, tried, nil
}

// probeHelpers finds out which helpers the kernel has and which program
// types may call each of them.
func (p *prober) probeHelpers() error {
	var types []progProbe
	for _, pp := range helperTypes() {
		if p.state[progKey(pp.typ)] != kernel.Absent {
			types = append(types, pp)
		}
	}
	targets := p.resolveTargets()
	for _, e := range since.Helpers {
		id := int32(e.ID)
		rec, tried, err := p.helperGlobal(helperKey(0, id), id, types)
		if err != nil {
			return err
		}
		v := p.finish(rec)
		p.b.SetHelper(id, v.State)
		if v.State != kernel.Present {
			continue
		}
		for _, pp := range types {
			o, ok := tried[pp.typ]
			if !ok {
				if o, err = p.loadObs(helperSpec(pp, id)); err != nil {
					return err
				}
			}
			tv := p.finish(probeRecord{
				Key: helperKey(pp.typ, id), Kind: kindHelperTyp,
				Obs: []namedObs{{"probe", o}},
			})
			if tv.State != kernel.Unknown {
				p.b.SetProgramHelper(pp.typ, id, tv.State)
			}
		}
		for _, rp := range targets {
			o, err := p.loadObs(targetedHelperSpec(rp.probe, rp.attachID, id))
			if err != nil {
				return err
			}
			p.finish(probeRecord{
				Key: targetedHelperKey(rp.name, id), Kind: kindHelperTyp,
				Obs: []namedObs{{"probe", o}},
			})
		}
	}
	// An ID no kernel has.
	rec, _, err := p.helperGlobal("helper:99999", 99999, types)
	if err != nil {
		return err
	}
	p.canary(rec)
	return nil
}
