//go:build linux

package loadcheck

import (
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/since"
)

// helperTypes are the program types a helper is tried in. Between them they
// allow nearly every helper; the tracing, LSM, struct_ops and ext types are
// left out because they need a BTF attach target. The order matters for the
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
	return ProgramSpec{
		Type: pp.typ, AttachType: uint32(pp.attach), Flags: pp.flags,
		Instructions: []ebpf.Instruction{ebpf.CallImm(id), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	}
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
		if classify(rec).State != features.Unknown {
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
		if p.state[progKey(pp.typ)] != features.Absent {
			types = append(types, pp)
		}
	}
	for _, e := range since.Helpers {
		id := int32(e.ID)
		rec, tried, err := p.helperGlobal(helperKey(0, id), id, types)
		if err != nil {
			return err
		}
		v := p.finish(rec)
		p.b.SetHelper(id, v.State)
		if v.State != features.Present {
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
			if tv.State != features.Unknown {
				p.b.SetProgramHelper(pp.typ, id, tv.State)
			}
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
