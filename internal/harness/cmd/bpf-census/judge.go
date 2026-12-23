package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/kernel"
)

// Results of a program.
const (
	resVerified   = "verified"
	resUnverified = "unverified"
	resRefused    = "refused by the verifier"
	resRefusedNew = "refused by ebpf.New before the verifier"
	resNoMaps     = "maps not built"
	resNotBuilt   = "not built"
	resTimeout    = "timeout"
)

// Values of the cilium_loader column: whether Cilium's loader would load
// the program. Empty for Tetragon.
const (
	loaderLoads = "loads"
	loaderDrops = "drops"
)

// errTimeout stops a worker after a program ran out of time: its walk goes
// on in the background, so the next program needs a fresh process.
type errTimeout struct{ next int }

func (e errTimeout) Error() string { return fmt.Sprintf("timeout; go on from program %d", e.next) }

// errSlot leaves a program array slot unverified: a row judges only its own
// program, and the programs it can tail-call have rows of their own.
var errSlot = fmt.Errorf("%w: a program array slot, judged in its own row", ebpf.ErrNotVerified)

// recorder judges the row's program, own, and notes that ebpf.New got as far
// as asking the verifier about it. Collection.NewVM also makes the programs
// of the program arrays with the same verifier; those are let through
// unverified.
type recorder struct {
	verifier.Checker
	own   []ebpf.Instruction
	asked bool
}

func (r *recorder) Verify(insns []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	if !slices.Equal(insns, r.own) {
		return ebpf.VerifyOutput{}, errSlot
	}
	r.asked = true
	return r.Checker.Verify(insns, in)
}

// Helper IDs that cilium/ebpf rewrites when the kernel lacks
// bpf_probe_read_kernel.
const (
	helperProbeRead          = 4
	helperProbeReadStr       = 45
	helperProbeReadUser      = 112
	helperProbeReadKernel    = 113
	helperProbeReadUserStr   = 114
	helperProbeReadKernelStr = 115
)

// fixupProbeRead turns calls of bpf_probe_read_{kernel,user} into
// bpf_probe_read and those of their _str forms into bpf_probe_read_str, as
// cilium/ebpf does when loading on a kernel without bpf_probe_read_kernel
// (before 5.5). It reports whether it changed anything.
func fixupProbeRead(insns []ebpf.Instruction) bool {
	changed := false
	for i := range insns {
		in := &insns[i]
		if in.Op != ebpf.OpCall || in.Src != ebpf.CallHelper {
			continue
		}
		switch in.Imm {
		case helperProbeReadKernel, helperProbeReadUser:
			in.Imm, changed = helperProbeRead, true
		case helperProbeReadKernelStr, helperProbeReadUserStr:
			in.Imm, changed = helperProbeReadStr, true
		}
	}
	return changed
}

// standIn is the hook a Tetragon generic program is judged at when its
// section names a placeholder: the agent takes the real one from a policy.
var standIn = map[progs.Type]string{progs.TypeLSM: "file_open", progs.TypeTracing: "security_file_open"}

// standInHook returns the stand-in for the program prog: ima_bprm
// reads the argument of its hook as a struct linux_binprm, so it gets a hook
// that has one.
func standInHook(prog string, typ progs.Type) (string, bool) {
	if prog == "ima_bprm" && typ == progs.TypeLSM {
		return "bprm_check_security", true
	}
	hook, ok := standIn[typ]
	return hook, ok
}

// sleepableGate reports why the Tetragon agent never loads the sleepable
// uprobe or USDT program prog on kernel k, or "" when it may. The agent
// leaves these programs out unless a policy needs them, and then refuses the
// policy on a kernel that fails the check:
//   - generic_sleepable_preload(_cleanup), for string arguments: the kfunc
//     bpf_copy_from_user_str must be in the kernel's BTF;
//   - generic_sleepable_offload of a uprobe, for Override and Set actions:
//     the kernel must let a uprobe program write registers (6.18);
//   - generic_sleepable_offload of a USDT probe, for Set actions: 6.1 by
//     version.
func sleepableGate(object, prog string, k bpf.KernelVersion, target *btf.Spec) string {
	switch {
	case strings.HasPrefix(prog, "generic_sleepable_preload"):
		if target == nil || target.Func("bpf_copy_from_user_str") == nil {
			return "no kfunc bpf_copy_from_user_str"
		}
	case prog == "generic_sleepable_offload" && strings.Contains(object, "usdt"):
		if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1}) {
			return "USDT Set actions need 6.1"
		}
	case prog == "generic_sleepable_offload":
		if !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 18}) {
			return "uprobe register writes need 6.18"
		}
	}
	return ""
}

// judge writes a row for each program of j from index from on, and returns
// errTimeout when a program runs out of time.
func judge(w io.Writer, j job, from int, limit time.Duration) error {
	k, err := parseSeries(j.kernel)
	if err != nil {
		return err
	}
	notes := j.notes
	target, err := kernelbtf.Cached(j.kernel)
	if err != nil {
		target = nil
		notes += "; no kernel BTF (" + err.Error() + "): CO-RE not relocated, no kernel BTF for the verifier"
	}
	loader := "" // the cilium_loader column of the next row
	row := func(prog, typ, result, msg, note string) {
		clean := strings.NewReplacer("\t", " ", "\n", " | ").Replace
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", j.source, j.name(), prog, typ, j.kernel, result, clean(msg), clean(note), loader)
	}
	var opts []object.Option
	if target != nil {
		opts = append(opts, object.WithTargetBTF(target))
	}
	cilium := strings.HasPrefix(j.source, "cilium")
	if cilium {
		opts = append(opts, object.WithSectionPrefixes())
	} else {
		// Tetragon links cel_expr_0..7 in at load time.
		stubs := map[string][]ebpf.Instruction{}
		for i := range 8 {
			stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
		}
		opts = append(opts, object.WithFuncs(stubs))
	}
	c, err := object.LoadFile(j.object, opts...)
	if err != nil {
		row("*", "", resNotBuilt, "object: "+err.Error(), notes)
		return nil
	}
	var dropped map[string]uint32
	if cilium {
		if j.load >= 0 {
			l, _ := ciliumProgram(baseName(j.object))
			if err := apply(c, l.loads()[j.load]); err != nil {
				row("*", "", resNotBuilt, "load-time constants: "+err.Error(), notes)
				return nil
			}
		}
		dropped = unloaded(c)
	}
	fixed := map[string]bool{}
	if kernel.Mainline(k).Helper(helperProbeReadKernel) == kernel.Absent {
		for _, p := range c.Programs {
			if p.Instructions != nil && fixupProbeRead(p.Instructions) {
				fixed[p.Name] = true
			}
		}
	}
	base := []ebpf.Option{ebpf.WithKfuncs(ebpf.DefaultKfuncs()), ebpf.WithFeatures(kernel.Mainline(k))}
	var vopts []verifier.Option
	if target != nil {
		kern := ctx.NewKernel(target)
		kern.PerCPU(2)
		if ks, err := c.KernelKsyms(kern); err == nil {
			base = append(base, ks)
		}
		vopts = append(vopts, verifier.WithKernelBTF(target))
	}
	for i := from; i < len(c.Programs); i++ {
		p := c.Programs[i]
		if j.only != nil && !j.only[p.Name] {
			continue
		}
		if j.source == "tetragon" && sleepableGate(j.object, p.Name, k, target) != "" {
			continue
		}
		typ, note := p.Type.String(), notes
		if cilium {
			loader = loaderLoads
			if slot, ok := dropped[p.Name]; ok {
				loader = loaderDrops
				note += fmt.Sprintf("; Cilium's loader drops it: no static tail call in live code reaches slot %d of %s under these constants", slot, callsMap)
			}
		}
		if j.source == "tetragon" && strings.HasPrefix(p.Name, "generic_sleepable_") {
			note += "; loaded only when a policy needs it"
		}
		if fixed[p.Name] {
			note += "; bpf_probe_read_{kernel,user}(_str) calls turned into bpf_probe_read(_str), as cilium/ebpf does before 5.5"
		}
		if p.NoAutoload {
			note += "; '?' section: the loader skips it unless asked"
		}
		if hook, ok := standInHook(p.Name, p.Type); ok && j.source == "tetragon" {
			fn := p.AttachTo
			switch {
			case p.Type == progs.TypeLSM:
				fn = "bpf_lsm_" + fn
			case p.AttachType == progs.AttachTraceIter:
				fn = "bpf_iter_" + fn
			}
			if p.AttachTo == "" || target == nil || target.Func(fn) == nil {
				note += "; attach target " + strconv.Quote(p.AttachTo) + " replaced by " + hook + ", standing in for the policy's hook"
				p.AttachTo = hook
			}
		}
		if p.Instructions == nil {
			row(p.Name, typ, resNotBuilt, "program: "+fmt.Sprint(p.Err), note)
			continue
		}
		rec := &recorder{Checker: verifier.Checker{GPL: true, Options: vopts}, own: p.Instructions}
		type outcome struct {
			vm  *ebpf.VM
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			vm, err := c.NewVM(p.Name, append(base, ebpf.WithVerifier(rec))...)
			done <- outcome{vm, err}
		}()
		select {
		case o := <-done:
			switch {
			case o.err != nil && !rec.asked && (errors.Is(o.err, object.ErrUnsupportedMap) || strings.Contains(o.err.Error(), " uses map ")):
				row(p.Name, typ, resNoMaps, o.err.Error(), note)
			case o.err != nil && !rec.asked:
				row(p.Name, typ, resRefusedNew, o.err.Error(), note)
			case o.err != nil:
				row(p.Name, typ, resRefused, o.err.Error(), note)
			case o.vm.Unverified() != nil:
				row(p.Name, typ, resUnverified, o.vm.Unverified().Error(), note)
			default:
				row(p.Name, typ, resVerified, "", note)
			}
		case <-time.After(limit):
			row(p.Name, typ, resTimeout, fmt.Sprintf("no verdict in %v", limit), note)
			return errTimeout{next: i + 1}
		}
	}
	return nil
}

func baseName(path string) string {
	return path[strings.LastIndexByte(path, '/')+1:]
}
