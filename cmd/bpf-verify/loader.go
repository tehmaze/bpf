package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// setAttachTargets sets what programs of c attach to from the values of
// -attach, each PROGRAM=TARGET.
func setAttachTargets(c *object.Collection, values []string) error {
	done := map[string]bool{}

	for _, s := range values {
		name, attachTo, _ := strings.Cut(s, "=")
		if name == "" || attachTo == "" {
			return fmt.Errorf("%q: want PROGRAM=TARGET", s)
		}

		p := c.Program(name)

		switch {
		case p == nil:
			return fmt.Errorf("no program %q (the object has %s)", name, programList(c))
		case p.Type != progs.TypeTracing && p.Type != progs.TypeLSM:
			return fmt.Errorf("%s: the target has no part in the verdict on a program of type %v", name, p.Type)
		case done[name]:
			return fmt.Errorf("%s: a second target", name)
		}

		done[name] = true
		p.AttachTo = attachTo
	}

	return nil
}

// A rewrite is a helper that a loader calls instead of another one, by the
// names in C.
type rewrite struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// probeRead maps the helpers that read either kernel or user memory to the
// older ones that read both.
var probeRead = map[int32]int32{
	112: 4,  // bpf_probe_read_user, bpf_probe_read
	113: 4,  // bpf_probe_read_kernel
	114: 45, // bpf_probe_read_user_str, bpf_probe_read_str
	115: 45, // bpf_probe_read_kernel_str
}

// probeReadKernel is the helper whose absence makes a loader use probeRead.
const probeReadKernel = 113

// rewriteProbeReads changes p as libbpf and cilium/ebpf do on a kernel without
// bpf_probe_read_kernel, and returns the changes.
func rewriteProbeReads(p *object.Program, set *kernel.Set) []rewrite {
	if set.Helper(probeReadKernel) != kernel.Absent {
		return nil
	}

	var done []rewrite

	insns := slices.Clone(p.Instructions)

	for i := range insns {
		in := &insns[i]

		id, ok := probeRead[in.Imm]
		if !ok || in.Op != ebpf.OpCall || in.Src != ebpf.CallHelper {
			continue
		}

		from, _ := ebpf.HelperName(in.Imm)
		to, _ := ebpf.HelperName(id)

		if w := (rewrite{"bpf_" + from, "bpf_" + to}); !slices.Contains(done, w) {
			done = append(done, w)
		}

		in.Imm = id
	}

	p.Instructions = insns

	return done
}
