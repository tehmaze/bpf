package object

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// KernelKsyms gives every ksym the collection refers to a place in the
// modelled kernel k, with [ctx.Kernel.Ksym], and returns the option that
// passes their values to the VM: pass it to [Collection.NewVM] together
// with an [ctx.Env] whose Kernel is k.Memory(). Build k from the same BTF as
// the target of [WithTargetBTF], so that the objects have the layout the
// CO-RE relocations expect.
//
// A per-CPU variable needs the per-CPU areas, so call [ctx.Kernel.PerCPU]
// first when the programs use one. A strong ksym that k cannot place is an
// error naming it; a weak one is left out, and the VM loads 0 for it.
func (c *Collection) KernelKsyms(k *ctx.Kernel) (ebpf.Option, error) {
	var errs []error
	for _, x := range c.Externs {
		if x.Kind != ebpf.ExternKsym {
			continue
		}
		if _, err := k.Ksym(x.Name); err != nil && !x.Weak {
			errs = append(errs, fmt.Errorf("ksym %q: %w", x.Name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return ebpf.WithKsyms(k.Ksyms()), nil
}
