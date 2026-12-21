package tetragondiff

import "github.com/tehmaze/bpf/ebpf/btf"

// KsymID resolves a ksym, a kernel variable that a program declares with
// __ksym, as libbpf does: against the variables of the BTF of the kernel
// (vmlinux). The id is that of the VAR, which a load with source
// BPF_PSEUDO_BTF_ID names; it is the id the kernel numbers the types of its
// BTF with, from 1 in file order. ok is false for a variable the kernel does
// not have, and a weak declaration of it is then 0.
func KsymID(spec *btf.Spec, name string) (id uint32, ok bool) {
	ts := spec.TypesByName(name, btf.KindVar)
	if len(ts) == 0 {
		return 0, false
	}
	return ts[0].ID, true
}
