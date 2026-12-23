package verifier

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// objectHelper is a helper whose first argument is a pointer to a kernel
// object.
type objectHelper struct {
	// object is the struct that the argument points to.
	object string

	// since is the first release that the helper is judged on.
	since bpf.KernelVersion

	// ima marks the helpers that copy the hash that IMA measured. They run
	// in LSM programs that may sleep. The others run in iterator programs.
	ima bool
}

var objectHelpers = map[string]objectHelper{
	"ima_inode_hash": {object: "inode", since: bpf.KernelVersion{Major: 5, Minor: 15}, ima: true},
	"ima_file_hash":  {object: "file", since: bpf.KernelVersion{Major: 6, Minor: 1}, ima: true},
	"seq_write":      {object: "seq_file", since: bpf.KernelVersion{Major: 5, Minor: 10}},
}

// offersObject reports whether the program may call the helper of
// [objectHelpers] called name.
func (w *walker) offersObject(name string) bool {
	h, ok := objectHelpers[name]
	if !ok || !w.c.since(h.since.Major, h.since.Minor) {
		return false
	}
	if h.ima {
		return w.p.Type == progs.TypeLSM
	}
	return w.trace.iter
}

// vouchedMembers are pointer members, by struct, that the kernels let a
// program use without a null check once it has loaded them through an argument
// of its hook or another of these members: in a sleepable LSM program, and in
// an iterator program.
var vouchedMembers = map[bool]map[string]string{
	false: {"linux_binprm": "file", "file": "f_inode"},
	true:  {"bpf_iter_meta": "seq", "bpf_prog": "aux"},
}

// vouches reports whether the pointer that a load at offset off through r
// gives is one of [vouchedMembers].
func (w *walker) vouches(r *regState, off int) bool {
	if w.trace == nil || !w.trace.iter && (w.p.Type != progs.TypeLSM || !w.p.sleepable()) || !w.objectPointer(r) {
		return false
	}
	t := w.c.kernelBTF.Strip(r.BTFID)
	if t == nil {
		return false
	}
	name := vouchedMembers[w.trace.iter][t.Name]
	return name != "" && w.memberAt(t, name, off, 0)
}

// memberAt reports whether the struct or union t has the member name at
// offset off, itself or in a member without a name.
func (w *walker) memberAt(t *btf.Type, name string, off, depth int) bool {
	for _, m := range t.Members {
		if m.BitfieldSize != 0 || m.Offset%8 != 0 {
			continue
		}
		at := int(m.Offset / 8)
		if m.Name == name {
			return at == off
		}
		if in := w.c.kernelBTF.Strip(m.Type); m.Name == "" && in != nil && depth < btfWalkDepth && w.memberAt(in, name, off-at, depth+1) {
			return true
		}
	}
	return false
}

// objectPointer reports whether r is an argument of the hook or a pointer that
// [walker.vouches] accepted.
func (w *walker) objectPointer(r *regState) bool {
	return r.BTFKernel && (!r.kernelObject() || r.BTFWalked && r.BTFTrusted && !r.BTFUntrusted)
}

// objectArg checks argument regno of the helper name, whose prototype gives it
// the kind a. done is false for any other argument or helper.
func (w *walker) objectArg(name string, a ebpf.ArgKind, regno int, r *regState) (done bool, err error) {
	h, ok := objectHelpers[name]
	if !ok || a != ebpf.ArgPtrToBTFID {
		return false, nil
	}
	switch r.Type {
	case Scalar, PtrToStack, PtrToCtx, PtrToMapValue:
		return true, typeMismatch(regno, r, "ptr_, trusted_ptr_, rcu_ptr_")
	}
	id, err := w.kernelStruct(h.object)
	if err != nil {
		return true, err
	}
	c, fixed := r.Var.IsConst()
	if !w.objectPointer(r) || r.Type != PtrToBTFID && !r.BTFTrusted || r.BTFID != id || r.Off != 0 || !fixed || c != 0 {
		return true, notImpl("%s of a pointer that is not known to be to a struct %s of the hook", name, h.object)
	}
	return true, nil
}
