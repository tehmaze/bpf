package verifier

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// imaObjects are the helpers that copy the hash that IMA measured, with the
// struct that the first argument points to and the first release that they are
// judged on. They run in LSM programs that may sleep.
var imaObjects = map[string]imaObject{
	"ima_inode_hash": {name: "inode", since: bpf.KernelVersion{Major: 5, Minor: 15}},
	"ima_file_hash":  {name: "file", since: bpf.KernelVersion{Major: 6, Minor: 1}},
}

type imaObject struct {
	name  string
	since bpf.KernelVersion
}

func isIMAHelper(name string) bool { return imaObjects[name].name != "" }

// vouchedMembers are the pointer members, by struct, that a sleepable LSM
// program may load from an argument of its hook and pass to a helper of
// [imaObjects], with or without a null check.
var vouchedMembers = map[string]string{"linux_binprm": "file", "file": "f_inode"}

// vouches reports whether the pointer that a load at offset off through r
// gives is one of [vouchedMembers].
func (w *walker) vouches(r *regState, off int) bool {
	if w.p.Type != progs.TypeLSM || !w.p.sleepable() || !w.imaPointer(r) {
		return false
	}
	t := w.c.kernelBTF.Strip(r.BTFID)
	if t == nil || vouchedMembers[t.Name] == "" {
		return false
	}
	for _, m := range t.Members {
		if m.Name == vouchedMembers[t.Name] {
			return m.BitfieldSize == 0 && int64(m.Offset) == int64(off)*8
		}
	}
	return false
}

// imaPointer reports whether r is an argument of the hook or a pointer that
// [walker.vouches] accepted.
func (w *walker) imaPointer(r *regState) bool {
	return r.BTFKernel && (!r.kernelObject() || r.BTFWalked && r.BTFTrusted && !r.BTFUntrusted)
}

// imaArg checks argument regno of the helper name, whose prototype gives it
// the kind a. done is false for any other argument or helper.
func (w *walker) imaArg(name string, a ebpf.ArgKind, regno int, r *regState) (done bool, err error) {
	object, ok := imaObjects[name]
	if !ok || a != ebpf.ArgPtrToBTFID {
		return false, nil
	}
	switch r.Type {
	case Scalar, PtrToStack, PtrToCtx, PtrToMapValue:
		return true, typeMismatch(regno, r, "ptr_, trusted_ptr_, rcu_ptr_")
	}
	id, err := w.kernelStruct(object.name)
	if err != nil {
		return true, err
	}
	c, fixed := r.Var.IsConst()
	if !w.imaPointer(r) || r.Type != PtrToBTFID && !r.BTFTrusted || r.BTFID != id || r.Off != 0 || !fixed || c != 0 {
		return true, notImpl("%s of a pointer that is not known to be to a struct %s of the hook", name, object.name)
	}
	return true, nil
}
