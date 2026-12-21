package loadcheck

// ModuleBTF is the BTF of a loaded kernel module, for calling its kfuncs: a
// kfunc call names the FUNC by its id ([ModuleBTF.FuncID]) and the module by
// an index into [ProgramSpec.FDArray] whose entry is [ModuleBTF.FD]. Close
// it when done.
type ModuleBTF struct {
	// Name is the module's name.
	Name string

	// FD is a file descriptor of the module's BTF object.
	FD int

	funcs map[string]uint32
}

// FuncID returns the BTF type id of the module's FUNC called name.
func (m *ModuleBTF) FuncID(name string) (uint32, bool) {
	id, ok := m.funcs[name]
	return id, ok
}
