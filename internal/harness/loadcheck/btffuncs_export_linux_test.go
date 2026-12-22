//go:build linux

package loadcheck

// BTFSubprogFuncs builds a minimal BTF blob that declares the named functions
// and returns it with their type ids, so a program with bpf_loop callbacks has
// the func_info the kernel asks for. It exposes the harness's own btfFuncs to
// the external pruning-fuzz test, which cannot reach an unexported helper.
func BTFSubprogFuncs(names ...string) ([]byte, []uint32) { return btfFuncs(names...) }
