package verifier

import (
	"github.com/tehmaze/bpf/ebpf/maps"
)

// helperGetLocalStorage is bpf_get_local_storage, which returns the cgroup
// storage of the program.
const helperGetLocalStorage = 81

// isCgroupStorage reports whether t is a cgroup storage map, which only
// bpf_get_local_storage takes.
func isCgroupStorage(t maps.Type) bool {
	return t == maps.TypeCgroupStorage || t == maps.TypePerCPUCgroupStorage
}

// localStorageHelper runs a call of bpf_get_local_storage(map, flags). The
// map must be a cgroup storage and flags zero; the result points to the
// whole value and is never NULL.
func (w *walker) localStorageHelper(st *verifierState) error {
	for regno := 1; regno <= 2; regno++ {
		if err := st.checkRegRead(regno); err != nil {
			return err
		}
	}
	f := st.cur()
	m := &f.Regs[1]
	if m.Type != ConstPtrToMap {
		return typeMismatch(1, m, "map_ptr")
	}
	if m.Map != nil && !isCgroupStorage(m.Map.Type) {
		return errf(KindHelper, "cannot pass map_type %d into func %s", m.Map.Type, helperLabel(helperGetLocalStorage))
	}
	if !isZero(&f.Regs[2]) {
		return errf(KindHelper, "get_local_storage() doesn't support non-zero flags")
	}
	r := newPtr(PtrToMapValue, 0)
	r.Map = m.Map
	f.Regs[0] = r
	for regno := 1; regno <= 5; regno++ {
		f.Regs[regno] = notInit()
	}
	return nil
}
