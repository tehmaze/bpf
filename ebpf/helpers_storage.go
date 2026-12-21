package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the helpers in helpers_storage.go.
const (
	// HelperGetLocalStorage is bpf_get_local_storage(map, flags).
	HelperGetLocalStorage int32 = 81

	// HelperKtimeGetCoarseNS is bpf_ktime_get_coarse_ns().
	HelperKtimeGetCoarseNS int32 = 160
)

func init() {
	registrars = append(registrars, registerStorageHelpers)
}

// registerStorageHelpers installs the cgroup storage helper and the coarse
// clock into a default set.
//
//	81 bpf_get_local_storage  pointer to the value of the cgroup storage
//	                           map in r1 for the cgroup Env.Task.CgroupID
//	                           (0 without a task): a [maps.CgroupStorage]
//	                           gives its one value, a [maps.PerCPUCgroupStorage]
//	                           the value of the CPU of the run. A cgroup that
//	                           has no storage yet gets a zero filled one,
//	                           which is what BPF_PROG_TEST_RUN does with a
//	                           fresh storage for each run; there the kernel
//	                           frees the storage after the run and the
//	                           next run starts from zero, while ours stays in
//	                           the map. The result is never NULL. Any other
//	                           map fails the run with [bpf.ErrInvalidProgram],
//	                           where the kernel verifier refuses the program.
//	                           The flags argument must be 0 for the verifier
//	                           and is ignored by the helper, as in the
//	                           kernel (4.19, per-CPU maps 4.20)
//	160 bpf_ktime_get_coarse_ns  the clock of bpf_ktime_get_ns (Env.Now,
//	                           else the set's clock) rounded down to a
//	                           multiple of a jiffy of 4ms (HZ=250), so
//	                           that it is never ahead of the fine clock and
//	                           lags by less than a tick, the way the
//	                           kernel's CLOCK_MONOTONIC_COARSE does. Linux
//	                           5.11
func registerStorageHelpers(h *HelperSet, cfg *helperConfig) {
	h.Register(HelperGetLocalStorage, helperGetLocalStorage)
	h.Register(HelperKtimeGetCoarseNS, func(c *Call) (uint64, error) {
		now := cfg.clock
		if f := c.Env().Now; f != nil {
			now = f
		}
		t := now()
		return t - t%jiffyNS, nil
	})
}

func helperGetLocalStorage(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	var cgroup uint64
	if t := c.Env().Task; t != nil {
		cgroup = t.CgroupID
	}
	var v []byte
	switch m := mp.(type) {
	case *maps.CgroupStorage:
		v = m.Local(cgroup)
	case *maps.PerCPUCgroupStorage:
		v = m.Local(cgroup, c.CPU())
		if v == nil {
			return 0, fmt.Errorf("%w: cpu %d of a per-CPU cgroup storage with %d CPUs", bpf.ErrInvalidProgram, c.CPU(), m.CPUs())
		}
	default:
		return 0, fmt.Errorf("%w: bpf_get_local_storage on a %v map", bpf.ErrInvalidProgram, mp.Type())
	}
	return c.valueOf(mp, v)
}
