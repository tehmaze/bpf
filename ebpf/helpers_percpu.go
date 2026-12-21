package ebpf

import "github.com/tehmaze/bpf/ebpf/maps"

// HelperMapLookupPerCPUElem is bpf_map_lookup_percpu_elem(map, key, cpu),
// Linux 5.19.
const HelperMapLookupPerCPUElem int32 = 195

func init() {
	addProtos(HelperProto{
		ID:   HelperMapLookupPerCPUElem,
		Name: "map_lookup_percpu_elem",
		Ret:  RetPtrToMapValueOrNull,
		Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMapKey, ArgAnything},
	})
	registrars = append(registrars, func(h *HelperSet, _ *helperConfig) {
		h.Register(HelperMapLookupPerCPUElem, helperMapLookupPerCPU)
	})
}

// helperMapLookupPerCPU implements bpf_map_lookup_percpu_elem: like
// bpf_map_lookup_elem on the slot of cpu (r3, a u32), 0 for a cpu that the
// map does not have or a map that is not per-CPU.
func helperMapLookupPerCPU(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	key, err := c.Bytes(c.R2, uint64(mp.KeySize()))
	if err != nil {
		return 0, err
	}
	p, ok := mp.(maps.PerCPU)
	if !ok {
		return 0, nil
	}
	v := p.LookupCPU(key, uint32(c.R3))
	if v == nil {
		return 0, nil
	}
	return c.valueOf(mp, v)
}
