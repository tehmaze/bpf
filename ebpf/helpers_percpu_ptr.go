package ebpf

// Helper IDs of the per-CPU pointer helpers.
const (
	// HelperPerCPUPtr is bpf_per_cpu_ptr(ptr, cpu), Linux 5.10.
	HelperPerCPUPtr int32 = 153

	// HelperThisCPUPtr is bpf_this_cpu_ptr(ptr), Linux 5.10.
	HelperThisCPUPtr int32 = 154
)

func init() {
	addProtos(
		HelperProto{ID: HelperPerCPUPtr, Name: "per_cpu_ptr", Ret: RetPtrToBTFIDOrNull, Args: [5]ArgKind{ArgAnything, ArgAnything}},
		HelperProto{ID: HelperThisCPUPtr, Name: "this_cpu_ptr", Ret: RetPtrToBTFID, Args: [5]ArgKind{ArgAnything}},
	)
	registrars = append(registrars, func(h *HelperSet, _ *helperConfig) {
		h.Register(HelperPerCPUPtr, helperPerCPUPtr)
		h.Register(HelperThisCPUPtr, helperThisCPUPtr)
	})
}

// helperPerCPUPtr implements bpf_per_cpu_ptr(ptr, cpu): ptr, a per-CPU
// variable (a ksym, whose value is an offset), becomes the address of that
// variable in the area of cpu, Env.PerCPUBase(cpu) plus ptr. The result is a
// kernel pointer that the program reads directly. It is NULL for a cpu at or
// above a non-zero Env.CPUs (the kernel: a CPU that is not possible) and
// when the Env has no PerCPUBase.
func helperPerCPUPtr(c *Call) (uint64, error) {
	return perCPUPtr(c, c.R1, uint32(c.R2))
}

// helperThisCPUPtr implements bpf_this_cpu_ptr(ptr): bpf_per_cpu_ptr for
// the CPU of the run, [Call.CPU].
func helperThisCPUPtr(c *Call) (uint64, error) {
	return perCPUPtr(c, c.R1, c.CPU())
}

func perCPUPtr(c *Call, ptr uint64, cpu uint32) (uint64, error) {
	e := c.Env()
	if e.PerCPUBase == nil || (e.CPUs != 0 && cpu >= e.CPUs) {
		return 0, nil
	}
	return e.PerCPUBase(cpu) + ptr, nil
}
