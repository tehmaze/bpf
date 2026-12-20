package ctx

// Env is the world a run of a tracing or networking program sees outside
// its context: the current task, the CPU, the clock, and the modelled kernel
// and user memory that the probe_read helpers read. Package ebpf passes it
// to the helpers; a nil *Env means the defaults described on each field.
type Env struct {
	// CPU is what bpf_get_smp_processor_id returns, and the slot of the
	// per-CPU maps the run uses. The default is 0.
	CPU uint32

	// Task is the current task. nil means a task with every ID zero and
	// an empty comm, as before.
	Task *Task

	// Kernel is the modelled kernel address space that
	// bpf_probe_read_kernel and bpf_probe_read_kernel_str read, and where
	// bpf_get_current_task points. nil means every read faults (-EFAULT).
	Kernel *Memory

	// User is the user address space of the current task, read by
	// bpf_probe_read_user and bpf_probe_read_user_str. nil means every read
	// faults.
	User *Memory

	// Now returns the time of bpf_ktime_get_ns and its siblings, in
	// nanoseconds. nil means the helper set's clock.
	Now func() uint64
}

// Task describes the current task for the bpf_get_current_* helpers.
type Task struct {
	// PID is the thread ID (the kernel's pid), TGID the process ID.
	PID, TGID uint32

	// UID and GID are the real user and group IDs as seen from the initial
	// user namespace.
	UID, GID uint32

	// Comm is the task's command name; the kernel keeps 16 bytes including
	// the NUL.
	Comm string

	// CgroupID is what bpf_get_current_cgroup_id returns.
	CgroupID uint64

	// Addr is the kernel address of the task's task_struct in
	// [Env.Kernel], returned by bpf_get_current_task. Zero means the
	// helper returns 0.
	Addr uint64
}
