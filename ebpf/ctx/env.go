package ctx

import (
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
)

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

	// CPUs is the number of CPUs of the modelled machine. When it is not
	// zero, bpf_per_cpu_ptr returns NULL for a CPU at or above it, as the
	// kernel does for a CPU that is not possible, and a cpumask has no bit
	// for it. Zero means no limit, which for a cpumask is 8192 CPUs.
	CPUs uint32

	// PerCPUBase returns the address, in [Env.Kernel], of the per-CPU
	// area of a CPU: the value that bpf_per_cpu_ptr and bpf_this_cpu_ptr
	// add to the address of a per-CPU variable (a ksym, which is the
	// variable's offset in the area). nil means there are no per-CPU
	// areas and both helpers return NULL.
	PerCPUBase func(cpu uint32) uint64

	// Now returns the time of bpf_ktime_get_ns and its siblings, in
	// nanoseconds. nil means the helper set's clock.
	Now func() uint64

	// KernelStack and UserStack are the call stacks that bpf_get_stackid and
	// bpf_get_stack see, as return addresses with the innermost call first:
	// the kernel stack and the user stack of the current task. Empty means
	// there is no such stack, and the helpers fail with -EFAULT.
	KernelStack, UserStack []uint64

	// AttachCookie is what bpf_get_attach_cookie returns, the cookie that
	// the program was attached with. The default is 0.
	AttachCookie uint64

	// OnAction, if set, is called for each side effect that a helper would
	// have on the system: a signal sent to the task, an overridden return
	// value. The helpers do not carry these out. OnAction is called on the
	// goroutine that runs the program; to collect the actions of several
	// concurrent runs, use an [ActionLog].
	OnAction func(Action)

	// IMAHash returns the IMA measurement of the file whose struct file
	// address is file: the hash algorithm (a value of enum hash_algo, such
	// as 4 for sha256) and the digest. bpf_ima_file_hash and
	// bpf_ima_inode_hash call it with the file or inode pointer the
	// program passed. An error means the file has no measurement. nil
	// means the kernel has no IMA: both helpers return -EOPNOTSUPP.
	IMAHash func(file uint64) (algo int, digest []byte, err error)

	// Seq receives what bpf_seq_write writes from a BPF iterator program:
	// the contents of the seq_file. A write that fails with
	// [ErrSeqOverflow] makes the helper return -EOVERFLOW, as a full
	// seq_file buffer does. nil means the helper returns -EOPNOTSUPP.
	Seq io.Writer

	// Sockets are the sockets that bpf_sk_lookup_tcp, bpf_sk_lookup_udp,
	// bpf_skc_lookup_tcp and the other socket helpers can find, see
	// [Socket] and [Env.FindSocket]. Empty means every lookup returns
	// NULL.
	Sockets []*Socket

	// Tasks are the tasks other than [Env.Task] that helpers taking a task
	// pointer can find, by [Task.Addr]: bpf_get_task_stack,
	// bpf_find_vma and bpf_copy_from_user_task. See [Env.FindTask].
	Tasks []*Task

	// Paths maps the kernel address of a struct path to the string that
	// bpf_d_path writes for it. [Env.SetPath] adds one. The file of a
	// [VMA] needs no entry.
	Paths map[uint64]string

	// Retval is the return value that the hook of a cgroup program reports
	// to the system call, what bpf_get_retval returns and bpf_set_retval
	// replaces: the kernel keeps it in the run context of the cgroup
	// programs and starts every hook at 0. The helpers read and write it
	// through the *Env of the run, so the host sees the last value a
	// program set when the run ends. What the kernel does with it
	// afterwards (a program that returns 0 and left Retval at 0 makes the
	// system call fail with -EPERM) is the host's business.
	//
	// The helpers exist from Linux 5.18 in the cgroup sock, sock_addr,
	// sockopt, sysctl and device programs; the kernel refuses them in
	// cgroup skb programs (6.1 to 7.3) and in sched_cls. No cgroup program
	// type can be run with BPF_PROG_TEST_RUN apart from cgroup skb, so these
	// semantics are not verified against a kernel run.
	Retval int32

	// NetNSCookie is what bpf_get_netns_cookie returns: the cookie of the
	// network namespace of the program, which the kernel assigns when the
	// namespace is created. A program that passes a NULL context gets the
	// same value, the kernel's answer for init_net being what a model of
	// the initial namespace names. The default is 0.
	NetNSCookie uint64

	// Devices are the network devices that bpf_check_mtu knows by ifindex.
	// Empty means a single loopback device, see [Device].
	Devices []Device

	// Routes are the routes that bpf_fib_lookup searches: a list that the
	// host fills, matched by longest prefix, see [Route] and
	// [Env.FindRoute]. There are no rules and no route cache. Empty
	// means every lookup finds no route.
	Routes []Route

	// Neighbours are the entries of the neighbour table that
	// bpf_fib_lookup resolves a next hop with, see [Neighbour]. A next hop
	// without an entry gives BPF_FIB_LKUP_RET_NO_NEIGH.
	Neighbours []Neighbour
}

// Device describes a network device for bpf_check_mtu and bpf_fib_lookup.
type Device struct {
	// Ifindex is the interface index, above zero.
	Ifindex uint32

	// MTU is the device's maximum transmission unit, the size of the
	// largest layer 3 packet.
	MTU uint32

	// HardHeaderLen is the length of the device's link layer header, 14
	// for Ethernet.
	HardHeaderLen uint32

	// MAC is the device's link layer address, the source address that
	// bpf_fib_lookup returns in smac. The default is all zero.
	MAC [6]byte

	// Forwarding says that IPv4 forwarding is on for the device
	// (net.ipv4.conf.<dev>.forwarding). A bpf_fib_lookup without
	// BPF_FIB_LOOKUP_OUTPUT on a device that has it off gives
	// BPF_FIB_LKUP_RET_FWD_DISABLED. The default is off, as in the kernel.
	Forwarding bool

	// Forwarding6 is Forwarding for IPv6 (net.ipv6.conf.<dev>.forwarding).
	Forwarding6 bool

	// Addrs are the addresses of the device, with their prefix lengths.
	// bpf_fib_lookup treats each as a local address, and
	// BPF_FIB_LOOKUP_SRC picks the source address from them.
	Addrs []netip.Prefix
}

// Loopback is the device that a run without [Env.Devices] has, as the
// kernel's BPF_PROG_TEST_RUN sees it: the loopback device, ifindex 1, with
// an MTU of 65536 and an Ethernet-sized link header.
var Loopback = Device{Ifindex: 1, MTU: 65536, HardHeaderLen: 14}

// ErrSeqOverflow is the error that [Env.Seq] returns when the seq_file is
// full. bpf_seq_write turns it into -EOVERFLOW; the iterator stops and
// the host starts a new buffer, as the kernel does. Any other write error
// becomes -EIO.
var ErrSeqOverflow = errors.New("ctx: seq_file buffer overflow")

// Refs returns the number of references on the task that bpf_task_acquire,
// bpf_task_from_pid and bpf_kptr_xchg handed out and nobody has released: the
// ones a running program holds and the ones that map values hold in their
// kptr slots. A task that nothing holds has zero. The task's own reference,
// which keeps it alive, is not counted.
func (t *Task) Refs() int64 { return atomic.LoadInt64(&t.refs) }

// Acquire takes a reference on the task, as bpf_task_acquire does, and
// returns the new count. A host that wants to store a task in a map value
// itself takes the reference this way.
func (t *Task) Acquire() int64 { return atomic.AddInt64(&t.refs, 1) }

// Release drops a reference taken with [Task.Acquire] or by a program. It
// reports false, and changes nothing, when the task has none.
func (t *Task) Release() bool {
	for {
		n := atomic.LoadInt64(&t.refs)
		if n <= 0 {
			return false
		}
		if atomic.CompareAndSwapInt64(&t.refs, n, n-1) {
			return true
		}
	}
}

// Task describes the current task for the bpf_get_current_* helpers.
type Task struct {
	// PID is the thread ID (the kernel's pid), TGID the process ID.
	PID, TGID uint32

	// UID and GID are the real user and group IDs as seen from the initial
	// user namespace.
	UID, GID uint32

	// refs counts the references that programs and maps hold on the task,
	// see [Task.Refs].
	refs int64

	// Comm is the task's command name; the kernel keeps 16 bytes including
	// the NUL.
	Comm string

	// CgroupID is what bpf_get_current_cgroup_id returns.
	CgroupID uint64

	// Addr is the kernel address of the task's task_struct in
	// [Env.Kernel], returned by bpf_get_current_task. Zero means the
	// helper returns 0.
	Addr uint64

	// NSDev and NSIno identify the task's PID namespace the way
	// bpf_get_ns_current_pid_tgid wants them: the device and inode number
	// of /proc/self/ns/pid. NSPID and NSTGID are the task's IDs inside that
	// namespace; when both are zero the PID and TGID above are used.
	NSDev, NSIno  uint64
	NSPID, NSTGID uint32

	// KernelStack and UserStack are the call stacks of this task that
	// bpf_get_task_stack returns, innermost call first. For the current
	// task, an empty stack falls back to the one in [Env].
	KernelStack, UserStack []uint64

	// User is the user address space of this task, read by
	// bpf_copy_from_user_task. For the current task, nil falls back to
	// [Env.User].
	User *Memory

	// VMAs is the memory map of the task, searched by bpf_find_vma. See
	// [Kernel.AddVMA]. Empty means the task has no mm.
	VMAs []*VMA
}

// ActionKind says what a recorded [Action] would do to the system.
type ActionKind uint8

// Action kinds.
const (
	// ActionSendSignal is bpf_send_signal: a signal to the current
	// process (the thread group).
	ActionSendSignal ActionKind = iota + 1

	// ActionSendSignalThread is bpf_send_signal_thread: a signal to the
	// current thread only.
	ActionSendSignalThread

	// ActionOverrideReturn is bpf_override_return: the probed function
	// returns Value instead of running.
	ActionOverrideReturn
)

var actionNames = [...]string{"", "send_signal", "send_signal_thread", "override_return"}

// String returns the name of the helper behind the kind.
func (k ActionKind) String() string {
	if int(k) < len(actionNames) && k != 0 {
		return actionNames[k]
	}
	return "unknown"
}

// Action is a side effect that a helper recorded instead of performing.
type Action struct {
	// Kind is the helper.
	Kind ActionKind

	// Value is the signal number for the signal kinds and the return value
	// (the errno, negative, for error injection) for ActionOverrideReturn.
	Value int64
}

// ActionLog collects actions from any number of runs. Set
// [Env.OnAction] to its Record method.
type ActionLog struct {
	mu      sync.Mutex
	actions []Action
}

// Record appends a.
func (l *ActionLog) Record(a Action) {
	l.mu.Lock()
	l.actions = append(l.actions, a)
	l.mu.Unlock()
}

// Actions returns a copy of the recorded actions, in order.
func (l *ActionLog) Actions() []Action {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Action(nil), l.actions...)
}
