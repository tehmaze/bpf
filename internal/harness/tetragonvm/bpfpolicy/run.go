package bpfpolicy

import (
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Outcome is what the programs did for one call.
type Outcome struct {
	// Posted is set when the programs sent an event to the ring buffer.
	Posted bool

	// Action is the action the event carries, which is the last action that
	// ran: ActionPost (0), ActionSigkill (2) and so on, in the numbering of
	// the selector encoding.
	Action uint64

	// Args are the raw bytes of the arguments in the event.
	Args []byte

	// Signals are the signals the programs sent to the process.
	Signals []int64

	// Overrides are the values the programs set as return value of the
	// hooked function.
	Overrides []int64

	// Return is what the entry program returned.
	Return uint64

	// EntryPosted and ReturnPosted say, for a call with a return probe,
	// which of the two programs sent an event; Posted needs both, as the
	// sensor merges them into one event and drops an entry whose return
	// never arrives. ReturnAction is the action of the return event.
	EntryPosted, ReturnPosted bool
	ReturnAction              uint64

	// Events are all records the programs wrote.
	Events [][]byte
}

// Killed reports whether a SIGKILL was sent.
func (o *Outcome) Killed() bool {
	for _, s := range o.Signals {
		if s == 9 {
			return true
		}
	}
	return false
}

// Run enters the hooked function with call, as the kprobe would: it puts the
// process in the execve map (unless the call continues an earlier one), builds
// the task and the arguments, and runs the entry program with the tail calls
// it makes. A call with a return probe then returns at once; [Machine.Enter]
// and [Machine.Leave] do the two steps apart, for calls that overlap.
func (m *Machine) Run(c Call) (*Outcome, error) {
	out, err := m.Enter(c)
	if err != nil {
		return out, err
	}
	return m.Leave(c, out)
}

// Enter runs the entry program of a call, without the return probe. What the
// program keeps for the return probe stays in the maps the two objects share
// until [Machine.Leave] runs, so other calls can enter in between.
func (m *Machine) Enter(c Call) (*Outcome, error) {
	return m.enter(c, uint64(c.Hook), nil)
}

// Leave runs the return program of a call that [Machine.Enter] entered, with
// the return value of the call, and merges the outcome into out, the result of
// Enter. It does nothing for a call without a return probe.
func (m *Machine) Leave(c Call, out *Outcome) (*Outcome, error) {
	if !c.Return || m.Return == nil {
		return out, nil
	}
	ret, err := m.Return.enter(c, uint64(c.ReturnHook), &c.Result)
	if err != nil {
		return out, fmt.Errorf("return: %w", err)
	}
	out.EntryPosted, out.ReturnPosted = out.Posted, ret.Posted
	out.Posted = out.Posted && ret.Posted
	out.ReturnAction = ret.Action
	out.Signals = append(out.Signals, ret.Signals...)
	out.Overrides = append(out.Overrides, ret.Overrides...)
	out.Events = append(out.Events, ret.Events...)
	return out, nil
}

// enter runs the entry program of the machine: of the object of the entry
// probes, or with a return value of the object of the return probes. cookie
// is what the kprobe-multi program gets as attach cookie.
func (m *Machine) enter(c Call, cookie uint64, result *uint64) (*Outcome, error) {
	w, err := m.newWorld()
	if err != nil {
		return nil, err
	}
	defer func() { m.names = w.names }()
	task := &ctx.Task{PID: c.Process.PID, TGID: c.Process.TGID, UID: c.Process.UID, Comm: c.Process.Comm}
	obj, err := m.Kernel.Task(task)
	if err != nil {
		return nil, err
	}
	if c.Process.Compat {
		if err := obj.Set("thread_info.status", tsCompat); err != nil {
			return nil, err
		}
	}
	fs, err := w.fs()
	if err != nil {
		return nil, err
	}
	if err := obj.SetPtr("fs", fs); err != nil {
		return nil, err
	}
	// The task's parent, which the filters that follow forks walk up from;
	// its own parent is PID 1.
	if p := c.Process; p.PPID > 1 && p.PPID != p.TGID {
		parent, err := m.Kernel.Task(&ctx.Task{PID: p.PPID, TGID: p.PPID, Comm: "parent"})
		if err != nil {
			return nil, err
		}
		for _, f := range []string{"real_parent", "parent"} {
			if err := obj.SetPtr(f, parent); err != nil {
				return nil, err
			}
		}
	}
	if err := m.setupTask(w, obj, c.Process); err != nil {
		return nil, err
	}
	if !c.Continue {
		if err := m.execve(c.Process); err != nil {
			return nil, err
		}
	}

	vals := make([]uint64, len(c.Args))
	for i, a := range c.Args {
		switch {
		case a.File != nil:
			f, err := w.file(a.File)
			if err != nil {
				return nil, err
			}
			vals[i] = f.Addr()
		case a.Sock != nil:
			sk, err := w.sock(a.Sock)
			if err != nil {
				return nil, err
			}
			vals[i] = sk.Addr()
		case a.Text || a.Str != "":
			if vals[i], err = w.userString(a.Str); err != nil {
				return nil, err
			}
		default:
			vals[i] = a.Int
		}
	}
	regs := ctx.NewRegs(ctx.ArchX86_64)
	var progCtx ctx.Context = regs
	if m.lsmHook != "" {
		// An LSM program gets the arguments of the hook in the slots of a
		// trampoline, and the return value of the program before it, 0 for
		// the first.
		tc, err := ctx.NewTracingFunc(m.target, progs.AttachLSMMAC, m.lsmHook, vals...)
		if err != nil {
			return nil, err
		}
		progCtx = tc
	} else if m.format != nil {
		// A tracepoint program gets the record of the event, not the
		// registers.
		rec := ctx.NewTracepoint(m.format)
		for name, v := range c.Fields {
			if err := rec.Set(name, v); err != nil {
				return nil, err
			}
		}
		progCtx = rec
	} else if c.Syscall {
		// A system call hook sees the wrapper, whose only argument is the
		// pt_regs of the user space caller; the programs read the
		// arguments from there, in the registers of the syscall ABI.
		inner := ctx.NewRegs(ctx.ArchX86_64)
		for i, v := range vals {
			if i >= len(syscallRegs) {
				break
			}
			if err := inner.Set(syscallRegs[i], v); err != nil {
				return nil, err
			}
		}
		addr, err := w.bytes(inner.Bytes())
		if err != nil {
			return nil, err
		}
		regs.SetArg(1, addr)
	} else {
		for i, v := range vals {
			regs.SetArg(i+1, v)
		}
	}

	out := &Outcome{}
	env := &ctx.Env{
		CPU:          c.CPU,
		Task:         task,
		Kernel:       m.Kernel.Memory(),
		User:         &w.umem,
		CPUs:         uint32(m.cpus),
		AttachCookie: cookie,
		PerCPUBase:   m.Kernel.PerCPU(m.cpus),
		Now:          func() uint64 { return 1_000_000_000 },
		OnAction: func(a ctx.Action) {
			switch a.Kind {
			case ctx.ActionSendSignal, ctx.ActionSendSignalThread:
				out.Signals = append(out.Signals, a.Value)
			case ctx.ActionOverrideReturn:
				out.Overrides = append(out.Overrides, a.Value)
			}
		},
	}
	events, err := m.eventReader()
	if err != nil {
		return nil, err
	}
	if result != nil {
		regs.SetReturn(*result)
	}
	if out.Return, err = m.entry.RunContext(progCtx, env); err != nil {
		return out, fmt.Errorf("entry program: %w", err)
	}
	if m.outputVM != nil && int32(out.Return) == 0 { //nolint:gosec // the 32-bit answer of the hook.
		// The kernel runs the programs of an LSM hook in turn and stops at
		// the first that refuses; the output program follows the core
		// program, which has left the event for it.
		if out.Return, err = m.outputVM.RunContext(progCtx, env); err != nil {
			return out, fmt.Errorf("output program: %w", err)
		}
	}
	if m.overKprobe != nil {
		if err := m.override(c, regs, env, out); err != nil {
			return out, err
		}
	}
	if out.Events, err = events(); err != nil {
		return out, err
	}
	for _, rec := range out.Events {
		if err := m.decode(out, rec); err != nil {
			return out, err
		}
	}
	return out, nil
}

// override runs the program that carries out an Override action, as the
// kernel does after the entry program: the kprobe of the sensor for a system
// call, which sets the return value itself, and the fmod_ret program for the
// other functions, whose return value replaces that of the function. A target
// before 5.5 has no fmod_ret program, so an Override on a function that is not
// a system call is a no-op, as it is in such a kernel.
func (m *Machine) override(c Call, regs *ctx.Regs, env *ctx.Env, out *Outcome) error {
	if c.Syscall {
		if _, err := m.overKprobe.RunContext(regs, env); err != nil {
			return fmt.Errorf("override program: %w", err)
		}
		return nil
	}
	if m.overFmod == nil {
		return nil
	}
	ret, err := m.overFmod.RunContext(ctx.NewTracing(nil, 0, true), env)
	if err != nil {
		return fmt.Errorf("override program: %w", err)
	}
	if ret != 0 {
		out.Overrides = append(out.Overrides, int64(int32(ret)))
	}
	return nil
}

// tsCompat is TS_COMPAT in the status word of the thread_info of an x86 task:
// the task makes a system call of the 32-bit ABI.
const tsCompat = 0x2

// syscallRegs are the registers of the arguments of a system call on x86_64.
var syscallRegs = [...]string{"di", "si", "dx", "r10", "r8", "r9"}

// nsMembers are the namespaces of a task's nsproxy, by member, with the type
// of the namespace and its name in NamespaceNames.
var nsMembers = []struct{ member, typ, name string }{
	{"uts_ns", "uts_namespace", "uts"},
	{"ipc_ns", "ipc_namespace", "ipc"},
	{"mnt_ns", "mnt_namespace", "mnt"},
	{"pid_ns_for_children", "pid_namespace", "pid_for_children"},
	{"net_ns", "net", "net"},
	{"time_ns", "time_namespace", "time"},
	{"time_ns_for_children", "time_namespace", "time_for_children"},
	{"cgroup_ns", "cgroup_namespace", "cgroup"},
}

// namespaces are the inode numbers of the namespaces of p by name: the
// initial ones, replaced by those of the process.
func namespaces(p Process, exec bool) map[string]uint32 {
	set := p.Namespaces
	if exec && p.ExecNamespaces != nil {
		set = p.ExecNamespaces
	}
	out := map[string]uint32{}
	for _, name := range NamespaceNames {
		out[name] = HostNamespaces[name]
		if v, ok := set[name]; ok {
			out[name] = v
		}
	}
	return out
}

// setupTask gives the task the namespaces and the capabilities of p, which
// the filters read through the task: its nsproxy and its credentials.
func (m *Machine) setupTask(w *world, task *ctx.Object, p Process) error {
	ns, err := w.k.Alloc("nsproxy")
	if err != nil {
		return err
	}
	inums := namespaces(p, false)
	for _, nm := range nsMembers {
		if !ns.Has(nm.member) {
			// Time namespaces are from Linux 5.6. Before it a process can only
			// be in what stands for the initial one.
			if inums[nm.name] != HostNamespaces[nm.name] {
				return fmt.Errorf("the kernel has no %s namespace", nm.name)
			}
			continue
		}
		o, err := w.k.Alloc(nm.typ)
		if err != nil {
			return err
		}
		if err := o.Set("ns.inum", uint64(inums[nm.name])); err != nil {
			return err
		}
		if err := ns.SetPtr(nm.member, o); err != nil {
			return err
		}
	}
	if err := task.SetPtr("nsproxy", ns); err != nil {
		return err
	}
	// The PID namespace of the task itself is that of its struct pid, the
	// user namespace that of its address space.
	pidns, err := w.k.Alloc("pid_namespace")
	if err != nil {
		return err
	}
	if err := pidns.Set("ns.inum", uint64(inums["pid"])); err != nil {
		return err
	}
	pid, err := w.k.Alloc("pid")
	if err != nil {
		return err
	}
	// struct pid ends in a flexible array of struct upid, which an object
	// has no room for: build the struct with one entry in plain memory.
	off, err := pid.Offset("numbers")
	if err != nil {
		return err
	}
	raw := make([]byte, off+16)
	binary.LittleEndian.PutUint64(raw[off+8:], pidns.Addr())
	pidAddr, err := w.bytes(raw)
	if err != nil {
		return err
	}
	if err := task.Set("thread_pid", pidAddr); err != nil {
		return err
	}
	userns, err := w.k.Alloc("user_namespace")
	if err != nil {
		return err
	}
	if err := userns.Set("ns.inum", uint64(inums["user"])); err != nil {
		return err
	}
	mm, err := w.k.Alloc("mm_struct")
	if err != nil {
		return err
	}
	// struct mm_struct carried user_ns through 7.0 but not 7.3; where the
	// member is gone the task's user namespace is read from the cred instead,
	// so set it only where mm still has it.
	if mm.Has("user_ns") {
		if err := mm.SetPtr("user_ns", userns); err != nil {
			return err
		}
	}
	if err := task.SetPtr("mm", mm); err != nil {
		return err
	}

	cred, err := w.k.Alloc("cred")
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		v    uint64
	}{
		{"uid.val", uint64(p.UID)}, {"euid.val", uint64(p.UID)}, {"suid.val", uint64(p.UID)}, {"fsuid.val", uint64(p.UID)},
	} {
		if err := cred.Set(f.path, f.v); err != nil {
			return err
		}
	}
	// kernel_cap_t is { u64 val } from 6.3 on and { u32 cap[2] } before it;
	// write whichever layout the BTF has, splitting the value into its low and
	// high words for the older one.
	setCap := func(member string, v uint64) error {
		if cred.Has(member + ".val") {
			return cred.Set(member+".val", v)
		}
		if err := cred.Set(member+".cap[0]", v&0xffffffff); err != nil {
			return err
		}
		return cred.Set(member+".cap[1]", v>>32)
	}
	for _, c := range []struct {
		member string
		v      uint64
	}{
		{"cap_permitted", p.Caps.Permitted}, {"cap_effective", p.Caps.Effective}, {"cap_inheritable", p.Caps.Inheritable},
	} {
		if err := setCap(c.member, c.v); err != nil {
			return err
		}
	}
	if err := cred.SetPtr("user_ns", userns); err != nil {
		return err
	}
	for _, f := range []string{"cred", "real_cred"} {
		if err := task.SetPtr(f, cred); err != nil {
			return err
		}
	}
	return nil
}

// execve fills the execve map with the entry the exec sensor makes for the
// process, and for its parent and PID 1, which the filters that follow forks
// walk through.
func (m *Machine) execve(p Process) error {
	mp := m.Map("execve_map")
	for _, k := range mp.(interface{ Keys() [][]byte }).Keys() {
		_ = mp.Delete(k)
	}
	return m.WriteProcessTo(machineWriter{m}, p)
}

// WriteProcessTo writes the execve map entries for p, its parent and PID 1 to
// w, as the exec sensor leaves them before any program ran. It reads the
// binary sets of the hooks written so far, so it comes after them; the
// machine itself does the same for each call that starts a process. The entry
// always has the sets that list Binary; the agent's entry of a process that
// was running before the policy loaded has none, which gives the same
// verdict, because the filter also looks up the path.
func (m *Machine) WriteProcessTo(w MapWriter, p Process) error {
	if p.Parent != "" && (p.PPID == 0 || p.PPID == p.TGID) {
		return fmt.Errorf("bpfpolicy: Parent %q needs a PPID other than the process itself", p.Parent)
	}
	// The entry of the process has the sets of what it ran since the
	// policy loaded; an object without the members refuses a process that
	// asks for them.
	bits := m.sets.bitsetOf(append(slices.Clone(p.Execs), p.Binary)...)
	var gen uint64
	if p.Backfilled {
		gen = uint64(len(m.sets.ids))
	}
	setBits := len(p.Execs) > 0 || p.Backfilled || bits != 0

	entry := func(pid, ppid uint32, bin string, p Process, bits, gen uint64, setBits bool) error {
		r, err := newRecord(m.Collection.BTF, "execve_map_value")
		if err != nil {
			return err
		}
		for path, v := range map[string]uint64{
			"key.pid":         uint64(pid),
			"key.ktime":       1,
			"pkey.pid":        uint64(ppid),
			"pkey.ktime":      1,
			"nspid":           uint64(p.NSPID),
			"bin.path_length": uint64(len(bin)),
		} {
			if err := r.set(path, v); err != nil {
				return err
			}
		}
		if setBits {
			for path, v := range map[string]uint64{"bin.mb_bitset": bits, "bin.mb_gen": gen} {
				if err := r.set(path, v); err != nil {
					return fmt.Errorf("bpfpolicy: the object keeps no binary sets in its execve map: %w", err)
				}
			}
		}
		if err := r.obj.SetString("bin.path", bin); err != nil {
			return err
		}
		// The exec sensor also keeps the end of the path, indexed by the
		// position in the path modulo 128, and its last bytes reversed, for
		// the postfix filters.
		end := make([]byte, 128)
		for i := range len(bin) {
			end[i&0x7f] = bin[i]
		}
		endR := make([]byte, 128)
		for j := range min(len(bin), len(endR)) {
			endR[j] = bin[len(bin)-1-j]
		}
		if err := r.obj.SetBytes("bin.end", end); err != nil {
			return err
		}
		if err := r.obj.SetBytes("bin.end_r", endR); err != nil {
			return err
		}
		// The namespaces and capabilities recorded at exec.
		inums := namespaces(p, true)
		for i, name := range NamespaceNames {
			if err := r.set(fmt.Sprintf("ns.inum[%d]", i), uint64(inums[name])); err != nil {
				return err
			}
		}
		caps := p.Caps
		if p.ExecCaps != nil {
			caps = *p.ExecCaps
		}
		for path, v := range map[string]uint64{
			"caps.permitted": caps.Permitted, "caps.effective": caps.Effective, "caps.inheritable": caps.Inheritable,
		} {
			if err := r.set(path, v); err != nil {
				return err
			}
		}
		b, err := r.bytes()
		if err != nil {
			return err
		}
		return w.Update("execve_map", binary.LittleEndian.AppendUint32(nil, pid), b)
	}
	if err := entry(p.TGID, p.PPID, p.Binary, p, bits, gen, setBits); err != nil {
		return err
	}
	// An exec of a process that has run another program before has its own
	// earlier exec as its parent; it keeps the entry of the process.
	if p.PPID != 0 && p.PPID != p.TGID {
		parent := p.Parent
		if parent == "" {
			parent = "/parent"
		}
		if err := entry(p.PPID, 1, parent, Process{}, 0, 0, false); err != nil {
			return err
		}
	}
	if p.TGID != 1 && p.PPID != 1 && p.PPID != p.TGID {
		return entry(1, 0, "/sbin/init", Process{}, 0, 0, false)
	}
	return nil
}

// eventOffsets returns the offsets of the action and of the arguments in a
// generic kprobe event.
func (m *Machine) eventOffsets() (action, args int, err error) {
	t := firstStruct(m.Collection.BTF, "msg_generic_kprobe")
	if t == nil {
		return 0, 0, fmt.Errorf("no struct msg_generic_kprobe")
	}
	action, args = -1, -1
	for _, mem := range t.Members {
		switch mem.Name {
		case "action":
			action = int(mem.Offset / 8)
		case "args":
			args = int(mem.Offset / 8)
		}
	}
	if action < 0 || args < 0 {
		return 0, 0, fmt.Errorf("struct msg_generic_kprobe has no action or args")
	}
	return action, args, nil
}

// decode reads the fields of a generic kprobe event that the comparison uses.
// The tracepoint and LSM objects send the same struct.
func (m *Machine) decode(out *Outcome, rec []byte) error {
	action, args, err := m.eventOffsets()
	if err != nil {
		return err
	}
	if len(rec) < args {
		return fmt.Errorf("event of %d bytes", len(rec))
	}
	out.Posted = true
	out.Action = binary.LittleEndian.Uint64(rec[action:])
	out.Args = rec[args:]
	return nil
}

func firstStruct(spec *btf.Spec, name string) *btf.Type {
	for _, t := range spec.TypesByName(name, btf.KindStruct) {
		if t.Size > 0 {
			return t
		}
	}
	return nil
}
