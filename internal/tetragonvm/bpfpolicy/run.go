package bpfpolicy

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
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
// process in the execve map, builds the task and the arguments, and runs the
// entry program with the tail calls it makes.
func (m *Machine) Run(c Call) (*Outcome, error) {
	w, err := m.newWorld()
	if err != nil {
		return nil, err
	}
	task := &ctx.Task{PID: c.Process.PID, TGID: c.Process.TGID, UID: c.Process.UID, Comm: c.Process.Comm}
	obj, err := m.Kernel.Task(task)
	if err != nil {
		return nil, err
	}
	fs, err := w.fs()
	if err != nil {
		return nil, err
	}
	if err := obj.SetPtr("fs", fs); err != nil {
		return nil, err
	}
	if err := m.execve(c.Process); err != nil {
		return nil, err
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
		case a.Text || a.Str != "":
			if vals[i], err = w.userString(a.Str); err != nil {
				return nil, err
			}
		default:
			vals[i] = a.Int
		}
	}
	regs := ctx.NewRegs(ctx.ArchX86_64)
	if c.Syscall {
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

	defer func() { m.names = w.names }()
	// The programs read the registers with bpf_probe_read_kernel through
	// the context pointer, so the context has to be there in kernel memory
	// as well, at the address the VM gives it.
	//
	// Gap in ebpf (RunCtx does not expose the context to the kernel read
	// helpers): drop this mapping once it does.
	if m.regs == nil {
		m.regs = make([]byte, len(regs.Bytes()))
		if err := m.Kernel.Memory().Map(ctxAddr, m.regs); err != nil {
			return nil, err
		}
	}
	if err := m.Kernel.Memory().Write(ctxAddr, regs.Bytes()); err != nil {
		return nil, err
	}

	out := &Outcome{}
	env := &ctx.Env{
		Task:       task,
		Kernel:     m.Kernel.Memory(),
		User:       &w.umem,
		CPUs:       uint32(m.cpus),
		PerCPUBase: m.Kernel.PerCPU(m.cpus),
		Now:        func() uint64 { return 1_000_000_000 },
		OnAction: func(a ctx.Action) {
			switch a.Kind {
			case ctx.ActionSendSignal, ctx.ActionSendSignalThread:
				out.Signals = append(out.Signals, a.Value)
			case ctx.ActionOverrideReturn:
				out.Overrides = append(out.Overrides, a.Value)
			}
		},
	}
	reader := m.Map("tg_rb_events").(*maps.RingBuf).Reader()
	if out.Return, err = m.entry.RunCtx(regs, env); err != nil {
		return out, fmt.Errorf("entry program: %w", err)
	}
	if err := m.override(c, regs, env, out); err != nil {
		return out, err
	}
	for rec := range reader.All() {
		out.Events = append(out.Events, rec)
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
// other functions, whose return value replaces that of the function.
func (m *Machine) override(c Call, regs *ctx.Regs, env *ctx.Env, out *Outcome) error {
	if c.Syscall {
		if _, err := m.overKprobe.RunCtx(regs, env); err != nil {
			return fmt.Errorf("override program: %w", err)
		}
		return nil
	}
	ret, err := m.overFmod.RunCtx(ctx.NewTracing(nil, 0, true), env)
	if err != nil {
		return fmt.Errorf("override program: %w", err)
	}
	if ret != 0 {
		out.Overrides = append(out.Overrides, int64(int32(ret)))
	}
	return nil
}

// syscallRegs are the registers of the arguments of a system call on x86_64.
var syscallRegs = [...]string{"di", "si", "dx", "r10", "r8", "r9"}

// execve fills the execve map entry the exec sensor makes for the process.
func (m *Machine) execve(p Process) error {
	r, err := newRecord(m.Collection.BTF, "execve_map_value")
	if err != nil {
		return err
	}
	for path, v := range map[string]uint64{
		"key.pid":         uint64(p.TGID),
		"key.ktime":       1,
		"bin.path_length": uint64(len(p.Binary)),
	} {
		if err := r.set(path, v); err != nil {
			return err
		}
	}
	if err := r.obj.SetString("bin.path", p.Binary); err != nil {
		return err
	}
	b, err := r.bytes()
	if err != nil {
		return err
	}
	mp := m.Map("execve_map")
	for _, k := range mp.(interface{ Keys() [][]byte }).Keys() {
		_ = mp.Delete(k)
	}
	return m.update("execve_map", binary.LittleEndian.AppendUint32(nil, p.TGID), b)
}

// decode reads the fields of a generic kprobe event that the comparison
// uses.
func (m *Machine) decode(out *Outcome, rec []byte) error {
	spec := m.Collection.BTF
	t := firstStruct(spec, "msg_generic_kprobe")
	if t == nil {
		return fmt.Errorf("no struct msg_generic_kprobe")
	}
	actionOff, argsOff := -1, -1
	for _, mem := range t.Members {
		switch mem.Name {
		case "action":
			actionOff = int(mem.Offset / 8)
		case "args":
			argsOff = int(mem.Offset / 8)
		}
	}
	if actionOff < 0 || argsOff < 0 || len(rec) < argsOff {
		return fmt.Errorf("event of %d bytes", len(rec))
	}
	out.Posted = true
	out.Action = binary.LittleEndian.Uint64(rec[actionOff:])
	out.Args = rec[argsOff:]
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
