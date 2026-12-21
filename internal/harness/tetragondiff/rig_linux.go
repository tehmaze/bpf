//go:build linux

package tetragondiff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/tetragon"
)

// The programs of the objects the sensor attaches. The others are reached
// through the tail call arrays, which the object names itself.
const (
	entryProgram    = "generic_kprobe_event"
	returnProgram   = "generic_retkprobe_event"
	overrideProgram = "generic_kprobe_override"
)

// eventMap is the ring buffer the programs send their records to.
const eventMap = "tg_rb_events"

// perfMap is the perf event array the objects without a ring buffer send
// their records to.
const perfMap = "tcpmon_map"

// SkipError says that the kernel lacks something the differential needs. The
// test skips on it.
type SkipError struct{ Reason string }

func (e *SkipError) Error() string { return e.Reason }

func skipf(format string, a ...any) error { return &SkipError{Reason: fmt.Sprintf(format, a...)} }

// rig is one hook, loaded twice: in a machine and in the kernel.
type rig struct {
	hook *tetragon.Hook
	m    *bpfpolicy.Machine

	// entry and ret are the kernel objects of the entry and the return
	// probes; ret is nil for a hook without a return probe.
	entry, ret *kernelObject

	// output is the object of the output program of an LSM hook, which
	// follows the core program; it shares the maps of entry.
	output *kernelObject

	entryRing, retRing source
	links              []int
	layout             *Layout

	// notes are what the loader had to leave out.
	notes []string

	pending *pending

	// index and retIndex are the attach cookies of the entry and the return
	// program of the hook: its position among the hooks, and among the hooks
	// that return, of a kprobe-multi set. A rig of one hook has 0 for both.
	index, retIndex uint32

	// mapEntries is the size of the maps that hold an entry for each hook
	// of the object being loaded (config_map and filter_map), 0 for one.
	mapEntries int

	// multi says that the kernel objects are the kprobe-multi ones, whose
	// override programs are attached by their own links, which a differential
	// does not model.
	multi bool

	// owner is the rig that holds the kernel objects, rings and links the
	// rig shares with the other hooks of a kprobe-multi set; nil for a rig
	// of its own.
	owner *rig

	// cache holds, for the base rig of a set, the events of the rings that
	// were read for the step being finished, by ring: the hooks of a set
	// send to one ring, and each takes its own, by func_id.
	cache map[source][]Event

	// tagged says that the config of each hook of the kernel's set carries
	// the hook's index plus one as func_id, which tells the events apart.
	tagged bool
}

// pending is a call whose entry program ran in the machine.
type pending struct {
	call bpfpolicy.Call
	out  *bpfpolicy.Outcome
}

// newRig loads the hook of a plan in a machine and in the kernel and attaches
// the kernel programs. dir holds the objects, target is the BTF of the running
// kernel.
func newRig(dir string, plan *Plan, idx int, target *btf.Spec, kv bpf.KernelVersion) (out *rig, err error) {
	h := plan.Hooks[idx]
	r := &rig{hook: h}
	defer func() {
		if err != nil {
			r.close()
			out = nil
		}
	}()

	enc, err := bpfpolicy.Encode(h)
	if err != nil {
		return nil, fmt.Errorf("hook %d: %w", idx, err)
	}
	enc.Mode = bpfpolicy.PolicyMode(plan.Policy)

	switch h.Kind {
	case tetragon.HookKprobe:
		err = r.buildKprobe(dir, enc, target, kv)
	case tetragon.HookLSM:
		err = r.buildLSM(dir, enc, target, kv)
	case tetragon.HookUprobe:
		err = r.buildUprobe(dir, enc, target, kv)
	default:
		err = skipf("hooks of kind %v are outside this differential", h.Kind)
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// objectPaths are the paths of the objects, and a skip for one that the
// directory lacks.
func objectPaths(dir string, kv bpf.KernelVersion, names ...string) ([]string, error) {
	var out []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if _, err := os.Stat(p); err != nil {
			return nil, skipf("the object %s for kernel %d.%d is missing: %v", n, kv.Major, kv.Minor, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// buildKprobe loads the generic kprobe objects of the hook: the entry object
// and, for a hook with a return probe, the return object.
func (r *rig) buildKprobe(dir string, enc *bpfpolicy.Hook, target *btf.Spec, kv bpf.KernelVersion) (err error) {
	h := r.hook
	entryName, retName := ObjectNames(kv)
	paths, err := objectPaths(dir, kv, entryName, retName)
	if err != nil {
		return err
	}
	entryPath, retPath := paths[0], paths[1]

	// The machine: one program set for the hook, as the agent loads them with
	// kprobe multi disabled.
	rwEntry, err := LegacyRewrite(target, kv, entryPath)
	if err != nil {
		return err
	}
	rwRet, err := LegacyRewrite(target, kv, retPath)
	if err != nil {
		return err
	}
	if r.m, err = bpfpolicy.NewMachine(entryPath, target, bpfpolicy.WithKernel(kv), bpfpolicy.WithInstructions(rwEntry), bpfpolicy.WithHooks(enc)); err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	if err = r.m.LoadAt(0, enc); err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	if h.Return {
		if _, err = bpfpolicy.NewReturnMachine(retPath, target, 1, r.m, bpfpolicy.WithInstructions(rwRet)); err != nil {
			return fmt.Errorf("the machine of the return probe: %w", err)
		}
		if err = r.m.LoadReturnAt(0, enc); err != nil {
			return fmt.Errorf("the machine of the return probe: %w", err)
		}
	}
	if r.layout, err = LayoutOf(r.m.Collection.BTF); err != nil {
		return err
	}

	// The kernel: the same objects, with the same read-only data, the same
	// maps and the tail calls linked.
	if r.entry, err = r.loadKernel(entryPath, entryProgram, target, r.m, nil, ""); err != nil {
		return err
	}
	if err = r.m.WriteHookTo(kernelWriter{r.entry}, 0, enc); err != nil {
		return fmt.Errorf("writing the maps of the hook to the kernel: %w", err)
	}
	if h.Return {
		shared := map[string]int{}
		for _, n := range sharedMapNames {
			if fd, ok := r.entry.maps[n]; ok {
				shared[n] = fd
			}
		}
		if r.ret, err = r.loadKernel(retPath, returnProgram, target, r.m.Return, shared, ""); err != nil {
			return err
		}
		if err = r.m.Return.WriteReturnHookTo(kernelWriter{r.ret}, 0, enc); err != nil {
			return fmt.Errorf("writing the maps of the return probe to the kernel: %w", err)
		}
	}

	if r.entryRing, err = r.openRing(r.entry); err != nil {
		return err
	}
	if r.ret != nil {
		if r.retRing, err = r.openRing(r.ret); err != nil {
			return err
		}
	}
	return r.attach()
}

// loadKernel loads an object into the kernel with what the machine m has for
// it: the sizes the sensor gives the maps, the contents of the data sections
// (the feature mask among them), the programs, and the tail calls.
func (r *rig) loadKernel(path, entry string, target *btf.Spec, m *bpfpolicy.Machine, shared map[string]int, lsmHook string) (*kernelObject, error) {
	coll, err := object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs()))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	for _, s := range coll.Maps {
		switch s.Name {
		case "execve_map":
			// The sensor sizes it when it loads the object; the machine does
			// the same.
			s.MaxEntries = 16
		case "config_map", "filter_map":
			s.MaxEntries = uint32(max(r.mapEntries, 1)) //nolint:gosec // a small count.
		}
		// The data sections hold what the machine patched: the feature mask
		// that the selectors switch on.
		if s.Internal && m != nil {
			if mp := m.Map(s.Name); mp != nil {
				if v := mp.Lookup(make([]byte, mp.KeySize())); v != nil {
					s.Init = slices.Clone(v)
				}
			}
		}
	}

	tails, slots := tailTargets(coll)
	names := slices.Clone(tails)
	names = append(names, entry)
	hasOverride := !r.multi && coll.Program(overrideProgram) != nil
	if hasOverride {
		names = append(names, overrideProgram)
	}
	k, err := loadKernelObject(coll, names, shared, lsmHook)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	var refused []string
	for _, n := range names {
		if st, ok := k.stats[n]; ok {
			r.notes = append(r.notes, fmt.Sprintf("verifier %s %s: %s", filepath.Base(path), n, st))
		}
		if why, bad := k.refused[n]; bad {
			if n == overrideProgram {
				note := fmt.Sprintf("the kernel refused %s: %s; an override is not applied", n, refusalSummary(why))
				if v, ok := ConfigOption(KernelConfig(), "CONFIG_BPF_KPROBE_OVERRIDE"); ok {
					note += "; CONFIG_BPF_KPROBE_OVERRIDE is " + v
				}
				r.notes = append(r.notes, note)
				continue
			}
			if st, ok := k.stats[n]; ok && knownRegression(runningKernel(), why, st) {
				k.Close()
				return nil, skipf("Linux 6.19 refuses %s at the verifier's complexity limit, after %d instructions: "+
					"a known gap, with the measured numbers in the package documentation", n, st.Insns)
			}
			refused = append(refused, n+": "+why)
		}
	}
	if len(refused) > 0 {
		k.Close()
		return nil, fmt.Errorf("the kernel refused %s:\n  %s", filepath.Base(path), strings.Join(refused, "\n  "))
	}
	if err := k.link(slots); err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

func (r *rig) openRing(k *kernelObject) (source, error) {
	if fd, ok := k.maps[eventMap]; ok && k.coll.Map(eventMap) != nil {
		n, err := ringSize(k.coll.Map(eventMap))
		if err != nil {
			return nil, err
		}
		rg, err := openRing(fd, n)
		if err != nil {
			return nil, err
		}
		return rg, nil
	}
	// The objects for kernels before 5.8 have no ring buffer: they write to
	// the perf event array, with one event on CPU 0, where the child runs.
	if fd, ok := k.maps[perfMap]; ok {
		pr, err := openPerf(fd)
		if err != nil {
			return nil, err
		}
		return pr, nil
	}
	return nil, fmt.Errorf("the object has neither map %s nor %s", eventMap, perfMap)
}

func ringSize(spec *object.MapSpec) (uint32, error) {
	return loadcheck.LibbpfMaxEntries(spec.Type, spec.MaxEntries)
}

// attach attaches the programs to the function of the hook. The override
// program goes first: kprobes on one function run the newest first, and it
// has to run after the program that decides.
func (r *rig) attach() error {
	sym, err := Symbol(r.hook.Call, r.hook.Syscall)
	if err != nil {
		return skipf("%v", err)
	}
	add := func(fd int, ret bool, what string) error {
		l, err := attachKprobe(fd, sym, ret)
		if err != nil {
			if errors.Is(err, errNoPMU) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
				return skipf("%s: %v", what, err)
			}
			return fmt.Errorf("%s: %w", what, err)
		}
		r.links = append(r.links, l)
		return nil
	}
	if fd, ok := r.entry.progs[overrideProgram]; ok && r.hook.Syscall {
		if err := add(fd, false, "attaching the override program"); err != nil {
			r.notes = append(r.notes, err.Error()+"; an override is not applied")
		}
	}
	if err := add(r.entry.progs[entryProgram], false, "attaching the entry program"); err != nil {
		return err
	}
	if r.ret != nil {
		return add(r.ret.progs[returnProgram], true, "attaching the return program")
	}
	return nil
}

func (r *rig) close() {
	if r == nil || r.owner != nil {
		return
	}
	for _, fd := range r.links {
		_ = unix.Close(fd)
	}
	r.links = nil
	for _, rg := range []source{r.entryRing, r.retRing} {
		if rg != nil {
			rg.close()
		}
	}
	for _, k := range []*kernelObject{r.output, r.entry, r.ret} {
		if k != nil {
			k.Close()
		}
	}
}

// prepare enters the hooked function in the machine for the process pid. The
// process the step starts is described to the kernel and to the machine by the
// same code ([bpfpolicy.Machine.WriteProcessTo]) before any program ran, so
// that the programs of both look at one entry that nothing derived from what
// the programs did. The machine's own entry is the one its entry program finds
// when it enters. The kernel's entry is not touched between here and the call:
// the differential loads no exec sensor, and no program it loads writes to the
// execve map.
func (r *rig) prepare(st Step, pid, uid uint32) error {
	if r.owner != nil {
		r.owner.cache = nil
	}
	r.entryRing.drain()
	if r.retRing != nil {
		r.retRing.drain()
	}
	call := st.Call(r.hook, pid, uid, 0)
	call.Hook, call.ReturnHook = r.index, r.retIndex
	for _, k := range []*kernelObject{r.entry, r.ret} {
		if k == nil {
			continue
		}
		if err := r.m.WriteProcessTo(kernelWriter{k}, call.Process); err != nil {
			return fmt.Errorf("writing the execve map entries: %w", err)
		}
	}
	out, err := r.m.Enter(call)
	if err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	r.pending = &pending{call: call, out: out}
	return nil
}

// entrySets reads the binary sets of the entry of the process pid in the
// machine and in the kernel. Reading a map element changes nothing, and the
// call is over, so the programs are not disturbed.
func (r *rig) entrySets(pid uint32) (*EntrySets, error) {
	key := binary.NativeEndian.AppendUint32(nil, pid)
	spec := r.m.Collection.BTF
	me := r.m.Map("execve_map").Lookup(key)
	if me == nil {
		return nil, errors.New("the machine has no entry for the process")
	}
	var out EntrySets
	var err error
	if out.Machine, err = BinarySetsOf(spec, me); err != nil {
		return nil, err
	}
	k := r.entry
	ms := k.coll.Map("execve_map")
	if ms == nil {
		return nil, errors.New("the kernel object has no execve map")
	}
	ke, errno := lookupElem(k.maps["execve_map"], key, int(ms.ValueSize))
	if errno != 0 {
		return nil, fmt.Errorf("reading the kernel's entry for the process: %w", errno)
	}
	if out.Kernel, err = BinarySetsOf(spec, ke); err != nil {
		return nil, err
	}
	return &out, nil
}

// finish completes the call in the machine with the value the function
// returned to the process, and reads what the kernel programs sent.
func (r *rig) finish(pid uint32, returned uint64, killed, known bool) (kernel, machine Observation, err error) {
	p := r.pending
	r.pending = nil
	p.call.Result = returned
	if !r.hook.Syscall {
		// The function of a kernel hook has a return value of its own: the
		// security hooks of the file operations answer 0 for an allowed one.
		p.call.Result = 0
	}
	out, err := r.m.Leave(p.call, p.out)
	if err != nil {
		return kernel, machine, fmt.Errorf("the machine: %w", err)
	}
	entries, err := r.events(r.entryRing, pid)
	if err != nil {
		return kernel, machine, err
	}
	if r.sockHook() && r.hook.Call == "tcp_connect" {
		if out, err = r.refineSock(p, out, entries, returned); err != nil {
			return kernel, machine, err
		}
	}

	machine = Observation{
		Posted: out.Posted, Events: len(out.Events), Action: out.Action, Args: out.Args,
		ReturnPosted: out.ReturnPosted, ReturnAction: out.ReturnAction,
		Killed: out.Killed(), Returned: returned,
	}
	if n := len(out.Overrides); n > 0 {
		machine.Returned = uint64(out.Overrides[n-1]) //nolint:gosec // register image.
	}
	if len(out.Events) > 0 {
		machine.Header = out.Events[0][:min(len(out.Events[0]), r.layout.args.off)]
	}

	var rets []Event
	if r.retRing != nil {
		if rets, err = r.events(r.retRing, pid); err != nil {
			return kernel, machine, err
		}
	}
	kernel = Observation{Events: len(entries) + len(rets), Killed: killed, Returned: returned}
	if !known {
		// A process that was killed reports nothing; the value is not compared.
		kernel.Returned = machine.Returned
	}
	if len(entries) > 0 {
		e := entries[len(entries)-1]
		kernel.Action, kernel.Args = e.Action, e.Args
		kernel.Header = e.Raw[:r.layout.args.off]
	}
	if len(rets) > 0 {
		kernel.ReturnPosted, kernel.ReturnAction = true, rets[len(rets)-1].Action
	}
	kernel.Posted = len(entries) > 0 && (r.ret == nil || len(rets) > 0)
	if r.ret == nil {
		// The machine has no return event for a hook without a return probe.
		machine.ReturnPosted, machine.ReturnAction = false, 0
	}
	if r.sockHook() {
		kernel.Args, machine.Args = MaskSockAddr(kernel.Args), MaskSockAddr(machine.Args)
	}
	switch r.hook.Kind {
	case tetragon.HookLSM:
		// The hook answers 0 to let the call go on, or a negative error
		// number to refuse it; the process saw the error of the call.
		machine.Returned = uint64(int64(int32(out.Return))) //nolint:gosec // the 32-bit answer of the hook.
		kernel.Returned = 0
		if v := int64(returned); v < 0 { //nolint:gosec // register image.
			kernel.Returned = returned
		}
		if !known {
			kernel.Returned = machine.Returned
		}
	case tetragon.HookUprobe:
		// The probe does not change what the function returns.
		machine.Returned, kernel.Returned = 0, 0
	}
	return kernel, machine, nil
}

// sockHook reports whether the hook reads the socket of a connecting TCP
// socket: the machine cannot know its source port, which the kernel picks.
func (r *rig) sockHook() bool {
	h := r.hook
	return h.Kind == tetragon.HookKprobe && !h.Syscall && (h.Call == "tcp_connect" || h.Call == "tcp_close") && len(h.Args) > 0 && h.Args[0].Type == "sock"
}

// refineSock runs the call of a connecting socket in the machine again, with
// the source address and port that the kernel chose and sent in its event,
// which a plan cannot know; everything else about the socket is the plan's.
// A connect that failed before it reached tcp_connect (no route) made no call
// in the kernel, and the machine makes none either.
func (r *rig) refineSock(p *pending, out *bpfpolicy.Outcome, entries []Event, returned uint64) (*bpfpolicy.Outcome, error) {
	unreachable := int64(returned) == -int64(unix.ENETUNREACH) //nolint:gosec // register image.
	if unreachable {
		return &bpfpolicy.Outcome{}, nil
	}
	if len(entries) == 0 || len(p.call.Args) == 0 || p.call.Args[0].Sock == nil {
		return out, nil
	}
	sk, ok := SockFromArgs(entries[len(entries)-1].Args, *p.call.Args[0].Sock)
	if !ok {
		return out, nil
	}
	call := p.call
	call.Args = slices.Clone(call.Args)
	call.Args[0].Sock = &sk
	call.Continue = true
	again, err := r.m.Enter(call)
	if err != nil {
		return out, fmt.Errorf("the machine: %w", err)
	}
	return again, nil
}

// events reads the records of a ring that the process pid sent.
func (r *rig) events(rg source, pid uint32) ([]Event, error) {
	if o := r.owner; o != nil && o.tagged {
		all, ok := o.cache[rg]
		if !ok {
			var err error
			if all, err = r.readEvents(rg, pid); err != nil {
				return nil, err
			}
			if o.cache == nil {
				o.cache = map[source][]Event{}
			}
			o.cache[rg] = all
		}
		var out []Event
		for _, e := range all {
			if e.FuncID == uint64(r.index)+1 {
				out = append(out, e)
			}
		}
		return out, nil
	}
	return r.readEvents(rg, pid)
}

// readEvents reads the records the process pid sent to the ring.
func (r *rig) readEvents(rg source, pid uint32) ([]Event, error) {
	var out []Event
	recs := rg.drain()
	if err := rg.lost(); err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rg.padded() {
			var err error
			if rec, err = r.layout.Unpad(rec); err != nil {
				return nil, err
			}
		}
		e, err := r.layout.Decode(rec)
		if err != nil {
			return nil, err
		}
		if e.PID == pid {
			out = append(out, e)
		}
	}
	return out, nil
}

// refusalSummary is the line of a refusal that says what the verifier did not
// like: the line about the helper if there is one, else the first line.
func refusalSummary(why string) string {
	lines := strings.Split(why, "\n")
	for _, l := range lines {
		if strings.Contains(l, "cannot use helper") || strings.Contains(l, "unknown func") {
			return strings.TrimSpace(l)
		}
	}
	return strings.TrimSpace(lines[0])
}

// runningKernel is the release of the running kernel.
func runningKernel() bpf.KernelVersion {
	kv, _ := loadcheck.RunningKernel()
	return kv
}
