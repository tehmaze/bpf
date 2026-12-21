//go:build linux

package tetragondiff

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
)

// The objects and programs of the generic LSM and uprobe sensors. The LSM
// sensor loads a core object, which its hook runs, and an output object whose
// program follows it; the uprobe sensor has one object.
const (
	lsmCoreObject   = "bpf_generic_lsm_core_v61.o"
	lsmOutputObject = "bpf_generic_lsm_output_v61.o"
	lsmCoreProgram  = "generic_lsm_event"
	lsmOutProgram   = "generic_lsm_output"

	uprobeObject  = "bpf_generic_uprobe_v61.o"
	uprobeProgram = "generic_uprobe_event"
)

// buildLSM loads the generic LSM objects for the hook: in a machine, and in
// the kernel, where the programs attach to bpf_lsm_<hook>.
func (r *rig) buildLSM(dir string, enc *bpfpolicy.Hook, target *btf.Spec, kv bpf.KernelVersion) (err error) {
	hook := r.hook.Call
	if !v61(kv) {
		return skipf("the LSM objects are those of Linux 6.1 and later; this is %d.%d", kv.Major, kv.Minor)
	}
	if err := needBPFLSM(); err != nil {
		return err
	}
	paths, err := objectPaths(dir, kv, lsmCoreObject, lsmOutputObject)
	if err != nil {
		return err
	}
	if r.m, err = bpfpolicy.NewLSMMachine(paths[0], paths[1], target, hook, bpfpolicy.WithKernel(kv)); err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	if err = r.m.LoadAt(0, enc); err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	if r.layout, err = LayoutOf(r.m.Collection.BTF); err != nil {
		return err
	}
	if r.entry, err = r.loadKernel(paths[0], lsmCoreProgram, target, r.m, nil, hook); err != nil {
		return err
	}
	if err = r.m.WriteHookTo(kernelWriter{r.entry}, 0, enc); err != nil {
		return fmt.Errorf("writing the maps of the hook to the kernel: %w", err)
	}
	// The two objects share the maps they both have, but for the data
	// sections; the output object keeps the contents its file gives it.
	shared := map[string]int{}
	for _, s := range r.entry.coll.Maps {
		if fd, ok := r.entry.maps[s.Name]; ok && !s.Internal {
			shared[s.Name] = fd
		}
	}
	if r.output, err = r.loadKernel(paths[1], lsmOutProgram, target, nil, shared, hook); err != nil {
		return err
	}
	if r.entryRing, err = r.openRing(r.entry); err != nil {
		return err
	}
	// The programs of one LSM hook run in the order of their links, the
	// newest first (unverified), so the output program is attached before
	// the core program it follows.
	for _, p := range []struct {
		k    *kernelObject
		name string
	}{{r.output, lsmOutProgram}, {r.entry, lsmCoreProgram}} {
		fd, err := rawTracepointOpen(p.k.progs[p.name])
		if err != nil {
			return fmt.Errorf("attaching %s to bpf_lsm_%s: %w", p.name, hook, err)
		}
		r.links = append(r.links, fd)
	}
	return nil
}

// needBPFLSM skips the test when the running kernel was not booted with the
// bpf LSM, which the lsm= parameter of the command line or CONFIG_LSM lists:
// the programs attach without it, but the hook never calls them.
func needBPFLSM() error {
	if v, ok := ConfigOption(KernelConfig(), "CONFIG_BPF_LSM"); ok && v != "y" {
		return skipf("the kernel is built without CONFIG_BPF_LSM (it is %s)", v)
	}
	// securityfs lists the active modules; a disposable kernel may not have
	// mounted it.
	const lsmList = "/sys/kernel/security/lsm"
	if _, err := os.Stat(lsmList); err != nil {
		_ = unix.Mount("securityfs", "/sys/kernel/security", "securityfs", 0, "")
	}
	if b, err := os.ReadFile(lsmList); err == nil {
		list := strings.TrimSpace(string(b))
		for _, m := range strings.Split(list, ",") {
			if m == "bpf" {
				return nil
			}
		}
		return skipf("the active security modules are %q: boot with lsm=lockdown,capability,bpf", list)
	}
	if b, err := os.ReadFile("/proc/cmdline"); err == nil {
		for _, f := range strings.Fields(string(b)) {
			if v, ok := strings.CutPrefix(f, "lsm="); ok {
				for _, m := range strings.Split(v, ",") {
					if m == "bpf" {
						return nil
					}
				}
				return skipf("the kernel command line has %s: boot with lsm=lockdown,capability,bpf", f)
			}
		}
	}
	// Nothing says which modules are active: the build's default list
	// decides, and a kernel that lacks bpf there shows as a call that was
	// never made.
	return nil
}

// rawTracepointOpen attaches a tracing or LSM program, whose attach target is
// in the program itself, and returns the descriptor of the link.
func rawTracepointOpen(progFD int) (int, error) {
	attr := struct {
		name   uint64
		progFD uint32
		_      uint32
	}{progFD: uint32(progFD)} //nolint:gosec // a descriptor.
	fd, errno := bpfCall(unix.BPF_RAW_TRACEPOINT_OPEN, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errno != 0 {
		return -1, errno
	}
	return fd, nil
}

// buildUprobe loads the generic uprobe object for the hook in a machine and
// in the kernel, where it attaches to the symbol of the hook in the test
// binary, which is also the helper the steps run.
func (r *rig) buildUprobe(dir string, enc *bpfpolicy.Hook, target *btf.Spec, kv bpf.KernelVersion) (err error) {
	if !v61(kv) {
		return skipf("the uprobe object is that of Linux 6.1 and later; this is %d.%d", kv.Major, kv.Minor)
	}
	if len(r.hook.Symbols) != 1 {
		return skipf("a uprobe with %d symbols is outside this differential", len(r.hook.Symbols))
	}
	paths, err := objectPaths(dir, kv, uprobeObject)
	if err != nil {
		return err
	}
	if r.m, err = bpfpolicy.NewUprobeMachine(paths[0], target, bpfpolicy.WithKernel(kv)); err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	if err = r.m.LoadAt(0, enc); err != nil {
		return fmt.Errorf("the machine: %w", err)
	}
	if r.layout, err = LayoutOf(r.m.Collection.BTF); err != nil {
		return err
	}
	if r.entry, err = r.loadKernel(paths[0], uprobeProgram, target, r.m, nil, ""); err != nil {
		return err
	}
	if err = r.m.WriteHookTo(kernelWriter{r.entry}, 0, enc); err != nil {
		return fmt.Errorf("writing the maps of the hook to the kernel: %w", err)
	}
	if r.entryRing, err = r.openRing(r.entry); err != nil {
		return err
	}

	// The policy names the binary of the agent's image; the kernel's probe
	// goes on the same function of the binary that runs the steps. The offset
	// is read from its symbol table.
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	sym := r.hook.Symbols[0]
	off, err := SymbolOffset(exe, sym)
	if err != nil {
		return skipf("%v", err)
	}
	fd, err := attachPMU(uprobePMU, r.entry.progs[uprobeProgram], exe, off, false)
	if err != nil {
		return skipf("attaching the uprobe on %s at %#x of %s: %v", sym, off, exe, err)
	}
	r.links = append(r.links, fd)
	r.notes = append(r.notes, fmt.Sprintf("uprobe on %s at offset %#x of %s", sym, off, exe))
	return nil
}
