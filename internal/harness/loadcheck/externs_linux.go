//go:build linux

package loadcheck

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// Reasons an extern cannot be resolved the way libbpf would, carried by an
// [ExternError].
const (
	// ReasonExternUnresolved: a strong kfunc or ksym that the running
	// kernel's vmlinux BTF or /proc/kallsyms does not have.
	ReasonExternUnresolved = "extern-unresolved"

	// ReasonKallsymsHidden: an untyped ksym, but /proc/kallsyms shows no
	// addresses (kptr_restrict), so a found symbol would read as 0.
	ReasonKallsymsHidden = "kallsyms-hidden"
)

// poisonCallKfunc is the immediate libbpf writes into the call of a weak kfunc
// the kernel lacks (its POISON_CALL_KFUNC_BASE): the call becomes one of a
// helper that does not exist, which the verifier rejects only if it is
// reachable.
const poisonCallKfunc = 2002000000

// ExternError is why an extern of a program could not be resolved against the
// running kernel. Reason is one of the Reason* constants.
type ExternError struct {
	Reason string
	Msg    string
}

func (e *ExternError) Error() string { return e.Msg }

// KernelSyms is what the running kernel offers for resolving the externs of a
// program: its vmlinux BTF (nil before 5.2), the addresses of /proc/kallsyms,
// and the BTF of any test modules the caller adds for kfuncs that vmlinux
// lacks. [ReadKernelSyms] builds one; [LoadCollection] uses a process-wide one
// for the programs it loads.
type KernelSyms struct {
	btf      *btf.Spec
	kallsyms map[string]uint64

	// kallsymsShown is set when /proc/kallsyms gave at least one address
	// that is not 0: with kptr_restrict hiding them, every address is 0.
	kallsymsShown bool

	// modules are the BTF of test modules the caller loaded for the run
	// (bpf_testmod), searched for a kfunc that vmlinux lacks.
	modules []*ModuleBTF
}

// ReadKernelSyms reads /sys/kernel/btf/vmlinux and /proc/kallsyms. Either may
// be missing; what is missing resolves nothing, so a program whose extern
// needs it is reported as unresolved rather than loaded.
func ReadKernelSyms() *KernelSyms {
	k := &KernelSyms{kallsyms: map[string]uint64{}}
	if raw, err := os.ReadFile("/sys/kernel/btf/vmlinux"); err == nil {
		k.btf, _ = btf.Parse(raw)
	}
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return k
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 {
			continue // a module symbol, or malformed
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		k.kallsymsShown = true
		if _, dup := k.kallsyms[fields[2]]; !dup {
			k.kallsyms[fields[2]] = addr
		}
	}
	return k
}

// AddModule records the BTF of a loaded test module, so that a kfunc the
// module defines but vmlinux does not resolves against it. The caller inserts
// the module and opens its BTF ([InsertModule], [OpenModuleBTF]).
func (k *KernelSyms) AddModule(m *ModuleBTF) { k.modules = append(k.modules, m) }

// BTF is the running kernel's vmlinux BTF, or nil when the kernel has none.
func (k *KernelSyms) BTF() *btf.Spec { return k.btf }

// btfID returns the ID of the first type of kind kind named name in the
// vmlinux BTF.
func (k *KernelSyms) btfID(name string, kind btf.Kind) (uint32, bool) {
	if k.btf == nil {
		return 0, false
	}
	ts := k.btf.TypesByName(name, kind)
	if len(ts) == 0 {
		return 0, false
	}
	return ts[0].ID, true
}

// moduleKfunc returns the id of a kfunc of a loaded test module and the
// module's index in k.modules.
func (k *KernelSyms) moduleKfunc(name string) (id uint32, module int, ok bool) {
	for i, m := range k.modules {
		if id, ok := m.FuncID(name); ok {
			return id, i, true
		}
	}
	return 0, 0, false
}

// fdArray is the fd_array of a program that calls kfuncs of the test
// modules: entry i+1 is the BTF of k.modules[i], entry 0 is not read.
func (k *KernelSyms) fdArray() []int32 {
	fds := make([]int32, 1+len(k.modules))
	for i, m := range k.modules {
		fds[i+1] = int32(m.FD) //nolint:gosec // a file descriptor
	}
	return fds
}

// ResolveExterns rewrites the extern sites of a program the way libbpf does
// before it loads a program: a kfunc call gets the ID of the FUNC in vmlinux
// BTF (offset 0, so vmlinux itself) or of a loaded module (offset into
// fd_array), a typed ksym the ID of its VAR, an untyped ksym becomes a plain
// LD_IMM64 of its kallsyms address, and a weak ksym that the kernel lacks
// loads 0. A weak kfunc that the kernel lacks is poisoned, as libbpf poisons
// it: the call becomes one of a helper that does not exist, so a program that
// guards it (the weak ksym address above resolves to 0, so the branch is dead)
// loads, and one that reaches it is refused, as on a real kernel. It returns
// the rewritten instructions and the fd_array for the module kfuncs, if any. A
// strong extern that the kernel lacks and an untyped ksym when kallsyms hides
// its addresses are an *[ExternError] that names the reason.
//
// externs is indexed by the immediate of an extern site, so it is the
// collection's externs in index order, not a per-program slice.
func (k *KernelSyms) ResolveExterns(insns []ebpf.Instruction, externs []ebpf.Extern) ([]ebpf.Instruction, []int32, error) {
	out := append([]ebpf.Instruction(nil), insns...)
	var fds []int32
	for i, in := range out {
		isCall := in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc
		isLoad := in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoBTFID
		if !isCall && !isLoad {
			continue
		}
		if in.Imm < 0 || int(in.Imm) >= len(externs) {
			return nil, nil, &ExternError{ReasonExternUnresolved, "insn " + strconv.Itoa(i) + ": extern index " + strconv.FormatInt(int64(in.Imm), 10) + " of " + strconv.Itoa(len(externs))}
		}
		e := externs[in.Imm]
		switch {
		case isCall:
			id, ok := k.btfID(e.Name, btf.KindFunc)
			if !ok {
				if mid, mod, found := k.moduleKfunc(e.Name); found {
					// A module kfunc: the offset indexes fd_array.
					out[i].Imm, out[i].Off = int32(mid), int16(mod+1) //nolint:gosec // a BTF type id, a small index
					fds = k.fdArray()
					continue
				}
			}
			switch {
			case !ok && e.Weak:
				// libbpf poisons the call of a weak kfunc the kernel
				// lacks, so a guarded (dead) call loads and a reached
				// one is refused.
				out[i].Src, out[i].Imm, out[i].Imm64 = 0, poisonCallKfunc, 0
				continue
			case !ok:
				return nil, nil, &ExternError{ReasonExternUnresolved, "kfunc " + e.Name + " not in vmlinux BTF"}
			}
			out[i].Imm, out[i].Off = int32(id), 0 //nolint:gosec // a BTF type ID
		case e.Typed:
			id, ok := k.btfID(e.Name, btf.KindVar)
			switch {
			case ok:
				out[i].Imm, out[i].Imm64 = int32(id), uint64(id) //nolint:gosec // a BTF type ID
			case e.Weak:
				out[i].Src, out[i].Imm, out[i].Imm64 = 0, 0, 0
			default:
				return nil, nil, &ExternError{ReasonExternUnresolved, "typed ksym " + e.Name + " not in vmlinux BTF"}
			}
		default:
			if !k.kallsymsShown {
				return nil, nil, &ExternError{ReasonKallsymsHidden, "ksym " + e.Name + ": /proc/kallsyms shows no addresses"}
			}
			addr, ok := k.kallsyms[e.Name]
			if !ok && !e.Weak {
				return nil, nil, &ExternError{ReasonExternUnresolved, "ksym " + e.Name + " not in /proc/kallsyms"}
			}
			out[i].Src, out[i].Imm, out[i].Imm64 = 0, int32(uint32(addr)), addr //nolint:gosec // the low half, as decoded
		}
	}
	return out, fds, nil
}

var (
	kernelSymsOnce  sync.Once
	kernelSymsCache *KernelSyms
)

// defaultKernelSyms reads the running kernel's vmlinux BTF and kallsyms once
// per process. [LoadCollection] resolves a program's externs against it; it
// has no test modules, which the programs loaded there do not use.
func defaultKernelSyms() *KernelSyms {
	kernelSymsOnce.Do(func() { kernelSymsCache = ReadKernelSyms() })
	return kernelSymsCache
}
