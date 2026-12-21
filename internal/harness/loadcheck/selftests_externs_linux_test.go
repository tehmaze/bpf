package loadcheck_test

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/selftests"
)

// The reasons of a selftest whose externs cannot be resolved the way
// libbpf would. Most strong ones are the bpf_testmod kfuncs: the test module
// is not loaded in the guests.
const (
	// reasonExternUnresolved: a strong kfunc or ksym that the running
	// kernel's vmlinux BTF or /proc/kallsyms does not have.
	reasonExternUnresolved = "extern-unresolved"

	// reasonWeakKfunc: a weak kfunc that the kernel does not have. libbpf
	// turns its calls into poisoned ones, which this harness does not.
	reasonWeakKfunc = "weak-kfunc-unresolved"

	// reasonKallsymsHidden: an untyped ksym, but /proc/kallsyms shows no
	// addresses (kptr_restrict), so a found symbol would read as 0.
	reasonKallsymsHidden = "kallsyms-hidden"

	// reasonObjectFuncInfo: a func_info record of a program that
	// ebpf/object loaded does not name the FUNC of its function in the BTF
	// that is sent with it.
	reasonObjectFuncInfo = "object-func-info-mismatch"

	// reasonObjectBTF: the kernel refused such a program over its BTF,
	// func_info, line_info or an extern's BTF ID: records this harness made.
	reasonObjectBTF = "object-btf-rejected"

	// reasonObjectBTFDropped: the kernel refused the BTF of such a
	// program, and the program, loaded without it and its func_info, was
	// rejected.
	reasonObjectBTFDropped = "object-btf-dropped"
)

// checkObjectFuncInfo checks that each func_info record of a program that
// ebpf/object loaded names, in blob (the BTF sent with it), a FUNC of the
// program or one of its subprograms. ebpf/object numbers the types of the
// object's BTF; the harness sends testelf's copy with fixups.
func checkObjectFuncInfo(blob []byte, c *selftests.Case) error {
	if len(blob) == 0 || len(c.FuncInfo) == 0 {
		return nil
	}
	spec, err := btf.Parse(blob)
	if err != nil {
		return fmt.Errorf("parse the BTF sent: %w", err)
	}
	names := append([]string{c.Func}, c.Subprogs...)
	for _, fi := range c.FuncInfo {
		if int(fi.TypeID) >= len(spec.Types) {
			return fmt.Errorf("func_info type %d of %d types", fi.TypeID, len(spec.Types))
		}
		t := spec.Types[fi.TypeID]
		if t.Kind != btf.KindFunc || !slices.Contains(names, t.Name) {
			return fmt.Errorf("func_info type %d is %v %q, not a FUNC of %v", fi.TypeID, t.Kind, t.Name, names)
		}
	}
	return nil
}

// objectBTFMessages are parts of the kernel's messages about func_info,
// line_info, the program's BTF and the BTF ID of a kfunc call, which the
// loader checks around the verifier. They are narrow on purpose: the
// verifier's own messages about kfunc arguments mention ptr_to_btf_id.
var objectBTFMessages = []string{
	"func_info", "func info", "line_info", "line info", "invalid type id",
	"kernel btf_id", "invalid btf", "invalid BTF", "BTF section",
}

// objectBTFRejected reports whether the last verifier message is about the
// records that the harness supplies rather than about the program.
func objectBTFRejected(detail string) bool {
	for _, m := range objectBTFMessages {
		if strings.Contains(detail, m) {
			return true
		}
	}
	return false
}

// externError is why an extern could not be resolved; reason is one of the
// constants above.
type externError struct {
	reason string
	msg    string
}

func (e *externError) Error() string { return e.msg }

// kernelSyms is what the running kernel offers for resolving externs: its
// vmlinux BTF (nil before 5.2) and the addresses of /proc/kallsyms.
type kernelSyms struct {
	btf      *btf.Spec
	kallsyms map[string]uint64

	// kallsymsShown is set when /proc/kallsyms gave at least one address
	// that is not 0: with kptr_restrict hiding them, every address is 0.
	kallsymsShown bool
}

// readKernelSyms reads /sys/kernel/btf/vmlinux and /proc/kallsyms. Either may
// be missing; what is missing resolves nothing.
func readKernelSyms(t testing.TB) *kernelSyms {
	k := &kernelSyms{kallsyms: map[string]uint64{}}
	if raw, err := os.ReadFile("/sys/kernel/btf/vmlinux"); err == nil {
		if k.btf, err = btf.Parse(raw); err != nil {
			t.Logf("vmlinux BTF: %v", err)
		}
	}
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		t.Logf("kallsyms: %v", err)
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

// corpusOptions loads the programs that testelf cannot through ebpf/object,
// with CO-RE relocated against the running kernel's BTF when it has one.
func (k *kernelSyms) corpusOptions() []selftests.Option {
	if k.btf == nil {
		return []selftests.Option{selftests.WithObject()}
	}
	return []selftests.Option{selftests.WithTargetBTF(k.btf)}
}

// btfID returns the ID of the first type of kind kind named name in the
// vmlinux BTF.
func (k *kernelSyms) btfID(name string, kind btf.Kind) (uint32, bool) {
	if k.btf == nil {
		return 0, false
	}
	ts := k.btf.TypesByName(name, kind)
	if len(ts) == 0 {
		return 0, false
	}
	return ts[0].ID, true
}

// resolveExterns rewrites the extern sites of a program loaded by
// ebpf/object the way libbpf does before it loads a program: a kfunc call
// gets the ID of the FUNC in vmlinux BTF (offset 0, so vmlinux itself), a
// typed ksym the ID of its VAR, an untyped ksym becomes a plain LD_IMM64 of
// its kallsyms address, and a weak ksym that the kernel lacks loads 0. A
// strong extern that the kernel lacks, a weak kfunc that it lacks (libbpf
// turns its call into a poisoned one) and an untyped ksym when kallsyms
// hides its addresses are an *externError that names the reason.
func (k *kernelSyms) resolveExterns(insns []ebpf.Instruction, externs []ebpf.Extern) ([]ebpf.Instruction, error) {
	out := append([]ebpf.Instruction(nil), insns...)
	for i, in := range out {
		isCall := in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc
		isLoad := in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoBTFID
		if !isCall && !isLoad {
			continue
		}
		if in.Imm < 0 || int(in.Imm) >= len(externs) {
			return nil, fmt.Errorf("insn %d: extern index %d of %d", i, in.Imm, len(externs))
		}
		e := externs[in.Imm]
		switch {
		case isCall:
			id, ok := k.btfID(e.Name, btf.KindFunc)
			switch {
			case !ok && e.Weak:
				return nil, &externError{reasonWeakKfunc, "weak kfunc " + e.Name + " not in vmlinux BTF"}
			case !ok:
				return nil, &externError{reasonExternUnresolved, "kfunc " + e.Name + " not in vmlinux BTF"}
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
				return nil, &externError{reasonExternUnresolved, "typed ksym " + e.Name + " not in vmlinux BTF"}
			}
		default:
			if !k.kallsymsShown {
				return nil, &externError{reasonKallsymsHidden, "ksym " + e.Name + ": /proc/kallsyms shows no addresses"}
			}
			addr, ok := k.kallsyms[e.Name]
			if !ok && !e.Weak {
				return nil, &externError{reasonExternUnresolved, "ksym " + e.Name + " not in /proc/kallsyms"}
			}
			out[i].Src, out[i].Imm, out[i].Imm64 = 0, int32(uint32(addr)), addr //nolint:gosec // the low half, as decoded
		}
	}
	return out, nil
}
