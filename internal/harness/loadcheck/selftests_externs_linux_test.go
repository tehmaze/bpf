package loadcheck_test

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/selftests"
)

// reasonExternUnresolved marks a selftest whose kfunc or ksym the running
// kernel does not have in its vmlinux BTF or /proc/kallsyms. Most are the
// bpf_testmod kfuncs: the test module is not loaded in the guests.
const reasonExternUnresolved = "extern-unresolved"

// errExternUnresolved wraps the name of a strong extern that the kernel
// does not provide.
var errExternUnresolved = errors.New("extern not in the running kernel")

// kernelSyms is what the running kernel offers for resolving externs: its
// vmlinux BTF (nil before 5.2) and the addresses of /proc/kallsyms.
type kernelSyms struct {
	btf      *btf.Spec
	kallsyms map[string]uint64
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
// strong extern that the kernel lacks, and a weak kfunc (libbpf turns its
// call into a poisoned one), is an error wrapping errExternUnresolved.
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
			if !ok {
				return nil, fmt.Errorf("%w: kfunc %s", errExternUnresolved, e.Name)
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
				return nil, fmt.Errorf("%w: typed ksym %s", errExternUnresolved, e.Name)
			}
		default:
			addr, ok := k.kallsyms[e.Name]
			if !ok && !e.Weak {
				return nil, fmt.Errorf("%w: ksym %s", errExternUnresolved, e.Name)
			}
			out[i].Src, out[i].Imm, out[i].Imm64 = 0, int32(uint32(addr)), addr //nolint:gosec // the low half, as decoded
		}
	}
	return out, nil
}
