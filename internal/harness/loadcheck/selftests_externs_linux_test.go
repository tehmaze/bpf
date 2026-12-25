package loadcheck_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/harness/selftests"
)

// The reasons a selftest's records, rather than its program, are what the
// kernel refused. The extern-resolution reasons live in the loadcheck
// package ([loadcheck.ReasonExternUnresolved] and the others).
const (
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

// testmodEnv names a directory of test modules built for the guest kernels
// (internal/harness/selftests/build_testmod.sh): <dir>/<release>/*.ko. When
// it holds modules for the running kernel's release, the corpus inserts
// them and resolves the kfuncs they define.
const testmodEnv = "BPF_TESTMOD_DIR"

// loadTestModules inserts the modules that BPF_TESTMOD_DIR has for the
// running kernel and adds their BTF to k, so that a kfunc a module defines
// but vmlinux lacks resolves against it. Without modules for this release
// nothing happens; a module that the kernel refuses fails the test.
func loadTestModules(t testing.TB, k *loadcheck.KernelSyms) {
	dir := os.Getenv(testmodEnv)
	if dir == "" {
		return
	}
	_, release := loadcheck.RunningKernel()
	kos, _ := filepath.Glob(filepath.Join(dir, release, "*.ko"))
	if len(kos) == 0 {
		t.Logf("%s: no modules for %s", testmodEnv, release)
		return
	}
	for _, ko := range kos {
		if err := loadcheck.InsertModule(ko); err != nil {
			t.Fatal(err)
		}
		m, err := loadcheck.OpenModuleBTF(strings.TrimSuffix(filepath.Base(ko), ".ko"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		k.AddModule(m)
		t.Logf("%s: loaded %s", testmodEnv, m.Name)
	}
}

// corpusOptions loads the programs that testelf cannot through ebpf/object,
// with CO-RE relocated against the running kernel's BTF when it has one.
func corpusOptions(k *loadcheck.KernelSyms) []selftests.Option {
	if k.BTF() == nil {
		return []selftests.Option{selftests.WithObject()}
	}
	return []selftests.Option{selftests.WithTargetBTF(k.BTF())}
}
