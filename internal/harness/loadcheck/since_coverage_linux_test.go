//go:build linux

package loadcheck_test

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/internal/testelf"
)

// sinceEnums pairs a uapi enum of the kernel's BTF with the since table that
// should list every one of its enumerators.
var sinceEnums = []struct {
	enum   string // the BTF enum
	prefix string // the prefix of its enumerators
	what   string // the name of the table, for messages
	table  []since.Enum
}{
	{"bpf_func_id", "BPF_FUNC_", "Helpers", since.Helpers},
	{"bpf_prog_type", "BPF_PROG_TYPE_", "ProgTypes", since.ProgTypes},
	{"bpf_map_type", "BPF_MAP_TYPE_", "MapTypes", since.MapTypes},
	{"bpf_attach_type", "BPF_", "AttachTypes", since.AttachTypes},
}

// TestSinceTablesCoverKernel reads the uapi enums from the running kernel's
// own BTF and checks that the since tables know every enumerator, no later
// than this release. It is how a weekly run notices that the kernels have
// moved past the tables (internal/since/gen.sh reads a fixed list of tags):
// a helper, program, map or attach type that a kernel has and the tables do
// not, or one the tables date after a release that already has it. The cure
// is to append the new releases to internal/since/testdata/tags.txt (mksince
// newtags lists them) and run internal/since/gen.sh.
func TestSinceTablesCoverKernel(t *testing.T) {
	raw, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("the kernel has no BTF (/sys/kernel/btf/vmlinux)")
	}
	if err != nil {
		t.Fatal(err)
	}
	btf, err := testelf.ParseBTF(raw)
	if err != nil {
		t.Fatalf("the kernel's BTF does not parse, perhaps a kind newer than the parser: %v", err)
	}
	k := runningKernel()
	enums := map[string]*testelf.Type{}
	for i := range btf.Types {
		if ty := &btf.Types[i]; ty.Kind == testelf.KindEnum && ty.Name != "" {
			enums[ty.Name] = ty
		}
	}
	for _, e := range sinceEnums {
		ty := enums[e.enum]
		if ty == nil {
			// Old kernels leave an enum out of BTF when nothing uses it.
			t.Logf("enum %s: not in the kernel's BTF", e.enum)
			continue
		}
		var missing, late, checked int
		for _, en := range ty.Enums {
			if strings.HasPrefix(en.Name, "__") {
				continue // __MAX_BPF_MAP_TYPE and the like
			}
			name := strings.ToLower(strings.TrimPrefix(en.Name, e.prefix))
			have, ok := since.ByID(e.table, int64(en.Value))
			if !ok && name == "unspec" {
				continue // BPF_FUNC_unspec is no helper
			}
			checked++
			switch {
			case !ok:
				missing++
				t.Errorf("%s %d (%s): kernel %v has it, since.%s does not; the tables stop at %v",
					e.enum, en.Value, name, k, e.what, since.Newest)
			case !k.AtLeast(have.Since):
				late++
				t.Errorf("%s %d (%s): since.%s says %v, kernel %v already has it",
					e.enum, en.Value, name, e.what, have.Since, k)
			}
		}
		t.Logf("enum %s: %d enumerators, %d missing from since.%s, %d dated too late", e.enum, checked, missing, e.what, late)
	}
}
