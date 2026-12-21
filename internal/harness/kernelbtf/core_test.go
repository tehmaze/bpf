package kernelbtf_test

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

// TestCORERelocateKernelIdentity relocates every named member of some large
// kernel structs against the same kernel's BTF. With the local and the target
// BTF equal, the answer is what the BTF says about the member, which the test
// reads without CORERelocate: byte offset from the member's bit offset, size
// from the type, and equal local and target values for every kind.
func TestCORERelocateKernelIdentity(t *testing.T) {
	for _, v := range kernelbtf.Versions() {
		t.Run(v, func(t *testing.T) {
			if !kernelbtf.HasBTF(t, v) {
				t.Skip("no BTF")
			}
			spec := kernelbtf.Spec(t, v)
			var checked int
			for _, name := range []string{"task_struct", "sk_buff", "net_device", "inode"} {
				ts := spec.TypesByName(name, btf.KindStruct)
				if len(ts) == 0 {
					t.Fatalf("no struct %s", name)
				}
				st := ts[0]
				for i, m := range st.Members {
					if m.Name == "" {
						continue
					}
					access := fmt.Sprintf("0:%d", i)
					off, err := relocate(spec, btf.COREFieldByteOffset, st.ID, access)
					if err != nil {
						t.Fatalf("%s.%s: %v", name, m.Name, err)
					}
					if off.Local != off.Target || off.Poison {
						t.Errorf("%s.%s: byte_off %+v, want equal local and target", name, m.Name, off)
					}
					if m.BitfieldSize == 0 {
						if want := uint64(m.Offset / 8); off.Target != want {
							t.Errorf("%s.%s: byte_off %d, want %d", name, m.Name, off.Target, want)
						}
						sz, err := spec.Sizeof(m.Type)
						if err != nil {
							continue // a flexible array or void
						}
						got, err := relocate(spec, btf.COREFieldByteSize, st.ID, access)
						if err != nil || got.Target != uint64(sz) || got.Local != uint64(sz) {
							t.Errorf("%s.%s: byte_sz %+v (%v), want %d", name, m.Name, got, err, sz)
						}
					}
					ex, err := relocate(spec, btf.COREFieldExists, st.ID, access)
					if err != nil || ex.Target != 1 {
						t.Errorf("%s.%s: exists %+v (%v)", name, m.Name, ex, err)
					}
					checked++
				}
			}
			if checked < 100 {
				t.Errorf("only %d members checked", checked)
			}
		})
	}
}

func relocate(spec *btf.Spec, k btf.COREKind, id uint32, access string) (btf.COREFixup, error) {
	return btf.CORERelocate(btf.CORERelo{TypeID: id, Access: access, Kind: k}, spec, spec)
}
