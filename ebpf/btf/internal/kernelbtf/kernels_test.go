package kernelbtf

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// TestCachedKernels extracts and parses the BTF of every cached kernel. It is
// skipped per kernel when the kernel is not cached; BPF_FETCH_KERNELS=1
// fetches the missing ones.
func TestCachedKernels(t *testing.T) {
	for _, v := range Versions() {
		t.Run(v, func(t *testing.T) {
			has := HasBTF(t, v)
			if v == "4.19" && has {
				t.Fatal("4.19 unexpectedly has BTF")
			}
			if !has {
				t.Logf("kernel %s: no BTF", v)
				t.Skipf("kernel %s has no vmlinux BTF", v)
			}
			s := Spec(t, v)
			var task, skb bool
			for i := range s.Types {
				ty := &s.Types[i]
				if ty.Kind != btf.KindStruct {
					continue
				}
				switch ty.Name {
				case "task_struct":
					task = true
				case "sk_buff":
					skb = true
				}
			}
			if !task || !skb {
				t.Errorf("struct task_struct found: %v, struct sk_buff found: %v", task, skb)
			}
			t.Logf("kernel %s: BTF, %d types", v, len(s.Types))
		})
	}
}
