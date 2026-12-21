package ebpf_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// cachedKernelSpecs parses the vmlinux BTF of the kernel images in the
// loadcheck cache (BPF_KERNEL_CACHE), keyed by directory name, and skips the
// test when there are none.
func cachedKernelSpecs(t *testing.T) map[string]*btf.Spec {
	t.Helper()
	dir := os.Getenv("BPF_KERNEL_CACHE")
	if dir == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			t.Skip("no cache directory")
		}
		dir = filepath.Join(c, "bpf-loadcheck")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*-amd64", "vmlinux.btf"))
	if len(files) == 0 {
		t.Skipf("no cached kernel BTF in %s", dir)
	}
	out := map[string]*btf.Spec{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s, err := btf.Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[filepath.Base(filepath.Dir(f))] = s
	}
	return out
}

// memberOffset returns the byte offset of a direct member of a struct.
func memberOffset(t *testing.T, s *btf.Spec, typ, name string) int16 {
	t.Helper()
	ts := s.TypesByName(typ, btf.KindStruct)
	if len(ts) == 0 {
		t.Fatalf("no struct %s", typ)
	}
	for _, m := range ts[0].Members {
		if m.Name == name {
			return int16(m.Offset / 8)
		}
	}
	t.Fatalf("no member %s.%s", typ, name)
	return 0
}

// TestKprobeReadsModelledTask runs a kprobe program that finds the current
// task and reads task->tgid through bpf_probe_read_kernel and through a
// direct load, then reads a per-CPU variable through bpf_this_cpu_ptr, on
// the BTF of every cached kernel.
func TestKprobeReadsModelledTask(t *testing.T) {
	for name, s := range cachedKernelSpecs(t) {
		t.Run(name, func(t *testing.T) {
			tgid := memberOffset(t, s, "task_struct", "tgid")

			// cpu_number is a per-CPU variable on some kernels and a member of the
			// per-CPU struct pcpu_hot on others.
			pvar, member := "cpu_number", ""
			if len(s.TypesByName(pvar, btf.KindVar)) == 0 {
				pvar, member = "pcpu_hot", "cpu_number"
			}

			k := ctx.NewKernel(s)
			percpu := k.PerCPU(2)
			var field int16
			for cpu := range 2 {
				o, err := k.PerCPUObject(pvar, cpu)
				if err != nil {
					t.Fatal(err)
				}
				if err := o.Set(member, uint64(10+cpu)); err != nil {
					t.Fatal(err)
				}
				off, err := o.Offset(member)
				if err != nil {
					t.Fatal(err)
				}
				field = int16(off)
			}
			task := &ctx.Task{PID: 4242, TGID: 4200, UID: 1000, GID: 1000, Comm: "probe"}
			if _, err := k.Task(task); err != nil {
				t.Fatal(err)
			}

			insns := []ebpf.Instruction{
				ebpf.CallImm(ebpf.HelperGetCurrentTask),
				ebpf.Mov64Reg(ebpf.R6, ebpf.R0),
				// bpf_probe_read_kernel(fp-8, 4, task+tgid)
				ebpf.Mov64Reg(ebpf.R1, ebpf.R10),
				ebpf.Add64Imm(ebpf.R1, -8),
				ebpf.Mov64Imm(ebpf.R2, 4),
				ebpf.Mov64Reg(ebpf.R3, ebpf.R6),
				ebpf.Add64Imm(ebpf.R3, int32(tgid)),
				ebpf.CallImm(ebpf.HelperProbeReadKernel),
				ebpf.LdxW(ebpf.R7, ebpf.R10, -8),
				// direct load at the BTF offset
				ebpf.LdxW(ebpf.R8, ebpf.R6, tgid),
				// *this_cpu_ptr(&cpu_number)
				{Op: ebpf.OpLdImm64, Dst: ebpf.R1, Src: ebpf.PseudoBTFID, Imm: 0},
				ebpf.CallImm(ebpf.HelperThisCPUPtr),
				ebpf.LdxW(ebpf.R9, ebpf.R0, field),
				// r0 = helper | direct<<16 | percpu<<32
				ebpf.Mov64Reg(ebpf.R0, ebpf.R7),
				ebpf.Lsh64Imm(ebpf.R8, 16),
				ebpf.Or64Reg(ebpf.R0, ebpf.R8),
				ebpf.Lsh64Imm(ebpf.R9, 32),
				ebpf.Or64Reg(ebpf.R0, ebpf.R9),
				ebpf.Exit(),
			}
			vm, err := ebpf.New(insns,
				ebpf.WithExterns([]ebpf.Extern{{Name: pvar, Kind: ebpf.ExternKsym, Typed: true}}),
				ebpf.WithKsyms(k.Ksyms()))
			if err != nil {
				t.Fatal(err)
			}
			env := &ctx.Env{Kernel: k.Memory(), Task: task, CPU: 1, CPUs: 2, PerCPUBase: percpu}
			got, err := vm.RunContext(ctx.NewRegs(ctx.ArchX86_64), env)
			if err != nil {
				t.Fatal(err)
			}
			if want := uint64(4200) | 4200<<16 | 11<<32; got != want {
				t.Fatalf("got %#x, want %#x", got, want)
			}
		})
	}
}
