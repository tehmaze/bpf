package main

// Kernel ground truth for the Tetragon census: load every program of the
// pinned Tetragon objects on the kernels where the agent picks them, with the
// same preparation judge() runs for a Tetragon job (cel_expr_0..7 linked in,
// the kernel's BTF for CO-RE, the probe-read fixup for a kernel before 5.5,
// and the stand-in hook for the generic LSM, fentry and fexit programs that
// name a placeholder), and record what the kernel's verifier makes of each.
//
// Our offline verdict for these programs (the census) is not confirmed on a
// real kernel anywhere else: the committed kernel comparison covers Cilium
// only. This closes that gap. A program our loader cannot build for a reason
// of ours (a map the guest kernel will not create, an extern) is told apart
// from one the verifier refuses, so a loader gap never reads as a mismatch.
//
// It loads real BPF and fills maps, so it runs only in a disposable kernel:
//
//	TETRAGON_KSTATS=1 LOADCHECK_DISPOSABLE_KERNEL=1 BPF_TETRAGON_OBJECTS=1 \
//	  go test -run TestTetragonKernelStats ./internal/harness/cmd/bpf-census
//
// In an offline disposable guest, where the objects cannot be fetched, set
// TETRAGON_DIR to a directory of pre-fetched bpf_*.o files (mounted into the
// guest) instead of BPF_TETRAGON_OBJECTS.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/internal/tetragonobj"
	"github.com/tehmaze/bpf/kernel"
)

// tetragonLoadSection returns the libbpf section to load a Tetragon generic
// program under so that its attach target resolves against the running
// kernel's BTF. The generic LSM, fentry and fexit programs name a placeholder
// hook that the agent fills from a policy; the census judges them at
// file_open and security_file_open, and so does this. ok is false for a
// program whose own section already names a target (kprobe, tracepoint and
// the like need none at load time).
func tetragonLoadSection(p *object.Program) (string, bool) {
	switch p.Type {
	case progs.TypeLSM:
		hook := "file_open"
		if p.Name == "ima_bprm" {
			hook = "bprm_check_security"
		}
		return "lsm/" + hook, true
	case progs.TypeTracing:
		switch p.AttachType {
		case progs.AttachTraceFentry:
			return "fentry/security_file_open", true
		case progs.AttachTraceFexit:
			return "fexit/security_file_open", true
		}
	}
	return "", false
}

func TestTetragonKernelStats(t *testing.T) {
	if os.Getenv("TETRAGON_KSTATS") != "1" {
		t.Skip("set TETRAGON_KSTATS=1 to load the pinned Tetragon objects and record the kernel's verifier budget")
	}
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("loads real BPF and fills maps: run it in a disposable kernel (LOADCHECK_DISPOSABLE_KERNEL=1)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	dir := os.Getenv("TETRAGON_DIR")
	if dir == "" {
		tetragonobj.Require(t)
		dir = tetragonobj.Dir(t)
	}
	target, err := btf.LoadFile(btf.KernelPath)
	if err != nil {
		t.Skipf("no kernel BTF at %s: %v", btf.KernelPath, err)
	}
	kv, release := loadcheck.RunningKernel()
	series := fmt.Sprintf("%d.%d", kv.Major, kv.Minor)
	t.Logf("kernel %s (series %s), Tetragon objects from %s", release, series, dir)

	jobs, err := tetragonJobs(dir, []string{series})
	if err != nil {
		t.Fatalf("tetragonJobs: %v", err)
	}

	// Header, so the rows join against the Cilium table.
	fmt.Println("TETRAGON_STAT_HEADER\tseries\tobject\tprogram\ttype\tloader\tresult\tinsns\tlimit\ttotal_states\tpeak_states\terrno\tnote")

	// cel_expr_0..7 are linked in at load time; the census stubs them.
	stubs := map[string][]ebpf.Instruction{}
	for i := range 8 {
		stubs[fmt.Sprintf("cel_expr_%d", i)] = []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
	}

	preprobe := kernel.Mainline(kv).Helper(helperProbeReadKernel) == kernel.Absent
	var rows, loaded, refused, blocked, skipped int
	for _, j := range jobs {
		path := j.object
		emit := func(prog, typ, loader, result, insns, limit, total, peak, errno, note string) {
			clean := strings.NewReplacer("\t", " ", "\n", " | ").Replace
			fmt.Printf("TETRAGON_STAT\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				series, j.name(), prog, typ, loader, result, insns, limit, total, peak, errno, clean(note))
			rows++
		}

		c, err := object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs))
		if err != nil {
			emit("*", "", "", "object-error", "", "", "", "", "", "object: "+err.Error())
			continue
		}
		if preprobe {
			for _, p := range c.Programs {
				if p.Instructions != nil {
					fixupProbeRead(p.Instructions)
				}
			}
		}

		for _, p := range c.Programs {
			typ := p.Type.String()
			// The agent leaves the sleepable uprobe and USDT programs out
			// unless a policy needs them, and refuses the policy on a kernel
			// that fails the check: do not count them as the kernel's verdict.
			if gate := sleepableGate(j.object, p.Name, kv, target); gate != "" {
				skipped++
				continue
			}
			note := ""
			if sec, ok := tetragonLoadSection(p); ok {
				note = fmt.Sprintf("section %q replaced by %q, standing in for the policy's hook", p.Section, sec)
				p.Section = sec
			}
			if preprobe {
				note = strings.TrimSpace(note + "; probe_read_kernel calls turned into probe_read")
			}
			if p.Instructions == nil {
				emit(p.Name, typ, "", "not-built", "", "", "", "", "", strings.TrimSpace(note+"; program: "+fmt.Sprint(p.Err)))
				blocked++
				continue
			}

			lc, err := loadcheck.LoadCollection(c, []string{p.Name}, loadcheck.WithLogLevel(4), loadcheck.WithLogBuffer(4096, 1<<20))
			if err != nil {
				// A reason of ours: a map type or a config of this guest
				// kernel the loader cannot meet, not a verifier refusal.
				emit(p.Name, typ, "", "blocked-ours", "", "", "", "", "", strings.TrimSpace(note+"; loader: "+err.Error()))
				blocked++
				continue
			}
			res := lc.Results[p.Name]
			insns, limit, total, peak := parseKStats(res.Log)
			errno := ""
			if res.Errno != 0 {
				errno = res.Errno.Error()
			}
			result := "refused"
			if res.Loaded {
				result = "loaded"
				loaded++
			} else {
				refused++
				if why, e := loadcheck.LoadCollection(c, []string{p.Name}, loadcheck.WithLogLevel(1), loadcheck.WithLogBuffer(1<<16, 16<<20)); e == nil {
					if r := lastLines(why.Results[p.Name].Log, 2); r != "" {
						note = strings.TrimSpace(note + "; verifier: " + r)
					}
					_ = why.Close()
				}
			}
			_ = lc.Close()
			emit(p.Name, typ, "", result, insns, limit, total, peak, errno, note)
		}
	}
	t.Logf("series %s: %d rows (%d loaded, %d refused, %d blocked our side, %d sleepable skipped)", series, rows, loaded, refused, blocked, skipped)
	if rows == 0 {
		t.Skipf("no Tetragon object targets %s", series)
	}
}
