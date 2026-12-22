package main

// Kernel ground truth for the Cilium census: load every program of the CI
// objects on the kernel its build targets, with Cilium's CI load-time
// constants (load 0, the base of the complexity test), and record what the
// verifier makes of each one. Where the census's own Go checker times out or
// gives up, this says whether the kernel does too, and with what budget.
//
// It runs the same preparation as judge() for a Cilium job (the CI constants,
// the reachability drop set, the probe-read fixup for a kernel before 5.5),
// then loads each program into the running kernel one at a time with
// BPF_LOG_STATS, so a program that our loader cannot build for a reason of
// ours (an unsupported map, an extern) is told apart from one the verifier
// refuses. A program the loader drops under these constants is loaded and
// marked all the same, so that a mistake in the drop set hides nothing.
//
// It loads real BPF and fills maps, so it runs only in a disposable kernel:
//
//   CILIUM_KSTATS=1 LOADCHECK_DISPOSABLE_KERNEL=1 CILIUM_DIR=<objects> \
//     go test -run TestCiliumKernelStats ./internal/harness/cmd/bpf-census

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
	"github.com/tehmaze/bpf/kernel"
)

// statsLine pulls the four numbers of the verifier's statistics line out of a
// log: "processed N insns (limit L) ... total_states T peak_states P".
var statsLine = regexp.MustCompile(`processed (\d+) insns \(limit (\d+)\).*?total_states (\d+) peak_states (\d+)`)

func parseKStats(log string) (insns, limit, total, peak string) {
	m := statsLine.FindStringSubmatch(log)
	if m == nil {
		return "", "", "", ""
	}
	return m[1], m[2], m[3], m[4]
}

// lastLines joins the last n non-empty lines of a verifier log, the reason a
// refused program gives, without the per-instruction trace before it.
func lastLines(log string, n int) string {
	var keep []string
	for _, l := range strings.Split(log, "\n") {
		if strings.TrimSpace(l) != "" {
			keep = append(keep, strings.TrimSpace(l))
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	return strings.Join(keep, " | ")
}

func TestCiliumKernelStats(t *testing.T) {
	if os.Getenv("CILIUM_KSTATS") != "1" {
		t.Skip("set CILIUM_KSTATS=1 to load the Cilium CI objects and record the kernel's verifier budget")
	}
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("loads real BPF and fills maps: run it in a disposable kernel (LOADCHECK_DISPOSABLE_KERNEL=1)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	dir := os.Getenv("CILIUM_DIR")
	if dir == "" {
		t.Skip("set CILIUM_DIR to the directory of the Cilium CI objects")
	}
	target, err := btf.LoadFile(btf.KernelPath)
	if err != nil {
		t.Skipf("no kernel BTF at %s: %v", btf.KernelPath, err)
	}
	kv, release := loadcheck.RunningKernel()
	series := fmt.Sprintf("%d.%d", kv.Major, kv.Minor)
	t.Logf("kernel %s (series %s), objects from %s", release, series, dir)

	jobs, err := ciliumJobs(dir, kernelbtf.Versions(), "ci")
	if err != nil {
		t.Fatalf("ciliumJobs: %v", err)
	}

	// Header, so the rows join against the Tetragon table.
	fmt.Println("CILIUM_STAT_HEADER\tseries\tobject\tprogram\ttype\tloader\tresult\tinsns\tlimit\ttotal_states\tpeak_states\terrno\tnote")

	preprobe := kernel.Mainline(kv).Helper(helperProbeReadKernel) == kernel.Absent
	var rows, loaded, refused, blocked int
	for _, j := range jobs {
		// One row-set per object, at the base of Cilium's CI complexity
		// test (load 0); the later loads only turn more constants on.
		if j.kernel != series || j.load != 0 {
			continue
		}
		path := j.object
		emit := func(prog, typ, loader, result, insns, limit, total, peak, errno, note string) {
			clean := strings.NewReplacer("\t", " ", "\n", " | ").Replace
			fmt.Printf("CILIUM_STAT\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				series, j.name(), prog, typ, loader, result, insns, limit, total, peak, errno, clean(note))
			rows++
		}

		c, err := object.LoadFile(path, object.WithSectionPrefixes(), object.WithTargetBTF(target))
		if err != nil {
			emit("*", "", "", "object-error", "", "", "", "", "", "object: "+err.Error())
			continue
		}

		var loadNote string
		if l, ok := ciliumProgram(baseName(j.object)); ok {
			loads := l.loads()
			if len(loads) > 0 {
				if err := apply(c, loads[0]); err != nil {
					emit("*", "", "", "object-error", "", "", "", "", "", "load-time constants (load 0): "+err.Error())
					continue
				}
				loadNote = "CI load 0: " + describe(l, loads[0])
			}
		}
		dropped := unloaded(c)
		if preprobe {
			for _, p := range c.Programs {
				if p.Instructions != nil {
					fixupProbeRead(p.Instructions)
				}
			}
		}

		for _, p := range c.Programs {
			typ := p.Type.String()
			loader := "loads"
			note := loadNote
			if slot, ok := dropped[p.Name]; ok {
				loader = "drops"
				note = strings.TrimSpace(note + fmt.Sprintf("; the loader drops it: no live tail call reaches slot %d of %s under these constants", slot, callsMap))
			}
			if preprobe {
				note = strings.TrimSpace(note + "; probe_read_kernel calls turned into probe_read")
			}
			if p.Instructions == nil {
				emit(p.Name, typ, loader, "not-built", "", "", "", "", "", strings.TrimSpace(note+"; program: "+fmt.Sprint(p.Err)))
				blocked++
				continue
			}

			lc, err := loadcheck.LoadCollection(c, []string{p.Name}, loadcheck.WithLogLevel(4), loadcheck.WithLogBuffer(4096, 1<<20))
			if err != nil {
				// A reason of ours: a map type or a config of this guest
				// kernel the loader cannot meet, not a verifier refusal.
				emit(p.Name, typ, loader, "blocked-ours", "", "", "", "", "", strings.TrimSpace(note+"; loader: "+err.Error()))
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
				// The stats level gives no reason; re-load with the error
				// log to record why the verifier turned it down, so a
				// refusal can be told from a load the kernel never reached.
				if why, e := loadcheck.LoadCollection(c, []string{p.Name}, loadcheck.WithLogLevel(1), loadcheck.WithLogBuffer(1<<16, 16<<20)); e == nil {
					if r := lastLines(why.Results[p.Name].Log, 2); r != "" {
						note = strings.TrimSpace(note + "; verifier: " + r)
					}
					_ = why.Close()
				}
			}
			_ = lc.Close()
			emit(p.Name, typ, loader, result, insns, limit, total, peak, errno, note)
		}
	}
	t.Logf("series %s: %d rows (%d loaded, %d refused, %d blocked our side)", series, rows, loaded, refused, blocked)
	if rows == 0 {
		t.Skipf("no Cilium CI object targets %s", series)
	}
}
