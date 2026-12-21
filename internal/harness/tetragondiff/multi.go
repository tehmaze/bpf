package tetragondiff

import (
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/tetragon"
)

// MultiMinKernel is the first release with a kprobe_multi link and attach
// cookies for it. The agent of release 1.8.0 does not look at the version: it
// loads a program with the expected attach type kprobe_multi and links it to
// vprintk, and uses kprobe multi when both work (pkg/bpf, HasKprobeMulti). A
// kernel gets that from 5.18, with CONFIG_FPROBE, so the version is what a
// test without a kernel can say; the differential asks the kernel.
var MultiMinKernel = bpf.KernelVersion{Major: 5, Minor: 18}

// MultiObjects are the entry object and the return object of the generic
// kprobe sensor for kernel k when the agent uses kprobe multi: v61 from 6.1,
// v511 from 5.11, else v53 (pkg/config, GenericKprobeObjs). ok is false for a
// kernel below [MultiMinKernel], with the rule in why.
func MultiObjects(k bpf.KernelVersion) (entry, ret string, ok bool, why string) {
	if k.Compare(MultiMinKernel) < 0 {
		return "", "", false, fmt.Sprintf("the agent uses kprobe multi only where a kprobe_multi link works, from Linux %d.%d (CONFIG_FPROBE); this is %d.%d",
			MultiMinKernel.Major, MultiMinKernel.Minor, k.Major, k.Minor)
	}
	s := objectSuffix(k)
	return "bpf_multi_kprobe" + s + ".o", "bpf_multi_retkprobe" + s + ".o", true, ""
}

// MultiUse says whether the agent loads the policy of the plan with kprobe
// multi when the kernel supports it, and why not when it does not. The agent
// loads the kprobes of a policy as one program set unless the policy or the
// command line turns that off, a hook is not a kprobe, or the hooks name one
// function twice: it refuses two instances of a symbol with kprobe multi. The
// recorded run says which of these applied by the flag it was given.
func (p *Plan) MultiUse() (ok bool, why string) {
	if slices.Contains(p.AgentArgs, "--disable-kprobe-multi") {
		return false, "the recorded agent run was started with --disable-kprobe-multi, because the policy has several hooks on one function"
	}
	seen := map[string]bool{}
	for i, h := range p.Hooks {
		if h.Kind != tetragon.HookKprobe {
			return false, fmt.Sprintf("hook %d is not a kprobe: the other sensors load one program set for each hook", i)
		}
		fn := normFn(h.Call)
		if seen[fn] {
			return false, fmt.Sprintf("hook %d names %s again, which the agent refuses with kprobe multi", i, fn)
		}
		seen[fn] = true
	}
	if len(p.Hooks) == 0 {
		return false, "the policy has no hook"
	}
	return true, ""
}

// MultiCases are the corpus cases whose policy the agent loads with kprobe
// multi, on distinct functions: openat_write has one hook, the others share
// the program set, its maps and its link between several. The other cases of
// the differential name a function more than once or are not kprobes, and the
// recorded run of the agent used one program set for each hook for them.
// followchildren has two hooks on different functions, and the second does not
// follow children: the selectors share their options, which is what its record
// shows. Its steps that exec run in a helper that execs itself, so that the
// process keeps its pid and the entry of the programs describes it as it is
// when it calls.
var MultiCases = []string{"openat_write", "matchbinaries-in-notin-mixed", "matchbinaries-mixed-operators", "filename_monitoring-adapted", "filename_monitoring_filtered-adapted", "sock-multi-shared-maps", "followchildren"}
