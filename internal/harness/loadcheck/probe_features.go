package loadcheck

import (
	"slices"
	"strings"

	"github.com/tehmaze/bpf/kernel"
)

// mainlineCommonFields are the fields every tracepoint record of a mainline
// kernel starts with, in order.
var mainlineCommonFields = []string{"common_type", "common_flags", "common_preempt_count", "common_pid"}

// lazyCountField is the field that some distribution kernels have after them.
const lazyCountField = "common_preempt_lazy_count"

// commonFields returns the names of the common fields of a tracepoint, from
// its format file of tracefs: those whose name starts with common_.
func commonFields(format string) []string {
	var out []string
	for line := range strings.Lines(format) {
		decl, ok := strings.CutPrefix(strings.TrimSpace(line), "field:")
		if !ok {
			continue
		}
		decl, _, _ = strings.Cut(decl, ";")
		words := strings.Fields(decl)
		if len(words) == 0 {
			continue
		}
		if name := words[len(words)-1]; strings.HasPrefix(name, "common_") {
			out = append(out, name)
		}
	}
	return out
}

// classifyTracepointFields decides [kernel.FeatureMainlineTracepointFields]
// from the format file of a tracepoint. Common fields that are neither those
// of mainline nor those with the known addition leave it Unknown.
func classifyTracepointFields(format string) (kernel.State, string) {
	have := commonFields(format)
	switch {
	case slices.Equal(have, mainlineCommonFields):
		return kernel.Present, "the common fields are those of mainline"
	case slices.Equal(have, append(slices.Clone(mainlineCommonFields), lazyCountField)):
		return kernel.Absent, lazyCountField + " follows the common fields of mainline"
	}
	return kernel.Unknown, "unexpected common fields: " + strings.Join(have, " ")
}

// classifyLSMList decides [kernel.FeatureBPFLSM] from the list of active
// security modules, /sys/kernel/security/lsm.
func classifyLSMList(list string) (kernel.State, string) {
	list = strings.TrimSpace(list)
	if list == "" {
		return kernel.Unknown, "the list of security modules is empty"
	}
	if slices.Contains(strings.Split(list, ","), "bpf") {
		return kernel.Present, "active security modules: " + list
	}
	return kernel.Absent, "active security modules: " + list
}
