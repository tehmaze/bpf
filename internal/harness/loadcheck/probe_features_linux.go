package loadcheck

import (
	"os"

	"github.com/tehmaze/bpf/kernel"
)

// lsmList is the file of securityfs with the active security modules.
const lsmList = "/sys/kernel/security/lsm"

// formatEvents are the tracepoints whose format file tells the common fields,
// which are the same for all; the first that is there is read.
var formatEvents = []string{"raw_syscalls/sys_enter", "sched/sched_switch"}

// probeFeatures reads the capabilities that files of the kernel show, with the
// keys "feature:<name>". A file that is not there leaves its capability
// Unknown.
func (p *prober) probeFeatures() error {
	b, err := os.ReadFile(lsmList)
	p.feature(kernel.FeatureBPFLSM, b, err, classifyLSMList)
	b, err = readTracepointFormat()
	p.feature(kernel.FeatureMainlineTracepointFields, b, err, classifyTracepointFields)
	return nil
}

// feature records a capability from what was read of its file.
func (p *prober) feature(f kernel.Feature, data []byte, err error, classify func(string) (kernel.State, string)) {
	var (
		st  kernel.State
		why string
	)
	if err != nil {
		st, why = kernel.Unknown, err.Error()
	} else {
		st, why = classify(string(data))
	}
	p.b.SetFeature(f, st)
	p.addResult(ProbeResult{Key: "feature:" + f.String(), State: st, Detail: why})
}

func readTracepointFormat() ([]byte, error) {
	var last error
	for _, root := range tracefsRoots {
		for _, event := range formatEvents {
			b, err := os.ReadFile(root + "/events/" + event + "/format")
			if err == nil {
				return b, nil
			}
			last = err
		}
	}
	return nil, last
}
