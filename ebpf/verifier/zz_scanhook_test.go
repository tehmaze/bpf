package verifier

import "github.com/tehmaze/bpf/ebpf/progs"

func ScanSetSupported(t progs.Type, on bool) {
	if on {
		supportedTypes[t] = true
	} else {
		delete(supportedTypes, t)
	}
}
