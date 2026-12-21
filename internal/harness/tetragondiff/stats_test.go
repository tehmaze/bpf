package tetragondiff

import (
	"testing"

	"github.com/tehmaze/bpf"
)

func TestParseStats(t *testing.T) {
	for _, tc := range []struct {
		name string
		log  string
		want VerifierStats
		ok   bool
	}{
		{"full", "0: (b7) r0 = 0\nprocessed 912345 insns (limit 1000000) max_states_per_insn 21 total_states 40000 peak_states 3900 mark_read 12\n", VerifierStats{Insns: 912345, Limit: 1000000, MaxStatesPerInsn: 21, TotalStates: 40000, PeakStates: 3900}, true},
		{"nul padded", "processed 7 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n\x00\x00", VerifierStats{Insns: 7, Limit: 1000000}, true},
		{"old", "processed 12 insns\n", VerifierStats{Insns: 12}, true},
		{"last wins", "processed 5 insns (limit 1000000)\nprocessed 9 insns (limit 1000000)\n", VerifierStats{Insns: 9, Limit: 1000000}, true},
		{"none", "R1 invalid mem access\n", VerifierStats{}, false},
		{"empty", "", VerifierStats{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseStats([]byte(tc.log))
			got.Line = ""
			if ok != tc.ok || got != tc.want {
				t.Errorf("got %+v, %v; want %+v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestKnownRegression(t *testing.T) {
	limit := VerifierStats{Insns: 1000001, Limit: 1000000}
	for _, tc := range []struct {
		name string
		k    bpf.KernelVersion
		why  string
		st   VerifierStats
		want bool
	}{
		{"6.19 at the limit", bpf.KernelVersion{Major: 6, Minor: 19}, "E2BIG:\nBPF program is too large. Processed 1000001 insn", limit, true},
		{"6.19 by the counter", bpf.KernelVersion{Major: 6, Minor: 19}, "E2BIG", limit, true},
		{"6.19 another refusal", bpf.KernelVersion{Major: 6, Minor: 19}, "EACCES:\ninvalid mem access", VerifierStats{Insns: 300, Limit: 1000000}, false},
		{"7.0 at the limit", bpf.KernelVersion{Major: 7, Minor: 0}, "E2BIG:\nBPF program is too large", limit, false},
		{"6.18 at the limit", bpf.KernelVersion{Major: 6, Minor: 18}, "BPF program is too large", limit, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := knownRegression(tc.k, tc.why, tc.st); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
