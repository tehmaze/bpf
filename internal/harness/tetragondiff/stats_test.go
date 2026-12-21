package tetragondiff

import "testing"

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
