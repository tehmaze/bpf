package loadcheck

import (
	"strings"
	"testing"
)

// log73 is what Linux 7.3 answers a socket filter that calls
// bpf_xdp_adjust_head: the error line, then an explanation that quotes the
// call instruction again.
const log73 = `0: R1=ctx() R10=fp0
0: (85) call bpf_xdp_adjust_head#44
program of this type cannot use helper bpf_xdp_adjust_head#44

Verification failed: Policy: Operation is not allowed

Reason:
  The helper bpf_xdp_adjust_head#44 is not allowed: this program type does not allow the helper.

At:
  insn 0
       | ^-- error: policy check failed for helper bpf_xdp_adjust_head#44
  Instruction context:
  >>> 0 | (85) call bpf_xdp_adjust_head#44
      1 | (b7) r0 = 0
      2 | (95) exit

Suggestion:
  Use a helper allowed for this program type, or move the logic to a compatible program type.

processed 1 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
`

// TestLogTailDropsExplanation checks that the tail of a Linux 7.3 log keeps
// the error line, so that a helper the program type may not call is not
// taken for one whose arguments the verifier checked.
func TestLogTailDropsExplanation(t *testing.T) {
	tail := logTail(log73)
	if strings.Contains(tail, "Verification failed") || strings.Contains(tail, "Suggestion") {
		t.Errorf("explanation kept:\n%s", tail)
	}
	if !strings.Contains(tail, "cannot use helper bpf_xdp_adjust_head#44") || !strings.Contains(tail, "processed 1 insns") {
		t.Errorf("error or summary line lost:\n%s", tail)
	}
	if got := attempt(probeObs{Log: tail}); got != helperNotHereNam {
		t.Errorf("attempt = %v, want helperNotHereNam", got)
	}
	// An older log has no explanation and passes through unchanged.
	old := "0: (85) call bpf_xdp_adjust_head#44\nprogram of this type cannot use helper bpf_xdp_adjust_head#44\nprocessed 1 insns"
	if got := logTail(old); got != old {
		t.Errorf("logTail(old) = %q", got)
	}
}
