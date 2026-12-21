package tetragondiff

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
)

// VerifierStats is the line the kernel's verifier ends its log with when the
// load asks for BPF_LOG_STATS: how many instructions it walked and how many
// states it kept.
type VerifierStats struct {
	// Insns is the number of instructions processed and Limit the
	// complexity limit the kernel printed for it, 0 where it does not print
	// one.
	Insns, Limit int

	// MaxStatesPerInsn, TotalStates and PeakStates are the state counters.
	MaxStatesPerInsn, TotalStates, PeakStates int

	// Line is the line as the kernel wrote it.
	Line string
}

var statsLine = regexp.MustCompile(`processed (\d+) insns(?: \(limit (\d+)\))?(?: max_states_per_insn (\d+))?(?: total_states (\d+))?(?: peak_states (\d+))?`)

// ParseStats finds the last "processed N insns" line of a verifier log. It
// reports false when the log has none.
func ParseStats(log []byte) (VerifierStats, bool) {
	if i := bytes.IndexByte(log, 0); i >= 0 {
		log = log[:i]
	}
	var last []byte
	for _, l := range bytes.Split(log, []byte("\n")) {
		if bytes.Contains(l, []byte("processed ")) && bytes.Contains(l, []byte(" insns")) {
			last = l
		}
	}
	if last == nil {
		return VerifierStats{}, false
	}
	m := statsLine.FindSubmatch(last)
	if m == nil {
		return VerifierStats{}, false
	}
	n := func(b []byte) int {
		v, _ := strconv.Atoi(string(b))
		return v
	}
	return VerifierStats{
		Insns: n(m[1]), Limit: n(m[2]), MaxStatesPerInsn: n(m[3]), TotalStates: n(m[4]), PeakStates: n(m[5]),
		Line: string(bytes.TrimSpace(last)),
	}, true
}

// String is a short line for a log.
func (s VerifierStats) String() string {
	return fmt.Sprintf("processed %d insns (limit %d), max_states_per_insn %d, total_states %d, peak_states %d",
		s.Insns, s.Limit, s.MaxStatesPerInsn, s.TotalStates, s.PeakStates)
}

// knownRegression reports whether the refusal of a program is the one known
// gap of Linux 6.19: the verifier gives up at its complexity limit, because
// that release prunes the states of the generic kprobe programs worse than
// the releases around it. The same refusal on another release is not it.
func knownRegression(k bpf.KernelVersion, why string, st VerifierStats) bool {
	if k.Major != 6 || k.Minor != 19 {
		return false
	}
	return strings.Contains(why, "BPF program is too large") || (st.Limit > 0 && st.Insns > st.Limit)
}
