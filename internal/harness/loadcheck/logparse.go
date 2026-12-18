package loadcheck

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
)

var (
	// "12: (b7) r0 = 0", the verifier's rendering of the instruction it is
	// about to check. The line number is the instruction's slot index.
	reInsn = regexp.MustCompile(`^(\d+): \(([0-9a-fA-F]{2})\)`)

	// Register and stack state: "3: R0_w=0 R10=fp0", "from 5 to 9: R1=...",
	// "frame1: R1=ctx()", and the bare "R1=..." that old kernels print.
	reState = regexp.MustCompile(`^(?:\d+: |from \d+ to \d+: )?(?:frame\d+: )?R\d+(?:_\w+)?=`)

	// Explicit instruction indexes in messages.
	reAt = []*regexp.Regexp{
		regexp.MustCompile(`unreachable insn (\d+)`),
		regexp.MustCompile(`jump out of range from insn (\d+) to \d+`),
		regexp.MustCompile(`back-edge from insn (\d+) to \d+`),
		regexp.MustCompile(`invalid insn idx (\d+)`),
		regexp.MustCompile(`\binsn (\d+)\b`),
	}
)

// noisePrefixes begin the lines of the log that are neither instructions
// nor complaints: summaries, source line annotations, state pruning and
// precision tracking messages (log level 2).
var noisePrefixes = []string{
	"func#", "processed ", "verification time", "stack depth", "max_states_per_insn",
	"-- END", "libbpf:", ";", "mark_precise:", "regs=", "parent ", "last_idx ",
	"first_idx ", "propagating ", "from ", "Live regs",
}

func isNoise(line string) bool {
	if reState.MatchString(line) {
		return true
	}
	if i := strings.Index(line, ": "); i > 0 {
		if _, err := strconv.Atoi(line[:i]); err == nil {
			// "5: safe", "7: R1=..." and other per-instruction notes
			// that are not instructions themselves.
			return !reInsn.MatchString(line)
		}
	}
	for _, p := range noisePrefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

// ParseLog extracts the complaints from a verifier log. The verifier stops
// at its first error, so normally there is one: the text that follows the
// last instruction it printed ("12: (7a) *(u64 *)(r10 +0) = 0"), minus the
// register dumps and statistics. Its PC is that instruction's index. Errors
// found before the first instruction (the control-flow check reports
// "unreachable insn 3" and "jump out of range from insn 1 to 9" that way)
// take their index from the message, or -1.
//
// The log format has changed between kernel releases (register state
// notation, source line annotations, statistics) and has no specification,
// so ParseLog is best effort: it can miss an error or keep a line that is not
// one, but it does not fail. It returns nil for an empty log.
func ParseLog(log string) []LogError {
	if strings.TrimSpace(log) == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(log, "\r\n", "\n"), "\n")
	last, lastPC := -1, -1
	for i, l := range lines {
		if m := reInsn.FindStringSubmatch(l); m != nil {
			last = i
			lastPC, _ = strconv.Atoi(m[1])
		}
	}
	var out []LogError
	for _, l := range lines[last+1:] {
		l = strings.TrimSpace(l)
		if l == "" || isNoise(l) {
			continue
		}
		pc := lastPC
		for _, re := range reAt {
			if m := re.FindStringSubmatch(l); m != nil {
				pc, _ = strconv.Atoi(m[1])
				break
			}
		}
		out = append(out, LogError{PC: pc, Message: l})
	}
	return out
}

// SlotIndex converts a slot index as the verifier prints it (an LD_IMM64
// takes two slots) into the index of the instruction in prog. It reports
// false when slot is the second half of an LD_IMM64 or lies outside prog.
func SlotIndex(prog []ebpf.Instruction, slot int) (int, bool) {
	pc := 0
	for i, ins := range prog {
		if pc == slot {
			return i, true
		}
		pc += ins.Slots()
		if pc > slot {
			return 0, false
		}
	}
	return 0, false
}
