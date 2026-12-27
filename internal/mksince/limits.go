package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// The files that hold the verifier and loader limits. Which of them has a
// constant depends on the release (BPF_COMPLEXITY_LIMIT_INSNS moved from
// verifier.c to bpf.h in v5.2), so each limit lists the files to search in
// order. log.c and bpf_verifier.h hold the log size check after v5.17.
const (
	bpfCommonHeader   = "include/uapi/linux/bpf_common.h"
	bpfLinuxHeader    = "include/linux/bpf.h"
	bpfVerifierHeader = "include/linux/bpf_verifier.h"
	filterHeader      = "include/linux/filter.h"
	syscallC          = "kernel/bpf/syscall.c"
	logC              = "kernel/bpf/log.c"
)

// A limitRule finds one limit in the sources of a tag.
type limitRule struct {
	name  string
	files []string
	re    *regexp.Regexp // group 1 is the number
	shift bool           // the match is N of "UINT_MAX >> N"
	doc   string

	// added marks a limit that older releases do not have: a release where
	// no file defines it gets no value instead of failing the derivation.
	added bool
}

func limitDefineRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^#define\s+` + name + `\s+(\d+)\b`)
}

// limitRules lists the limits in table order. The maximum program length
// (max_insns) is not here: it is derived from the check in bpf_prog_load.
var limitRules = []limitRule{
	{name: "max_insns_unpriv", files: []string{bpfCommonHeader}, re: limitDefineRe("BPF_MAXINSNS"),
		doc: "instructions of a program without CAP_BPF (BPF_MAXINSNS)"},
	{name: "complexity", files: []string{bpfLinuxHeader, bpfVerifierHeader, filterHeader, verifierC}, re: limitDefineRe("BPF_COMPLEXITY_LIMIT_INSNS"),
		doc: "instructions the verifier processes (BPF_COMPLEXITY_LIMIT_INSNS)"},
	{name: "stack", files: []string{filterHeader}, re: limitDefineRe("MAX_BPF_STACK"),
		doc: "stack bytes of one frame (MAX_BPF_STACK)"},
	{name: "stack_jit", files: []string{filterHeader}, re: limitDefineRe("MAX_BPF_STACK_JIT"), added: true,
		doc: "stack bytes of a program on a JIT that lays out large frames (MAX_BPF_STACK_JIT)"},
	{name: "call_frames", files: []string{bpfVerifierHeader}, re: limitDefineRe("MAX_CALL_FRAMES"),
		doc: "call frames, the main program included (MAX_CALL_FRAMES)"},
	{name: "tail_calls", files: []string{bpfLinuxHeader, filterHeader}, re: limitDefineRe("MAX_TAIL_CALL_CNT"),
		doc: "tail calls in a chain (MAX_TAIL_CALL_CNT)"},
	{name: "subprogs", files: []string{bpfVerifierHeader}, re: limitDefineRe("BPF_MAX_SUBPROGS"),
		doc: "subprograms of a program (BPF_MAX_SUBPROGS)"},
	{name: "used_maps", files: []string{bpfVerifierHeader, verifierC}, re: limitDefineRe("MAX_USED_MAPS"),
		doc: "maps one program uses (MAX_USED_MAPS)"},
	{name: "log_size", files: []string{verifierC, bpfVerifierHeader, logC},
		re:    regexp.MustCompile(`\b(?:len_total|log_size)\s*(?:>|<=)\s*UINT_MAX\s*>>\s*(\d+)`),
		shift: true,
		doc:   "bytes of the verifier log buffer (UINT_MAX >> n)"},
}

// limitOrder is the order of the names in limits.txt: max_insns first.
func limitOrder() []string {
	names := []string{"max_insns"}
	for _, r := range limitRules {
		names = append(names, r.name)
	}
	return names
}

var (
	privInsnCheck   = regexp.MustCompile(`insn_cnt\s*>\s*\(\s*\w+\([^)]*\)\s*\?\s*BPF_COMPLEXITY_LIMIT_INSNS\s*:\s*BPF_MAXINSNS\s*\)|insn_cnt\s*>\s*\(\s*\w+\s*\?\s*BPF_COMPLEXITY_LIMIT_INSNS\s*:\s*BPF_MAXINSNS\s*\)`)
	unprivInsnCheck = regexp.MustCompile(`insn_cnt\s*>\s*BPF_MAXINSNS\b`)
)

// A limitValue is one limit at one tag, with where it was found.
type limitValue struct {
	value    uint64
	evidence string
}

// deriveLimits reads every limit at every tag and returns the rows where a
// value changes, in the order of limitOrder then by release.
func deriveLimits(c *cache) ([]limitRow, error) {
	perTag := map[string]map[string]limitValue{}
	for _, tag := range tags() {
		vals := map[string]limitValue{}
		for _, r := range limitRules {
			v, err := findLimit(c, tag, r)
			if err != nil {
				return nil, err
			}
			if v.evidence != "" {
				vals[r.name] = v
			}
		}
		// The program length a privileged caller may load: the limit that
		// bpf_prog_load compares insn_cnt with.
		src, err := c.need(tag, syscallC)
		if err != nil {
			return nil, err
		}
		switch {
		case privInsnCheck.MatchString(src):
			v := vals["complexity"]
			vals["max_insns"] = limitValue{v.value, fmt.Sprintf("%s: bpf_prog_load rejects insn_cnt above BPF_COMPLEXITY_LIMIT_INSNS (%d) with CAP_SYS_ADMIN or CAP_BPF, else above BPF_MAXINSNS", syscallC, v.value)}
		case unprivInsnCheck.MatchString(src):
			v := vals["max_insns_unpriv"]
			vals["max_insns"] = limitValue{v.value, fmt.Sprintf("%s: bpf_prog_load rejects insn_cnt above BPF_MAXINSNS (%d) for every caller", syscallC, v.value)}
		default:
			return nil, fmt.Errorf("%s: no insn_cnt check in %s", tag, syscallC)
		}
		perTag[tag] = vals
	}
	var rows []limitRow
	for _, name := range limitOrder() {
		var prev uint64
		for i, tag := range tags() {
			v, ok := perTag[tag][name]
			if !ok || i > 0 && v.value == prev {
				continue
			}
			prev = v.value
			since, _ := parseVersion(tag)
			rows = append(rows, limitRow{name: name, value: v.value, since: since, note: v.evidence})
		}
	}
	return rows, nil
}

// A limitRow is one line of limits.txt.
type limitRow struct {
	name  string
	value uint64
	since version
	note  string
}

// findLimit searches the files of a rule, in order, for its constant at one
// tag.
func findLimit(c *cache, tag string, r limitRule) (limitValue, error) {
	for _, f := range r.files {
		src, ok, err := c.read(tag, f)
		if err != nil {
			return limitValue{}, err
		}
		if !ok {
			continue
		}
		m := r.re.FindStringSubmatchIndex(src)
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(src[m[2]:m[3]], 10, 64)
		if err != nil {
			return limitValue{}, fmt.Errorf("%s %s: %w", tag, r.name, err)
		}
		text := strings.Join(strings.Fields(src[m[0]:m[1]]), " ")
		if r.shift {
			if n >= 32 {
				return limitValue{}, fmt.Errorf("%s %s: shift %d", tag, r.name, n)
			}
			return limitValue{uint64(1<<32-1) >> n, fmt.Sprintf("%s: %s", f, text)}, nil
		}
		return limitValue{n, fmt.Sprintf("%s: %s", f, text)}, nil
	}
	if r.added {
		return limitValue{}, nil
	}
	return limitValue{}, fmt.Errorf("%s: limit %s not found in %v", tag, r.name, r.files)
}

// writeLimits writes limits.txt.
func writeLimits(outDir string, rows []limitRow) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Verifier and loader limits from Linux v4.19 to %s, derived by mksince.\n", newestTag())
	b.WriteString("# Format: <name> <value> <first release with that value> <evidence at that release>. A limit has one row per value. Generated; do not edit.\n")
	docs := map[string]string{"max_insns": "instructions of a program with CAP_BPF or CAP_SYS_ADMIN (the check in bpf_prog_load)"}
	for _, r := range limitRules {
		docs[r.name] = r.doc
	}
	prev := ""
	for _, r := range rows {
		if r.name != prev {
			fmt.Fprintf(&b, "# %s: %s\n", r.name, docs[r.name])
			prev = r.name
		}
		fmt.Fprintf(&b, "%s %d %s %s\n", r.name, r.value, r.since, r.note)
	}
	return os.WriteFile(filepath.Join(outDir, "limits.txt"), []byte(b.String()), 0o644)
}
