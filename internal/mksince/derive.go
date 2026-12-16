package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	bpfHeader     = "include/uapi/linux/bpf.h"
	btfHeader     = "include/uapi/linux/btf.h"
	seccompHeader = "include/uapi/linux/seccomp.h"
	verifierC     = "kernel/bpf/verifier.c"
)

// row is one line of an intermediate table.
type row struct {
	id    int64
	name  string
	since version
	note  string
}

// derive writes every table of outDir from the sources in cacheDir.
func derive(cacheDir, outDir string) error {
	if err := useTags(outDir); err != nil {
		return err
	}
	c := newCache(cacheDir)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	w := func(name, header string, rows []row, hex bool) error {
		var b strings.Builder
		b.WriteString(header)
		for _, r := range rows {
			id := strconv.FormatInt(r.id, 10)
			if hex {
				id = fmt.Sprintf("0x%x", r.id)
			}
			fmt.Fprintf(&b, "%s %s %s", id, r.name, r.since)
			if r.note != "" {
				b.WriteString(" " + r.note)
			}
			b.WriteString("\n")
		}
		log.Printf("%s: %d rows", name, len(rows))
		return os.WriteFile(filepath.Join(outDir, name), []byte(b.String()), 0o644)
	}

	helpers, err := deriveHelpers(c)
	if err != nil {
		return fmt.Errorf("helpers: %w", err)
	}
	if err := w("helpers.txt", "", helpers, false); err != nil {
		return err
	}

	isa, err := deriveISA(c)
	if err != nil {
		return fmt.Errorf("isa: %w", err)
	}
	var ib strings.Builder
	for _, r := range isa {
		fmt.Fprintf(&ib, "%s %s %s\n", r.name, r.since, r.note)
	}
	log.Printf("isa.txt: %d rows", len(isa))
	if err := os.WriteFile(filepath.Join(outDir, "isa.txt"), []byte(ib.String()), 0o644); err != nil {
		return err
	}

	for _, e := range []struct{ file, enum, prefix string }{
		{"prog_types.txt", "bpf_prog_type", "BPF_PROG_TYPE_"},
		{"map_types.txt", "bpf_map_type", "BPF_MAP_TYPE_"},
		{"attach_types.txt", "bpf_attach_type", "BPF_"},
	} {
		rows, err := deriveEnum(c, e.enum, e.prefix)
		if err != nil {
			return fmt.Errorf("%s: %w", e.enum, err)
		}
		if err := w(e.file, "", rows, false); err != nil {
			return err
		}
	}

	flags, err := deriveConsts(c, bpfHeader, mapFlagNames, "BPF_F_")
	if err != nil {
		return fmt.Errorf("map flags: %w", err)
	}
	if err := w("map_flags.txt", "", flags, true); err != nil {
		return err
	}

	kinds, err := deriveBTFKinds(c)
	if err != nil {
		return fmt.Errorf("btf kinds: %w", err)
	}
	if err := w("btf_kinds.txt", "", kinds, false); err != nil {
		return err
	}

	explicit, err := readExplicit(filepath.Join(outDir, "explicit.txt"))
	if err != nil {
		return err
	}
	for _, s := range []struct{ file, kind, prefix string }{
		{"seccomp_actions.txt", "seccomp_action", "SECCOMP_RET_"},
		{"seccomp_flags.txt", "seccomp_flag", "SECCOMP_FILTER_FLAG_"},
	} {
		rows, err := deriveSeccomp(c, explicit[s.kind], s.prefix)
		if err != nil {
			return fmt.Errorf("%s: %w", s.kind, err)
		}
		if err := w(s.file, "", rows, true); err != nil {
			return err
		}
	}

	limits, err := deriveLimits(c)
	if err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	log.Printf("limits.txt: %d rows", len(limits))
	if err := writeLimits(outDir, limits); err != nil {
		return err
	}

	if err := deriveSyscalls(c, outDir); err != nil {
		return fmt.Errorf("syscalls: %w", err)
	}
	return os.WriteFile(filepath.Join(outDir, "sources.sha256"), []byte(c.manifest()), 0o644)
}

// ---- Helpers ----

var (
	mapperStart = regexp.MustCompile(`^#define _{2,3}BPF_FUNC_MAPPER\(FN`)
	mapperFN    = regexp.MustCompile(`^\s*FN\(([a-z0-9_]+),? *([0-9]*)`)
)

// helperMapper returns the "id name" entries of the helper mapper macro. The
// old form is FN(name), with the ID given by the position; the new one is
// FN(name, id, ##ctx).
func helperMapper(src string) (ids []int64, names []string) {
	in := false
	n := 0
	for _, line := range strings.Split(src, "\n") {
		if !in {
			in = mapperStart.MatchString(line)
			if !in {
				continue
			}
		} else if line == "" {
			break
		}
		g := mapperFN.FindStringSubmatch(line)
		if g == nil {
			continue
		}
		id := int64(n)
		if g[2] != "" {
			id, _ = strconv.ParseInt(g[2], 10, 64)
		}
		n++
		ids = append(ids, id)
		names = append(names, g[1])
	}
	return ids, names
}

// deriveHelpers dates every helper ID by the first tag with it. IDs and names
// never change between tags, and nothing disappears.
func deriveHelpers(c *cache) ([]row, error) {
	byID := map[int64]*row{}
	last := map[int64]int{}
	idOf := map[string]int64{}
	for ti, tag := range tags() {
		src, err := c.need(tag, bpfHeader)
		if err != nil {
			return nil, err
		}
		ids, names := helperMapper(src)
		if len(ids) == 0 {
			return nil, fmt.Errorf("%s: no helper mapper macro", tag)
		}
		for i, id := range ids {
			if id == 0 {
				continue
			}
			v, _ := parseVersion(tag)
			if r, ok := byID[id]; ok {
				if r.name != names[i] {
					return nil, fmt.Errorf("ID %d renamed %s -> %s in %s", id, r.name, names[i], tag)
				}
			} else {
				if other, dup := idOf[names[i]]; dup {
					return nil, fmt.Errorf("name %s has two IDs (%d, %d)", names[i], other, id)
				}
				idOf[names[i]] = id
				byID[id] = &row{id: id, name: names[i], since: v}
			}
			last[id] = ti
		}
	}
	for id, r := range byID {
		if last[id] != len(tags())-1 {
			return nil, fmt.Errorf("helper %d %s disappeared after %s", id, r.name, tags()[last[id]])
		}
	}
	return sortedRows(byID), nil
}

func sortedRows(m map[int64]*row) []row {
	rows := make([]row, 0, len(m))
	for _, r := range m {
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].id < rows[j].id })
	return rows
}

// ---- ISA features ----

// An isaRule dates one instruction set feature.
type isaRule struct {
	name     string
	kind     string // "const", "enum" or "verifier"
	arg      string
	evidence string
}

// isaRules are the features in table order. A feature with a uapi constant is
// dated by the first tag that has the constant; the others by the first tag
// whose kernel/bpf/verifier.c has a pattern, among verifierTags. The cpu v4
// features arrive together at v6.6, and v6.5 must not have any of them.
var isaRules = []isaRule{
	{"jmp32", "const", "BPF_JMP32", "uapi bpf.h: first tag defining BPF_JMP32"},
	{"call_local", "const", "BPF_PSEUDO_CALL", "uapi bpf.h: BPF_PSEUDO_CALL already defined at v4.19 (introduced in 4.16, below the 4.19 floor)"},
	{"ldimm64_map_value", "const", "BPF_PSEUDO_MAP_VALUE", "uapi bpf.h: first tag defining BPF_PSEUDO_MAP_VALUE; verifier.c v5.2 resolves it"},
	{"call_kfunc", "const", "BPF_PSEUDO_KFUNC_CALL", "uapi bpf.h: first tag defining BPF_PSEUDO_KFUNC_CALL"},
	{"atomic_add32", "verifier", "BPF_SIZE(insn->code) != BPF_W && BPF_SIZE(insn->code) != BPF_DW", "verifier.c v4.19 check_xadd already accepts BPF_W and BPF_DW (below the 4.19 floor); 32-bit add is not new in 5.12"},
	{"atomic_logic", "const", "BPF_ATOMIC", "uapi bpf.h: first tag defining BPF_ATOMIC; the verifier's check_atomic at v5.12 admits BPF_AND, BPF_OR and BPF_XOR"},
	{"atomic_fetch", "const", "BPF_FETCH", "uapi bpf.h: first tag defining BPF_FETCH"},
	{"atomic_xchg", "const", "BPF_XCHG", "uapi bpf.h: first tag defining BPF_XCHG"},
	{"atomic_cmpxchg", "const", "BPF_CMPXCHG", "uapi bpf.h: first tag defining BPF_CMPXCHG"},
	{"memsx", "const", "BPF_MEMSX", "uapi bpf.h: first tag defining BPF_MEMSX; verifier.c v6.5 has no BPF_MEMSX"},
	{"sdiv", "verifier", "insn->off == 1 && opcode != BPF_MOD && opcode != BPF_DIV", "verifier.c check_alu_op: off 1 on DIV/MOD (signed) absent at v6.5, present at v6.6"},
	{"movsx", "verifier", "sign-extension part of pointer", "verifier.c check_alu_op: sign-extending MOV absent at v6.5, present at v6.6"},
	{"bswap", "verifier", "BPF_SRC(insn->code) != BPF_TO_LE", "verifier.c check_alu_op: BPF_END in BPF_ALU64 absent at v6.5, present at v6.6"},
	{"gotol", "verifier", "code == (BPF_JMP32 | BPF_JA)", "verifier.c check_cfg: BPF_JMP32|BPF_JA absent at v6.5, present at v6.6"},
	{"ldimm64_func", "const", "BPF_PSEUDO_FUNC", "uapi bpf.h: first tag defining BPF_PSEUDO_FUNC; verifier.c check_ld_imm resolves it to PTR_TO_FUNC"},
	{"may_goto", "const", "BPF_JCOND", "uapi bpf.h: first tag defining BPF_JCOND"},
	{"addr_space_cast", "enum", "BPF_ADDR_SPACE_CAST", "uapi bpf.h: first tag with the BPF_ADDR_SPACE_CAST enumerator, the MOV offset 1"},
	{"atomic_load_store", "const", "BPF_LOAD_ACQ", "uapi bpf.h: first tag defining BPF_LOAD_ACQ and BPF_STORE_REL"},
	{"gotox", "verifier", "check_indirect_jump", "verifier.c check_indirect_jump: the first tag that has it; the instruction arrives with the BPF_MAP_TYPE_INSN_ARRAY jump tables"},
}

func deriveISA(c *cache) ([]row, error) {
	var rows []row
	for _, r := range isaRules {
		var first string
		var err error
		switch r.kind {
		case "const":
			re := regexp.MustCompile(`(?m)^#define\s` + regexp.QuoteMeta(r.arg) + `\b`)
			first, err = firstTag(c, tags(), bpfHeader, func(s string) bool { return re.MatchString(s) })
		case "enum":
			re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(r.arg) + `\b`)
			first, err = firstTag(c, tags(), bpfHeader, func(s string) bool { return re.MatchString(s) })
		case "verifier":
			first, err = firstTag(c, verifierTags(), verifierC, func(s string) bool { return strings.Contains(s, r.arg) })
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.name, err)
		}
		v, _ := parseVersion(first)
		rows = append(rows, row{name: r.name, since: v, note: r.evidence})
	}
	// The cpu v4 features arrive together; make sure they do.
	var cpuV4 version
	for _, r := range rows {
		switch r.name {
		case "memsx", "sdiv", "movsx", "bswap", "gotol":
			if cpuV4 != (version{}) && cpuV4 != r.since {
				return nil, fmt.Errorf("cpu v4 features disagree")
			}
			cpuV4 = r.since
		}
	}
	return rows, nil
}

// firstTag returns the first of ts whose file has a match.
func firstTag(c *cache, ts []string, path string, match func(string) bool) (string, error) {
	for _, tag := range ts {
		src, err := c.need(tag, path)
		if err != nil {
			return "", err
		}
		if match(src) {
			return tag, nil
		}
	}
	return "", fmt.Errorf("never found in %s", path)
}

// ---- Enumerations ----

type enumItem struct {
	name string
	id   int64
}

var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComment  = regexp.MustCompile(`//[^\n]*`)
	defineAlias  = regexp.MustCompile(`^#define\s+(\w+)\s+(\w+)\s*$`)
)

// parseEnum returns the enumerators of enum name, in order, and the aliases of
// them, whether written as "A = B" or as a "#define A B" inside the enum.
// Enumerators whose name starts with two underscores (__MAX_...) are left out.
func parseEnum(src, name string) (items []enumItem, aliases map[string]string, err error) {
	start := regexp.MustCompile(`(?m)^enum\s+` + name + `\s*\{`).FindStringIndex(src)
	if start == nil {
		return nil, nil, fmt.Errorf("enum %s not found", name)
	}
	body := src[start[1]:]
	end := strings.Index(body, "\n};")
	if end < 0 {
		return nil, nil, fmt.Errorf("enum %s is not terminated", name)
	}
	body = blockComment.ReplaceAllString(body[:end], " ")
	body = lineComment.ReplaceAllString(body, "")
	aliases = map[string]string{}
	var kept []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			if g := defineAlias.FindStringSubmatch(line); g != nil {
				aliases[g[1]] = g[2]
			}
			continue
		}
		kept = append(kept, line)
	}
	next := int64(0)
	known := map[string]int64{}
	for _, it := range strings.Split(strings.Join(kept, " "), ",") {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		n, expr, assigned := strings.Cut(it, "=")
		n, expr = strings.TrimSpace(n), strings.TrimSpace(expr)
		if assigned {
			if v, err := strconv.ParseInt(expr, 0, 64); err == nil {
				next = v
			} else if _, ok := known[expr]; ok {
				aliases[n] = expr
				continue
			} else {
				return nil, nil, fmt.Errorf("enum %s: cannot evaluate %q", name, it)
			}
		}
		if strings.HasPrefix(n, "__") {
			continue
		}
		known[n] = next
		items = append(items, enumItem{n, next})
		next++
	}
	return items, aliases, nil
}

// deriveEnum dates the values of a uapi enum by the first tag with them. A
// value may change its name, but only to one the old name is an alias of.
func deriveEnum(c *cache, enum, prefix string) ([]row, error) {
	type tagItems struct {
		items []enumItem
	}
	var all []tagItems
	aliases := map[string]string{}
	for _, tag := range tags() {
		src, err := c.need(tag, bpfHeader)
		if err != nil {
			return nil, err
		}
		items, al, err := parseEnum(src, enum)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", tag, err)
		}
		for k, v := range al {
			aliases[k] = v
		}
		all = append(all, tagItems{items})
	}
	byID := map[int64]*row{}
	seen := map[int64]int{}
	names := map[string]int64{}
	for ti, ts := range all {
		v, _ := parseVersion(tags()[ti])
		for _, it := range ts.items {
			short := strings.ToLower(strings.TrimPrefix(it.name, prefix))
			r, ok := byID[it.id]
			switch {
			case !ok:
				if other, dup := names[short]; dup {
					return nil, fmt.Errorf("name %s has two IDs (%d, %d) at %s", short, other, it.id, tags()[ti])
				}
				names[short] = it.id
				byID[it.id] = &row{id: it.id, name: short, since: v, note: ""}
			case r.name != short:
				old := strings.ToUpper(r.name)
				if aliases[prefix+old] != it.name {
					return nil, fmt.Errorf("ID %d renamed %s -> %s at %s, and %s is no alias of it", it.id, r.name, short, tags()[ti], prefix+old)
				}
			}
			seen[it.id] = ti
		}
	}
	for id, r := range byID {
		if seen[id] != len(tags())-1 {
			return nil, fmt.Errorf("%s %d %s disappeared after %s", enum, id, r.name, tags()[seen[id]])
		}
	}
	return sortedRows(byID), nil
}

// ---- Constants: map flags, BTF kinds, seccomp ----

// mapFlagNames are the BPF_F_* flags of the map_flags field of BPF_MAP_CREATE
// (the "Flags for BPF_MAP_CREATE command" of bpf.h), which are not the flags
// of the helpers.
var mapFlagNames = []string{
	"NO_PREALLOC", "NO_COMMON_LRU", "NUMA_NODE", "RDONLY", "WRONLY", "STACK_BUILD_ID",
	"ZERO_SEED", "RDONLY_PROG", "WRONLY_PROG", "CLONE", "MMAPABLE", "PRESERVE_ELEMS",
	"INNER_MAP", "LINK", "PATH_FD", "VTYPE_BTF_OBJ_FD", "TOKEN_FD", "SEGV_ON_FAULT", "NO_USER_CONV",
}

// constValue finds the value of NAME, written as "#define NAME value" or as
// the enumerator "NAME = value".
func constValue(src, name string) (int64, bool) {
	q := regexp.QuoteMeta(name)
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^#define\s+` + q + `\s+([^\n]+)`),
		regexp.MustCompile(`(?m)^\s*` + q + `\s*=\s*([^,\n]+)`),
	} {
		if g := re.FindStringSubmatch(src); g != nil {
			if v, ok := evalConst(g[1]); ok {
				return v, true
			}
		}
	}
	return 0, false
}

var shiftRe = regexp.MustCompile(`^\(?\s*1(?:[uUlL]*)\s*<<\s*(\d+)\s*\)?$`)

// evalConst evaluates what the uapi headers use for flag values: a number or
// 1 << n, possibly in parentheses and followed by a comment.
func evalConst(expr string) (int64, bool) {
	expr = strings.TrimSpace(blockComment.ReplaceAllString(expr, ""))
	if i := strings.Index(expr, "/*"); i >= 0 {
		expr = strings.TrimSpace(expr[:i])
	}
	if g := shiftRe.FindStringSubmatch(expr); g != nil {
		n, _ := strconv.Atoi(g[1])
		return 1 << n, true
	}
	expr = strings.Trim(expr, "() ")
	expr = strings.TrimRight(expr, "uUlL")
	v, err := strconv.ParseInt(expr, 0, 64)
	return v, err == nil
}

// deriveConsts dates the constants prefix+name of a header. Their values
// never change and none disappears.
func deriveConsts(c *cache, header string, names []string, prefix string) ([]row, error) {
	var rows []row
	for _, n := range names {
		full := prefix + n
		var first version
		var value int64
		found := false
		for _, tag := range tags() {
			src, err := c.need(tag, header)
			if err != nil {
				return nil, err
			}
			v, ok := constValue(src, full)
			switch {
			case ok && !found:
				found = true
				first, _ = parseVersion(tag)
				value = v
			case ok && v != value:
				return nil, fmt.Errorf("%s changed from %d to %d at %s", full, value, v, tag)
			case !ok && found:
				return nil, fmt.Errorf("%s disappeared at %s", full, tag)
			}
		}
		if !found {
			return nil, fmt.Errorf("%s is never defined", full)
		}
		rows = append(rows, row{id: value, name: strings.ToLower(n), since: first})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].id < rows[j].id })
	return rows, nil
}

var btfKind = regexp.MustCompile(`(?m)^\s*(?:#define\s+)?BTF_KIND_([A-Z0-9_]+)\s*(?:=\s*)?(\d+)\b`)

func deriveBTFKinds(c *cache) ([]row, error) {
	byID := map[int64]*row{}
	seen := map[int64]int{}
	for ti, tag := range tags() {
		src, err := c.need(tag, btfHeader)
		if err != nil {
			return nil, err
		}
		v, _ := parseVersion(tag)
		found := 0
		for _, g := range btfKind.FindAllStringSubmatch(src, -1) {
			id, _ := strconv.ParseInt(g[2], 10, 64)
			name := strings.ToLower(g[1])
			if name == "max" {
				continue // BTF_KIND_MAX repeats the last kind
			}
			if r, ok := byID[id]; ok {
				if r.name != name {
					return nil, fmt.Errorf("BTF kind %d renamed %s -> %s at %s", id, r.name, name, tag)
				}
			} else {
				byID[id] = &row{id: id, name: name, since: v}
			}
			seen[id] = ti
			found++
		}
		if found == 0 {
			return nil, fmt.Errorf("%s: no BTF_KIND_ constants", tag)
		}
	}
	for id, r := range byID {
		if seen[id] != len(tags())-1 {
			return nil, fmt.Errorf("BTF kind %d %s disappeared after %s", id, r.name, tags()[seen[id]])
		}
	}
	return sortedRows(byID), nil
}

// explicitRow is a hand-written row of explicit.txt.
type explicitRow struct {
	name     string
	since    version
	evidence string
}

// readExplicit reads explicit.txt: "kind name since evidence".
func readExplicit(path string) (map[string][]explicitRow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string][]explicitRow{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, " ", 4)
		if len(f) < 4 {
			return nil, fmt.Errorf("%s: short line %q", path, line)
		}
		v, err := parseVersion(f[2])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[f[0]] = append(out[f[0]], explicitRow{f[1], v, f[3]})
	}
	return out, nil
}

// deriveSeccomp returns the rows of seccomp actions or filter flags. The
// release of each row is explicit, because several date from before the
// floor (and so from before the oldest tag), but it is checked against the
// header: when the constant first appears after v4.19 the release must be
// that tag, and when v4.19 already has it the release must not be later.
func deriveSeccomp(c *cache, rows []explicitRow, prefix string) ([]row, error) {
	if len(rows) == 0 {
		return nil, fmt.Errorf("no explicit rows")
	}
	var out []row
	for _, e := range rows {
		full := prefix + strings.ToUpper(e.name)
		var first version
		var value int64
		found := false
		for _, tag := range tags() {
			src, err := c.need(tag, seccompHeader)
			if err != nil {
				return nil, err
			}
			v, ok := constValue(src, full)
			switch {
			case ok && !found:
				found = true
				first, _ = parseVersion(tag)
				value = v
			case !ok && found:
				return nil, fmt.Errorf("%s disappeared at %s", full, tag)
			}
		}
		if !found {
			return nil, fmt.Errorf("%s is never defined", full)
		}
		var check string
		switch {
		case first == floor && floor.less(e.since):
			return nil, fmt.Errorf("%s: explicit since %s is later than v4.19, which already defines it", e.name, e.since)
		case first == floor:
			check = fmt.Sprintf("uapi seccomp.h: %s already defined at v4.19, consistent with %s", full, e.since)
		case first != e.since:
			return nil, fmt.Errorf("%s: explicit since %s, but %s first appears at v%s", e.name, e.since, full, first)
		default:
			check = fmt.Sprintf("uapi seccomp.h: first tag defining %s", full)
		}
		out = append(out, row{id: value, name: e.name, since: e.since, note: e.evidence + "; " + check})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out, nil
}
