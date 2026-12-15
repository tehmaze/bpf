// Command mkhistory derives the per-architecture syscall history files
// (seccomp/testdata/syscalls/history/<arch>.txt) from Linux sources fetched
// by history/fetch.sh. Run it from the seccomp directory:
//
//	sh testdata/syscalls/history/fetch.sh $CACHE
//	go run ./internal/mkhistory -cache $CACHE
//
// It is not part of go generate: internal/mksyscalls reads the committed
// history files, so regenerating the Go tables needs no network.
//
// For every release tag from v4.19 through v6.12 it extracts each
// architecture's syscall name set, checks that every number equals its v6.12
// number, and writes one line per syscall:
//
//	<name> <nr> <tags>
//
// where <tags> lists the releases that have the call, as comma separated
// ranges (v4.19-v6.12, or v5.1-v5.5,v5.8-v6.12 for a call that went away and
// came back). Numbers are those of v6.12, with the x32 bit set for x32.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const x32SyscallBit = 0x40000000

// lastTag is the release whose numbers the tables of package seccomp use.
const lastTag = "v6.12"

func tags() []string {
	ts := []string{"v4.19", "v4.20"}
	for i := 0; i <= 19; i++ {
		ts = append(ts, fmt.Sprintf("v5.%d", i))
	}
	for i := 0; i <= 12; i++ {
		ts = append(ts, fmt.Sprintf("v6.%d", i))
	}
	return ts
}

// A reader returns the name to number table of one architecture at a tag.
type reader func(c *cache, tag string) (map[string]int64, error)

var arches = []struct {
	name string
	read reader
}{
	{"x86_64", tblReader("arch/x86/entry/syscalls/syscall_64.tbl", []string{"common", "64"}, 0)},
	{"x32", tblReader("arch/x86/entry/syscalls/syscall_64.tbl", []string{"common", "x32"}, x32SyscallBit)},
	{"i386", tblReader("arch/x86/entry/syscalls/syscall_32.tbl", []string{"i386"}, 0)},
	{"arm", readARM},
	{"aarch64", genericReader("arm64", []string{"common", "64", "renameat", "rlimit", "memfd_secret"})},
	{"riscv64", genericReader("riscv", []string{"common", "64", "riscv", "rlimit", "memfd_secret"})},
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("mkhistory: ")
	cacheDir := flag.String("cache", "", "directory populated by fetch.sh")
	outDir := flag.String("out", "testdata/syscalls/history", "output directory")
	flag.Parse()
	if *cacheDir == "" {
		log.Fatal("-cache is required")
	}
	c := &cache{dir: *cacheDir}
	ts := tags()
	failed := false
	for _, a := range arches {
		perTag := make(map[string]map[string]int64)
		for _, tag := range ts {
			m, err := a.read(c, tag)
			if err != nil {
				log.Fatalf("%s %s: %v", a.name, tag, err)
			}
			perTag[tag] = m
		}
		final := perTag[lastTag]
		present := make(map[string][]bool)
		for ti, tag := range ts {
			for name, nr := range perTag[tag] {
				want, ok := final[name]
				switch {
				case !ok:
					log.Printf("%s: %s in %s is not in %s (removed)", a.name, name, tag, lastTag)
				case want != nr:
					log.Printf("NUMBER VIOLATION %s: %s is %d in %s but %d in %s", a.name, name, nr, tag, want, lastTag)
					failed = true
				}
				if present[name] == nil {
					present[name] = make([]bool, len(ts))
				}
				present[name][ti] = true
			}
		}
		names := make([]string, 0, len(present))
		for n := range present {
			names = append(names, n)
		}
		sort.Strings(names)
		var sb strings.Builder
		fmt.Fprintf(&sb, "# Syscall history of %s, derived by internal/mkhistory from Linux %s..%s.\n", a.name, ts[0], lastTag)
		fmt.Fprintf(&sb, "# Format: <name> <nr (v6.12)> <releases that have it, as ranges>. Generated; do not edit.\n")
		for _, n := range names {
			nr, ok := final[n]
			if !ok {
				// Removed before v6.12: keep the last number seen.
				for ti := len(ts) - 1; ti >= 0; ti-- {
					if v, ok2 := perTag[ts[ti]][n]; ok2 {
						nr = v
						break
					}
				}
			}
			fmt.Fprintf(&sb, "%s %d %s\n", n, nr, ranges(ts, present[n]))
		}
		path := filepath.Join(*outDir, a.name+".txt")
		if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
			log.Fatal(err)
		}
		log.Printf("%s: %d names (%d in %s, %d in %s)", path, len(names), len(perTag[ts[0]]), ts[0], len(final), lastTag)
	}
	if failed {
		os.Exit(1)
	}
}

func ranges(ts []string, p []bool) string {
	var parts []string
	for i := 0; i < len(ts); {
		if !p[i] {
			i++
			continue
		}
		j := i
		for j+1 < len(ts) && p[j+1] {
			j++
		}
		if i == j {
			parts = append(parts, ts[i])
		} else {
			parts = append(parts, ts[i]+"-"+ts[j])
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

type cache struct{ dir string }

// read returns a cached kernel file, or ok=false if the tag lacks it.
func (c *cache) read(tag, path string) (data string, ok bool, err error) {
	p := filepath.Join(c.dir, tag, path)
	b, err := os.ReadFile(p)
	if err == nil {
		return string(b), true, nil
	}
	if _, err2 := os.Stat(p + ".missing"); err2 == nil {
		return "", false, nil
	}
	return "", false, fmt.Errorf("%s not fetched (run fetch.sh): %w", p, err)
}

func add(m map[string]int64, name string, nr int64) error {
	if old, ok := m[name]; ok && old != nr {
		return fmt.Errorf("%s defined as both %d and %d", name, old, nr)
	}
	m[name] = nr
	return nil
}

// parseTbl parses a kernel syscall table, keeping the lines whose ABI is in
// abis.
func parseTbl(data string, abis []string, or int64) (map[string]int64, error) {
	keep := map[string]bool{}
	for _, a := range abis {
		keep[a] = true
	}
	m := map[string]int64{}
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 3 {
			return nil, fmt.Errorf("short line %q", sc.Text())
		}
		if !keep[f[1]] {
			continue
		}
		nr, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			return nil, err
		}
		if err := add(m, f[2], nr|or); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func tblReader(path string, abis []string, or int64) reader {
	return func(c *cache, tag string) (map[string]int64, error) {
		data, ok, err := c.read(tag, path)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%s missing", path)
		}
		return parseTbl(data, abis, or)
	}
}

var (
	armPrivate = regexp.MustCompile(`^#define\s+__ARM_NR_(\w+)\s+\(__ARM_NR_BASE\s*\+\s*(\d+)\)`)
	armBase    = regexp.MustCompile(`^#define\s+__ARM_NR_BASE\s+\(__NR_SYSCALL_BASE\s*\+\s*0x([0-9a-fA-F]+)\)`)
)

// readARM reads the arm table (ABI common only, like internal/mksyscalls)
// plus the private __ARM_NR_* calls.
func readARM(c *cache, tag string) (map[string]int64, error) {
	m, err := tblReader("arch/arm/tools/syscall.tbl", []string{"common"}, 0)(c, tag)
	if err != nil {
		return nil, err
	}
	data, ok, err := c.read(tag, "arch/arm/include/uapi/asm/unistd.h")
	if err != nil {
		return nil, fmt.Errorf("arm unistd.h: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("arm unistd.h: not found at %s", tag)
	}
	base := int64(-1)
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if g := armBase.FindStringSubmatch(line); g != nil {
			base, _ = strconv.ParseInt(g[1], 16, 64)
		}
		if g := armPrivate.FindStringSubmatch(line); g != nil {
			if base < 0 {
				return nil, fmt.Errorf("__ARM_NR_%s before base", g[1])
			}
			off, _ := strconv.ParseInt(g[2], 10, 64)
			if err := add(m, g[1], base+off); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

var abisLine = regexp.MustCompile(`^syscall_abis_64\s*\+=\s*(.*)$`)

// genericReader handles aarch64 and riscv64: from v6.11 the scripts/syscall.tbl
// with the arch's Makefile.syscalls ABIs, before that asm-generic/unistd.h
// evaluated with the architecture's __ARCH_WANT_* switches.
func genericReader(dir string, tblABIs []string) reader {
	return func(c *cache, tag string) (map[string]int64, error) {
		if tbl, ok, err := c.read(tag, "scripts/syscall.tbl"); err != nil {
			return nil, err
		} else if ok {
			mk, ok, err := c.read(tag, "arch/"+dir+"/kernel/Makefile.syscalls")
			if err != nil {
				return nil, fmt.Errorf("read Makefile.syscalls: %w", err)
			}
			if !ok {
				return nil, fmt.Errorf("read Makefile.syscalls: not found at %s", tag)
			}
			// common and 64 are always kept; the Makefile adds the rest.
			abis := []string{"common", "64"}
			for _, l := range strings.Split(mk, "\n") {
				if g := abisLine.FindStringSubmatch(strings.TrimSpace(l)); g != nil {
					abis = append(abis, strings.Fields(g[1])...)
				}
			}
			return parseTbl(tbl, abis, 0)
		}
		return evalGeneric(c, tag, dir)
	}
}

// ---- A tiny C preprocessor, enough for asm-generic/unistd.h. ----

type pp struct {
	c    *cache
	tag  string
	defs map[string]string // object-like macros
	fn   map[string]bool   // function-like macros (only their existence matters)
	dir  string            // architecture directory under arch/
}

// evalGeneric preprocesses arch/<dir>/include/asm/unistd.h for a 64-bit
// build without CONFIG_COMPAT and collects the __NR_* definitions.
func evalGeneric(c *cache, tag, dir string) (map[string]int64, error) {
	p := &pp{c: c, tag: tag, dir: dir, defs: map[string]string{
		"__BITS_PER_LONG": "64",
		"__LP64__":        "1",
	}, fn: map[string]bool{}}
	if err := p.include("arch/" + dir + "/include/asm/unistd.h"); err != nil {
		return nil, err
	}
	m := map[string]int64{}
	for k := range p.defs {
		// Only __NR_* count: on 64-bit the generic header aliases the
		// __NR3264_* helpers to their real names (newfstatat, not fstatat).
		if !strings.HasPrefix(k, "__NR_") {
			continue
		}
		name := strings.TrimPrefix(k, "__NR_")
		if name == "syscalls" || name == "arch_specific_syscall" || strings.HasPrefix(name, "compat_") {
			continue
		}
		v, err := p.eval(p.defs[k], false)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		if err := add(m, name, v); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// include processes a header, resolving the includes that matter.
func (p *pp) include(path string) error {
	data, ok, err := p.c.read(p.tag, path)
	if err != nil {
		return err
	}
	if !ok {
		return nil // e.g. riscv v4.19 has no uapi/asm/unistd.h
	}
	return p.run(data)
}

var (
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComment  = regexp.MustCompile(`//[^\n]*`)
	defineRe     = regexp.MustCompile(`^#\s*define\s+(\w+)(\(?)\s*(.*)$`)
)

func (p *pp) run(src string) error {
	src = blockComment.ReplaceAllString(src, " ")
	src = lineComment.ReplaceAllString(src, "")
	src = strings.ReplaceAll(src, "\\\n", " ")
	type cond struct{ active, taken, parent bool }
	stack := []cond{}
	active := func() bool { return len(stack) == 0 || stack[len(stack)-1].active }
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#") {
			continue
		}
		dir := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		word, rest, _ := strings.Cut(dir, " ")
		word, rest = strings.TrimSpace(word), strings.TrimSpace(rest)
		if i := strings.IndexAny(word, "\t("); i >= 0 {
			rest = strings.TrimSpace(word[i:] + " " + rest)
			word = word[:i]
		}
		switch word {
		case "ifdef", "ifndef", "if":
			var v bool
			if active() {
				switch word {
				case "ifdef":
					v = p.defined(rest)
				case "ifndef":
					v = !p.defined(rest)
				default:
					n, err := p.eval(rest, true)
					if err != nil {
						return fmt.Errorf("#if %s: %w", rest, err)
					}
					v = n != 0
				}
			}
			stack = append(stack, cond{active: active() && v, taken: v, parent: active()})
		case "elif":
			top := &stack[len(stack)-1]
			if top.parent && !top.taken {
				n, err := p.eval(rest, true)
				if err != nil {
					return fmt.Errorf("#elif %s: %w", rest, err)
				}
				top.active = n != 0
				top.taken = top.active
			} else {
				top.active = false
			}
		case "else":
			top := &stack[len(stack)-1]
			top.active = top.parent && !top.taken
			top.taken = true
		case "endif":
			stack = stack[:len(stack)-1]
		case "define":
			if !active() {
				continue
			}
			g := defineRe.FindStringSubmatch(line)
			if g == nil {
				continue
			}
			if g[2] == "(" {
				p.fn[g[1]] = true
			} else {
				p.defs[g[1]] = g[3]
			}
		case "undef":
			if active() {
				delete(p.defs, rest)
			}
		case "include":
			if !active() {
				continue
			}
			var err error
			switch strings.Trim(rest, "<>\" ") {
			case "asm-generic/unistd.h":
				err = p.include("include/uapi/asm-generic/unistd.h")
			case "uapi/asm/unistd.h", "asm/unistd.h":
				// Resolve against the arch being processed.
				path := p.archUAPI("unistd.h")
				if _, ok, _ := p.c.read(p.tag, path); ok {
					err = p.include(path)
				} else {
					// riscv v4.19 has no arch header: the build falls
					// back to the generic one.
					err = p.include("include/uapi/asm-generic/unistd.h")
				}
			case "uapi/asm/syscalls.h":
				err = p.include(p.archUAPI("syscalls.h"))
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// arch directory currently being processed, set by archUAPI callers.
func (p *pp) archUAPI(file string) string {
	return "arch/" + p.archDir() + "/include/uapi/asm/" + file
}

func (p *pp) archDir() string { return p.dir }

func (p *pp) defined(name string) bool {
	if _, ok := p.defs[name]; ok {
		return true
	}
	return p.fn[name]
}

// ---- Expression evaluation: integers, + - ! && || == != < > <= >=, parens,
// defined(X), identifiers expanding to object-like macros. ----

var tokRe = regexp.MustCompile(`\s*(0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|\w+|&&|\|\||==|!=|<=|>=|[-+!()<>])`)

type exprParser struct {
	p       *pp
	toks    []string
	pos     int
	lenient bool // undefined identifiers are 0 (as in #if)
	depth   int
	err     error
}

func (p *pp) eval(s string, lenient bool) (int64, error) {
	return p.evalDepth(s, lenient, 0)
}

func (p *pp) evalDepth(s string, lenient bool, depth int) (int64, error) {
	if depth > 20 {
		return 0, fmt.Errorf("macro recursion in %q", s)
	}
	e := &exprParser{p: p, lenient: lenient, depth: depth}
	rest := strings.TrimSpace(s)
	for rest != "" {
		m := tokRe.FindStringSubmatchIndex(rest)
		if m == nil || m[0] != 0 {
			return 0, fmt.Errorf("cannot tokenize %q", rest)
		}
		e.toks = append(e.toks, rest[m[2]:m[3]])
		rest = strings.TrimSpace(rest[m[1]:])
	}
	v := e.or()
	if e.err == nil && e.pos != len(e.toks) {
		e.err = fmt.Errorf("trailing tokens in %q", s)
	}
	return v, e.err
}

func (e *exprParser) peek() string {
	if e.pos < len(e.toks) {
		return e.toks[e.pos]
	}
	return ""
}

func (e *exprParser) next() string { t := e.peek(); e.pos++; return t }

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (e *exprParser) or() int64 {
	v := e.and()
	for e.peek() == "||" {
		e.next()
		w := e.and()
		v = b2i(v != 0 || w != 0)
	}
	return v
}

func (e *exprParser) and() int64 {
	v := e.cmp()
	for e.peek() == "&&" {
		e.next()
		w := e.cmp()
		v = b2i(v != 0 && w != 0)
	}
	return v
}

func (e *exprParser) cmp() int64 {
	v := e.add()
	for {
		op := e.peek()
		switch op {
		case "==", "!=", "<", ">", "<=", ">=":
			e.next()
			w := e.add()
			switch op {
			case "==":
				v = b2i(v == w)
			case "!=":
				v = b2i(v != w)
			case "<":
				v = b2i(v < w)
			case ">":
				v = b2i(v > w)
			case "<=":
				v = b2i(v <= w)
			default:
				v = b2i(v >= w)
			}
		default:
			return v
		}
	}
}

func (e *exprParser) add() int64 {
	v := e.unary()
	for e.peek() == "+" || e.peek() == "-" {
		if e.next() == "+" {
			v += e.unary()
		} else {
			v -= e.unary()
		}
	}
	return v
}

func (e *exprParser) unary() int64 {
	switch t := e.next(); {
	case t == "!":
		return b2i(e.unary() == 0)
	case t == "-":
		return -e.unary()
	case t == "(":
		v := e.or()
		if e.next() != ")" && e.err == nil {
			e.err = fmt.Errorf("missing )")
		}
		return v
	case t == "defined":
		paren := e.peek() == "("
		if paren {
			e.next()
		}
		name := e.next()
		if paren {
			e.next()
		}
		return b2i(e.p.defined(name))
	case t == "":
		if e.err == nil {
			e.err = fmt.Errorf("unexpected end of expression")
		}
		return 0
	case t[0] >= '0' && t[0] <= '9':
		n, err := strconv.ParseInt(strings.TrimRight(t, "uUlL"), 0, 64)
		if err != nil && e.err == nil {
			e.err = err
		}
		return n
	default:
		def, ok := e.p.defs[t]
		if !ok {
			if !e.lenient && e.err == nil {
				e.err = fmt.Errorf("undefined identifier %s", t)
			}
			return 0
		}
		n, err := e.p.evalDepth(def, e.lenient, e.depth+1)
		if err != nil && e.err == nil {
			e.err = err
		}
		return n
	}
}
