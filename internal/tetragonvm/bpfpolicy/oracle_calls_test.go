package bpfpolicy

import (
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
	"github.com/tehmaze/bpf/tracingpolicy"
)

// rawKind says what a raw argument of a kernel function is.
type rawKind int

const (
	// rawNum is a register value.
	rawNum rawKind = iota

	// rawStr is a user space string.
	rawStr

	// rawFile is a struct file pointer; s holds its path.
	rawFile
)

// rawArg is one argument of a kernel function, before the type of a hook
// turns it into an exported value.
type rawArg struct {
	kind rawKind
	n    uint64
	s    string
}

func num(v int64) rawArg   { return rawArg{kind: rawNum, n: uint64(v)} } //nolint:gosec // register image.
func str(s string) rawArg  { return rawArg{kind: rawStr, s: s} }
func file(s string) rawArg { return rawArg{kind: rawFile, s: s} }

// atFDCWD is AT_FDCWD as a register value.
const atFDCWD = int64(-100)

// scenarioCall is one entry to a kernel function that the workload of a
// recorded case made.
type scenarioCall struct {
	// where says where the call comes from.
	where string

	// fn is the function without the architecture prefix of a system call.
	fn      string
	syscall bool

	proc   tracingpolicy.Process
	parent *tracingpolicy.Process
	args   []rawArg
}

func (c scenarioCall) key() string {
	return fmt.Sprintf("%d %s %v", c.proc.PID, c.fn, c.args)
}

// normFn drops the architecture prefix of a system call symbol.
func normFn(s string) string {
	return strings.TrimPrefix(s, "__x64_")
}

// callsOf lists the calls of a recorded case: the events the agent posted,
// and the calls of the steps it did not post.
func callsOf(t *testing.T, dir string, pol *tracingpolicy.Policy, set *tracingpolicy.EventSet) []scenarioCall {
	t.Helper()
	var out []scenarioCall
	seen := map[string]bool{}
	add := func(c scenarioCall) {
		if k := c.key(); !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	hooks := pol.Hooks()

	// The calls the agent posted.
	for _, e := range set.Events {
		if e.Kind != tracingpolicy.EventKprobe || e.Observed == nil || e.Observed.PolicyName != pol.Name {
			continue
		}
		fn := normFn(e.Function)
		var h *tracingpolicy.Hook
		for _, x := range hooks {
			if x.Call == fn && (h == nil || x.Message == e.Observed.Message) {
				h = x
			}
		}
		if h == nil || len(e.Args) != len(h.Args) {
			continue
		}
		c := scenarioCall{where: e.Pos.String(), fn: fn, syscall: h.Syscall, proc: e.Process, parent: e.Parent}
		for i, a := range h.Args {
			for len(c.args) <= int(a.Index) {
				c.args = append(c.args, num(0))
			}
			switch v := e.Args[i]; v.Kind {
			case tracingpolicy.ValueInt:
				c.args[int(a.Index)] = num(v.Int)
			case tracingpolicy.ValueUint:
				c.args[int(a.Index)] = rawArg{n: v.Uint}
			case tracingpolicy.ValueString:
				c.args[int(a.Index)] = str(v.Str)
			case tracingpolicy.ValuePath:
				c.args[int(a.Index)] = file(v.Str)
			}
		}
		add(c)
	}

	// The calls the steps made, posted or not.
	b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := scenario.ReadOutcomes(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range o.Steps {
		var proc *tracingpolicy.Process
		for _, id := range slices.Sorted(maps.Keys(set.Processes)) {
			// The driver forks before it execs the helper, so the pid
			// can have two processes; the helper is the one wanted.
			if p := set.Processes[id]; int(p.PID) == s.PID && (proc == nil || path.Base(p.Binary) == "tvw") {
				proc = p
			}
		}
		if proc == nil {
			continue
		}
		var errno int
		if r := s.Result; r != nil {
			errno = r.Errno
		}
		for _, sc := range stepCalls(s.Argv[1:], errno) {
			sc.where = "step " + s.Name
			sc.proc = *proc
			add(sc)
		}
	}
	return out
}

// stepCalls are the kernel functions that the helper subcommand args reaches.
// errno is the error the helper reported.
func stepCalls(args []string, errno int) []scenarioCall {
	if len(args) == 0 {
		return nil
	}
	op, a := args[0], args[1:]
	sys := func(name string, v ...rawArg) scenarioCall {
		return scenarioCall{fn: "sys_" + name, syscall: true, args: v}
	}
	flags := func(s string) int64 {
		bits := map[string]int64{"rdonly": 0, "wronly": 1, "rdwr": 2, "creat": 0x40, "excl": 0x80, "trunc": 0x200}
		var f int64
		for _, n := range strings.Split(s, "|") {
			f |= bits[n]
		}
		return f
	}
	// A failed lookup never reaches security_file_open; a refusal by the
	// hook itself does.
	reached := slices.Contains([]int{0, 1, 13, 28}, errno)
	var out []scenarioCall
	switch op {
	case "unlink":
		if len(a) == 1 {
			out = append(out, sys("unlink", str(a[0])))
		}
	case "open":
		if len(a) >= 2 && strings.HasPrefix(a[0], "/") {
			out = append(out, sys("open", str(a[0]), num(flags(a[1])), num(0o644)))
			if reached {
				out = append(out, scenarioCall{fn: "security_file_open", args: []rawArg{file(a[0])}})
			}
		}
	case "openat":
		if len(a) >= 3 {
			dirfd := atFDCWD
			if a[0] != "cwd" {
				dirfd, _ = strconv.ParseInt(a[0], 10, 64)
			}
			out = append(out, sys("openat", num(dirfd), str(a[1]), num(flags(a[2])), num(0o644)))
			if reached && strings.HasPrefix(a[1], "/") {
				out = append(out, scenarioCall{fn: "security_file_open", args: []rawArg{file(a[1])}})
			}
		}
	}
	return out
}

// variants are calls that differ from c in what the filters look at: another
// binary, and the strings of the arguments cut, extended and changed.
func variants(c scenarioCall) []scenarioCall {
	var out []scenarioCall
	other := c.proc
	other.PID, other.TID, other.Binary = 90, 90, "/usr/bin/other"
	o := c
	o.where, o.proc = c.where+" (other binary)", other
	out = append(out, o)
	for i, a := range c.args {
		if a.kind == rawNum {
			for _, n := range []int64{int64(a.n) + 1, int64(a.n) - 1, 0, 1, -1, 1 << 31, 1<<31 - 1, 1 << 32, int64(a.n) | 1<<32} { //nolint:gosec // register image.
				if uint64(n) == a.n { //nolint:gosec // register image.
					continue
				}
				v := c
				v.args = slices.Clone(c.args)
				v.args[i] = num(n)
				v.where = fmt.Sprintf("%s (arg %d %d)", c.where, i, n)
				out = append(out, v)
			}
			continue
		}
		for _, s := range []string{a.s + "x", a.s[:max(len(a.s)-1, 0)], strings.ToUpper(a.s), "", "/tmp/", path.Dir(a.s)} {
			// A file has the path the kernel builds from its dentries: no
			// repeated or trailing slash.
			if s == a.s || a.kind == rawFile && (s == "" || path.Clean(s) != s) {
				continue
			}
			v := c
			v.args = slices.Clone(c.args)
			v.args[i].s = s
			v.where = fmt.Sprintf("%s (arg %d %q)", c.where, i, s)
			out = append(out, v)
		}
	}
	return out
}
