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

	// rawSock is a struct sock pointer; sock holds the socket.
	rawSock
)

// rawArg is one argument of a kernel function, before the type of a hook
// turns it into an exported value.
type rawArg struct {
	kind rawKind
	n    uint64
	s    string
	sock tracingpolicy.Sock
}

func num(v int64) rawArg   { return rawArg{kind: rawNum, n: uint64(v)} } //nolint:gosec // register image.
func str(s string) rawArg  { return rawArg{kind: rawStr, s: s} }
func file(s string) rawArg { return rawArg{kind: rawFile, s: s} }

func sock(s tracingpolicy.Sock) rawArg { return rawArg{kind: rawSock, sock: s} }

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

	// ret is the value the function returns, as a register image.
	ret uint64
}

func (c scenarioCall) key() string {
	return fmt.Sprintf("%d %s %v %d", c.proc.PID, c.fn, c.args, c.ret)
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
		if h == nil {
			continue
		}
		// Tetragon leaves the arguments of type nop out of the export.
		var named []tracingpolicy.Arg
		for _, a := range h.Args {
			if a.Type != "nop" {
				named = append(named, a)
			}
		}
		if len(e.Args) != len(named) {
			continue
		}
		c := scenarioCall{where: e.Pos.String(), fn: fn, syscall: h.Syscall, proc: e.Process, parent: e.Parent}
		if r := e.Return; r != nil {
			c.ret = uint64(r.Int) //nolint:gosec // register image.
		}
		for i, a := range named {
			for len(c.args) <= int(a.Index) {
				c.args = append(c.args, num(0))
			}
			switch v := e.Args[i]; v.Kind {
			case tracingpolicy.ValueBytes:
				c.args[int(a.Index)] = str(string(v.Bytes))
			case tracingpolicy.ValueInt:
				c.args[int(a.Index)] = num(v.Int)
			case tracingpolicy.ValueUint:
				c.args[int(a.Index)] = rawArg{n: v.Uint}
			case tracingpolicy.ValueString:
				c.args[int(a.Index)] = str(v.Str)
			case tracingpolicy.ValuePath:
				c.args[int(a.Index)] = file(v.Str)
			case tracingpolicy.ValueSock:
				c.args[int(a.Index)] = sock(*v.Sock)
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
		args := s.Argv[1:]
		if len(args) > 2 && args[0] == "unshare" {
			// The calls are those of the subcommand after the types.
			args = args[2:]
		}
		if len(args) > 2 && args[0] == "exec" {
			// The helper runs itself again with the arguments after the
			// binary; that exec is the process the calls belong to.
			args = args[2:]
		}
		var proc *tracingpolicy.Process
		for _, id := range slices.Sorted(maps.Keys(set.Processes)) {
			// The driver forks before it execs the helper, so the pid
			// can have two processes; the helper is the one wanted.
			p := set.Processes[id]
			if int(p.PID) == s.PID && path.Base(p.Binary) == "tvw" && (proc == nil || p.Arguments == strings.Join(args, " ")) {
				proc = p
			}
		}
		if proc == nil {
			continue
		}
		var errno int
		var ret int64
		if r := s.Result; r != nil {
			errno, ret = r.Errno, r.Ret
			if errno != 0 {
				ret = -int64(errno)
			}
		}
		// Every helper reports on its standard output, and the write
		// operation writes its data to a file, with the descriptor after
		// the three it starts with.
		writes := []scenarioCall{{fn: "sys_write", syscall: true, args: []rawArg{num(1), str(s.Stdout), num(int64(len(s.Stdout)))}}}
		if len(args) == 3 && args[0] == "write" {
			writes = append(writes, scenarioCall{fn: "sys_write", syscall: true, args: []rawArg{num(3), str(args[2]), num(int64(len(args[2])))}})
		}
		for _, sc := range append(stepCalls(args, errno), writes...) {
			if strings.HasPrefix(sc.fn, "sys_") {
				sc.ret = uint64(ret) //nolint:gosec // register image.
			}
			sc.where = "step " + s.Name
			sc.proc = *proc
			sc.parent = set.Processes[proc.ParentExecID]
			add(sc)
		}
	}
	for i := range out {
		out[i].proc = unshared(out[i].proc)
	}
	return out
}

// unshared is p as the hook sees it when its helper ran "unshare TYPES op
// ...": the export shows the namespaces of the exec, but the helper has
// unshared the named ones before it makes its calls.
func unshared(p tracingpolicy.Process) tracingpolicy.Process {
	f := strings.Fields(p.Arguments)
	if !p.StateAtExec || len(f) < 2 || f[0] != "unshare" {
		return p
	}
	ns := map[string]tracingpolicy.Namespace{}
	for k, v := range p.Namespaces {
		ns[k] = v
	}
	for i, name := range strings.Split(f[1], "|") {
		name = strings.ToLower(name)
		// unshare(CLONE_NEWPID) and unshare(CLONE_NEWTIME) leave the
		// caller in its namespace; the one its children get changes.
		if name == "pid" || name == "time" {
			name += "_for_children"
		}
		ns[name] = tracingpolicy.Namespace{Inum: 4026539000 + uint32(i), IsHost: false} //nolint:gosec // small.
	}
	p.Namespaces = ns
	p.StateAtExec = false
	return p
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
	case "setuid":
		if len(a) == 1 {
			uid, _ := strconv.ParseInt(a[0], 10, 64)
			out = append(out, sys("setuid", num(uid)))
		}
	case "clock-settime":
		clock := int64(0)
		if len(a) == 1 {
			clock, _ = strconv.ParseInt(a[0], 10, 64)
		}
		out = append(out, sys("clock_settime", num(clock), num(0)))
	case "mount":
		if len(a) >= 3 {
			out = append(out, sys("mount", str(a[0]), str(a[1]), str(a[2]), num(0), num(0)))
		}
	case "ptrace-attach":
		// PTRACE_ATTACH of a child, or of the pid given.
		pid, _ := strconv.ParseInt(a[0], 10, 64)
		out = append(out, sys("ptrace", num(16), num(pid), num(0), num(0)))
	case "symlink":
		if len(a) == 2 {
			out = append(out, sys("symlinkat", str(a[0]), num(atFDCWD), str(a[1])))
		}
	case "link":
		if len(a) == 2 {
			out = append(out, sys("linkat", num(atFDCWD), str(a[0]), num(atFDCWD), str(a[1]), num(0)))
		}
	case "dup":
		if len(a) == 1 {
			fd, _ := strconv.ParseInt(a[0], 10, 32)
			out = append(out, sys("dup", num(fd)))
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
	for _, n := range []int64{0, 1, -1, -2, 3, int64(int32(c.ret)) + 1, int64(int32(c.ret)) - 1, 1 << 31, 1 << 32} { //nolint:gosec // register image.
		if uint64(n) == c.ret { //nolint:gosec // register image.
			continue
		}
		v := c
		v.ret = uint64(n) //nolint:gosec // register image.
		v.where = fmt.Sprintf("%s (return %d)", c.where, n)
		out = append(out, v)
	}
	for i, a := range c.args {
		if a.kind == rawSock {
			for _, sk := range sockVariants(a.sock) {
				v := c
				v.args = slices.Clone(c.args)
				v.args[i] = sock(sk.sock)
				v.where = fmt.Sprintf("%s (arg %d %s)", c.where, i, sk.what)
				out = append(out, v)
			}
			continue
		}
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

// sized makes the size argument of every buffer of the hook the length of the
// buffer, which a call that passes the buffer and its size keeps true.
func sized(h *tracingpolicy.Hook, c scenarioCall) scenarioCall {
	var args []rawArg
	for _, a := range h.Args {
		if a.Type != "char_buf" || a.SizeArgIndex == 0 || a.ReturnCopy {
			continue
		}
		n, buf := int(a.SizeArgIndex)-1, int(a.Index)
		if n >= len(c.args) || buf >= len(c.args) || c.args[buf].kind == rawNum {
			continue
		}
		if args == nil {
			args = slices.Clone(c.args)
		}
		args[n] = rawArg{kind: rawNum, n: uint64(len(c.args[buf].s))}
	}
	if args != nil {
		c.args = args
	}
	return c
}
