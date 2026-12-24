package bpfpolicy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The tests of this file check the model of followChildren that the package
// implements: the set of each section, the bits of a process entry and what
// the filter of the programs does with them. They say nothing about what the
// agent does when a process execs; the recordings of the corpus do not show
// that yet.

// unlinkHook is a sys_unlink hook with the given selectors, each the body of
// a selector.
func unlinkHook(selectors ...string) string {
	return "  - call: sys_unlink\n    syscall: true\n    message: unit\n    args:\n    - index: 0\n      type: string\n    selectors:\n" +
		strings.Join(selectors, "")
}

// binaries is a selector with one matchBinaries.
func binaries(op string, follow bool, values ...string) string {
	return fmt.Sprintf("    - matchBinaries:\n      - operator: %s\n        followChildren: %t\n        values: [%s]\n",
		op, follow, strings.Join(values, ", "))
}

// followMachine loads the hooks of a policy, whose body lists kprobes, into
// one machine with room for all of them, in the order of the list.
func followMachine(t *testing.T, kprobes ...string) (*Machine, []*Hook) {
	t.Helper()
	pol := tpPolicy(t, "  kprobes:\n"+strings.Join(kprobes, ""))
	var out []*Hook
	for _, h := range pol.Hooks() {
		enc, err := Encode(h)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, enc)
	}
	m := machineFor(t, multiName, out...)
	for i, enc := range out {
		if err := m.LoadAt(uint32(i), enc); err != nil {
			t.Fatal(err)
		}
	}
	return m, out
}

// posts runs sys_unlink in hook index for the process and reports whether
// the programs posted an event.
func posts(t *testing.T, m *Machine, index uint32, p Process) bool {
	t.Helper()
	p.PID, p.TGID = 100, 100
	if p.Comm == "" {
		p.Comm = "tvw"
	}
	out, err := m.Run(Call{Process: p, Args: []Arg{{Str: "/tmp/x", Text: true}}, Syscall: true, Hook: index})
	if err != nil {
		t.Fatal(err)
	}
	return out.Posted
}

// setOf reads the u64 of tg_mbset_map for path, 0 without an entry.
func setOf(m *Machine, path string) uint64 {
	var k [binaryPathLen]byte
	copy(k[:], path)
	if v := m.Map("tg_mbset_map").Lookup(k[:]); len(v) == 8 {
		return binary.LittleEndian.Uint64(v)
	}
	return 0
}

func generation(m *Machine) uint64 {
	return binary.LittleEndian.Uint64(m.Map("tg_mbset_gen").Lookup([]byte{0, 0, 0, 0}))
}

func TestModelFollowChildrenOwnSet(t *testing.T) {
	m, _ := followMachine(t, unlinkHook(binaries("In", true, "/usr/bin/a")))
	for _, c := range []struct {
		name string
		p    Process
		want bool
	}{
		{"the listed binary itself", Process{Binary: "/usr/bin/a"}, true},
		{"another binary", Process{Binary: "/usr/bin/b"}, false},
		{"another binary after the listed one", Process{Binary: "/usr/bin/b", Execs: []string{"/usr/bin/a"}}, true},
		{"another binary after an unlisted one", Process{Binary: "/usr/bin/b", Execs: []string{"/usr/bin/c"}}, false},
		{"the listed binary after another", Process{Binary: "/usr/bin/a", Execs: []string{"/usr/bin/c"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := posts(t, m, 0, c.p); got != c.want {
				t.Errorf("posted %v, want %v", got, c.want)
			}
		})
	}
	if got := setOf(m, "/usr/bin/a"); got != 1 {
		t.Errorf("set of the path %#x, want 1", got)
	}
	if got := generation(m); got != 1 {
		t.Errorf("generation %d, want 1", got)
	}
}

func TestModelFollowChildrenMergedSets(t *testing.T) {
	// Two selectors of one hook have a set each; a path in both has both
	// bits.
	m, _ := followMachine(t, unlinkHook(
		binaries("In", true, "/usr/bin/a", "/usr/bin/c"),
		binaries("In", true, "/usr/bin/b", "/usr/bin/c"),
	))
	for path, want := range map[string]uint64{"/usr/bin/a": 1, "/usr/bin/b": 2, "/usr/bin/c": 3, "/usr/bin/d": 0} {
		if got := setOf(m, path); got != want {
			t.Errorf("set of %s is %#x, want %#x", path, got, want)
		}
	}
	if got := generation(m); got != 2 {
		t.Errorf("generation %d, want 2", got)
	}
	for _, c := range []struct {
		execs []string
		want  bool
	}{
		{[]string{"/usr/bin/a"}, true},
		{[]string{"/usr/bin/b"}, true},
		{[]string{"/usr/bin/c"}, true},
		{[]string{"/usr/bin/d"}, false},
	} {
		if got := posts(t, m, 0, Process{Binary: "/usr/bin/x", Execs: c.execs}); got != c.want {
			t.Errorf("after %v posted %v, want %v", c.execs, got, c.want)
		}
	}
}

func TestModelFollowChildrenNotIn(t *testing.T) {
	m, _ := followMachine(t, unlinkHook(binaries("NotIn", true, "/usr/bin/a")))
	for _, c := range []struct {
		name string
		p    Process
		want bool
	}{
		{"an unlisted binary", Process{Binary: "/usr/bin/b"}, true},
		{"the listed binary itself", Process{Binary: "/usr/bin/a"}, false},
		{"an unlisted binary after the listed one", Process{Binary: "/usr/bin/b", Execs: []string{"/usr/bin/a"}}, false},
		{"an unlisted binary after another", Process{Binary: "/usr/bin/b", Execs: []string{"/usr/bin/c"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := posts(t, m, 0, c.p); got != c.want {
				t.Errorf("posted %v, want %v", got, c.want)
			}
		})
	}
}

func TestModelFollowChildrenFallsBackToPath(t *testing.T) {
	// A section without followChildren has no set; a process is judged by
	// its own path whatever it ran before.
	m, _ := followMachine(t, unlinkHook(binaries("In", false, "/usr/bin/a")))
	if posts(t, m, 0, Process{Binary: "/usr/bin/b", Execs: []string{"/usr/bin/a"}}) {
		t.Error("a section without followChildren followed an exec")
	}
	if !posts(t, m, 0, Process{Binary: "/usr/bin/a"}) {
		t.Error("the listed binary did not match by its path")
	}
	if got := generation(m); got != 0 {
		t.Errorf("generation %d without a set", got)
	}
}

func TestModelFollowChildrenSharedOptions(t *testing.T) {
	// Under kprobe multi the options of a selector index are shared: the
	// hook written last decides them for all hooks. The hook it replaces
	// keeps its set, and its paths stay in the map.
	follow := unlinkHook(binaries("In", true, "/usr/bin/a"))
	plain := unlinkHook(binaries("In", false, "/usr/bin/a"))
	for _, c := range []struct {
		name  string
		hooks []string
		want  bool
	}{
		{"a plain hook after the one that follows", []string{follow, plain}, false},
		{"the hook that follows after a plain one", []string{plain, follow}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, _ := followMachine(t, c.hooks...)
			p := Process{Binary: "/usr/bin/b", Execs: []string{"/usr/bin/a"}}
			for i := range c.hooks {
				if got := posts(t, m, uint32(i), p); got != c.want { //nolint:gosec // two hooks.
					t.Errorf("hook %d posted %v, want %v", i, got, c.want)
				}
			}
			if got := setOf(m, "/usr/bin/a"); got != 1 {
				t.Errorf("set of the path %#x, want 1", got)
			}
			if got := generation(m); got != 1 {
				t.Errorf("generation %d, want 1", got)
			}
		})
	}
}

// recorder is a MapWriter that keeps what is written.
type recorder struct{ writes []string }

func (r *recorder) Update(name string, key, value []byte) error {
	r.writes = append(r.writes, fmt.Sprintf("%s %x = %x", name, key, value))
	return nil
}

func (r *recorder) Inner(outer string, key uint32, n int) (InnerWriter, error) {
	return &recorderInner{r: r, outer: outer, key: key}, nil
}

type recorderInner struct {
	r     *recorder
	outer string
	key   uint32
}

func (i *recorderInner) Update(key, value []byte) error {
	i.r.writes = append(i.r.writes, fmt.Sprintf("%s[%d] %x = %x", i.outer, i.key, key, value))
	return nil
}

func (i *recorderInner) Store() error { return nil }

func TestWriteHookToKeepsSetIDs(t *testing.T) {
	// The IDs belong to the hooks, in the order the machine first saw them:
	// a write to another writer gives the same options before or after
	// LoadAt, and in either order of the hooks.
	pol := tpPolicy(t, "  kprobes:\n"+
		unlinkHook(binaries("In", true, "/usr/bin/a"))+
		unlinkHook(binaries("NotIn", true, "/usr/bin/b")))
	var hooks []*Hook
	for _, h := range pol.Hooks() {
		enc, err := Encode(h)
		if err != nil {
			t.Fatal(err)
		}
		hooks = append(hooks, enc)
	}
	write := func(m *Machine, i int) string {
		var r recorder
		if err := m.WriteHookTo(&r, uint32(i), hooks[i]); err != nil { //nolint:gosec // two hooks.
			t.Fatal(err)
		}
		return strings.Join(sel(r.writes), "\n")
	}

	// The writer sees the hooks first, then LoadAt.
	m := machineFor(t, multiName, hooks...)
	first := []string{write(m, 0), write(m, 1)}
	for i, h := range hooks {
		if err := m.LoadAt(uint32(i), h); err != nil { //nolint:gosec // two hooks.
			t.Fatal(err)
		}
	}
	// And the reverse, in the other order of the writes.
	m2 := machineFor(t, multiName, hooks...)
	for i, h := range hooks {
		if err := m2.LoadAt(uint32(i), h); err != nil { //nolint:gosec // two hooks.
			t.Fatal(err)
		}
	}
	second := []string{write(m2, 1), write(m2, 0)}
	second[0], second[1] = second[1], second[0]
	if fmt.Sprint(first) != fmt.Sprint(second) {
		t.Errorf("the options depend on the order of the writes:\n%q\n%q", first, second)
	}
	// mbset_id is the third word of the options.
	for i, want := range []string{"00000000", "01000000"} {
		if got := first[i][len(first[i])-8:]; got != want {
			t.Errorf("hook %d has set ID %s, want %s", i, got, want)
		}
	}
}

// sel returns the tg_mb_sel_opts writes of a recording.
func sel(writes []string) []string {
	var out []string
	for _, w := range writes {
		if strings.HasPrefix(w, "tg_mb_sel_opts ") {
			out = append(out, w)
		}
	}
	return out
}

func TestModelFollowChildrenBackfill(t *testing.T) {
	// An entry without the current generation takes the sets of the path of
	// its parent when the filter first sees it; a backfilled entry does not.
	m, _ := followMachine(t, unlinkHook(binaries("In", true, "/usr/bin/a")))
	for _, c := range []struct {
		name string
		p    Process
		want bool
	}{
		{"parent listed", Process{Binary: "/usr/bin/b", PPID: 50, Parent: "/usr/bin/a"}, true},
		{"parent listed, backfilled", Process{Binary: "/usr/bin/b", PPID: 50, Parent: "/usr/bin/a", Backfilled: true}, false},
		{"parent unlisted", Process{Binary: "/usr/bin/b", PPID: 50, Parent: "/usr/bin/c"}, false},
		{"parent unknown", Process{Binary: "/usr/bin/b", PPID: 50}, false},
		{"backfilled with the sets of its own execs", Process{Binary: "/usr/bin/b", PPID: 50, Parent: "/usr/bin/c", Backfilled: true, Execs: []string{"/usr/bin/a"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := posts(t, m, 0, c.p); got != c.want {
				t.Errorf("posted %v, want %v", got, c.want)
			}
		})
	}
}

func TestWriteProcessTo(t *testing.T) {
	m, _ := followMachine(t, unlinkHook(binaries("In", true, "/usr/bin/a")))
	p := Process{PID: 100, TGID: 100, PPID: 50, Binary: "/usr/bin/b", Parent: "/usr/bin/a", Execs: []string{"/usr/bin/a"}, Backfilled: true}
	var r recorder
	if err := m.WriteProcessTo(&r, p); err != nil {
		t.Fatal(err)
	}
	if len(r.writes) != 3 {
		t.Fatalf("%d entries, want the process, its parent and PID 1:\n%v", len(r.writes), r.writes)
	}
	for i, pid := range []uint32{100, 50, 1} {
		want := fmt.Sprintf("execve_map %x = ", binary.LittleEndian.AppendUint32(nil, pid))
		if !strings.HasPrefix(r.writes[i], want) {
			t.Errorf("entry %d is %.40s, want the one of PID %d", i, r.writes[i], pid)
		}
	}
	// The entry of the machine is the same bytes as the one written to w.
	var again recorder
	if err := m.WriteProcessTo(&again, p); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal([]byte(fmt.Sprint(r.writes)), []byte(fmt.Sprint(again.writes))) {
		t.Error("two writes of the same process differ")
	}
}

func TestProcessErrors(t *testing.T) {
	m, _ := followMachine(t, unlinkHook(binaries("In", true, "/usr/bin/a")))
	for _, p := range []Process{
		{PID: 100, TGID: 100, Binary: "/usr/bin/b", Parent: "/usr/bin/a"},
		{PID: 100, TGID: 100, PPID: 100, Binary: "/usr/bin/b", Parent: "/usr/bin/a"},
	} {
		if err := m.WriteProcessTo(&recorder{}, p); err == nil || !strings.Contains(err.Error(), "PPID") {
			t.Errorf("%+v: error %v, want one about the PPID", p, err)
		}
	}
}

func TestFollowChildrenSetLimit(t *testing.T) {
	// The sets are the bits of a u64: a policy with 65 sections is refused,
	// 64 are loaded.
	var kprobes []string
	for i := range maxBinarySets {
		kprobes = append(kprobes, unlinkHook(binaries("In", true, fmt.Sprintf("/usr/bin/p%d", i))))
	}
	m, hooks := followMachine(t, kprobes...)
	if got := generation(m); got != maxBinarySets {
		t.Errorf("generation %d, want %d", got, maxBinarySets)
	}
	if got := setOf(m, "/usr/bin/p63"); got != 1<<63 {
		t.Errorf("set of the last path %#x", got)
	}

	extra := tpPolicy(t, "  kprobes:\n"+unlinkHook(binaries("In", true, "/usr/bin/extra")))
	h, err := Encode(extra.Hooks()[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := m.WriteHookTo(&recorder{}, 0, h); err == nil || !strings.Contains(err.Error(), "64") {
		t.Errorf("the 65th set: %v, want an error", err)
	}
	// A hook that has its set is written again without one.
	if err := m.WriteHookTo(&recorder{}, 0, hooks[0]); err != nil {
		t.Errorf("a hook with its set: %v", err)
	}
}

func TestEncodeFollowChildren(t *testing.T) {
	for _, c := range []struct {
		name string
		body string
		err  bool
	}{
		{"In", binaries("In", true, "/usr/bin/a"), false},
		{"NotIn", binaries("NotIn", true, "/usr/bin/a"), false},
		{"matchParentBinaries", "    - matchParentBinaries:\n      - operator: In\n        followChildren: true\n        values: [/usr/bin/a]\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			pol := tpPolicy(t, "  kprobes:\n"+unlinkHook(c.body))
			_, err := Encode(pol.Hooks()[0])
			if c.err != errors.Is(err, ErrUnsupported) {
				t.Errorf("error %v, want unsupported: %v", err, c.err)
			}
		})
	}
}
