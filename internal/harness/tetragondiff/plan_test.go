package tetragondiff

import (
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestPlans(t *testing.T) {
	tests := []struct {
		name      string
		hooks     int
		steps     []string
		function  string
		reached   map[string][]int
		recorded  map[string]bool
		firstArgs []Arg
	}{
		{
			name: "openat_write", hooks: 1, function: "sys_openat",
			steps: []string{"openat-create-wronly", "openat-rdonly", "openat-wronly-missing", "openat-wronly-again"},
			reached: map[string][]int{
				"openat-create-wronly": {0}, "openat-rdonly": {0}, "openat-wronly-missing": {0}, "openat-wronly-again": {0},
			},
			recorded: map[string]bool{
				"openat-create-wronly": true, "openat-rdonly": false, "openat-wronly-missing": false, "openat-wronly-again": true,
			},
			// openat(AT_FDCWD, "/etc/passwd", O_WRONLY|O_CREAT, 0644)
			firstArgs: []Arg{{Num: -100}, {Kind: argStr, Str: "/etc/passwd"}, {Num: 0x41}, {Num: 0o644}},
		},
		{
			name: "matchargs-string", hooks: 5, function: "sys_unlink",
			steps: []string{
				"unlink-prefix-and-postfix", "unlink-exact", "unlink-exact-longer", "unlink-other-dir",
				"unlink-plain", "unlink-empty", "unlink-other-binary",
			},
			firstArgs: []Arg{{Kind: argStr, Str: "/tmp/pre-1.log"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := LoadPlan(CorpusDir(), tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Hooks) != tc.hooks {
				t.Errorf("%d hooks, want %d", len(p.Hooks), tc.hooks)
			}
			var names []string
			for _, st := range p.Steps {
				names = append(names, st.Name)
				if st.Function != tc.function {
					t.Errorf("step %s hooks %q, want %q", st.Name, st.Function, tc.function)
				}
				if got := len(p.HooksFor(st)); got != tc.hooks {
					t.Errorf("step %s reaches %d hooks, want %d", st.Name, got, tc.hooks)
				}
				if tc.reached != nil && !slices.Equal(p.HooksFor(st), tc.reached[st.Name]) {
					t.Errorf("step %s reaches hooks %v, want %v", st.Name, p.HooksFor(st), tc.reached[st.Name])
				}
			}
			if !slices.Equal(names, tc.steps) {
				t.Errorf("steps %v, want %v", names, tc.steps)
			}
			if !slices.Equal(p.Steps[0].Raw, tc.firstArgs) {
				t.Errorf("arguments of the first step %+v, want %+v", p.Steps[0].Raw, tc.firstArgs)
			}
			if len(p.Skipped) != 0 {
				t.Errorf("skipped steps: %v", p.Skipped)
			}
			if tc.recorded != nil {
				if !p.RecordedKnown {
					t.Fatal("the case has an export")
				}
				for step, want := range tc.recorded {
					if p.Recorded[step] != want {
						t.Errorf("recorded run posted %v for %s, want %v", p.Recorded[step], step, want)
					}
				}
			}
		})
	}
}

func TestStepCall(t *testing.T) {
	p, err := LoadPlan(CorpusDir(), "openat_write")
	if err != nil {
		t.Fatal(err)
	}
	st := p.Steps[0]
	c := st.Call(p.Hooks[0], 4242, 0, ReturnRegister(3, 0))
	if c.Process.PID != 4242 || c.Process.TGID != 4242 || c.Process.Binary != "/usr/bin/tvw" || c.Process.Comm != "tvw" {
		t.Errorf("process %+v", c.Process)
	}
	if !c.Syscall || !c.Return || c.Result != 3 {
		t.Errorf("syscall %v return %v result %d", c.Syscall, c.Return, c.Result)
	}
	if len(c.Args) != 4 || c.Args[1].Str != "/etc/passwd" || !c.Args[1].Text || c.Args[2].Int != 0x41 || c.Args[0].Int != ^uint64(99) {
		t.Errorf("arguments %+v", c.Args)
	}
	if got := ReturnRegister(-1, 2); int64(got) != -2 { //nolint:gosec // register image.
		t.Errorf("a call that failed with ENOENT returns %d", int64(got)) //nolint:gosec // register image.
	}
}

func TestStepCallRefusals(t *testing.T) {
	for _, args := range [][]string{nil, {"write"}, {"mount", "x"}, {"unlink"}, {"openat", "cwd", "/x"}, {"openat", "cwd", "/x", "bogus"}} {
		if fn, _, err := stepCall(args); err == nil {
			t.Errorf("%v gives %s, want an error", args, fn)
		}
	}
}

func TestObjectNames(t *testing.T) {
	for _, tc := range []struct {
		k      bpf.KernelVersion
		entry  string
		retrun string
	}{
		{bpf.KernelVersion{Major: 7, Minor: 3}, "bpf_generic_kprobe_v61.o", "bpf_generic_retkprobe_v61.o"},
		{bpf.KernelVersion{Major: 6, Minor: 1}, "bpf_generic_kprobe_v61.o", "bpf_generic_retkprobe_v61.o"},
		{bpf.KernelVersion{Major: 5, Minor: 15}, "bpf_generic_kprobe_v511.o", "bpf_generic_retkprobe_v511.o"},
		{bpf.KernelVersion{Major: 5, Minor: 4}, "bpf_generic_kprobe_v53.o", "bpf_generic_retkprobe_v53.o"},
		{bpf.KernelVersion{Major: 4, Minor: 19}, "bpf_generic_kprobe.o", "bpf_generic_retkprobe.o"},
	} {
		e, r := ObjectNames(tc.k)
		if e != tc.entry || r != tc.retrun {
			t.Errorf("kernel %d.%d: %s, %s; want %s, %s", tc.k.Major, tc.k.Minor, e, r, tc.entry, tc.retrun)
		}
	}
}

func TestCompare(t *testing.T) {
	posted := Observation{Posted: true, Events: 2, Action: 0, Args: []byte("0123456789abcdef-tail"), ReturnPosted: true, Returned: 3}
	tests := []struct {
		name   string
		mutate func(*Observation)
		want   []string
	}{
		{"agree", func(*Observation) {}, nil},
		{"posted", func(o *Observation) { o.Posted = false }, []string{"posted: kernel false, machine true"}},
		{"action", func(o *Observation) { o.Action = 2 }, []string{"action: kernel 2, machine 0"}},
		{"args", func(o *Observation) { o.Args = []byte("0123456789abcdeX-tail") }, []string{"args: kernel and machine differ", "0000 kernel  30 31", "0000 machine 30 31", "58"}},
		{"args shorter", func(o *Observation) { o.Args = o.Args[:16] }, []string{"length: kernel 16, machine 21"}},
		{"killed", func(o *Observation) { o.Killed = true }, []string{"killed: kernel true, machine false"}},
		{"events", func(o *Observation) { o.Events = 1 }, []string{"events: kernel 1, machine 2"}},
		{"override", func(o *Observation) { o.Returned = ^uint64(0) }, []string{"returned: kernel -1, machine 3"}},
		{"return probe", func(o *Observation) { o.ReturnAction = 2 }, []string{"return action: kernel 2, machine 0"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kernel, machine := posted, posted
			tc.mutate(&kernel)
			got := strings.Join(Compare(nil, kernel, machine), "\n")
			if tc.want == nil && got != "" {
				t.Fatalf("differences between equal observations:\n%s", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("the report lacks %q:\n%s", w, got)
				}
			}
		})
	}
}

func TestCompareSilent(t *testing.T) {
	// A call that nothing posted has no action or arguments to compare.
	kernel := Observation{Action: 7, Args: []byte{1}}
	machine := Observation{}
	if got := Compare(nil, kernel, machine); len(got) != 0 {
		t.Errorf("silent sides differ: %v", got)
	}
}

func TestObjectFamilies(t *testing.T) {
	for _, tc := range []struct {
		k              bpf.KernelVersion
		kprobe, uprobe string
		lsmCore        string
		lsmOK          bool
	}{
		{bpf.KernelVersion{Major: 7, Minor: 3}, "_v61", "_v61", "bpf_generic_lsm_core_v61.o", true},
		{bpf.KernelVersion{Major: 6, Minor: 1}, "_v61", "_v61", "bpf_generic_lsm_core_v61.o", true},
		{bpf.KernelVersion{Major: 5, Minor: 15}, "_v511", "_v511", "bpf_generic_lsm_core_v511.o", true},
		{bpf.KernelVersion{Major: 5, Minor: 11}, "_v511", "_v511", "bpf_generic_lsm_core_v511.o", true},
		{bpf.KernelVersion{Major: 5, Minor: 10}, "_v53", "_v53", "bpf_generic_lsm_core.o", true},
		{bpf.KernelVersion{Major: 5, Minor: 7}, "_v53", "_v53", "bpf_generic_lsm_core.o", true},
		{bpf.KernelVersion{Major: 5, Minor: 4}, "_v53", "_v53", "", false},
		{bpf.KernelVersion{Major: 4, Minor: 19}, "", "", "", false},
	} {
		e, _ := ObjectNames(tc.k)
		if want := "bpf_generic_kprobe" + tc.kprobe + ".o"; e != want {
			t.Errorf("%v: kprobe object %s, want %s", tc.k, e, want)
		}
		if want := "bpf_generic_uprobe" + tc.uprobe + ".o"; UprobeObject(tc.k) != want {
			t.Errorf("%v: uprobe object %s, want %s", tc.k, UprobeObject(tc.k), want)
		}
		core, _, ok, why := LSMObjects(tc.k)
		if core != tc.lsmCore || ok != tc.lsmOK || ok == (why != "") {
			t.Errorf("%v: LSM objects %q, %v, %q", tc.k, core, ok, why)
		}
	}
}

func TestUnexec(t *testing.T) {
	for _, c := range []struct {
		name  string
		bin   string
		args  []string
		execs []string
		last  string
		rest  []string
	}{
		{"no exec", "/a", []string{"unlink", "/x"}, nil, "/a", []string{"unlink", "/x"}},
		{"one exec", "/a", []string{"exec", "/b", "unlink", "/x"}, []string{"/a"}, "/b", []string{"unlink", "/x"}},
		{"two execs", "/a", []string{"exec", "/b", "exec", "/c", "unlink", "/x"}, []string{"/a", "/b"}, "/c", []string{"unlink", "/x"}},
		{"exec without a command", "/a", []string{"exec", "/b"}, nil, "/a", []string{"exec", "/b"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			execs, last, rest := unexec(c.bin, c.args)
			if !slices.Equal(execs, c.execs) || last != c.last || !slices.Equal(rest, c.rest) {
				t.Errorf("got %v %s %v, want %v %s %v", execs, last, rest, c.execs, c.last, c.rest)
			}
		})
	}
}

func TestFollowChildrenPlan(t *testing.T) {
	p, err := LoadPlan(CorpusDir(), "followchildren")
	if err != nil {
		t.Fatal(err)
	}
	// Every step of the case is made now, the ones that exec as well.
	if len(p.Skipped) != 0 {
		t.Errorf("skipped steps: %v", p.Skipped)
	}
	want := map[string]struct {
		execs []string
		bin   string
		fn    string
	}{
		"unlink-first-direct":       {nil, "/usr/bin/tvw", "sys_unlink"},
		"link-first-direct":         {nil, "/usr/bin/tvw", "sys_linkat"},
		"unlink-second-direct":      {nil, "/opt/tvm/other/tvw", "sys_unlink"},
		"unlink-first-execs-second": {[]string{"/usr/bin/tvw"}, "/opt/tvm/other/tvw", "sys_unlink"},
		"link-first-execs-second":   {[]string{"/usr/bin/tvw"}, "/opt/tvm/other/tvw", "sys_linkat"},
		"unlink-first-execs-third":  {[]string{"/usr/bin/tvw"}, "/usr/local/sbin/tvw-third", "sys_unlink"},
		"unlink-second-execs-third": {[]string{"/opt/tvm/other/tvw"}, "/usr/local/sbin/tvw-third", "sys_unlink"},
	}
	if len(p.Steps) != len(want) {
		t.Errorf("%d steps, want %d", len(p.Steps), len(want))
	}
	for _, st := range p.Steps {
		w, ok := want[st.Name]
		if !ok {
			t.Errorf("unexpected step %s", st.Name)
			continue
		}
		if !slices.Equal(st.Execs, w.execs) || st.Bin != w.bin || st.Function != w.fn {
			t.Errorf("step %s: execs %v, binary %s, function %s; want %v, %s, %s", st.Name, st.Execs, st.Bin, st.Function, w.execs, w.bin, w.fn)
		}
		// The call carries them to the machine as the process it describes.
		c := st.Call(p.Hooks[0], 1000, 0, 0)
		if c.Process.Binary != w.bin || !slices.Equal(c.Process.Execs, w.execs) {
			t.Errorf("step %s: process %+v", st.Name, c.Process)
		}
	}
}

func TestOwnPlans(t *testing.T) {
	for _, name := range OwnMultiCases {
		t.Run(name, func(t *testing.T) {
			p, err := LoadPlan(CorpusDir(), name)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Hooks) != 1 || p.RecordedKnown || len(p.Skipped) != 0 {
				t.Fatalf("%d hooks, recorded %v, skipped %v; want one hook, no record and no skipped step", len(p.Hooks), p.RecordedKnown, p.Skipped)
			}
			if use, why := p.MultiUse(); !use {
				t.Errorf("the case does not run with kprobe multi: %s", why)
			}
			for _, st := range p.Steps {
				if !st.Own {
					t.Errorf("step %s is not marked as ours", st.Name)
				}
				if _, ok := ownPosts[name][st.Name]; !ok {
					t.Errorf("step %s has no expectation", st.Name)
				}
				if got := p.HooksFor(st); !slices.Equal(got, []int{0}) {
					t.Errorf("step %s reaches hooks %v, want hook 0", st.Name, got)
				}
			}
			if len(ownPosts[name]) != len(p.Steps) {
				t.Errorf("%d expectations for %d steps", len(ownPosts[name]), len(p.Steps))
			}
		})
	}
}
