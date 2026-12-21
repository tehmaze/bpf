package ciliumdiff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The object of the Cilium scenarios: bpf_lxc of the 6.1 feature set. The
// objects are built at test time and are not part of this repository; the
// tests that need them skip unless CILIUM_DIFF is 1 and the directory exists.
//
// CILIUM_DIFF_SET picks the feature set of the objects: 61 (the default) or
// 510.
func ciliumSet() string {
	if s := os.Getenv("CILIUM_DIFF_SET"); s != "" {
		return s
	}
	return SetDefault
}

// ciliumPath returns the path of the object, or skips the test. The
// directory is CILIUM_DIFF_DIR, or the build cache of the objects under the
// user cache directory.
func ciliumPath(t testing.TB) string {
	t.Helper()
	if os.Getenv("CILIUM_DIFF") != "1" {
		t.Skip("set CILIUM_DIFF=1 to run the Cilium differential")
	}
	dir := os.Getenv("CILIUM_DIFF_DIR")
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			t.Skipf("no cache directory: %v", err)
		}
		dir = filepath.Join(cache, "bpf-cilium", "1c74d06a0214bb81-ci")
	}
	path := filepath.Join(dir, ObjectFile("lxc", ciliumSet()))
	if _, err := os.Stat(path); err != nil {
		t.Skipf("the object is not built: %v", err)
	}
	return path
}

// ciliumDir is the directory of the objects.
func ciliumDir(t testing.TB) string { return filepath.Dir(ciliumPath(t)) }

// runInterpreter runs the plan in the interpreter and logs, per step, what
// the program did.
func runInterpreter(t *testing.T, p *Plan) ([]*Result, *InterpWorld) {
	t.Helper()
	var w *InterpWorld
	var err error
	w, err = NewInterpWorld(ciliumDir(t), p, func(step, obj, op, name string, key []byte, ok bool) {
		if testing.Verbose() {
			ty := w.Types(obj)
			t.Logf("  %s %-6s %-26s ok=%v %s", obj, op, name, ok, describeKey(ty.Fields, ty.Maps[name].Key, key))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range w.Objects {
		for _, e := range in.Skipped {
			t.Logf("object %s: not in its tail call array: %v", name, e)
		}
	}
	var out []*Result
	for i, st := range p.Steps {
		res, err := w.Run(i)
		if errors.Is(err, ErrObject) {
			t.Logf("step %s: BLOCKED: %v", st.Name, err)
			out = append(out, nil)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("step %s: return %d, redirect %+v, tunnel %+v, prandom %d", st.Name, res.Ret, res.Redirect, res.Tunnel, res.Prandom)
		for name, m := range res.After {
			if a, r, c := churn(res.Before[name], m); a+r+c > 0 {
				t.Logf("  changed %s +%d -%d ~%d", name, a, r, c)
			}
		}
		if m := res.After["cilium_metrics"]; m != nil {
			ty := w.Types(st.Object)
			before := map[string]bool{}
			if b := res.Before["cilium_metrics"]; b != nil {
				for _, e := range b.Entries {
					before[string(e.Key)+fmt.Sprint(e.Values)] = true
				}
			}
			for _, e := range m.Entries {
				if !before[string(e.Key)+fmt.Sprint(e.Values)] {
					t.Logf("  metric %s%s", describeKey(ty.Fields, ty.Maps["cilium_metrics"].Key, e.Key), describeValue(ty.Fields, ty.Maps["cilium_metrics"], e))
				}
			}
		}
		out = append(out, res)
	}
	return out, w
}

// verifyExpect holds the results of the interpreter to the expectation of each
// step: the return value its purpose calls for and the evidence of its path.
// A step that the interpreter could not load is skipped.
func verifyExpect(t *testing.T, p *Plan, res []*Result, w *InterpWorld) {
	t.Helper()
	for i, st := range p.Steps {
		if res[i] == nil {
			continue
		}
		if err := st.Expect.Verify(res[i], w.Types(st.Object), true); err != nil {
			t.Errorf("step %s: %v", st.Name, err)
		}
	}
}

// TestPlanInterpreter runs the plan in the interpreter alone and checks that
// each step reaches what the plan expects of it. The two XDP steps need the
// BTF of a kernel (CILIUM_DIFF_BTF) and are left out without it.
func TestPlanInterpreter(t *testing.T) {
	p := ElevenSteps(ciliumSet())
	p.Log = t.Logf
	res, w := runInterpreter(t, p)
	verifyExpect(t, p, res, w)
}

// TestPlanInterpreterIPv6 is the same over IPv6.
func TestPlanInterpreterIPv6(t *testing.T) {
	p := IPv6Steps(ciliumSet())
	p.Log = t.Logf
	res, w := runInterpreter(t, p)
	verifyExpect(t, p, res, w)
}
