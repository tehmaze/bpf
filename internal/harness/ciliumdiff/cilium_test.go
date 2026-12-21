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
func runInterpreter(t *testing.T, p *Plan) []*Result {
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
	return out
}

// TestPlanInterpreter runs the plan in the interpreter alone and checks that
// each step reaches what the plan expects of it.
func TestPlanInterpreter(t *testing.T) {
	p := ElevenSteps(ciliumSet())
	p.Log = t.Logf
	runInterpreter(t, p)
}

// TestPlanInterpreterIPv6 runs the IPv6 plan in the interpreter alone and
// checks the return values of the steps that run without a target BTF, which
// are those of the IPv4 plan over IPv6: a redirect for a packet that leaves
// the pod towards a pod, the service or the tunnel (7), a pass for the
// packets that arrive or are handed to the stack (0), a drop for the policy
// denial and for the overlay packet without a tunnel key (2). The gateway
// solicitation, the echo request and the packet behind a hop-by-hop header
// are redirects: the first to the answer, the others to pod B. The two XDP
// steps need the BTF of a kernel for the object's CO-RE relocations; where
// there is none they are blocked and left out.
func TestPlanInterpreterIPv6(t *testing.T) {
	p := IPv6Steps(ciliumSet())
	p.Log = t.Logf
	res := runInterpreter(t, p)
	head := []uint32{7, 0, 0, 7, 0, 2, 7, 0, 2}
	tail := []uint32{7, 7, 7}
	if len(res) != len(head)+len(tail) && len(res) != len(p.Steps) {
		t.Fatalf("%d results for %d steps", len(res), len(p.Steps))
	}
	for i, want := range head {
		if res[i].Ret != want {
			t.Errorf("step %s: return %d, want %d", p.Steps[i].Name, res[i].Ret, want)
		}
	}
	for i, want := range tail {
		got, st := res[len(res)-len(tail)+i], p.Steps[len(p.Steps)-len(tail)+i]
		if got.Ret != want {
			t.Errorf("step %s: return %d, want %d", st.Name, got.Ret, want)
		}
	}
}
