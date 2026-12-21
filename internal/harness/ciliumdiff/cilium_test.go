package ciliumdiff

import (
	"os"
	"path/filepath"
	"testing"
)

// The object of the Cilium scenarios: bpf_lxc of the 6.1 feature set. The
// objects are built at test time and are not part of this repository; the
// tests that need them skip unless CILIUM_DIFF is 1 and the directory exists.
const ciliumObject = "bpf_lxc_61_1.o"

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
	path := filepath.Join(dir, ciliumObject)
	if _, err := os.Stat(path); err != nil {
		t.Skipf("the object is not built: %v", err)
	}
	return path
}

// TestPodToPodInterpreter runs the first scenario in the interpreter alone
// and checks that it reaches what the scenario is about: the program takes
// the packet through policy, creates the connection tracking entries for the
// flow and hands it to the pod (a redirect, 7 for a tc program).
func TestPodToPodInterpreter(t *testing.T) {
	path := ciliumPath(t)
	sc := PodToPodSYN()
	sc.Trace = func(op, name string, key []byte, ok bool) {
		t.Logf("%-6s %-28s found/done=%v", op, name, ok)
	}
	in, err := NewInterp(path, sc)
	if err != nil {
		t.Fatal(err)
	}
	res, err := in.Run()
	if err != nil {
		t.Fatal(err)
	}
	if res.Ret != 7 {
		t.Errorf("return value %d, want 7 (redirect)", res.Ret)
	}
	if res.Redirect == nil || res.Redirect.Ifindex != podAIfindex {
		t.Errorf("redirect %+v, want ifindex %d", res.Redirect, podAIfindex)
	}
	ct := res.After["cilium_ct4_global"]
	if ct == nil || len(ct.Entries) != 2 {
		t.Fatalf("connection tracking entries: %v, want the egress and ingress entries", ct)
	}
	ty := typesOf(in.Coll)
	for _, e := range ct.Entries {
		t.Logf("ct4: %s%s", describeKey(ty.Fields, ty.Maps["cilium_ct4_global"].Key, e.Key), describeValue(ty.Fields, ty.Maps["cilium_ct4_global"].Value, e, false))
	}
	for name, m := range res.After {
		if a, r, c := churn(res.Before[name], m); a+r+c > 0 {
			t.Logf("changed: %s +%d -%d ~%d", name, a, r, c)
		}
	}
}
