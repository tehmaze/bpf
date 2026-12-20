package tracingpolicy

import (
	"bytes"
	"strings"
	"testing"
)

func fileEvent(bin, path string, ret *int64) *Event {
	ev := kev("security_file_permission", vPath(path))
	ev.Process.Binary = bin

	if ret != nil {
		r := vInt(*ret)
		ev.Return = &r
	}

	return ev
}

func i64(n int64) *int64 { return &n }

func firedPaths(r *CoverageReport) map[string]bool {
	m := map[string]bool{}

	for _, it := range r.Items {
		if it.Fired() {
			m[it.Path] = true
		}
	}

	return m
}

func TestCoverageItemsInPolicyOrder(t *testing.T) {
	r := coverIt(t, coverPolicy())

	var got []string

	for _, it := range r.Items {
		got = append(got, it.Kind+" "+it.Path)
	}

	base := "spec.kprobes[0]"
	want := []string{
		"hook " + base,
		"selector " + base + ".selectors[0]",
		"value " + base + ".selectors[0].matchArgs[0].values[0]",
		"value " + base + ".selectors[0].matchArgs[0].values[1]",
		"value " + base + ".selectors[0].matchReturnArgs[0].values[0]",
		"binary " + base + ".selectors[0].matchBinaries[0].values[0]",
		"binary " + base + ".selectors[0].matchBinaries[0].values[1]",
		"action " + base + ".selectors[0].matchActions[0]",
		"action " + base + ".selectors[0].matchReturnActions[0]",
		"selector " + base + ".selectors[1]",
		"filter " + base + ".selectors[1].matchArgs[0]",
		"filter " + base + ".selectors[1].matchBinaries[0]",
		"action " + base + ".selectors[1].matchActions[0]",
		"hook spec.tracepoints[0]",
	}

	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("items:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if r.Ratio != 0 || r.Fired() != 0 {
		t.Errorf("no events: ratio %v, fired %d", r.Ratio, r.Fired())
	}
}

func TestCoverageFiring(t *testing.T) {
	base := "spec.kprobes[0]"

	// Selector 0 decides: the second value and the second binary match; the
	// failed call runs the return actions.
	r := coverIt(t, coverPolicy(),
		fileEvent("/usr/bin/less", "/etc/passwd", i64(-13)),
	)

	got := firedPaths(r)

	for _, p := range []string{
		base,
		base + ".selectors[0]",
		base + ".selectors[0].matchArgs[0].values[1]",
		base + ".selectors[0].matchReturnArgs[0].values[0]",
		base + ".selectors[0].matchBinaries[0].values[1]",
		base + ".selectors[0].matchActions[0]",
		base + ".selectors[0].matchReturnActions[0]",
	} {
		if !got[p] {
			t.Errorf("%s did not fire", p)
		}
	}

	for _, p := range []string{
		base + ".selectors[0].matchArgs[0].values[0]",
		base + ".selectors[0].matchBinaries[0].values[0]",
		base + ".selectors[1]",
		base + ".selectors[1].matchArgs[0]",
		"spec.tracepoints[0]",
	} {
		if got[p] {
			t.Errorf("%s fired", p)
		}
	}

	if r.Fired() != 7 || len(r.Items) != 14 {
		t.Errorf("fired %d of %d", r.Fired(), len(r.Items))
	}
}

func TestCoverageSecondSelectorAndNegations(t *testing.T) {
	base := "spec.kprobes[0]"

	// /home/x is under neither prefix and vim is not excluded; selector 0
	// does not match, selector 1 decides.
	r := coverIt(t, coverPolicy(), fileEvent("/usr/bin/cat", "/home/x", nil))

	for _, p := range []string{
		base + ".selectors[1]",
		base + ".selectors[1].matchArgs[0]",
		base + ".selectors[1].matchBinaries[0]",
		base + ".selectors[1].matchActions[0]",
	} {
		if hitsOf(t, r, "", p, "") != 1 {
			t.Errorf("%s hits = 0", p)
		}
	}

	if hitsOf(t, r, CoverageSelector, base+".selectors[0]", "") != 0 {
		t.Error("selector 0 fired")
	}

	// A negated filter that does not match fires nothing.
	r = coverIt(t, coverPolicy(), fileEvent("/usr/bin/vim", "/home/x", nil))
	if got := firedPaths(r); got[base+".selectors[1]"] || got[base+".selectors[1].matchBinaries[0]"] {
		t.Errorf("selector excluded by NotIn fired: %v", got)
	}

	if r.Fired() != 1 {
		t.Errorf("only the hook fires, got %d", r.Fired())
	}
}

func TestCoverageReturnFiltersAndActions(t *testing.T) {
	base := "spec.kprobes[0].selectors[0]"

	// A successful call: the entry half decides, the return filter fails and
	// the return action does not run.
	r := coverIt(t, coverPolicy(), fileEvent("/usr/bin/cat", "/etc/shadow", i64(0)))

	if hitsOf(t, r, CoverageAction, base+".matchActions[0]", "") != 1 {
		t.Error("entry action did not run")
	}

	if hitsOf(t, r, CoverageValue, base+".matchReturnArgs[0].values[0]", "") != 0 {
		t.Error("a return filter that failed fired")
	}

	if hitsOf(t, r, CoverageAction, base+".matchReturnActions[0]", "") != 0 {
		t.Error("return action ran for a successful call")
	}
}

func TestCoverageHitsAdd(t *testing.T) {
	ev := fileEvent("/usr/bin/cat", "/etc/shadow", i64(-1))
	r := coverIt(t, coverPolicy(), ev, ev, ev)

	if r.Events != 3 || hitsOf(t, r, CoverageHook, "spec.kprobes[0]", "") != 3 {
		t.Errorf("events %d, hook hits %d", r.Events, hitsOf(t, r, CoverageHook, "spec.kprobes[0]", ""))
	}

	if hitsOf(t, r, CoverageValue, "spec.kprobes[0].selectors[0].matchArgs[0].values[0]", "") != 3 {
		t.Error("hits not summed")
	}
}

func TestCoverageIgnoresOtherPolicyAndCountsUnmatched(t *testing.T) {
	p := coverPolicy()
	c := NewCoverage(p)

	other, err := NewEvaluator(policyOf("other", kprobe("security_file_permission", []Arg{arg(0, "file")})))
	if err != nil {
		t.Fatal(err)
	}

	v, err := other.Evaluate(fileEvent("/usr/bin/cat", "/etc/shadow", nil))
	if err != nil {
		t.Fatal(err)
	}

	c.Add(v)
	c.Add(nil)

	if r := c.Report(); r.Events != 0 || r.Fired() != 0 {
		t.Errorf("verdict of another policy counted: %+v", r)
	}

	e, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}

	v, err = e.Evaluate(kev("vfs_read"))
	if err != nil {
		t.Fatal(err)
	}

	c.Add(v)

	r := c.Report()
	if r.Events != 1 || r.Unmatched != 1 || r.Fired() != 0 {
		t.Errorf("events %d, unmatched %d, fired %d", r.Events, r.Unmatched, r.Fired())
	}
}

func TestCoverageRatioWithoutItems(t *testing.T) {
	r := NewCoverage(&Policy{Name: "empty"}).Report()

	if r.Ratio != 1 || len(r.Items) != 0 || r.Below(1) {
		t.Errorf("empty policy: %+v", r)
	}

	if r := NewCoverage(nil).Report(); r.Ratio != 1 {
		t.Errorf("nil policy ratio %v", r.Ratio)
	}
}

func TestCoverageThresholds(t *testing.T) {
	r := coverIt(t, coverPolicy(), fileEvent("/usr/bin/less", "/etc/passwd", i64(-13)))

	// 7 of 14 items fired.
	if r.Ratio != 0.5 {
		t.Fatalf("ratio %v", r.Ratio)
	}

	if r.Below(0.5) || !r.Below(0.51) || r.Below(0) {
		t.Error("Below compares the share of fired items with min")
	}

	// Actions: 2 of 3 fired.
	if !r.BelowKind(CoverageAction, 0.7) || r.BelowKind(CoverageAction, 0.6) {
		t.Errorf("action ratio: %v", r.Items)
	}

	if r.BelowKind("nonexistent", 1) {
		t.Error("a kind without items cannot be below")
	}
}

func TestCoverageListExpansion(t *testing.T) {
	p := policyOf("kill", tracepoint("raw_syscalls", "sys_enter",
		[]Arg{arg(4, "syscall64")},
		&Selector{MatchArgs: []ArgFilter{af(4, OpInMap, "59", "list:dups", "1")}}))
	p.Spec.Lists = []*List{{Name: "dups", Type: "syscalls", Values: []string{"sys_dup", "sys_dup2"}}}

	path := "spec.tracepoints[0].selectors[0].matchArgs[0].values[1]"

	// dup2 (33) is the second member of the list, which the evaluator
	// reports after the plain numbers.
	r := coverIt(t, p, tev("raw_syscalls", "sys_enter", vUint(33)))

	if hitsOf(t, r, CoverageValue, path, "list:dups: sys_dup2") != 1 {
		t.Errorf("list member did not fire: %+v", r.Items)
	}

	for _, what := range []string{"list:dups: sys_dup", "59", "1"} {
		path := path
		if what == "59" || what == "1" {
			path = "spec.tracepoints[0].selectors[0].matchArgs[0].values[0]"
			if what == "1" {
				path = "spec.tracepoints[0].selectors[0].matchArgs[0].values[2]"
			}
		}

		if hitsOf(t, r, CoverageValue, path, what) != 0 {
			t.Errorf("%s fired", what)
		}
	}

	r = coverIt(t, p, tev("raw_syscalls", "sys_enter", vUint(1)))
	if hitsOf(t, r, CoverageValue, "spec.tracepoints[0].selectors[0].matchArgs[0].values[2]", "1") != 1 {
		t.Errorf("number after a list did not fire: %+v", r.Items)
	}

	if r.Fired() != 3 {
		t.Errorf("hook, selector and value expected, fired %d", r.Fired())
	}
}

// Every operator that gets an item per value must report the matching value
// in the trace; otherwise its items could never fire.
func TestCoverageSingleValueOperators(t *testing.T) {
	tcp := Sock{Family: "AF_INET", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT", Saddr: "10.0.0.5", Daddr: "192.168.1.7", Sport: 40000, Dport: 443}
	dir := Value{Kind: ValuePath, Str: "/a", Permission: "drwxr-xr-x"}

	tests := []struct {
		name string
		typ  string
		op   Operator
		vals []string
		obs  Value
		want int
	}{
		{"equal", "string", OpEqual, []string{"a", "b"}, vStr("b"), 1},
		{"prefix", "string", OpPrefix, []string{"x", "ab"}, vStr("abc"), 1},
		{"postfix", "string", OpPostfix, []string{"x", "bc"}, vStr("abc"), 1},
		{"substring", "string", OpSubString, []string{"x", "b"}, vStr("abc"), 1},
		{"substring ignore case", "string", OpSubStringIgnCase, []string{"x", "B"}, vStr("abc"), 1},
		{"filetype", "file", OpFileType, []string{"reg", "dir"}, dir, 1},
		{"mask", "int", OpMask, []string{"1", "2"}, vInt(6), 1},
		{"greater", "int", OpGreaterThan, []string{"9", "1"}, vInt(5), 1},
		{"less", "int", OpLessThan, []string{"1", "9"}, vInt(5), 1},
		{"inrange", "int", OpInRange, []string{"1:2", "5:9"}, vInt(6), 1},
		{"in", "int", OpEqual, []string{"1", "2"}, vInt(2), 1},
		{"inmap", "int", OpInMap, []string{"1", "5:9"}, vInt(6), 1},
		{"saddr", "sock", OpSAddr, []string{"192.168.0.0/16", "10.0.0.0/8"}, vSock(tcp), 1},
		{"daddr", "sock", OpDAddr, []string{"10.0.0.0/8", "192.168.0.0/16"}, vSock(tcp), 1},
		{"sport", "sock", OpSPort, []string{"22", "40000"}, vSock(tcp), 1},
		{"dport", "sock", OpDPort, []string{"22", "400:500"}, vSock(tcp), 1},
		{"protocol", "sock", OpProtocol, []string{"IPPROTO_UDP", "IPPROTO_TCP"}, vSock(tcp), 1},
		{"family", "sock", OpFamily, []string{"AF_INET6", "AF_INET"}, vSock(tcp), 1},
		{"state", "sock", OpState, []string{"TCP_ESTABLISHED", "TCP_SYN_SENT"}, vSock(tcp), 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !singleValue(tt.op) {
				t.Fatalf("%s is not a single-value operator", tt.op)
			}

			p := policyOf("p", kprobe("fn", []Arg{arg(0, tt.typ)}, argSel(nil, af(0, tt.op, tt.vals...))))
			r := coverIt(t, p, kev("fn", tt.obs))

			var fired []int

			for _, it := range r.Items {
				if it.Kind == CoverageValue && it.Fired() {
					fired = append(fired, indexOfWhat(r, it.What))
				}
			}

			if len(fired) != 1 || fired[0] != tt.want {
				t.Errorf("fired values %v, want [%d]\n%+v", fired, tt.want, r.Items)
			}
		})
	}
}

func indexOfWhat(r *CoverageReport, what string) int {
	i := 0

	for _, it := range r.Items {
		if it.Kind != CoverageValue {
			continue
		}

		if it.What == what {
			return i
		}

		i++
	}

	return -1
}

func TestCoverageWholeFilterOperators(t *testing.T) {
	tcp := Sock{Family: "AF_INET", Saddr: "10.0.0.5", Daddr: "192.168.1.7", Sport: 80, Dport: 443}

	tests := []struct {
		name string
		typ  string
		op   Operator
		vals []string
		obs  Value
	}{
		{"notequal", "string", OpNotEqual, []string{"a"}, vStr("b")},
		{"notprefix", "string", OpNotPrefix, []string{"x"}, vStr("b")},
		{"notpostfix", "string", OpNotPostfix, []string{"x"}, vStr("b")},
		{"notinrange", "int", OpNotInRange, []string{"1:2"}, vInt(5)},
		{"notinmap", "int", OpNotInMap, []string{"1"}, vInt(5)},
		{"notdaddr", "sock", OpNotDAddr, []string{"10.0.0.0/8"}, vSock(tcp)},
		{"notsport", "sock", OpNotSPort, []string{"22"}, vSock(tcp)},
		{"sportpriv", "sock", OpSPortPriv, nil, vSock(tcp)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if singleValue(tt.op) {
				t.Fatalf("%s is a single-value operator", tt.op)
			}

			p := policyOf("p", kprobe("fn", []Arg{arg(0, tt.typ)}, argSel(nil, af(0, tt.op, tt.vals...))))
			r := coverIt(t, p, kev("fn", tt.obs))

			if hitsOf(t, r, CoverageFilter, "spec.kprobes[0].selectors[0].matchArgs[0]", "") != 1 {
				t.Errorf("filter did not fire: %+v", r.Items)
			}

			if r.Ratio != 1 {
				t.Errorf("everything should have fired: %+v", r.Items)
			}
		})
	}
}

func TestCoverageBinaryOperators(t *testing.T) {
	sel := func(f BinaryFilter) *Policy {
		return policyOf("p", kprobe("fn", nil, &Selector{MatchBinaries: []BinaryFilter{f}}))
	}

	r := coverIt(t, sel(BinaryFilter{Operator: OpPrefix, Values: []string{"/opt/", "/usr/bin/"}}), kev("fn"))
	if hitsOf(t, r, CoverageBinary, "spec.kprobes[0].selectors[0].matchBinaries[0].values[1]", "") != 1 {
		t.Errorf("prefix binary did not fire: %+v", r.Items)
	}

	r = coverIt(t, sel(BinaryFilter{Operator: OpNotPostfix, Values: []string{"/vim"}}), kev("fn"))
	if hitsOf(t, r, CoverageFilter, "spec.kprobes[0].selectors[0].matchBinaries[0]", "") != 1 {
		t.Errorf("negated binary did not fire: %+v", r.Items)
	}

	// matchParentBinaries
	p := policyOf("p", kprobe("fn", nil, &Selector{MatchParentBinaries: []BinaryFilter{{Operator: OpIn, Values: []string{"/bin/sh", "/bin/bash"}}}}))
	ev := kev("fn")
	ev.Parent = &Process{Binary: "/bin/bash"}

	r = coverIt(t, p, ev)
	if hitsOf(t, r, CoverageBinary, "spec.kprobes[0].selectors[0].matchParentBinaries[0].values[1]", "") != 1 {
		t.Errorf("parent binary did not fire: %+v", r.Items)
	}
}

func TestCoverageHookWithoutSelectors(t *testing.T) {
	r := coverIt(t, policyOf("p", kprobe("fn", nil)), kev("fn"))

	if len(r.Items) != 1 || r.Ratio != 1 {
		t.Errorf("%+v", r)
	}
}

func TestCoverageOfErrors(t *testing.T) {
	p := policyOf("p", kprobe("fn", []Arg{arg(0, "int")}, argSel(nil, af(0, OpEqual, "x"))))

	if _, err := CoverageOf(p, nil, nil); err == nil {
		t.Error("a policy that does not compile must fail")
	}

	if _, err := CoverageOf(coverPolicy(), nil, []*Event{nil}); err == nil {
		t.Error("a nil event must fail")
	}
}

func TestCoverageWriteGoldens(t *testing.T) {
	events := []*Event{
		fileEvent("/usr/bin/less", "/etc/passwd", i64(-13)),
		fileEvent("/usr/bin/cat", "/home/x", nil),
		kev("vfs_read"),
	}

	partial := coverIt(t, coverPolicy(), events...)
	none := coverIt(t, coverPolicy())
	full := coverIt(t, policyOf("p", kprobe("fn", nil)), kev("fn"))

	tests := []struct {
		name string
		r    *CoverageReport
		fn   func(*CoverageReport, *bytes.Buffer) error
	}{
		{"partial.txt", partial, func(r *CoverageReport, b *bytes.Buffer) error { return r.WriteText(b) }},
		{"partial.json", partial, func(r *CoverageReport, b *bytes.Buffer) error { return r.WriteJSON(b) }},
		{"none.txt", none, func(r *CoverageReport, b *bytes.Buffer) error { return r.WriteText(b) }},
		{"full.txt", full, func(r *CoverageReport, b *bytes.Buffer) error { return r.WriteText(b) }},
		{"full.json", full, func(r *CoverageReport, b *bytes.Buffer) error { return r.WriteJSON(b) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			coverageGolden(t, tt.name, func(b *bytes.Buffer) error { return tt.fn(tt.r, b) })
		})
	}
}
