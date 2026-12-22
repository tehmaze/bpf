package tetragon

import (
	"strings"
	"testing"
)

// shareHooks are the hooks of each kind that has a multi program, two in number,
// with an argument 0 of type and a filter each.
var shareHooks = map[HookKind]struct {
	field string
	hooks [2]string
	event func(i int, v Value) *Event
}{
	HookKprobe: {
		"kprobes", [2]string{"{call: first_fn, syscall: false", "{call: second_fn, syscall: false"},
		func(i int, v Value) *Event { return kev([]string{"first_fn", "second_fn"}[i], v) },
	},
	HookUprobe: {
		"uprobes", [2]string{"{path: " + usdtApp + ", symbols: [first_fn]", "{path: " + usdtApp + ", symbols: [second_fn]"},
		func(i int, v Value) *Event { return uev(usdtApp, []string{"first_fn", "second_fn"}[i], v) },
	},
	HookUSDT: {
		"usdts", [2]string{"{path: " + usdtApp + ", provider: app, name: first", "{path: " + usdtApp + ", provider: app, name: second"},
		func(i int, v Value) *Event { return pev(usdtApp, "app", []string{"first", "second"}[i], v) },
	},
}

// sharePolicy is a policy with the two hooks of a kind. A filter is
// "TYPE OPERATOR VALUE".
func sharePolicy(t *testing.T, rel Release, kind HookKind, option string, filters [2]string) *Policy {
	t.Helper()

	k := shareHooks[kind]

	var sb strings.Builder

	sb.WriteString("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: share}\nspec:\n")

	if option != "" {
		sb.WriteString("  options: [{name: " + option + ", value: \"1\"}]\n")
	}

	sb.WriteString("  " + k.field + ":\n")

	for i, f := range filters {
		p := strings.Fields(f)
		sb.WriteString("  - " + k.hooks[i] + ", args: [{index: 0, type: " + p[0] + "}], selectors: [{matchArgs: [{index: 0, operator: " + p[1] + ", values: [\"" + p[2] + "\"]}]}]}\n")
	}

	ps, err := Parse([]byte(sb.String()), ParseOptions{Release: rel})
	if err != nil {
		t.Fatalf("%v\n%s", err, &sb)
	}

	return ps[0]
}

// TestSharedMapsOptions checks that each option of the evaluator turns the
// sharing off for its own kinds.
func TestSharedMapsOptions(t *testing.T) {
	for _, kind := range []HookKind{HookKprobe, HookUprobe, HookUSDT} {
		for _, opts := range []EvalOptions{{}, {NoKprobeMulti: true}, {NoUprobeMulti: true}} {
			p := sharePolicy(t, ReleaseLatest, kind, "", [2]string{"int32 InMap 1", "int32 InMap 2"})

			e, err := NewEvaluatorOptions(p, opts)
			if err != nil {
				t.Fatal(err)
			}

			v, err := e.Evaluate(shareHooks[kind].event(0, vInt(1)))
			if err != nil {
				t.Fatal(err)
			}

			own := opts.NoUprobeMulti
			if kind == HookKprobe {
				own = opts.NoKprobeMulti
			}

			if v.Posted != own {
				t.Errorf("%s with %+v: posted = %v, want %v", kind, opts, v.Posted, own)
			}
		}
	}
}

// TestSharedMaps checks what the filter of the first of two hooks is compared
// with: the values of the second hook where the hooks share numbered maps.
func TestSharedMaps(t *testing.T) {
	const (
		own     = "own"
		later   = "later"
		unknown = "unknown"
	)

	numbers := [2]string{"int32 InMap 1", "int32 InMap 2"}
	texts := [2]string{"string Equal 1", "string Equal 2"}

	tests := []struct {
		name    string
		rel     Release
		kinds   []HookKind
		option  string
		filters [2]string
		want    string
	}{
		{"numbers", ReleaseLatest, []HookKind{HookKprobe, HookUprobe, HookUSDT}, "", numbers, later},
		{"numbers on v1.7.1", ReleasePrevious, []HookKind{HookKprobe, HookUprobe, HookUSDT}, "", numbers, later},
		{"kprobes one by one", ReleaseLatest, []HookKind{HookKprobe}, "disable-kprobe-multi", numbers, own},
		{"uprobes one by one", ReleaseLatest, []HookKind{HookUprobe, HookUSDT}, "disable-uprobe-multi", numbers, own},
		{"the option of the other kind", ReleaseLatest, []HookKind{HookUprobe, HookUSDT}, "disable-kprobe-multi", numbers, later},
		{"no map in the first hook", ReleaseLatest, []HookKind{HookKprobe, HookUprobe, HookUSDT}, "", [2]string{"int32 Equal 1", "int32 InMap 2"}, own},
		{"no map in the second hook", ReleaseLatest, []HookKind{HookKprobe, HookUprobe, HookUSDT}, "", [2]string{"int32 InMap 1", "int32 Equal 2"}, own},
		{"another type", ReleaseLatest, []HookKind{HookKprobe, HookUprobe, HookUSDT}, "", [2]string{"int32 InMap 1", "uint64 InMap 2"}, unknown},
		{"strings", ReleaseLatest, []HookKind{HookKprobe, HookUprobe, HookUSDT}, "", texts, own},
		{"strings of kprobes on v1.7.1", ReleasePrevious, []HookKind{HookKprobe}, "", texts, own},
		{"strings on v1.7.1", ReleasePrevious, []HookKind{HookUprobe, HookUSDT}, "", texts, unknown},
		{"strings one by one on v1.7.1", ReleasePrevious, []HookKind{HookUprobe, HookUSDT}, "disable-uprobe-multi", texts, own},
	}

	for _, tc := range tests {
		for _, kind := range tc.kinds {
			t.Run(tc.name+"/"+string(kind), func(t *testing.T) {
				p := sharePolicy(t, tc.rel, kind, tc.option, tc.filters)

				value := func(s string) Value {
					if strings.HasPrefix(tc.filters[0], "string") {
						return Value{Kind: ValueString, Str: s}
					}

					return vInt(int64(s[0] - '0'))
				}

				first, second := evaluate(t, p, shareHooks[kind].event(0, value("1"))), evaluate(t, p, shareHooks[kind].event(0, value("2")))

				got := "neither"

				switch {
				case len(first.Unknown) > 0 && len(second.Unknown) > 0:
					got = unknown
				case first.Posted && !second.Posted:
					got = own
				case !first.Posted && second.Posted:
					got = later
				}

				if got != tc.want {
					t.Errorf("the filter has the values of: %s, want %s\n%s\n%s", got, tc.want, explainString(first), explainString(second))
				}

				if v := evaluate(t, p, shareHooks[kind].event(1, value("2"))); !v.Posted {
					t.Errorf("the last hook does not match its own value:\n%s", explainString(v))
				}
			})
		}
	}
}
