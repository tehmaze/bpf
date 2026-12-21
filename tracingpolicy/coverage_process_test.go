package tracingpolicy

import (
	"strings"
	"testing"
)

// processEvent is an event of a process with the given identity.
func processEvent(mod func(*Event)) *Event {
	ev := kev("fn")
	ev.Process.PID = 100
	ev.Process.CapsKnown = true
	ev.Process.Caps = Capabilities{Effective: []string{"CAP_KILL"}}
	ev.Process.Namespaces = map[string]Namespace{"net": {Inum: 4026531840, IsHost: true}, "uts": {Inum: 7}}

	if mod != nil {
		mod(ev)
	}

	return ev
}

func TestCoverageProcessFilters(t *testing.T) {
	const sel = "spec.kprobes[0].selectors[0]."

	tests := []struct {
		name string
		sel  *Selector
		ev   *Event
		// items lists "kind path what" of every item, in order.
		items []string
		// fired lists the paths that fire.
		fired []string
	}{
		{
			name:  "PIDs In: the listed PID that matches",
			sel:   &Selector{MatchPIDs: []PIDFilter{{Operator: OpIn, Values: []uint32{1, 100, 200}}}},
			ev:    processEvent(nil),
			items: []string{"process matchPIDs[0].values[0] 1", "process matchPIDs[0].values[1] 100", "process matchPIDs[0].values[2] 200"},
			fired: []string{"matchPIDs[0].values[1]"},
		},
		{
			name:  "PIDs In: no PID matches",
			sel:   &Selector{MatchPIDs: []PIDFilter{{Operator: OpIn, Values: []uint32{1, 2}}}},
			ev:    processEvent(nil),
			items: []string{"process matchPIDs[0].values[0] 1", "process matchPIDs[0].values[1] 2"},
		},
		{
			name:  "PIDs NotIn: whole filter",
			sel:   &Selector{MatchPIDs: []PIDFilter{{Operator: OpNotIn, Values: []uint32{1, 2}}}},
			ev:    processEvent(nil),
			items: []string{"filter matchPIDs[0] NotIn 1, 2"},
			fired: []string{"matchPIDs[0]"},
		},
		{
			name:  "PIDs NotIn: filter rejects",
			sel:   &Selector{MatchPIDs: []PIDFilter{{Operator: OpNotIn, Values: []uint32{100}}}},
			ev:    processEvent(nil),
			items: []string{"filter matchPIDs[0] NotIn 100"},
		},
		{
			name: "PIDs: a second entry is ignored and has no items",
			sel: &Selector{MatchPIDs: []PIDFilter{
				{Operator: OpIn, Values: []uint32{100}},
				{Operator: OpIn, Values: []uint32{5}},
			}},
			ev:    processEvent(nil),
			items: []string{"process matchPIDs[0].values[0] 100"},
			fired: []string{"matchPIDs[0].values[0]"},
		},
		{
			name: "namespaces In: inode and host_ns",
			sel: &Selector{MatchNamespaces: []NamespaceFilter{
				{Namespace: "Uts", Operator: OpIn, Values: []string{"1", "7"}},
				{Namespace: "Net", Operator: OpIn, Values: []string{"5", "host_ns"}},
			}},
			ev: processEvent(nil),
			items: []string{
				"process matchNamespaces[0].values[0] Uts 1", "process matchNamespaces[0].values[1] Uts 7",
				"process matchNamespaces[1].values[0] Net 5", "process matchNamespaces[1].values[1] Net host_ns",
			},
			fired: []string{"matchNamespaces[0].values[1]", "matchNamespaces[1].values[1]"},
		},
		{
			name:  "namespaces NotIn: whole filter",
			sel:   &Selector{MatchNamespaces: []NamespaceFilter{{Namespace: "Uts", Operator: OpNotIn, Values: []string{"1"}}}},
			ev:    processEvent(nil),
			items: []string{"filter matchNamespaces[0] NotIn 1"},
			fired: []string{"matchNamespaces[0]"},
		},
		{
			name:  "capabilities In: first held capability",
			sel:   &Selector{MatchCapabilities: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN", "CAP_KILL"}}}},
			ev:    processEvent(nil),
			items: []string{"process matchCapabilities[0].values[0] CAP_SYS_ADMIN", "process matchCapabilities[0].values[1] CAP_KILL"},
			fired: []string{"matchCapabilities[0].values[1]"},
		},
		{
			name:  "capabilities In: none held",
			sel:   &Selector{MatchCapabilities: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN"}}}},
			ev:    processEvent(nil),
			items: []string{"process matchCapabilities[0].values[0] CAP_SYS_ADMIN"},
		},
		{
			name:  "capabilities NotIn: whole filter",
			sel:   &Selector{MatchCapabilities: []CapabilityFilter{{Operator: OpNotIn, Values: []string{"CAP_SYS_ADMIN"}}}},
			ev:    processEvent(nil),
			items: []string{"filter matchCapabilities[0] NotIn CAP_SYS_ADMIN"},
			fired: []string{"matchCapabilities[0]"},
		},
		{
			name:  "namespace changes In: the changed type",
			sel:   &Selector{MatchNamespaceChanges: []ChangesFilter{{Operator: OpIn, Values: []string{"Uts", "Net"}}}},
			ev:    processEvent(func(e *Event) { e.Process.ExecNamespaces = map[string]Namespace{"uts": {Inum: 7}, "net": {Inum: 9}} }),
			items: []string{"process matchNamespaceChanges[0].values[0] Uts", "process matchNamespaceChanges[0].values[1] Net"},
			fired: []string{"matchNamespaceChanges[0].values[1]"},
		},
		{
			name:  "namespace changes In: nothing changed",
			sel:   &Selector{MatchNamespaceChanges: []ChangesFilter{{Operator: OpIn, Values: []string{"Uts"}}}},
			ev:    processEvent(func(e *Event) { e.Process.ExecNamespaces = map[string]Namespace{"uts": {Inum: 7}} }),
			items: []string{"process matchNamespaceChanges[0].values[0] Uts"},
		},
		{
			name:  "namespace changes NotIn: whole filter",
			sel:   &Selector{MatchNamespaceChanges: []ChangesFilter{{Operator: OpNotIn, Values: []string{"Uts"}}}},
			ev:    processEvent(func(e *Event) { e.Process.ExecNamespaces = map[string]Namespace{"uts": {Inum: 7}, "net": {Inum: 9}} }),
			items: []string{"filter matchNamespaceChanges[0] NotIn Uts"},
			fired: []string{"matchNamespaceChanges[0]"},
		},
		{
			name: "capability changes In: the changed capability",
			sel:  &Selector{MatchCapabilityChanges: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN", "CAP_KILL"}}}},
			ev: processEvent(func(e *Event) {
				e.Process.ExecCaps = &Capabilities{Effective: []string{"CAP_SYS_ADMIN"}}
				e.Process.Caps = Capabilities{Effective: []string{"CAP_SYS_ADMIN", "CAP_KILL"}}
			}),
			items: []string{"process matchCapabilityChanges[0].values[0] CAP_SYS_ADMIN", "process matchCapabilityChanges[0].values[1] CAP_KILL"},
			fired: []string{"matchCapabilityChanges[0].values[1]"},
		},
		{
			name: "capability changes NotIn: whole filter",
			sel:  &Selector{MatchCapabilityChanges: []CapabilityFilter{{Operator: OpNotIn, Values: []string{"CAP_SYS_ADMIN"}}}},
			ev: processEvent(func(e *Event) {
				e.Process.ExecCaps = &Capabilities{Effective: []string{}}
			}),
			items: []string{"filter matchCapabilityChanges[0] NotIn CAP_SYS_ADMIN"},
			fired: []string{"matchCapabilityChanges[0]"},
		},
		{
			name: "a filter that rejects the selector fires no member",
			sel: &Selector{
				MatchPIDs:         []PIDFilter{{Operator: OpIn, Values: []uint32{100}}},
				MatchCapabilities: []CapabilityFilter{{Operator: OpIn, Values: []string{"CAP_SYS_ADMIN"}}},
			},
			ev:    processEvent(nil),
			items: []string{"process matchPIDs[0].values[0] 100", "process matchCapabilities[0].values[0] CAP_SYS_ADMIN"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := coverIt(t, policyOf("p", kprobe("fn", nil, tt.sel)), tt.ev)

			var items []string

			fired := map[string]bool{}

			for _, it := range r.Items {
				if it.Kind != CoverageProcess && it.Kind != CoverageFilter {
					continue
				}

				items = append(items, it.Kind+" "+strings.TrimPrefix(it.Path, sel)+" "+it.What)

				if it.Fired() {
					fired[strings.TrimPrefix(it.Path, sel)] = true
				}
			}

			if got, want := strings.Join(items, "\n"), strings.Join(tt.items, "\n"); got != want {
				t.Errorf("items:\n%s\nwant:\n%s", got, want)
			}

			if len(fired) != len(tt.fired) {
				t.Errorf("fired %v, want %v", fired, tt.fired)
			}

			for _, p := range tt.fired {
				if !fired[p] {
					t.Errorf("%s did not fire; fired %v", p, fired)
				}
			}
		})
	}
}

func TestCoverageProcessKindRatio(t *testing.T) {
	p := policyOf("p", kprobe("fn", nil, &Selector{MatchPIDs: []PIDFilter{{Operator: OpIn, Values: []uint32{100, 200}}}}))

	r := coverIt(t, p, processEvent(nil))
	if ratio, total := r.KindRatio(CoverageProcess); total != 2 || ratio != 0.5 {
		t.Errorf("ratio %v of %d, want 0.5 of 2", ratio, total)
	}
}
