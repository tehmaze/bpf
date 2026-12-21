package features_test

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/since"
)

// TestProfileHelpersPerType fails when a profile says that every program
// type may call every helper the kernel has. No kernel works that way: a
// socket filter cannot call bpf_override_return, for one. A probe that cannot
// read the verifier's refusal (as happened when Linux 7.3 began explaining
// its errors at length) takes every refused helper for an allowed one and
// produces exactly that table.
func TestProfileHelpersPerType(t *testing.T) {
	const overrideReturn = 58
	for _, p := range features.Profiles() {
		t.Run(p.Name, func(t *testing.T) {
			s, err := features.Profile(p.Name)
			if err != nil {
				t.Fatal(err)
			}
			var types, refusing int
			for _, e := range since.ProgTypes {
				typ := progs.Type(e.ID)
				if s.ProgramType(typ) != features.Present {
					continue
				}
				types++
				for _, h := range since.Helpers {
					id := int32(h.ID)
					if s.Helper(id) == features.Present && s.ProgramHelper(typ, id) == features.Absent {
						refusing++
						break
					}
				}
			}
			if types > 1 && refusing == 0 {
				t.Errorf("all %d program types may call every helper", types)
			}
			if s.Helper(overrideReturn) == features.Present &&
				s.ProgramHelper(progs.TypeSocketFilter, overrideReturn) == features.Present {
				t.Errorf("socket_filter may call bpf_override_return")
			}
		})
	}
}
