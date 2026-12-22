package kernel

import "testing"

// TestMainlineProfileHelpers checks every helper per program type that
// Mainline takes from a recorded profile: a present record is copied, an
// absent one only when the profile has the helper present for another type.
func TestMainlineProfileHelpers(t *testing.T) {
	for _, info := range Profiles() {
		if info.Distro != "mainline" {
			continue
		}
		p, err := Profile(info.Name)
		if err != nil {
			t.Fatal(err)
		}
		if p.Arch() != "x86_64" {
			continue // Mainline describes x86_64
		}
		s := Mainline(p.Kernel())
		somewhere := map[int64]bool{}
		for k, st := range p.states {
			if k.cat == catHelperProg && st == Present {
				somewhere[k.id] = true
			}
		}
		n := 0
		for k, st := range p.states {
			if k.cat != catHelperProg {
				continue
			}
			got := s.states[k]
			want := st
			if st == Absent && !somewhere[k.id] {
				want = Unknown
			}
			if got != want {
				t.Errorf("%s: %+v = %v, want %v", info.Name, k, got, want)
			}
			n++
		}
		for k, st := range s.states {
			if k.cat == catHelperProg && p.states[k] == Unknown {
				t.Errorf("%s: %+v = %v, not in the profile", info.Name, k, st)
			}
		}
		if n == 0 {
			t.Errorf("%s: no helpers per program type", info.Name)
		}
	}
}
