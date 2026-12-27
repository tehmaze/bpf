package seccomp

import "testing"

// TestStackMultiplexedScope: semop has no i386 number, yet a rule for it
// reaches i386 through ipc, so the scope that leaves i386 out stays on the
// stacked rule, and a rule that reaches i386 alone is kept.
func TestStackMultiplexedScope(t *testing.T) {
	arches := []Arch{ArchX86_64, ArchI386}
	semop := &Data{NR: i386IPC, Arch: ArchI386.AuditArch(), Args: [6]uint64{1}}

	tests := []struct {
		name  string
		scope []Arch
		want  Action
	}{
		{"unscoped", nil, ActAllow},
		{"x86_64 only", []Arch{ArchX86_64}, ActErrno(1)},
		{"i386 only", []Arch{ArchI386}, ActAllow},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Stack(
				&Policy{DefaultAction: ActAllow, Arches: arches},
				&Policy{DefaultAction: ActErrno(1), Arches: arches, Rules: []Rule{{Syscall: "semop", Action: ActAllow, Arches: tt.scope}}},
			)
			if err != nil {
				t.Fatal(err)
			}

			if got := p.Evaluate(ArchI386, semop); got != tt.want {
				t.Errorf("ipc(SEMOP) on i386: %v, want %v (rules %+v)", got, tt.want, p.Rules)
			}
		})
	}
}
