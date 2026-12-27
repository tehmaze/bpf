package policy

import (
	"strings"
	"testing"
)

func TestLintUnknownSyscallsAllowed(t *testing.T) {
	for _, tt := range []struct {
		body string
		want int
	}{
		{"  defaultAction: Allow\n", 1},
		{"  defaultAction: Log\n", 1},
		{"  defaultAction: Errno\n  defaultArgError: EPERM\n", 0},
		{"  defaultAction: Allow\n  unknownSyscallsArgError: ENOSYS\n", 1},
		{"  defaultAction: Allow\n  extends:\n    - builtin: internet-facing-daemon\n", 1},
		{"  defaultAction: Errno\n  defaultArgError: EPERM\n  extends:\n    - builtin: internet-facing-daemon\n", 0},
	} {
		if got := codes(lintText(t, tt.body, Target{}), CodeUnknownSyscallsAllowed); len(got) != tt.want {
			t.Errorf("%q: %d findings, want %d: %s", tt.body, len(got), tt.want, got)
		}

		for _, d := range codes(lintText(t, tt.body, Target{}), CodeUnknownSyscallsAllowed) {
			if d.Severity != SeverityInfo {
				t.Errorf("%q: severity %s", tt.body, d.Severity)
			}
		}
	}
}

func TestLintLibseccompDrop(t *testing.T) {
	rhel := Target{Profile: "rhel-9.4", Architectures: []string{"x86_64"}}

	for _, tt := range []struct {
		name, body, want string
	}{
		{
			"deny list",
			"  defaultAction: Allow\n  rules:\n    - syscalls: [cachestat]\n      action: Errno\n      argError: EPERM\n",
			"cannot resolve cachestat; a runtime with it leaves it out of the rule, so it stays allowed",
		},
		{
			"allow list",
			"  defaultAction: Errno\n  defaultArgError: EPERM\n  rules:\n    - syscalls: [read, cachestat, futex_waitv]\n      action: Allow\n",
			"cannot resolve cachestat, futex_waitv; a runtime with it leaves them out of the rule, so they are denied",
		},
		{
			"another verdict",
			"  defaultAction: Errno\n  defaultArgError: EPERM\n  rules:\n    - syscalls: [cachestat]\n      action: KillProcess\n",
			"so it gets the default action",
		},
		{
			"layer",
			"  defaultAction: Allow\n  extends:\n    - builtin: internet-facing-daemon\n",
			"of layer builtin:internet-facing-daemon",
		},
		{
			"nothing lost",
			"  defaultAction: Allow\n  rules:\n    - syscalls: [cachestat]\n      action: Allow\n",
			"",
		},
		{
			// The kernel of the profile has no mseal to miss.
			"not in the kernel",
			"  defaultAction: Allow\n  rules:\n    - syscalls: [mseal]\n      action: Errno\n      argError: EPERM\n",
			"",
		},
	} {
		target := rhel
		if tt.name == "layer" {
			// The other families have no answer in the profile, so their
			// calls count as present.
			target.Architectures = nil
		}

		got := codes(lintText(t, tt.body, target), CodeLibseccompDrop)

		switch {
		case tt.want == "" && len(got) != 0:
			t.Errorf("%s: %s", tt.name, got)
		case tt.want != "" && !strings.Contains(got.String(), tt.want):
			t.Errorf("%s: %q does not contain %q", tt.name, got.String(), tt.want)
		}
	}

	if got := codes(lintText(t, "  defaultAction: Allow\n  rules:\n    - syscalls: [mseal]\n      action: Errno\n      argError: EPERM\n", Target{}), CodeLibseccompDrop); len(got) != 0 {
		t.Errorf("without a profile: %s", got)
	}
}
