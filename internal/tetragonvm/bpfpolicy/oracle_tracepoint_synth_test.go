package bpfpolicy

import (
	"fmt"
	"testing"

	"github.com/tehmaze/bpf/tracingpolicy"
)

// tpHeader starts the tracepoints of a synthetic policy.
const tpHeader = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: %s
spec:
`

// tpSynth are synthetic policies on tracepoints, with the fields of the
// records they read. The corpus has one tracepoint case, which reads a
// syscall64 argument; these cover the other numeric types the sensor reads
// from a format, and the operators on them.
var tpSynth = []struct {
	name   string
	policy string

	// gap says that the evaluator is known to disagree with the programs on
	// some calls of the policy; see tpGap.
	gap bool
}{
	{"auto-unsigned", `
  tracepoints:
  - subsystem: syscalls
    event: sys_enter_openat
    args:
    - index: 5
    - index: 7
    selectors:
    - matchArgs:
      - index: 5
        operator: Equal
        values: ["18446744073709551516"]
      - index: 7
        operator: Mask
        values: ["64", "512"]
    - matchArgs:
      - index: 7
        operator: GreaterThan
        values: ["1"]
      matchActions:
      - action: Sigkill
`, false},
	{"auto-signed", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: int64
    - index: 3
    selectors:
    - matchArgs:
      - index: 4
        operator: LessThan
        values: ["-1", "10"]
    - matchArgs:
      - index: 3
        operator: NotEqual
        values: ["0", "100", "-100"]
`, false},
	{"auto-int64", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
    selectors:
    - matchArgs:
      - index: 4
        operator: LessThan
        values: ["-1", "10"]
    - matchArgs:
      - index: 4
        operator: Equal
        values: ["100"]
`, true},
	{"int64-range", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: int64
    selectors:
    - matchArgs:
      - index: 4
        operator: InRange
        values: ["10:20", "100:200"]
    - matchArgs:
      - index: 4
        operator: NotInRange
        values: ["-5:5"]
`, false},
	{"int64-map", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: int64
    selectors:
    - matchArgs:
      - index: 4
        operator: InMap
        values: ["5", "1:3", "-7"]
    - matchArgs:
      - index: 4
        operator: NotInMap
        values: ["64", "10:12"]
`, false},
	{"uint64-map", `
  tracepoints:
  - subsystem: syscalls
    event: sys_enter_openat
    args:
    - index: 7
      type: uint64
    selectors:
    - matchArgs:
      - index: 7
        operator: InMap
        values: ["64", "1:3"]
      - index: 7
        operator: LessThan
        values: ["1000"]
`, false},
	{"int32-of-long", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: int
    selectors:
    - matchArgs:
      - index: 4
        operator: GreaterThan
        values: ["-3"]
      - index: 4
        operator: LessThan
        values: ["100"]
    - matchArgs:
      - index: 4
        operator: Equal
        values: ["-1", "2147483647", "0x10", "010"]
`, false},
	{"uint32-of-long", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: uint32
    selectors:
    - matchArgs:
      - index: 4
        operator: Equal
        values: ["4294967295", "5"]
    - matchArgs:
      - index: 4
        operator: InRange
        values: ["100:200"]
`, false},
	{"index-rewrite", `
  tracepoints:
  - subsystem: sched
    event: sched_process_exit
    args:
    - index: 6
      type: int
    - index: 0
      type: uint32
    selectors:
    - matchArgs:
      - index: 6
        operator: Equal
        values: ["5"]
    - matchArgs:
      - index: 0
        operator: Equal
        values: ["1"]
`, false},
	{"syscall-list-explicit", `
  lists:
  - name: calls
    type: syscalls
    values: ["__x64_sys_dup", "x64/sys_dup2", "i386/sys_getpid", "__ia32_sys_read"]
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: syscall64
    selectors:
    - matchArgs:
      - index: 4
        operator: InMap
        values: ["list:calls"]
`, false},
	{"syscall-list-not-in", `
  lists:
  - name: calls
    type: syscalls
    values: ["i386/sys_dup", "i386/sys_read", "x64/sys_write"]
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: syscall64
    selectors:
    - matchArgs:
      - index: 4
        operator: NotInMap
        values: ["list:calls"]
`, false},
	{"syscall-numbers", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: syscall64
    selectors:
    - matchArgs:
      - index: 4
        operator: InMap
        values: ["1", "60:62"]
    - matchArgs:
      - index: 4
        operator: GreaterThan
        values: ["300"]
      - index: 4
        operator: LessThan
        values: ["400"]
`, true},
	{"killer", `
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: syscall64
    selectors:
    - matchBinaries:
      - operator: In
        values: ["/usr/bin/tvw"]
      matchArgs:
      - index: 4
        operator: Equal
        values: ["105"]
      matchActions:
      - action: Sigkill
    - matchBinaries:
      - operator: NotIn
        values: ["/usr/bin/tvw"]
      matchArgs:
      - index: 4
        operator: Equal
        values: ["87"]
      matchActions:
      - action: NoPost
`, true},
	{"two-hooks", `
  tracepoints:
  - subsystem: syscalls
    event: sys_enter_write
    args:
    - index: 5
    - index: 4
    selectors:
    - matchArgs:
      - index: 5
        operator: Equal
        values: ["1", "2"]
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: syscall64
`, false},
}

func TestBPFTracepointSynthetic(t *testing.T) {
	for _, c := range tpSynth {
		t.Run(c.name, func(t *testing.T) {
			ps, err := tracingpolicy.Parse([]byte(fmtPolicy(c.name, c.policy)), tracingpolicy.ParseOptions{Release: tracingpolicy.ReleaseLatest})
			if err != nil {
				t.Fatal(err)
			}
			pol := ps[0]
			s := newTPSetup(t, pol)
			base := tpCall{
				where: "base",
				proc:  tracingpolicy.Process{PID: 100, TID: 100, Binary: "/usr/bin/tvw"},
				rec:   map[string]uint64{},
			}
			var calls []tpCall
			for i, h := range s.hooks {
				for _, c := range tpVariants(pol, h, s.encoded[i], s.formats[i], []tpCall{base}) {
					c.hook = i
					calls = append(calls, c)
				}
			}
			agree, posted, differ := runTP(t, s, calls, c.gap)
			t.Logf("%d calls agree, the programs posted %d of %d", agree, posted, agree+differ)
			if posted == 0 || posted == agree+differ {
				t.Errorf("%d of %d calls posted: the policy tells nothing apart", posted, agree+differ)
			}
		})
	}
}

func fmtPolicy(name, body string) string {
	return fmt.Sprintf(tpHeader, name) + body
}
