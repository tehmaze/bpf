package bpfpolicy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/tracingpolicy"
)

// bufPolicy selects the writes to descriptor 1 and reports their buffer,
// whose size is the third argument.
const bufPolicy = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: write-buffer
spec:
  kprobes:
    - call: sys_write
      syscall: true
      args:
        - index: 0
          type: int
        - index: 1
          type: char_buf
          sizeFromArgIndex: 2
        - index: 2
          type: size_t
      selectors:
        - matchArgs:
            - index: 0
              operator: Equal
              values: ["1"]
`

// returnCopyPolicy reports the bytes a read returned: the buffer is read on
// return, with the return value as its size.
const returnCopyPolicy = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: read-buffer
spec:
  kprobes:
    - call: sys_read
      syscall: true
      return: true
      args:
        - index: 0
          type: int
        - index: 1
          type: char_buf
          returnCopy: true
        - index: 2
          type: size_t
      returnArg:
        index: 0
        type: int
      selectors:
        - matchReturnArgs:
            - index: 0
              operator: GT
              values: ["0"]
`

func syntheticPolicy(t *testing.T, yaml string) *tracingpolicy.Policy {
	t.Helper()
	ps, err := tracingpolicy.Parse([]byte(yaml), tracingpolicy.ParseOptions{Release: tracingpolicy.ReleaseLatest})
	if err != nil {
		t.Fatal(err)
	}
	return ps[0]
}

func syntheticCall(fn string, ret int64, args ...rawArg) scenarioCall {
	return scenarioCall{
		where: fn,
		fn:    fn,
		proc:  tracingpolicy.Process{PID: 70, TID: 70, Binary: "/usr/bin/tvw"},
		args:  args, ret: uint64(ret), //nolint:gosec // register image.
		syscall: true,
	}
}

// TestBuffers compares the programs with the evaluator on buffers whose size
// comes from another argument.
func TestBuffers(t *testing.T) {
	pol := syntheticPolicy(t, bufPolicy)
	machines, rank := loadMachines(t, pol, false)
	ev, err := tracingpolicy.NewEvaluator(pol)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("0123456789", 30)
	var posted int
	for _, s := range []string{"hello", "x", "", "a\x00b", "root:x:0:0", long} {
		for _, fd := range []int64{1, 2, 0, 3} {
			c := syntheticCall("sys_write", 0, num(fd), str(s), num(int64(len(s))))
			want, got, err := compare(ev, machines[0], pol.Hooks()[0], c, false, 0, rank[0])
			if err != nil {
				t.Errorf("write(%d, %q): %v", fd, s, err)
				continue
			}
			if want != got {
				t.Errorf("write(%d, %q): programs %s, evaluator %s", fd, s, got, want)
			}
			if got.posted {
				posted++
			}
		}
	}
	if posted == 0 {
		t.Error("no write is posted")
	}
}

// TestReturnCopy checks that a buffer read on return holds as many bytes as
// the call returned, and that the return filter decides about the event.
func TestReturnCopy(t *testing.T) {
	pol := syntheticPolicy(t, returnCopyPolicy)
	machines, _ := loadMachines(t, pol, false)
	h := pol.Hooks()[0]
	data := "hello world"
	for _, ret := range []int64{5, 11, 1, 0, -5} {
		c := syntheticCall("sys_read", ret, num(3), str(data), num(int64(len(data))))
		out, err := machines[0].Run(callOf(h, c))
		if err != nil {
			t.Fatalf("read returning %d: %v", ret, err)
		}
		if wantPosted := ret > 0; out.Posted != wantPosted {
			t.Errorf("read returning %d: posted %v, want %v", ret, out.Posted, wantPosted)
		}
		if !out.Posted {
			continue
		}
		var found bool
		for _, e := range out.Events {
			if bytes.Contains(e, []byte(data[:ret])) && (int(ret) == len(data) || !bytes.Contains(e, []byte(data[:ret+1]))) {
				found = true
			}
		}
		if !found {
			t.Errorf("read returning %d: no event holds exactly %q of the buffer", ret, data[:ret])
		}
	}
}

// returnActionPolicy kills the process when a read fails and reports the
// ones that return data.
const returnActionPolicy = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: read-actions
spec:
  kprobes:
    - call: sys_read
      syscall: true
      return: true
      args:
        - index: 0
          type: int
      returnArg:
        index: 0
        type: int
      selectors:
        - matchReturnArgs:
            - index: 0
              operator: LT
              values: ["0"]
          matchReturnActions:
            - action: Sigkill
        - matchReturnArgs:
            - index: 0
              operator: GT
              values: ["0"]
          matchReturnActions:
            - action: NoPost
`

// TestReturnActions compares the programs with the evaluator on the actions
// of a return probe.
func TestReturnActions(t *testing.T) {
	pol := syntheticPolicy(t, returnActionPolicy)
	machines, rank := loadMachines(t, pol, false)
	ev, err := tracingpolicy.NewEvaluator(pol)
	if err != nil {
		t.Fatal(err)
	}
	var killed int
	for _, ret := range []int64{-1, -9, 0, 1, 100} {
		c := syntheticCall("sys_read", ret, num(3))
		want, got, err := compare(ev, machines[0], pol.Hooks()[0], c, false, 0, rank[0])
		if err != nil {
			t.Errorf("read returning %d: %v", ret, err)
			continue
		}
		if want != got {
			t.Errorf("read returning %d: programs %s, evaluator %s", ret, got, want)
		}
		if got.signal == 9 {
			killed++
		}
	}
	if killed == 0 {
		t.Error("no read is killed")
	}
}
