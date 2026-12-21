//go:build linux

package loadcheck

import (
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
)

// needCgroupHook skips the test on a kernel older than the program type
// (a name of since.ProgTypes) or any of the helpers, as the since tables
// date them. It returns the running release.
func needCgroupHook(t *testing.T, progType string, helpers ...int32) bpf.KernelVersion {
	t.Helper()
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if e, ok := since.ByName(since.ProgTypes, progType); ok && !k.AtLeast(e.Since) {
		t.Skipf("%s programs are in Linux %v, this is %v", progType, e.Since, k)
	}
	for _, id := range helpers {
		if e, ok := since.Helper(id); ok && !k.AtLeast(e.Since) {
			t.Skipf("bpf_%s is in Linux %v, this is %v", e.Name, e.Since, k)
		}
	}
	return k
}

// cgLoaded is a recorder that the kernel accepted.
type cgLoaded struct {
	*cgProg
	prog *Program
	vals *kmap
}

// loadCgroupProg loads a recorder as a program of type typ with the expected
// attach type at. A refusal is a failure, with the end of the verifier log:
// the recorders only use what the layouts and the helper tables allow.
func loadCgroupProg(t *testing.T, p *cgProg, name string, typ progs.Type, at progs.AttachType) *cgLoaded {
	t.Helper()
	prog, res, err := LoadProgram(p.spec(name, typ, at), WithLogLevel(1))
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	if prog == nil {
		t.Fatalf("kernel %v refused %s: %v\n%s", res.Kernel, name, res.Errno, tailLog(res.Log, 12))
	}
	t.Cleanup(func() { _ = prog.Close() })
	return &cgLoaded{cgProg: p, prog: prog, vals: &kmap{fd: prog.maps[0], keySize: 4, valueSize: uint32(max(p.size, 8))}}
}

// tailLog returns the last n lines of a verifier log.
func tailLog(log string, n int) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	return strings.Join(lines[max(len(lines)-n, 0):], "\n")
}

// value reads what the program recorded.
func (l *cgLoaded) value(t *testing.T) []byte {
	t.Helper()
	b, errno := l.vals.lookup(make([]byte, 4), int(l.vals.valueSize))
	if errno != 0 {
		t.Fatalf("reading the map: %v", errno)
	}
	return b
}

// clear zeroes the record, so that a hook that did not run shows.
func (l *cgLoaded) clear(t *testing.T) {
	t.Helper()
	if errno := l.vals.update(make([]byte, 4), make([]byte, l.vals.valueSize), 0); errno != 0 {
		t.Fatalf("clearing the map: %v", errno)
	}
}

// compare checks that the kernel's record and the interpreter's agree, and
// reports each recorded part that differs. A part that tolerate explains
// (it returns the reason) is logged as a documented divergence of older
// kernels instead.
func (l *cgLoaded) compare(t *testing.T, what string, kernel, model []byte, tolerate func(r cgRegion, kernel, model []byte) string) bool {
	t.Helper()
	same := true
	for _, r := range l.differing(kernel, model) {
		k, m := kernel[r.off:r.off+r.n], model[r.off:r.off+r.n]
		if tolerate != nil {
			if why := tolerate(r, k, m); why != "" {
				t.Logf("%s: %s: kernel %s, interpreter %s: %s", what, r.name, cgShow(k, r.num), cgShow(m, r.num), why)
				continue
			}
		}
		same = false
		t.Errorf("%s: %s: kernel %s, interpreter %s", what, r.name, cgShow(k, r.num), cgShow(m, r.num))
	}
	return same
}

// describe prints the outcome of a system call.
func describe(err error) string {
	if err == nil {
		return "success"
	}
	return err.Error()
}

// attachNow attaches p to the cgroup and detaches it with detachNow, unlike
// the attach of the sock tests, which keeps the program until the test ends:
// a test that reads sysctl files must not run the hook for its own reads.
func (c *sockCgroup) attachNow(t *testing.T, p *Program, at progs.AttachType) {
	t.Helper()
	attr := bpfProgAttachAttr{TargetFD: uint32(c.fd), AttachBPFFD: uint32(p.fd), AttachType: uint32(at)} //nolint:gosec // descriptors
	if _, errno := bpfSyscall(bpfCmdProgAttach, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != 0 {
		if errno == syscall.EINVAL || errno == syscall.EOPNOTSUPP {
			t.Skipf("kernel cannot attach a program at %v: %v", at, errno)
		}
		t.Fatalf("BPF_PROG_ATTACH at %v: %v", at, errno)
	}
}

// detachNow detaches what attachNow attached.
func (c *sockCgroup) detachNow(t *testing.T, at progs.AttachType) {
	t.Helper()
	attr := bpfProgAttachAttr{TargetFD: uint32(c.fd), AttachType: uint32(at)} //nolint:gosec // descriptors
	if _, errno := bpfSyscall(bpfCmdProgDetach, unsafe.Pointer(&attr), unsafe.Sizeof(attr)); errno != 0 {
		t.Fatalf("BPF_PROG_DETACH at %v: %v", at, errno)
	}
}
