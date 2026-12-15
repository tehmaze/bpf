//go:build linux

package loadcheck

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/since"
)

// notifyChildEnv marks a re-executed copy of the current binary as the helper
// that probes the user notification ioctls: it installs an allow-everything
// filter with a listener, asks the listener about notifications that do not
// exist, reports the errnos and exits.
const notifyChildEnv = "LOADCHECK_SECCOMP_NOTIFY_CHILD"

func init() {
	if os.Getenv(notifyChildEnv) == "1" {
		os.Exit(notifyChild())
	}
}

// seccompActionsPath is where the kernel lists the actions it has.
const seccompActionsPath = "/proc/sys/kernel/seccomp/actions_avail"

// probeSeccompPart measures the seccomp actions, the filter flags and the
// user notification features, with the keys "seccompAction:<name>",
// "seccompFlag:<name>" and "seccompNotify:<name>". No filter is ever
// installed in this process: the flags and the notification ioctls are tried
// in children.
func (p *prober) probeSeccompPart() error {
	if err := p.probeSeccompActions(); err != nil {
		return err
	}
	if err := p.probeSeccompFlags(); err != nil {
		return err
	}
	return p.probeSeccompNotify()
}

// readActionEvidence asks the kernel which seccomp actions it has: the file
// of the kernel, and without it (before Linux 4.14, or without the sysctl
// table) the query of seccomp(2), which also came with 4.14.
func readActionEvidence() actionEvidence {
	if raw, err := os.ReadFile(seccompActionsPath); err == nil {
		return actionEvidence{List: string(raw), Listed: true}
	}
	ev := actionEvidence{Query: map[uint32]syscall.Errno{}}
	for _, e := range since.SeccompActions {
		action := uint32(e.ID)
		_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action)))
		ev.Query[action] = errno
	}
	return ev
}

func (p *prober) probeSeccompActions() error {
	ev := readActionEvidence()
	for _, e := range since.SeccompActions {
		st, errno, why := classifyAction(e, ev)
		p.b.SetSeccompAction(features.SeccompAction(e.ID), st)
		p.addResult(ProbeResult{Key: "seccompAction:" + e.Name, State: st, Errno: errno, Detail: why})
	}
	return nil
}

// flagCombos are the flags to hand seccomp(2) for each flag of the table:
// two flags are refused (EINVAL) without the flag they modify.
var flagCombos = map[string]struct {
	flags uint32
	needs string // name of the flag whose attempt is the dependency
}{
	"tsync_esrch":        {SeccompFilterFlagTSync | SeccompFilterFlagTSyncESRCH, "tsync"},
	"wait_killable_recv": {SeccompFilterFlagNewListener | SeccompFilterFlagWaitKillableRecv, "new_listener"},
}

// tryFlags installs an allow filter with the flags in a child.
func (p *prober) tryFlags(flags uint32) flagObs {
	res, ok, err := guarded(p, func() flagTry {
		r, err := LoadSeccomp(seccompProbe, flags)
		return flagTry{r, err}
	})
	switch {
	case err != nil:
		return flagObs{Failed: err.Error()}
	case !ok:
		return flagObs{Failed: "the child did not answer in time"}
	case res.err != nil:
		return flagObs{Failed: res.err.Error()}
	}
	return flagObs{Loaded: res.res.Loaded, Errno: res.res.Errno}
}

type flagTry struct {
	res Result
	err error
}

func (p *prober) probeSeccompFlags() error {
	control := p.tryFlags(0)
	tried := map[string]features.State{}
	for _, e := range since.SeccompFlags {
		flags := uint32(e.ID)
		dep := features.Present // no dependency: the same as a present one
		if c, ok := flagCombos[e.Name]; ok {
			flags, dep = c.flags, tried[c.needs]
		}
		obs := p.tryFlags(flags)
		st, why := classifyFlag(obs, control, dep)
		tried[e.Name] = st
		p.b.SetSeccompFlag(uint32(e.ID), st)
		p.addResult(ProbeResult{Key: "seccompFlag:" + e.Name, State: st, Errno: obs.Errno, Detail: why})
	}
	return nil
}

// seccompNotifSizes is struct seccomp_notif_sizes.
type seccompNotifSizes struct{ Notif, NotifResp, Data uint16 }

func (p *prober) probeSeccompNotify() error {
	var ev notifyEvidence
	var sizes seccompNotifSizes
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_NOTIF_SIZES, 0, uintptr(unsafe.Pointer(&sizes)))
	ev.SizesErrno = errno
	if errno == 0 {
		ev.Child, ev.Send, ev.SendControl, ev.AddFD, ev.Failed = p.notifyChildEvidence()
	}
	for n := features.SeccompNotify(0); n <= features.NotifyContinue; n++ {
		st, errno, why := classifyNotify(n, ev)
		p.b.SetSeccompNotify(n, st)
		p.addResult(ProbeResult{Key: "seccompNotify:" + n.String(), State: st, Errno: errno, Detail: why})
	}
	return nil
}

// notifyChildEvidence runs the helper and reads its three answers.
func (p *prober) notifyChildEvidence() (ok bool, send, control, addfd syscall.Errno, failed string) {
	type out struct {
		text string
		err  error
	}
	r, done, err := guarded(p, func() out {
		text, err := runNotifyChild()
		return out{text, err}
	})
	switch {
	case err != nil:
		return false, 0, 0, 0, err.Error()
	case !done:
		return false, 0, 0, 0, "the child did not answer in time"
	case r.err != nil:
		return false, 0, 0, 0, r.err.Error()
	}
	var s, c, a int
	if _, err := fmt.Sscanf(strings.TrimSpace(r.text), "send %d control %d addfd %d", &s, &c, &a); err != nil {
		return false, 0, 0, 0, fmt.Sprintf("the child said %q", r.text)
	}
	return true, syscall.Errno(s), syscall.Errno(c), syscall.Errno(a), ""
}

// runNotifyChild runs the notification helper and returns what it printed.
func runNotifyChild() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), childTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	cmd.Env = append(os.Environ(), notifyChildEnv+"=1", "GOMAXPROCS=2", "GORACE=atexit_sleep_ms=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("notification child: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// seccompNotifResp is struct seccomp_notif_resp, and seccompNotifAddFD is
// struct seccomp_notif_addfd.
type (
	seccompNotifResp struct {
		ID    uint64
		Val   int64
		Error int32
		Flags uint32
	}
	seccompNotifAddFD struct {
		ID         uint64
		Flags      uint32
		SrcFD      uint32
		NewFD      uint32
		NewFDFlags uint32
	}
)

// bogusNotifID is an id that no notification has.
const bogusNotifID = 0x7fffffffffff0001

// notifyChild is the main function of the notification helper. The filter it
// installs allows everything, so the process stays free to make system calls.
// It prints the errnos of three ioctls and returns the exit status.
func notifyChild() int {
	if _, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		fmt.Fprintln(os.Stderr, "loadcheck: no_new_privs:", e)
		return 2
	}
	filter := []unix.SockFilter{{Code: 0x06, K: 0x7fff0000}} // ret SECCOMP_RET_ALLOW
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	fd, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, uintptr(SeccompFilterFlagNewListener), uintptr(unsafe.Pointer(&prog)))
	if e != 0 {
		fmt.Fprintln(os.Stderr, "loadcheck: no listener:", e)
		return 2
	}
	ioctl := func(req uintptr, arg unsafe.Pointer) syscall.Errno {
		_, _, e := unix.Syscall(unix.SYS_IOCTL, fd, req, uintptr(arg))
		return e
	}
	resp := seccompNotifResp{ID: bogusNotifID, Flags: unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE}
	send := ioctl(unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&resp))
	resp.Flags = 0
	control := ioctl(unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&resp))
	// The source of the descriptor is looked up before the id, so give it
	// one that is open: the listener itself.
	add := seccompNotifAddFD{ID: bogusNotifID, SrcFD: uint32(fd)}
	addfd := ioctl(unix.SECCOMP_IOCTL_NOTIF_ADDFD, unsafe.Pointer(&add))
	if _, err := fmt.Fprintf(os.Stdout, "send %d control %d addfd %d\n", int(send), int(control), int(addfd)); err != nil {
		return 2
	}
	return 0
}
