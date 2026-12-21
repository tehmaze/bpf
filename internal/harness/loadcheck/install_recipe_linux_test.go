//go:build linux

package loadcheck_test

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// installSeccomp is the install recipe of docs/usage.md ("Installing a
// filter"), word for word. Keep the two in step.
func installSeccomp(prog []cbpf.RawInstruction) error {
	if len(prog) == 0 || len(prog) > math.MaxUint16 {
		return fmt.Errorf("seccomp: %d instructions do not fit a sock_fprog", len(prog))
	}
	filter := make([]unix.SockFilter, len(prog))
	for i, ins := range prog {
		filter[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}

	// The kernel checks no_new_privs on the thread that calls seccomp(2),
	// and prctl sets it on the calling thread only, so both calls must
	// run on the same thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("seccomp: set no_new_privs: %w", err)
	}
	// TSYNC puts the filter on every thread of the process. On failure
	// the call returns the id of a thread that could not take it.
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: install filter: %w", errno)
	}
	if tid != 0 {
		return fmt.Errorf("seccomp: thread %d cannot take the filter", tid)
	}
	return nil
}

const installRecipeChildEnv = "LOADCHECK_INSTALL_RECIPE_CHILD"

func init() {
	if os.Getenv(installRecipeChildEnv) == "1" {
		if err := installRecipeChild(); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		os.Exit(0)
	}
}

// getppidErrno calls getppid(2) on the current thread and returns its errno.
func getppidErrno() error {
	_, _, e := unix.RawSyscall(unix.SYS_GETPPID, 0, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

// installRecipeChild installs a filter that fails getppid with EPERM and
// allows everything else, then checks getppid on the installing thread and
// on a thread that existed before the install.
func installRecipeChild() error {
	arch, err := seccomp.ParseArch(runtime.GOARCH)
	if err != nil {
		return err
	}
	p := seccomp.Policy{
		DefaultAction: seccomp.ActAllow,
		BadArchAction: seccomp.ActKillProcess,
		Arches:        []seccomp.Arch{arch},
		Rules:         []seccomp.Rule{{Syscall: "getppid", Action: seccomp.ActErrno(uint16(unix.EPERM))}},
	}
	prog, err := p.Compile()
	if err != nil {
		return err
	}

	// A thread that exists before the install and stays its own.
	other := make(chan error)
	ask := make(chan struct{})
	ready := make(chan error)
	go func() {
		runtime.LockOSThread()
		ready <- getppidErrno()
		<-ask
		other <- getppidErrno()
	}()
	if err := <-ready; err != nil {
		return fmt.Errorf("getppid before install: %w", err)
	}

	if err := installSeccomp(prog); err != nil {
		return err
	}
	if err := getppidErrno(); !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("getppid on the installing thread: got %w, want EPERM", err)
	}
	close(ask)
	if err := <-other; !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("getppid on the other thread: got %w, want EPERM", err)
	}
	return nil
}

// TestInstallRecipe runs the install recipe of docs/usage.md in a child
// process and checks that the filter covers every thread.
func TestInstallRecipe(t *testing.T) {
	if os.Getenv("LOADCHECK_ROOT") == "" {
		t.Skip("installs a seccomp filter; runs in the loadcheck VM only")
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^$")
	cmd.Env = append(os.Environ(), installRecipeChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("child: %v: %s", err, out)
	}
}
