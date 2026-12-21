//go:build linux

// Command oracle runs an OCI runtime (runc, crun) on each seccomp profile of
// a directory and records the classic BPF filter the runtime installs for
// the container process. gen.sh runs it in a privileged container, once per
// machine architecture.
//
// Usage:
//
//	oracle gen -profiles DIR -out DIR -goarch GOARCH NAME=RUNTIME...
//	oracle sleep
//
// For every DIR/*.json that is not tagged for another architecture (a name
// with ".amd64." or ".arm64." in it runs only on that one), gen writes an
// OCI bundle whose config.json carries the profile as linux.seccomp and runs
// "RUNTIME run" on it under ptrace. The tracer follows every process and
// thread the runtime starts, and at the return of the first successful
// seccomp(SECCOMP_SET_MODE_FILTER) or prctl(PR_SET_SECCOMP,
// SECCOMP_MODE_FILTER) it reads the filters of that thread with
// PTRACE_SECCOMP_GET_FILTER, then kills the container. Nothing runs under the
// filter: the container process is stopped in the system call that installs
// it, so a profile that denies execve or kills everything is dumped all the
// same.
//
// It writes OUT/<profile>.<NAME>.filters in the format of the systemd oracle's
// oraclectl (one "filter INDEX COUNT" line per filter, oldest first, then one
// sock_filter per line as 16 hex digits in the machine's byte order). When the
// runtime refuses a profile it writes OUT/<profile>.<NAME>.error with the
// runtime's message instead. "oracle sleep" is the container's process; it is
// never reached.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// ptraceGetSyscallInfo is PTRACE_GET_SYSCALL_INFO from <linux/ptrace.h>.
	ptraceGetSyscallInfo = 0x420e

	// ptraceSeccompGetFilter is PTRACE_SECCOMP_GET_FILTER.
	ptraceSeccompGetFilter = 0x420c

	// seccompSetModeFilter is SECCOMP_SET_MODE_FILTER, the operation of
	// seccomp(2) that installs a filter.
	seccompSetModeFilter = 1

	// prSetSeccomp and seccompModeFilter are prctl(PR_SET_SECCOMP,
	// SECCOMP_MODE_FILTER).
	prSetSeccomp      = 22
	seccompModeFilter = 2

	// containerID is the ID of every container the oracle starts.
	containerID = "oracle"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "sleep":
		for {
			time.Sleep(time.Hour)
		}
	case "gen":
		if err := gen(os.Args[2:]); err != nil {
			log.Fatal("oracle: ", err)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: oracle gen -profiles DIR -out DIR -goarch GOARCH NAME=RUNTIME... | oracle sleep")
	os.Exit(2)
}

func gen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	profiles := fs.String("profiles", "", "directory of OCI seccomp profiles")
	out := fs.String("out", "", "output directory")
	goarch := fs.String("goarch", runtime.GOARCH, "architecture tag of the profiles to run")
	_ = fs.Parse(args)
	if *profiles == "" || *out == "" || fs.NArg() == 0 {
		usage()
	}

	type rt struct{ name, path string }
	var rts []rt
	for _, a := range fs.Args() {
		name, path, ok := strings.Cut(a, "=")
		if !ok {
			usage()
		}
		rts = append(rts, rt{name, path})
	}

	if err := setupCgroups(); err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(*profiles, "*.json"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	for _, file := range files {
		base := strings.TrimSuffix(filepath.Base(file), ".json")
		if !forArch(base, *goarch) {
			continue
		}
		profile, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		for _, r := range rts {
			stem := filepath.Join(*out, base+"."+r.name)
			_ = os.Remove(stem + ".filters")
			_ = os.Remove(stem + ".error")
			dump, msg, err := runOne(r.path, self, profile)
			switch {
			case err != nil:
				return fmt.Errorf("%s with %s: %w", base, r.name, err)
			case msg != "":
				log.Printf("%s %s: refused: %s", base, r.name, msg)
				if err := os.WriteFile(stem+".error", []byte(msg+"\n"), 0o644); err != nil {
					return err
				}
			default:
				log.Printf("%s %s: %d bytes", base, r.name, len(dump))
				if err := os.WriteFile(stem+".filters", dump, 0o644); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// forArch reports whether the profile base is for goarch: true unless its
// name carries the tag of another architecture.
func forArch(base, goarch string) bool {
	for _, a := range []string{"amd64", "arm64"} {
		if strings.Contains(base, "."+a+".") || strings.HasSuffix(base, "."+a) {
			return a == goarch
		}
	}
	return true
}

// setupCgroups moves every process of a cgroup v2 root into a leaf, so that
// the runtimes can create the container's cgroup next to it (a cgroup with
// processes cannot delegate controllers to children).
func setupCgroups() error {
	const root = "/sys/fs/cgroup"
	ctrl, err := os.ReadFile(root + "/cgroup.controllers")
	if err != nil {
		return nil // not cgroup v2: leave it to the runtime
	}
	if err := os.MkdirAll(root+"/oracle-init", 0o755); err != nil {
		return err
	}
	procs, err := os.ReadFile(root + "/cgroup.procs")
	if err != nil {
		return err
	}
	for _, pid := range strings.Fields(string(procs)) {
		_ = os.WriteFile(root+"/oracle-init/cgroup.procs", []byte(pid), 0o644)
	}
	for _, c := range strings.Fields(string(ctrl)) {
		_ = os.WriteFile(root+"/cgroup.subtree_control", []byte("+"+c), 0o644)
	}
	return nil
}

// bundle writes an OCI bundle in a new directory that runs self as "sleep"
// under the profile.
func bundle(self string, profile []byte) (string, error) {
	dir, err := os.MkdirTemp("", "bundle")
	if err != nil {
		return "", err
	}
	rootfs := filepath.Join(dir, "rootfs")
	for _, d := range []string{"proc", "dev", "sys", "tmp"} {
		if err := os.MkdirAll(filepath.Join(rootfs, d), 0o755); err != nil {
			return "", err
		}
	}
	body, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(rootfs, "oracle"), body, 0o755); err != nil {
		return "", err
	}
	caps := []string{"CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"}
	spec := map[string]any{
		"ociVersion": "1.2.0",
		"process": map[string]any{
			"terminal":        false,
			"user":            map[string]any{"uid": 0, "gid": 0},
			"args":            []string{"/oracle", "sleep"},
			"env":             []string{"PATH=/"},
			"cwd":             "/",
			"noNewPrivileges": true,
			"capabilities": map[string]any{
				"bounding": caps, "effective": caps, "permitted": caps,
			},
		},
		"root":     map[string]any{"path": rootfs, "readonly": true},
		"hostname": "oracle",
		"mounts": []map[string]any{
			{"destination": "/proc", "type": "proc", "source": "proc"},
			{"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
			{"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": []string{"nosuid", "noexec", "nodev", "ro"}},
			{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "nodev"}},
		},
		"linux": map[string]any{
			"namespaces": []map[string]any{
				{"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}, {"type": "network"},
			},
			"seccomp": json.RawMessage(profile),
		},
	}
	cfg, err := json.MarshalIndent(spec, "", "\t")
	if err != nil {
		return "", err
	}
	return dir, os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o644)
}

// runOne runs the runtime at path on profile. It returns the dumped filters,
// or the runtime's message if it refused the profile.
func runOne(path, self string, profile []byte) (dump []byte, refused string, err error) {
	dir, err := bundle(self, profile)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	_ = exec.Command(path, "delete", "-f", containerID).Run()                    //nolint:gosec // our runtime
	defer func() { _ = exec.Command(path, "delete", "-f", containerID).Run() }() //nolint:gosec // our runtime

	logf, err := os.CreateTemp("", "runtime-log")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = os.Remove(logf.Name()); _ = logf.Close() }()

	dump, err = trace(path, dir, logf)
	if errors.Is(err, errNoFilter) {
		text, _ := os.ReadFile(logf.Name())
		msg := cleanMessage(string(text))
		if msg == "" {
			return nil, "", fmt.Errorf("%w, and said nothing", err)
		}
		return nil, msg, nil
	}
	return dump, "", err
}

var (
	logKey   = regexp.MustCompile(`(time|level)="?[^" ]*"? ?`)
	pathLike = regexp.MustCompile(`/tmp/bundle[0-9]+`)
)

// cleanMessage keeps the error lines of a runtime's output without the parts
// that change from run to run.
func cleanMessage(s string) string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(logKey.ReplaceAllString(l, ""))
		l = pathLike.ReplaceAllString(l, "BUNDLE")
		if l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

var errNoFilter = errors.New("the runtime exited without installing a seccomp filter")

// syscallInfo is struct ptrace_syscall_info.
type syscallInfo struct {
	Op    uint8
	_     [3]uint8
	Arch  uint32
	IP    uint64
	SP    uint64
	Union [7]uint64 // entry: nr, args[6]; exit: rval, is_error
}

// trace runs "path run" on the bundle in dir under ptrace and dumps the first
// filter the runtime's processes install.
func trace(path, dir string, logf *os.File) ([]byte, error) {
	runtime.LockOSThread() // every ptrace request comes from this thread
	defer runtime.UnlockOSThread()

	cmd := exec.Command(path, "run", "--bundle", dir, containerID) //nolint:gosec // our runtime
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true, Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid

	var ws unix.WaitStatus
	if _, err := unix.Wait4(pid, &ws, unix.WALL, nil); err != nil {
		return nil, err
	}
	opts := unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEFORK |
		unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_EXITKILL
	if err := unix.PtraceSetOptions(pid, opts); err != nil {
		return nil, err
	}
	if err := unix.PtraceSyscall(pid, 0); err != nil {
		return nil, err
	}

	known := map[int]bool{pid: true}
	entry := map[int][7]uint64{} // the syscall each thread is in: nr, args
	var (
		dump []byte
		derr error
		done bool
	)
	for {
		wpid, err := unix.Wait4(-1, &ws, unix.WALL, nil)
		if errors.Is(err, unix.ECHILD) {
			break
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if ws.Exited() || ws.Signaled() {
			delete(known, wpid)
			continue
		}
		if !ws.Stopped() {
			continue
		}
		if done {
			_ = unix.Kill(wpid, unix.SIGKILL) // a straggler: started as the others died
			continue
		}
		sig := ws.StopSignal()
		first := !known[wpid]
		known[wpid] = true
		var inject unix.Signal
		switch {
		case sig == unix.SIGTRAP|0x80:
			var info syscallInfo
			_, _, e := unix.Syscall6(unix.SYS_PTRACE, ptraceGetSyscallInfo, uintptr(wpid), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0)
			if e != 0 {
				return nil, fmt.Errorf("PTRACE_GET_SYSCALL_INFO: %w", e)
			}
			switch info.Op {
			case unix.PTRACE_SYSCALL_INFO_ENTRY:
				entry[wpid] = info.Union
			case unix.PTRACE_SYSCALL_INFO_EXIT:
				in := entry[wpid]
				delete(entry, wpid)
				if int64(info.Union[0]) >= 0 && installs(in) {
					dump, derr = dumpFilters(wpid)
					done = true
					_ = unix.Kill(-pid, unix.SIGKILL)
					for t := range known {
						_ = unix.Kill(t, unix.SIGKILL)
					}
					continue
				}
			}
		case sig == unix.SIGTRAP && ws.TrapCause() > 0:
			// clone, fork, vfork or exec event
		case sig == unix.SIGSTOP && first:
			// the initial stop of an auto-attached child
		default:
			inject = sig
		}
		_ = unix.PtraceSyscall(wpid, int(inject))
	}
	if !done {
		return nil, errNoFilter
	}
	return dump, derr
}

// installs reports whether the syscall entry (nr, args) installs a seccomp
// filter.
func installs(in [7]uint64) bool {
	switch in[0] {
	case unix.SYS_SECCOMP:
		return in[1] == seccompSetModeFilter
	case unix.SYS_PRCTL:
		return in[1] == prSetSeccomp && in[2] == seccompModeFilter
	}
	return false
}

// dumpFilters reads every filter of the stopped tracee tid, oldest first.
func dumpFilters(tid int) ([]byte, error) {
	var b bytes.Buffer
	for i := 0; ; i++ {
		n, _, e := unix.Syscall6(unix.SYS_PTRACE, ptraceSeccompGetFilter, uintptr(tid), uintptr(i), 0, 0, 0)
		if e == unix.ENOENT {
			if i == 0 {
				return nil, fmt.Errorf("thread %d has no seccomp filter", tid)
			}
			return b.Bytes(), nil
		}
		if e != 0 {
			return nil, fmt.Errorf("get filter %d: %w", i, e)
		}
		buf := make([]byte, int(n)*8)
		if _, _, e := unix.Syscall6(unix.SYS_PTRACE, ptraceSeccompGetFilter, uintptr(tid), uintptr(i), uintptr(unsafe.Pointer(&buf[0])), 0, 0); e != 0 {
			return nil, fmt.Errorf("read filter %d: %w", i, e)
		}
		fmt.Fprintf(&b, "filter %d %d\n", i, n)
		for off := 0; off < len(buf); off += 8 {
			fmt.Fprintf(&b, "%x\n", buf[off:off+8])
		}
	}
}
