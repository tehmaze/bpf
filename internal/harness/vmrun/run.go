package vmrun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config describes one VM run.
type Config struct {
	// Arch is the guest architecture, a GOARCH value: "amd64" (the default
	// when empty) or "arm64". InitBinary and TestBinary must be built for it.
	Arch string

	// QEMU is the qemu binary; empty means qemu-system-x86_64 or, for an
	// arm64 guest, qemu-system-aarch64, looked up in PATH.
	QEMU string

	// Kernel is the path of the kernel image to boot: a bzImage for amd64,
	// an uncompressed Image for arm64.
	Kernel string

	// InitBinary is the static linux/amd64 guest init (cmd/bpf-loadcheck-init).
	InitBinary string

	// TestBinary is the static linux/amd64 binary to run in the guest.
	TestBinary string

	// Args are the arguments for the test binary.
	Args []string

	// Env is extra environment for the test binary, as KEY=VALUE.
	Env []string

	// Dir is the working directory of the test binary in the guest.
	Dir string

	// Data are host directories copied into the initramfs, for tests that
	// read fixtures. It is a copy: the guest cannot change the host.
	Data []Mount

	// Files are guest paths to copy back after the run.
	Files []string

	// Dirs are guest directories to copy back, files only, recursively.
	Dirs []string

	// Cmdline are extra kernel command-line arguments, appended after the
	// fixed ones on every architecture (for example "lsm=lockdown,bpf"). The
	// default is none.
	Cmdline []string

	// Memory is the guest RAM, e.g. "1G". Empty means 1G.
	Memory string

	// CPUs is the number of guest CPUs; zero means 2.
	CPUs int

	// Accel is "auto", "kvm", "hvf" or "tcg". Empty means auto: KVM if
	// /dev/kvm is usable, for an arm64 guest on an arm64 macOS host HVF,
	// else TCG software emulation.
	Accel string

	// Timeout bounds the whole run, boot included. Zero means no limit.
	Timeout time.Duration

	// Console, if set, gets the console log live, minus the file framing.
	Console io.Writer

	// LogPath, if set, receives the complete raw console log.
	LogPath string
}

// Mount maps a host directory to a guest path.
type Mount struct {
	Host, Guest string
}

// Outcome is what a VM run produced.
type Outcome struct {
	Console *Console

	// Accel is the accelerator actually used.
	Accel string

	// Boot is the time from qemu start to the guest init's first message.
	Boot time.Duration

	// Total is the whole run.
	Total time.Duration

	// TimedOut reports that Timeout expired and qemu was killed.
	TimedOut bool

	// QEMUStderr is what qemu itself complained about.
	QEMUStderr string
}

// KVMUsable reports whether /dev/kvm can be opened read-write.
func KVMUsable() bool {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// ResolveAccel returns the accelerator an amd64 run with Config.Accel set to
// accel uses: "kvm", "hvf" or "tcg". Auto (or empty) picks KVM if /dev/kvm is
// usable, else TCG. See [ResolveAccelFor] for other guests.
func ResolveAccel(accel string) (string, error) { return ResolveAccelFor("amd64", accel) }

// ResolveAccelFor returns the accelerator a run of an arch guest with
// Config.Accel set to accel uses. Auto (or empty) falls back to "tcg" unless
// the host can run the guest natively: KVM on Linux with a usable /dev/kvm
// (an arm64 guest needs an arm64 host), and for an arm64 guest on an arm64
// macOS host HVF, if the kernel reports hypervisor support.
func ResolveAccelFor(arch, accel string) (string, error) {
	if arch == "" {
		arch = "amd64" // the default of Config.Arch
	}
	switch accel {
	case "", "auto":
		switch {
		case runtime.GOOS == "linux" && hostMatches(arch) && KVMUsable():
			return "kvm", nil
		case runtime.GOOS == "darwin" && arch == "arm64" && hostMatches(arch) && HVFUsable():
			return "hvf", nil
		}
		return "tcg", nil
	case "hvf":
		if arch != "arm64" {
			return "", fmt.Errorf("accelerator hvf runs arm64 guests only, not %s", arch)
		}
		return accel, nil
	case "kvm", "tcg":
		return accel, nil
	}
	return "", fmt.Errorf("unknown accelerator %q (want auto, kvm, hvf or tcg)", accel)
}

// hostMatches reports whether the host CPU architecture is the guest's.
func hostMatches(arch string) bool { return runtime.GOARCH == arch }

// HVFUsable reports whether macOS reports Hypervisor.framework support
// (sysctl kern.hv_support).
func HVFUsable() bool {
	out, err := exec.Command("sysctl", "-n", "kern.hv_support").Output()
	return err == nil && strings.TrimSpace(string(out)) == "1"
}

// qemuBinary is the default qemu executable for a guest architecture.
func qemuBinary(arch string) string {
	if arch == "arm64" {
		return "qemu-system-aarch64"
	}
	return "qemu-system-x86_64"
}

// checkArch rejects guest architectures the harness cannot boot.
func checkArch(arch string) error {
	switch arch {
	case "", "amd64", "arm64":
		return nil
	}
	return fmt.Errorf("unknown guest architecture %q (want amd64 or arm64)", arch)
}

// DataFile is a file to place in the initramfs.
type DataFile struct {
	Path string // guest path, absolute
	Data []byte
	Mode uint32
}

// CollectData reads the regular files below each mount's host directory.
// Anything else (symlinks, devices) is an error, so a surprise in the tree
// does not silently go missing in the guest.
func CollectData(mounts []Mount) ([]DataFile, error) {
	var out []DataFile
	for _, m := range mounts {
		if !path.IsAbs(m.Guest) || path.Clean(m.Guest) == "/" {
			return nil, fmt.Errorf("data %s: guest path %q must be absolute and not /", m.Host, m.Guest)
		}
		err := filepath.WalkDir(m.Host, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("%s is not a regular file", p)
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(m.Host, p)
			if err != nil {
				return err
			}
			out = append(out, DataFile{
				Path: path.Join(m.Guest, filepath.ToSlash(rel)),
				Data: b,
				Mode: uint32(info.Mode().Perm()),
			})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("data %s: %w", m.Host, err)
		}
	}
	return out, nil
}

// Initramfs builds the cpio archive the guest boots from: the init, the spec,
// the test binary and any data files.
func Initramfs(initBin, testBin []byte, spec Spec, data []DataFile) ([]byte, error) {
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := newCPIOWriter(&buf)
	w.AddDir("dev", 0o755)
	w.AddChar("dev/console", 0o600, 5, 1)
	w.AddFile("init", 0o755, initBin)
	w.AddFile(strings.TrimPrefix(SpecPath, "/"), 0o644, specJSON)
	w.AddFile("test", 0o755, testBin)
	made := map[string]bool{"dev": true}
	for _, f := range data {
		rel := strings.TrimPrefix(path.Clean(f.Path), "/")
		var parents []string
		for dir := path.Dir(rel); dir != "." && !made[dir]; dir = path.Dir(dir) {
			parents = append(parents, dir)
			made[dir] = true
		}
		for i := len(parents) - 1; i >= 0; i-- {
			w.AddDir(parents[i], 0o755)
		}
		w.AddFile(rel, f.Mode, f.Data)
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GuestPath is where the test binary sits in the guest.
const GuestPath = "/test"

// QEMUArgs returns the qemu command line for an initramfs at initrd. The
// first serial port is the console, on qemu's stdout. A non-empty data names
// the file that receives the second serial port, ttyS1, over which the guest
// init sends files back: the kernel never prints there, so its messages
// cannot interleave with the frames. An arm64 guest (Config.Arch) has a
// single PL011 serial port, the console, so data is ignored: the guest init
// sends files over the console there.
func QEMUArgs(c Config, accel, initrd, data string) []string {
	mem := c.Memory
	if mem == "" {
		mem = "1G"
	}
	cpus := c.CPUs
	if cpus <= 0 {
		cpus = 2
	}
	cpu := "max"
	if accel == "kvm" || accel == "hvf" {
		cpu = "host"
	}
	if c.Arch == "arm64" {
		return []string{
			"-machine", "virt,accel=" + accel,
			"-cpu", cpu,
			"-m", mem,
			"-smp", strconv.Itoa(cpus),
			"-display", "none", "-monitor", "none", "-serial", "stdio",
			"-no-reboot",
			"-kernel", c.Kernel,
			"-initrd", initrd,
			"-append", appendLine("console=ttyAMA0 loglevel=4 panic=-1 rdinit=/init", c.Cmdline),
		}
	}
	args := []string{
		"-machine", "q35,accel=" + accel,
		"-cpu", cpu,
		"-m", mem,
		"-smp", strconv.Itoa(cpus),
		"-display", "none", "-monitor", "none", "-serial", "stdio",
		"-no-reboot",
		"-kernel", c.Kernel,
		"-initrd", initrd,
		// panic=-1 restarts at once, which -no-reboot turns into an exit, so a
		// kernel panic ends the run instead of hanging it.
		"-append", appendLine("console=ttyS0 loglevel=4 panic=-1 rdinit=/init", c.Cmdline),
	}
	if data != "" {
		// qemu reads a comma in an option value as ",,".
		args = append(args, "-serial", "file:"+strings.ReplaceAll(data, ",", ",,"))
	}
	return args
}

// appendLine joins the fixed kernel command line and the extra arguments.
func appendLine(fixed string, extra []string) string {
	return strings.Join(append([]string{fixed}, extra...), " ")
}

// Run boots the kernel and runs the test binary in it.
func Run(ctx context.Context, c Config) (*Outcome, error) {
	if err := checkArch(c.Arch); err != nil {
		return nil, err
	}
	initBin, err := os.ReadFile(c.InitBinary)
	if err != nil {
		return nil, fmt.Errorf("guest init: %w", err)
	}
	testBin, err := os.ReadFile(c.TestBinary)
	if err != nil {
		return nil, fmt.Errorf("test binary: %w", err)
	}
	data, err := CollectData(c.Data)
	if err != nil {
		return nil, err
	}
	spec := Spec{Argv: append([]string{GuestPath}, c.Args...), Dir: c.Dir, Env: c.Env, Files: c.Files, Dirs: c.Dirs}
	img, err := Initramfs(initBin, testBin, spec, data)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "vmrun-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	initrd := filepath.Join(dir, "initramfs.cpio")
	if err := os.WriteFile(initrd, img, 0o600); err != nil {
		return nil, err
	}

	accel, err := ResolveAccelFor(c.Arch, c.Accel)
	if err != nil {
		return nil, err
	}
	qemu := c.QEMU
	if qemu == "" {
		qemu = qemuBinary(c.Arch)
	}

	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	dataLog := filepath.Join(dir, "data.log")
	cmd := exec.CommandContext(ctx, qemu, QEMUArgs(c, accel, initrd, dataLog)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var log bytes.Buffer
	sw := &stampWriter{}
	sinks := []io.Writer{&log, sw}
	if c.Console != nil {
		sinks = append(sinks, &frameFilter{w: c.Console})
	}
	cmd.Stdout = io.MultiWriter(sinks...)
	cmd.WaitDelay = 5 * time.Second

	start := time.Now()
	sw.start = start
	err = cmd.Run()
	out := &Outcome{Accel: accel, Total: time.Since(start), QEMUStderr: strings.TrimSpace(stderr.String())}
	out.Boot = sw.boot()
	out.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	var logErr error
	if c.LogPath != "" {
		logErr = os.WriteFile(c.LogPath, log.Bytes(), 0o644)
	}
	out.Console, _ = ParseConsole(bytes.NewReader(log.Bytes()))
	// The guest sends files over ttyS1 when it has one, else over the
	// console; take them from either.
	if f, ferr := os.Open(dataLog); ferr == nil {
		d, _ := ParseConsole(f)
		_ = f.Close()
		out.Console.Merge(d)
	}
	switch {
	case out.TimedOut:
		err = nil // a timeout is an outcome the caller reads from out
	case err != nil && out.Console.Exited:
		err = nil // qemu's own status is moot once the guest has reported
	case err != nil:
		err = fmt.Errorf("qemu: %w: %s", err, out.QEMUStderr)
	}
	if err == nil {
		err = logErr
	}
	return out, err
}

// stampWriter records when the guest init first spoke.
type stampWriter struct {
	mu    sync.Mutex
	start time.Time
	at    time.Duration
	seen  bool
	tail  []byte
}

func (s *stampWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.seen {
		buf := append(s.tail, p...)
		if bytes.Contains(buf, []byte(Marker+" START")) {
			s.seen, s.at = true, time.Since(s.start)
		} else if n := len(Marker + " START"); len(buf) > n {
			s.tail = append(s.tail[:0], buf[len(buf)-n:]...)
		} else {
			s.tail = append(s.tail[:0], buf...)
		}
	}
	return len(p), nil
}

func (s *stampWriter) boot() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at
}

// frameFilter drops the DATA lines of file frames from a live console view.
type frameFilter struct {
	w   io.Writer
	buf []byte
}

func (f *frameFilter) Write(p []byte) (int, error) {
	f.buf = append(f.buf, p...)
	for {
		i := bytes.IndexByte(f.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := f.buf[:i+1]
		if !bytes.HasPrefix(line, []byte(Marker+" DATA")) {
			if _, err := f.w.Write(line); err != nil {
				return 0, err
			}
		}
		f.buf = f.buf[i+1:]
	}
}
