package vmrun

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestQEMUArgs(t *testing.T) {
	args := QEMUArgs(Config{Kernel: "/k/vmlinuz", CPUs: 4, Memory: "2G"}, "tcg", "/tmp/i.cpio", "/tmp/a,b/data.log")
	line := strings.Join(args, " ")
	for _, want := range []string{
		"-machine q35,accel=tcg", "-cpu max", "-m 2G", "-smp 4", "-serial stdio",
		"-no-reboot", "-kernel /k/vmlinuz", "-initrd /tmp/i.cpio", "console=ttyS0", "panic=-1", "rdinit=/init",
		"-serial file:/tmp/a,,b/data.log",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("args lack %q: %s", want, line)
		}
	}
	kvm := strings.Join(QEMUArgs(Config{Kernel: "k"}, "kvm", "i", ""), " ")
	if strings.Count(kvm, "-serial") != 1 {
		t.Errorf("args without a data file have a second serial port: %s", kvm)
	}
	if !strings.Contains(kvm, "-cpu host") || !strings.Contains(kvm, "accel=kvm") || !strings.Contains(kvm, "-m 1G") || !strings.Contains(kvm, "-smp 2") {
		t.Errorf("kvm args = %s", kvm)
	}
}

// TestQEMUArgsAMD64Pinned fixes the amd64 command line exactly: a change to it
// changes every loadcheck result, so it must be deliberate.
func TestQEMUArgsAMD64Pinned(t *testing.T) {
	c := Config{Kernel: "/k/bzImage", Memory: "2G", CPUs: 3}
	tests := []struct {
		name string
		cfg  Config
		acc  string
		data string
		want string
	}{
		{"tcg with data", c, "tcg", "/tmp/data.log", "-machine q35,accel=tcg -cpu max -m 2G -smp 3 -display none -monitor none -serial stdio -no-reboot -kernel /k/bzImage -initrd /tmp/i.cpio -append console=ttyS0 loglevel=4 panic=-1 rdinit=/init -serial file:/tmp/data.log"},
		{"kvm without data", c, "kvm", "", "-machine q35,accel=kvm -cpu host -m 2G -smp 3 -display none -monitor none -serial stdio -no-reboot -kernel /k/bzImage -initrd /tmp/i.cpio -append console=ttyS0 loglevel=4 panic=-1 rdinit=/init"},
		{"defaults", Config{Kernel: "k", Arch: "amd64"}, "tcg", "", "-machine q35,accel=tcg -cpu max -m 1G -smp 2 -display none -monitor none -serial stdio -no-reboot -kernel k -initrd /tmp/i.cpio -append console=ttyS0 loglevel=4 panic=-1 rdinit=/init"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(QEMUArgs(tt.cfg, tt.acc, "/tmp/i.cpio", tt.data), " "); got != tt.want {
				t.Errorf("args =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestQEMUArgsARM64(t *testing.T) {
	c := Config{Arch: "arm64", Kernel: "/k/Image", Memory: "3G", CPUs: 2}
	tests := []struct {
		accel, want string
	}{
		{"hvf", "-machine virt,accel=hvf -cpu host -m 3G -smp 2 -display none -monitor none -serial stdio -no-reboot -kernel /k/Image -initrd /tmp/i.cpio -append console=ttyAMA0 loglevel=4 panic=-1 rdinit=/init"},
		{"kvm", "-machine virt,accel=kvm -cpu host -m 3G -smp 2 -display none -monitor none -serial stdio -no-reboot -kernel /k/Image -initrd /tmp/i.cpio -append console=ttyAMA0 loglevel=4 panic=-1 rdinit=/init"},
		{"tcg", "-machine virt,accel=tcg -cpu max -m 3G -smp 2 -display none -monitor none -serial stdio -no-reboot -kernel /k/Image -initrd /tmp/i.cpio -append console=ttyAMA0 loglevel=4 panic=-1 rdinit=/init"},
	}
	for _, tt := range tests {
		t.Run(tt.accel, func(t *testing.T) {
			// A data file is ignored: the PL011 console is the only serial port.
			if got := strings.Join(QEMUArgs(c, tt.accel, "/tmp/i.cpio", "/tmp/data.log"), " "); got != tt.want {
				t.Errorf("args =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestQEMUArgsCmdline(t *testing.T) {
	extra := []string{"lsm=lockdown,bpf", "foo=1"}
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"amd64", Config{Kernel: "k", Cmdline: extra}, "-append console=ttyS0 loglevel=4 panic=-1 rdinit=/init lsm=lockdown,bpf foo=1"},
		{"arm64", Config{Kernel: "k", Arch: "arm64", Cmdline: extra}, "-append console=ttyAMA0 loglevel=4 panic=-1 rdinit=/init lsm=lockdown,bpf foo=1"},
		{"amd64 none", Config{Kernel: "k", Cmdline: []string{}}, "-append console=ttyS0 loglevel=4 panic=-1 rdinit=/init"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := QEMUArgs(tt.cfg, "tcg", "/tmp/i.cpio", "")
			i := slices.Index(args, "-append")
			if i < 0 || i+1 >= len(args) {
				t.Fatalf("no -append in %v", args)
			}
			if got := args[i] + " " + args[i+1]; got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveAccel(t *testing.T) {
	for _, tt := range []struct {
		arch, accel, want string
		err               bool
	}{
		{"amd64", "tcg", "tcg", false},
		{"amd64", "kvm", "kvm", false},
		{"arm64", "hvf", "hvf", false},
		{"amd64", "hvf", "", true},
		{"arm64", "bogus", "", true},
	} {
		got, err := ResolveAccelFor(tt.arch, tt.accel)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ResolveAccelFor(%s, %s) = %q, %v", tt.arch, tt.accel, got, err)
		}
	}
	// Auto never fails: it falls back to TCG when the host cannot run the guest.
	for _, arch := range []string{"", "amd64", "arm64"} {
		for _, accel := range []string{"", "auto"} {
			got, err := ResolveAccelFor(arch, accel)
			if err != nil || (got != "tcg" && got != "kvm" && got != "hvf") {
				t.Errorf("ResolveAccelFor(%q, %q) = %q, %v", arch, accel, got, err)
			}
			if arch != "arm64" && got == "hvf" {
				t.Errorf("an %q guest resolved to hvf", arch)
			}
		}
	}
	// An empty arch is amd64, the default of Config.Arch: it resolves as
	// amd64 does, so that Run uses KVM where the progress line says so.
	for _, accel := range []string{"", "auto"} {
		empty, _ := ResolveAccelFor("", accel)
		amd64, _ := ResolveAccelFor("amd64", accel)
		if empty != amd64 {
			t.Errorf("ResolveAccelFor(\"\", %q) = %q, but %q for amd64", accel, empty, amd64)
		}
	}
	if got, err := ResolveAccel("tcg"); err != nil || got != "tcg" {
		t.Errorf("ResolveAccel(tcg) = %q, %v", got, err)
	}
}

func TestRunARM64UsesAarch64QEMU(t *testing.T) {
	var console bytes.Buffer
	console.WriteString(Marker + " START 6.12\n" + Marker + " EXIT 0 \n")
	qemu, argsFile := fakeQEMU(t, console.String(), "")
	cfg := testConfig(t, qemu)
	cfg.Arch = "arm64"
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(args), "virt,accel=tcg") || !strings.Contains(string(args), "console=ttyAMA0") {
		t.Errorf("qemu args = %s", args)
	}
	cfg.Arch = "riscv"
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Error("an unknown architecture ran")
	}
}

func TestFrameFilter(t *testing.T) {
	var out bytes.Buffer
	f := &frameFilter{w: &out}
	in := "boot\n" + Marker + " DATA AAAA\nline split " + "ac" + "ross writes\n" + Marker + " EXIT 0 \n"
	for i := 0; i < len(in); i += 7 { // arbitrary chunking
		_, _ = f.Write([]byte(in[i:min(i+7, len(in))]))
	}
	want := "boot\nline split across writes\n" + Marker + " EXIT 0 \n"
	if out.String() != want {
		t.Errorf("filtered = %q, want %q", out.String(), want)
	}
}

func TestStampWriter(t *testing.T) {
	s := &stampWriter{start: time.Now().Add(-3 * time.Second)}
	msg := "junk\n" + Marker + " START 6.1\n"
	for i := 0; i < len(msg); i++ { // marker split over many writes
		_, _ = s.Write([]byte{msg[i]})
	}
	if b := s.boot(); b < 3*time.Second || b > 10*time.Second {
		t.Errorf("boot = %v, want about 3s", b)
	}
	if (&stampWriter{}).boot() != 0 {
		t.Error("boot time without START")
	}
}

// fakeQEMU writes a shell script that stands in for qemu-system-x86_64: it
// records its arguments and prints a canned console.
func fakeQEMU(t *testing.T, console string, tail string) (qemu, argsFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	cfile := filepath.Join(dir, "console")
	if err := os.WriteFile(cfile, []byte(console), 0o644); err != nil {
		t.Fatal(err)
	}
	qemu = filepath.Join(dir, "qemu")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\ncat " + cfile + "\n" + tail
	if err := os.WriteFile(qemu, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return qemu, argsFile
}

func testConfig(t *testing.T, qemu string) Config {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return Config{
		QEMU:       qemu,
		Kernel:     write("vmlinuz", "k"),
		InitBinary: write("init", "i"),
		TestBinary: write("test", "t"),
		Args:       []string{"-test.v"},
		Files:      []string{"/tmp/r"},
		Accel:      "tcg",
		LogPath:    filepath.Join(dir, "console.log"),
	}
}

func TestRun(t *testing.T) {
	var console bytes.Buffer
	console.WriteString("[    0.0] Linux\n" + Marker + " START 6.1.194\nsome test output\n")
	_ = Frame(&console, "/tmp/r", []byte(`{"check":"a"}`+"\n"))
	console.WriteString(Marker + " EXIT 0 \n")
	qemu, argsFile := fakeQEMU(t, console.String(), "exit 1\n") // qemu's own status must not matter once the guest reported

	cfg := testConfig(t, qemu)
	var live bytes.Buffer
	cfg.Console = &live
	out, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := out.Console
	if !c.Started || c.Release != "6.1.194" || !c.Exited || c.ExitCode != 0 || string(c.Files["/tmp/r"]) != "{\"check\":\"a\"}\n" {
		t.Errorf("console = %+v", c)
	}
	if out.Accel != "tcg" || out.Total <= 0 || out.TimedOut {
		t.Errorf("outcome = %+v", out)
	}
	if strings.Contains(live.String(), "DATA") || !strings.Contains(live.String(), "some test output") {
		t.Errorf("live console = %q", live.String())
	}
	if log, _ := os.ReadFile(cfg.LogPath); !bytes.Contains(log, []byte("DATA")) {
		t.Error("log file lacks the raw console")
	}
	args, _ := os.ReadFile(argsFile)
	if !slices.Contains(strings.Fields(string(args)), "-no-reboot") {
		t.Errorf("qemu args = %s", args)
	}
}

// TestRunDataPort has the guest send its file over the second serial port
// while a kernel message breaks the copy on the console, as an RCU stall
// warning did on 6.1: the intact copy wins.
func TestRunDataPort(t *testing.T) {
	payload := []byte(strings.Repeat(`{"check":"a"}`+"\n", 20))
	var data bytes.Buffer
	_ = Frame(&data, "/tmp/r", payload)
	var frame bytes.Buffer
	_ = Frame(&frame, "/tmp/r", payload)
	lines := strings.SplitAfter(frame.String(), "\n")
	lines[3] = lines[3][:30] + "[  712.737528] rcu: INFO: rcu_preempt detected stalls\n" + lines[3][30:]
	console := Marker + " START 6.1.194\n" + strings.Join(lines, "") + Marker + " EXIT 0 \n"

	dir := t.TempDir()
	dfile := filepath.Join(dir, "data")
	if err := os.WriteFile(dfile, data.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	// Copy the frames to the file of the "-serial file:PATH" argument.
	tail := "prev=\nfor a; do\n  case \"$prev $a\" in \"-serial file:\"*) cat " + dfile + " > \"${a#file:}\";; esac\n  prev=$a\ndone\n"
	qemu, _ := fakeQEMU(t, console, tail)
	out, err := Run(context.Background(), testConfig(t, qemu))
	if err != nil {
		t.Fatal(err)
	}
	if c := out.Console; !bytes.Equal(c.Files["/tmp/r"], payload) || len(c.FileErrors) != 0 {
		t.Errorf("files %q, errors %v", c.Files["/tmp/r"], c.FileErrors)
	}

	// Without the second port the damage is reported.
	c, _ := ParseConsole(strings.NewReader(console))
	if c.FileErrors["/tmp/r"] == "" {
		t.Errorf("damaged console frame not reported: %+v", c)
	}
}

func TestConsoleMerge(t *testing.T) {
	c := &Console{Files: map[string][]byte{"a": []byte("1")}, FileErrors: map[string]string{"b": "bad", "c": "bad"}}
	c.Merge(&Console{Files: map[string][]byte{"b": []byte("2")}, FileErrors: map[string]string{"a": "worse", "d": "bad"}})
	c.Merge(nil)
	if string(c.Files["a"]) != "1" || string(c.Files["b"]) != "2" {
		t.Errorf("files = %q", c.Files)
	}
	want := map[string]string{"c": "bad", "d": "bad"}
	if len(c.FileErrors) != len(want) || c.FileErrors["c"] != "bad" || c.FileErrors["d"] != "bad" {
		t.Errorf("errors = %v, want %v", c.FileErrors, want)
	}
}

func TestRunGuestNeverReports(t *testing.T) {
	qemu, _ := fakeQEMU(t, "[ 0.0] Kernel panic - not syncing\n", "exit 1\n")
	out, err := Run(context.Background(), testConfig(t, qemu))
	if err == nil || !strings.Contains(err.Error(), "qemu") {
		t.Errorf("err = %v, want a qemu failure", err)
	}
	if out == nil || out.Console == nil || out.Console.Started {
		t.Errorf("outcome = %+v", out)
	}
}

func TestRunTimeout(t *testing.T) {
	qemu, _ := fakeQEMU(t, Marker+" START 1.0\n", "exec sleep 30\n")
	cfg := testConfig(t, qemu)
	cfg.Timeout = 300 * time.Millisecond
	start := time.Now()
	out, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("a timeout is an outcome, not an error: %v", err)
	}
	if !out.TimedOut || out.Console.Exited {
		t.Errorf("outcome = %+v", out)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("timeout took %v", time.Since(start))
	}
}

func TestRunErrors(t *testing.T) {
	cfg := testConfig(t, "/nonexistent/qemu")
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Error("missing qemu not reported")
	}
	cfg.Accel = "hvf"
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "hvf") {
		t.Errorf("bad accelerator: %v", err)
	}
	cfg.TestBinary = "/nonexistent"
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Error("missing test binary not reported")
	}
	cfg = testConfig(t, "q")
	cfg.InitBinary = "/nonexistent"
	if _, err := Run(context.Background(), cfg); err == nil {
		t.Error("missing init not reported")
	}
}
