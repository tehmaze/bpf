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
	args := QEMUArgs(Config{Kernel: "/k/vmlinuz", CPUs: 4, Memory: "2G"}, "tcg", "/tmp/i.cpio")
	line := strings.Join(args, " ")
	for _, want := range []string{
		"-machine q35,accel=tcg", "-cpu max", "-m 2G", "-smp 4", "-serial stdio",
		"-no-reboot", "-kernel /k/vmlinuz", "-initrd /tmp/i.cpio", "console=ttyS0", "panic=-1", "rdinit=/init",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("args lack %q: %s", want, line)
		}
	}
	kvm := strings.Join(QEMUArgs(Config{Kernel: "k"}, "kvm", "i"), " ")
	if !strings.Contains(kvm, "-cpu host") || !strings.Contains(kvm, "accel=kvm") || !strings.Contains(kvm, "-m 1G") || !strings.Contains(kvm, "-smp 2") {
		t.Errorf("kvm args = %s", kvm)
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
