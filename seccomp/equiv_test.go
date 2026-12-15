package seccomp

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

func equivVersions() []bpf.KernelVersion {
	vs := []bpf.KernelVersion{{}, {Major: 2, Minor: 6}, {Major: 3, Minor: 4}, {Major: 3, Minor: 5}, {Major: 4, Minor: 13}, {Major: 4, Minor: 14}, {Major: 4, Minor: 18}, {Major: 4, Minor: 19}, {Major: 4, Minor: 20}}
	for m := uint16(0); m <= 19; m++ {
		vs = append(vs, bpf.KernelVersion{Major: 5, Minor: m})
	}
	for m := uint16(0); m <= 19; m++ {
		vs = append(vs, bpf.KernelVersion{Major: 6, Minor: m})
	}
	for m := uint16(0); m <= 3; m++ {
		vs = append(vs, bpf.KernelVersion{Major: 7, Minor: m})
	}
	return append(vs, bpf.KernelVersion{Major: 7, Minor: 4}, bpf.KernelVersion{Major: 9, Minor: 0})
}

func equivDump() string {
	var b strings.Builder
	for _, a := range Arches() {
		for name, nr := range a.Syscalls() {
			v, ok := a.SyscallSince(name)
			fmt.Fprintf(&b, "since %v %s %d %v %v\n", a, name, nr, v, ok)
		}
		for _, name := range []string{"", "nope", "READ"} {
			v, ok := a.SyscallSince(name)
			fmt.Fprintf(&b, "since %v %q %v %v\n", a, name, v, ok)
		}
	}
	fmt.Fprintf(&b, "baseline %v\n", SyscallBaseline)
	acts := []Action{ActAllow, ActKillThread, ActTrap, ActErrno(7), ActTrace(2), ActKillProcess, ActLog, ActNotify}
	for _, v := range equivVersions() {
		for _, a := range Arches() {
			h := sha256.New()
			n := 0
			for name, nr := range a.SyscallsAt(v) {
				fmt.Fprintf(h, "%s %d\n", name, nr)
				n++
			}
			fmt.Fprintf(&b, "at v=%v %v n=%d sha256=%x\n", v, a, n, h.Sum(nil))
			h = sha256.New()
			for name := range a.Syscalls() {
				fmt.Fprintf(h, "%s %v\n", name, a.syscallExistsAt(name, v))
			}
			fmt.Fprintf(&b, "exists v=%v %v sha256=%x\n", v, a, h.Sum(nil))
		}
		for _, act := range acts {
			_, err := (&Policy{DefaultAction: act, Arches: []Arch{ArchX86_64}}).CompileWith(CompileOptions{Kernel: v})
			_, err2 := (&Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "read", Action: act}}}).CompileWith(CompileOptions{Kernel: v, ActionFallback: FallbackDowngrade})
			fmt.Fprintf(&b, "compile v=%v %v err=%v downgrade=%v\n", v, act, err, err2)
		}
	}
	for _, act := range acts {
		fmt.Fprintf(&b, "action %v %v\n", act, ActionSince(act))
	}
	return b.String()
}

func TestEquivalenceWithOldTables(t *testing.T) {
	const path = "testdata/equiv/seccomp.golden"
	got := equivDump()
	if os.Getenv("EQUIV_WRITE") != "" {
		if err := os.MkdirAll("testdata/equiv", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := range min(len(gl), len(wl)) {
			if gl[i] != wl[i] {
				t.Fatalf("line %d differs:\n got %s\nwant %s", i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("length differs: %d lines, want %d", len(gl), len(wl))
	}
}
