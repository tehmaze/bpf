package seccomp

import (
	"bufio"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// goldenPath holds libseccomp v2.5.5's resolution of every name in the
// kernel tables; gen.sh in testdata/syscalls regenerates it.
const goldenPath = "testdata/syscalls/libseccomp.golden"

func TestSyscallNumbers(t *testing.T) {
	tests := []struct {
		arch Arch
		name string
		nr   int32
	}{
		{ArchX86_64, "read", 0},
		{ArchX86_64, "write", 1},
		{ArchX32, "read", 0x40000000},
		{ArchI386, "read", 3},
		{ArchAARCH64, "read", 63},
		{ArchARM, "read", 3},
		{ArchRISCV64, "read", 63},
		{ArchRISCV64, "riscv_hwprobe", 258},
		{ArchARM, "cacheflush", 0xf0002},
	}
	for _, tt := range tests {
		t.Run(tt.arch.String()+"/"+tt.name, func(t *testing.T) {
			nr, ok := tt.arch.Syscall(tt.name)
			if !ok {
				t.Fatalf("Syscall(%q) not found", tt.name)
			}
			if nr != tt.nr {
				t.Errorf("Syscall(%q) = %#x, want %#x", tt.name, nr, tt.nr)
			}
		})
	}
}

func TestSyscallNameRoundTrip(t *testing.T) {
	for _, a := range Arches() {
		n := 0
		for name, nr := range a.Syscalls() {
			n++
			if got, ok := a.Syscall(name); !ok || got != nr {
				t.Fatalf("%v: Syscall(%q) = %d, %v; want %d", a, name, got, ok, nr)
			}
			back, ok := a.SyscallName(nr)
			if !ok {
				t.Fatalf("%v: SyscallName(%d) not found for %q", a, nr, name)
			}
			if got, ok := a.Syscall(back); !ok || got != nr {
				t.Fatalf("%v: SyscallName(%d) = %q, which resolves to %d, %v", a, nr, back, got, ok)
			}
		}
		if n == 0 {
			t.Errorf("%v: no system calls", a)
		}
		if _, ok := a.Syscall("no_such_syscall"); ok {
			t.Errorf("%v: resolved an unknown name", a)
		}
		if _, ok := a.SyscallName(-1); ok {
			t.Errorf("%v: resolved number -1", a)
		}
	}
}

func TestSyscallsOrdered(t *testing.T) {
	for _, a := range Arches() {
		var prevNR int32 = -1
		var prevName string
		for name, nr := range a.Syscalls() {
			if nr < prevNR || (nr == prevNR && name < prevName) {
				t.Fatalf("%v: %q (%d) out of order after %q (%d)", a, name, nr, prevName, prevNR)
			}
			prevNR, prevName = nr, name
		}
	}
}

func TestSyscallsEarlyStop(t *testing.T) {
	n := 0
	for range ArchX86_64.Syscalls() {
		n++
		if n == 3 {
			break
		}
	}
	if n != 3 {
		t.Fatalf("yielded %d entries, want 3", n)
	}
}

// readGolden parses "arch name nr" lines.
func readGolden(t *testing.T) map[Arch]map[string]int32 {
	t.Helper()
	f, err := os.Open(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	golden := make(map[Arch]map[string]int32)
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 {
			t.Fatalf("%s:%d: want 3 fields, got %d", goldenPath, line, len(fields))
		}
		a, err := ParseArch(fields[0])
		if err != nil {
			t.Fatalf("%s:%d: %v", goldenPath, line, err)
		}
		nr, err := strconv.ParseInt(fields[2], 10, 32)
		if err != nil {
			t.Fatalf("%s:%d: %v", goldenPath, line, err)
		}
		if golden[a] == nil {
			golden[a] = make(map[string]int32)
		}
		golden[a][fields[1]] = int32(nr)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return golden
}

// TestLibseccompCrossCheck compares every table with libseccomp. A name both
// know must have the same number. Names only one side knows are logged, not
// failed: libseccomp 2.5.5 predates some v6.12 calls.
func TestLibseccompCrossCheck(t *testing.T) {
	golden := readGolden(t)
	for _, a := range Arches() {
		t.Run(a.String(), func(t *testing.T) {
			ours := make(map[string]int32)
			for name, nr := range a.Syscalls() {
				ours[name] = nr
			}
			theirs := golden[a]
			if len(theirs) == 0 {
				t.Fatalf("no libseccomp entries for %v", a)
			}

			var both, onlyOurs, onlyTheirs []string
			mismatches := 0
			for name, nr := range ours {
				want, ok := theirs[name]
				if !ok {
					onlyOurs = append(onlyOurs, name)
					continue
				}
				both = append(both, name)
				if nr != want {
					mismatches++
					t.Errorf("%s: ours %d (%#x), libseccomp %d (%#x)", name, nr, nr, want, want)
				}
			}
			for name := range theirs {
				if _, ok := ours[name]; !ok {
					onlyTheirs = append(onlyTheirs, name)
				}
			}
			slices.Sort(onlyOurs)
			slices.Sort(onlyTheirs)
			t.Logf("%v: %d ours, %d libseccomp, %d shared, %d mismatches; only ours %d, only libseccomp %d",
				a, len(ours), len(theirs), len(both), mismatches, len(onlyOurs), len(onlyTheirs))
			t.Logf("%v only in ours: %s", a, strings.Join(onlyOurs, " "))
			t.Logf("%v only in libseccomp: %s", a, strings.Join(onlyTheirs, " "))
		})
	}
}
