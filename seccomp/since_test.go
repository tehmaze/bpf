package seccomp

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

func kv(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }

// knownSince lists introduction releases taken from the kernel's release
// notes. A call missing from an architecture's table is skipped for it.
var knownSince = []struct {
	name   string
	since  bpf.KernelVersion
	arches []Arch // nil means x86_64 and aarch64
}{
	{"io_uring_setup", kv(5, 1), nil},
	{"pidfd_send_signal", kv(5, 1), nil},
	{"open_tree", kv(5, 2), nil},
	{"fsopen", kv(5, 2), nil},
	{"clone3", kv(5, 3), nil},
	{"pidfd_open", kv(5, 3), nil},
	{"openat2", kv(5, 6), nil},
	{"pidfd_getfd", kv(5, 6), nil},
	{"faccessat2", kv(5, 8), nil},
	{"close_range", kv(5, 9), nil},
	{"process_madvise", kv(5, 10), nil},
	{"epoll_pwait2", kv(5, 11), nil},
	{"mount_setattr", kv(5, 12), nil},
	{"landlock_create_ruleset", kv(5, 13), nil},
	{"memfd_secret", kv(5, 14), nil},
	{"process_mrelease", kv(5, 15), nil},
	{"futex_waitv", kv(5, 16), nil},
	{"set_mempolicy_home_node", kv(5, 17), nil},
	{"cachestat", kv(6, 5), nil},
	{"fchmodat2", kv(6, 6), nil},
	{"map_shadow_stack", kv(6, 6), []Arch{ArchX86_64}},
	{"futex_wake", kv(6, 7), nil},
	{"statmount", kv(6, 8), nil},
	{"listmount", kv(6, 8), nil},
	{"lsm_get_self_attr", kv(6, 8), nil},
	{"mseal", kv(6, 10), nil},
	{"uretprobe", kv(6, 11), []Arch{ArchX86_64}},
	// Other architectures pick calls up later than x86.
	{"map_shadow_stack", kv(6, 7), []Arch{ArchAARCH64, ArchRISCV64}},
	{"riscv_hwprobe", kv(6, 4), []Arch{ArchRISCV64}},
	{"kexec_file_load", kv(5, 0), []Arch{ArchAARCH64, ArchRISCV64}},
}

func TestSyscallSinceKnown(t *testing.T) {
	for _, tt := range knownSince {
		arches := tt.arches
		if arches == nil {
			arches = []Arch{ArchX86_64, ArchAARCH64}
		}
		for _, a := range arches {
			t.Run(a.String()+"/"+tt.name, func(t *testing.T) {
				got, ok := a.SyscallSince(tt.name)
				if !ok {
					t.Fatalf("SyscallSince(%q) not found", tt.name)
				}
				if got != tt.since {
					t.Errorf("SyscallSince(%q) = %v, want %v", tt.name, got, tt.since)
				}
			})
		}
	}
}

func TestSyscallSinceBaselineAndUnknown(t *testing.T) {
	for _, a := range Arches() {
		if v, ok := a.SyscallSince("read"); !ok || v != SyscallBaseline {
			t.Errorf("%v: SyscallSince(read) = %v, %v; want baseline", a, v, ok)
		}
		for _, name := range []string{"", "no_such_syscall", "READ"} {
			if v, ok := a.SyscallSince(name); ok {
				t.Errorf("%v: SyscallSince(%q) = %v, true; want false", a, name, v)
			}
		}
	}
	// uretprobe is x86_64 only.
	if _, ok := ArchAARCH64.SyscallSince("uretprobe"); ok {
		t.Error("aarch64 has no uretprobe")
	}
	if got, want := SyscallBaseline, kv(4, 19); got != want {
		t.Errorf("SyscallBaseline = %v, want %v", got, want)
	}
}

func TestSyscallSinceEveryName(t *testing.T) {
	for _, a := range Arches() {
		for name := range a.Syscalls() {
			v, ok := a.SyscallSince(name)
			if !ok {
				t.Errorf("%v: %s has no since value", a, name)
			}
			if v.Compare(SyscallBaseline) < 0 {
				t.Errorf("%v: %s since %v is older than the baseline", a, name, v)
			}
		}
		for name := range sinceTables[a] {
			if _, ok := a.Syscall(name); !ok {
				t.Errorf("%v: since table names %s, which is not in the syscall table", a, name)
			}
		}
	}
}

func TestSyscallsAtNesting(t *testing.T) {
	for _, a := range Arches() {
		set := func(k bpf.KernelVersion) map[string]int32 {
			m := map[string]int32{}
			for n, nr := range a.SyscallsAt(k) {
				m[n] = nr
			}
			return m
		}
		old, mid, latest := set(kv(4, 19)), set(kv(6, 1)), set(bpf.KernelVersion{})
		for n, nr := range old {
			if mid[n] != nr {
				t.Errorf("%v: %s in 4.19 but not in 6.1", a, n)
			}
		}
		for n, nr := range mid {
			if latest[n] != nr {
				t.Errorf("%v: %s in 6.1 but not in latest", a, n)
			}
		}
		if len(old) >= len(mid) || len(mid) >= len(latest) {
			t.Errorf("%v: sizes 4.19=%d 6.1=%d latest=%d are not strictly increasing", a, len(old), len(mid), len(latest))
		}
		// Latest equals Syscalls, in the same order.
		var want, got []string
		for n, nr := range a.Syscalls() {
			want = append(want, n+"="+strconv.Itoa(int(nr)))
		}
		for n, nr := range a.SyscallsAt(bpf.KernelVersion{}) {
			got = append(got, n+"="+strconv.Itoa(int(nr)))
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%v: SyscallsAt(zero) differs from Syscalls()", a)
		}
		// A call is present exactly from its introduction.
		for n := range sinceTables[a] {
			v, _ := a.SyscallSince(n)
			before := kv(v.Major, v.Minor-1)
			if v.Minor == 0 {
				before = kv(v.Major-1, 20)
			}
			if _, ok := set(before)[n]; ok {
				t.Errorf("%v: %s present in %v, before its introduction %v", a, n, before, v)
			}
			if _, ok := set(v)[n]; !ok {
				t.Errorf("%v: %s missing in %v, its introduction", a, n, v)
			}
		}
		// Early exit of the iterator.
		n := 0
		for range a.SyscallsAt(kv(5, 0)) {
			if n++; n == 3 {
				break
			}
		}
	}
}

// TestHistoryNumbers checks the committed history files against the tables:
// every call has the number it has in v6.12, which is what the tables hold,
// because syscall numbers are ABI-stable.
func TestHistoryNumbers(t *testing.T) {
	files := map[Arch]string{
		ArchX86_64: "x86_64", ArchX32: "x32", ArchI386: "i386",
		ArchAARCH64: "aarch64", ArchARM: "arm", ArchRISCV64: "riscv64",
	}
	for a, file := range files {
		t.Run(file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", "syscalls", "history", file+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			seen := 0
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if strings.HasPrefix(sc.Text(), "#") {
					continue
				}
				fld := strings.Fields(sc.Text())
				if len(fld) != 3 {
					t.Fatalf("bad line %q", sc.Text())
				}
				nr, err := strconv.ParseInt(fld[1], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				got, ok := a.Syscall(fld[0])
				if !ok || int64(got) != nr {
					t.Errorf("%s: history has %d, table has %d (present %v)", fld[0], nr, got, ok)
				}
				first, _, _ := strings.Cut(fld[2], "-")
				v, _ := a.SyscallSince(fld[0])
				if want := strings.TrimPrefix(first, "v"); want != "4.19" && v.String() != want {
					t.Errorf("%s: history says first release %s, SyscallSince says %v", fld[0], want, v)
				}
				seen++
			}
			n := 0
			for range a.Syscalls() {
				n++
			}
			if seen != n {
				t.Errorf("history has %d calls, table has %d", seen, n)
			}
		})
	}
}
