package policy

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// TestConstantsMatchTable checks that the generated Go tables are what
// testdata/uapi/consts.tsv and widths.tsv say, so that a regeneration that
// was not committed shows.
func TestConstantsMatchTable(t *testing.T) {
	f, err := os.Open("../testdata/uapi/consts.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	arches := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32, seccomp.ArchI386, seccomp.ArchARM, seccomp.ArchAARCH64, seccomp.ArchRISCV64}

	rows := 0
	sc := bufio.NewScanner(f)

	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "name\t") {
			continue
		}

		cols := strings.Split(line, "\t")
		if len(cols) != 7 {
			t.Fatalf("row %q", line)
		}

		rows++

		for i, a := range arches {
			got, ok := Constant(cols[0], a)

			if cols[i+1] == "-" {
				if ok {
					t.Errorf("%s on %s: the table has no value, Go has %#x", cols[0], a, got)
				}

				continue
			}

			want, err := strconv.ParseUint(cols[i+1], 0, 64)
			if err != nil {
				t.Fatal(err)
			}

			if !ok || got != want {
				t.Errorf("%s on %s = %#x (%v), the table says %#x", cols[0], a, got, ok, want)
			}
		}
	}

	if rows != len(uapiConsts) {
		t.Errorf("%d rows in consts.tsv, %d constants in the Go table", rows, len(uapiConsts))
	}

	if !slices.IsSorted(ConstantNames()) {
		t.Error("the constants are not sorted: lookup would fail")
	}

	w, err := os.ReadFile("../testdata/uapi/widths.tsv")
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(w)), "\n")
	if len(lines) != len(argWidths) {
		t.Errorf("%d rows in widths.tsv, %d in the Go table", len(lines), len(argWidths))
	}

	for _, line := range lines {
		name, ws, _ := strings.Cut(line, "\t")

		var want []uint8

		for _, s := range strings.Fields(ws) {
			n, _ := strconv.Atoi(s)
			want = append(want, uint8(n))
		}

		if got := argWidths[name]; !slices.Equal(got, want) {
			t.Errorf("%s: widths %v, widths.tsv says %v", name, got, want)
		}
	}
}

// goDiffs are the constants on which the tables of package syscall differ
// from the kernel's uapi headers, and why. Package syscall takes its values
// from the headers of the C library of the day, with the settings of a user
// program.
var goDiffs = map[string]string{
	"AF_MAX":      "package syscall has an older snapshot of the kernel's headers; the number is the first unused family",
	"MS_RMT_MASK": "the mask grew a bit (MS_LAZYTIME) after package syscall's snapshot",
	"F_GETLK":     "package syscall takes the 64-bit lock calls on 32-bit ABIs, F_GETLK64 and the like; the kernel's F_GETLK of those ABIs is the 32-bit one",
	"F_SETLK":     "as F_GETLK",
	"F_SETLKW":    "as F_GETLK",
	"O_LARGEFILE": "0 in a C library for a 64-bit ABI, where every file is large; the kernel's flag is what a filter sees",
	"O_SYNC":      "package syscall's arm table has an older value; the kernel's O_SYNC is __O_SYNC|O_DSYNC on every ABI",
	"O_TMPFILE":   "package syscall's arm64 value was made with the O_DIRECTORY of another architecture; arm64 has 0x4000 for it",
}

// TestConstantsAgainstGo is oracle 6 for the constants: every constant that
// package syscall has for a Linux ABI has the value the generated table has,
// except the ones in goDiffs. Package syscall's tables come from a different
// pipeline (mkerrors.sh over the headers of a C library), so an agreement is
// evidence for both. x32 has no table there and shares the values of x86_64.
func TestConstantsAgainstGo(t *testing.T) {
	re := regexp.MustCompile(`^\s+([A-Z][A-Z0-9_]*)\s*=\s*(-?(?:0x[0-9a-f]+|\d+))\s*$`)

	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skipf("no go command to find package syscall: %v", err)
	}

	goroot := strings.TrimSpace(string(out))

	files := []struct {
		goarch string
		arch   seccomp.Arch
	}{
		{"amd64", seccomp.ArchX86_64},
		{"386", seccomp.ArchI386},
		{"arm", seccomp.ArchARM},
		{"arm64", seccomp.ArchAARCH64},
		{"riscv64", seccomp.ArchRISCV64},
	}

	for _, tc := range files {
		t.Run(tc.goarch, func(t *testing.T) {
			f, err := os.Open(filepath.Join(goroot, "src", "syscall", "zerrors_linux_"+tc.goarch+".go"))
			if err != nil {
				t.Skipf("package syscall's sources are not available: %v", err)
			}
			defer func() { _ = f.Close() }()

			compared := 0
			sc := bufio.NewScanner(f)

			for sc.Scan() {
				m := re.FindStringSubmatch(sc.Text())
				if m == nil {
					continue
				}

				ours, ok := Constant(m[1], tc.arch)
				if !ok {
					continue
				}

				v, err := strconv.ParseInt(m[2], 0, 64)
				if err != nil {
					u, _ := strconv.ParseUint(m[2], 0, 64)
					v = int64(u)
				}

				compared++

				if ours != uint64(v) {
					if _, known := goDiffs[m[1]]; !known {
						t.Errorf("%s: %s = %#x here, %#x in package syscall", tc.arch, m[1], ours, uint64(v))
					}
				}
			}

			if compared < 200 {
				t.Errorf("only %d constants compared", compared)
			}

			t.Logf("%d constants of package syscall agree with the table (%d known differences)", compared, len(goDiffs))
		})
	}

	// x32 runs the x86_64 headers with 32-bit pointers: the values agree,
	// except the ones that depend on the word size.
	wordSize := []string{"F_GETLK64", "F_SETLK64", "F_SETLKW64", "PR_SET_PTRACER_ANY"}

	for _, name := range ConstantNames() {
		x64, ok64 := Constant(name, seccomp.ArchX86_64)
		x32, ok32 := Constant(name, seccomp.ArchX32)

		if (ok64 != ok32 || x64 != x32) && !slices.Contains(wordSize, name) {
			t.Errorf("%s: x86_64 %#x (%v), x32 %#x (%v)", name, x64, ok64, x32, ok32)
		}
	}
}

// TestConstantFacts spot-checks per-architecture values that the language
// relies on, against the kernel headers as a person reads them.
func TestConstantFacts(t *testing.T) {
	type fact struct {
		name string
		arch seccomp.Arch
		want uint64
	}

	for _, f := range []fact{
		// The example of the specification: O_DIRECTORY and O_DIRECT swap
		// between the generic and the x86 and riscv layouts.
		{"O_DIRECTORY", seccomp.ArchX86_64, 0x10000},
		{"O_DIRECTORY", seccomp.ArchRISCV64, 0x10000},
		{"O_DIRECTORY", seccomp.ArchI386, 0x10000},
		{"O_DIRECTORY", seccomp.ArchAARCH64, 0x4000},
		{"O_DIRECTORY", seccomp.ArchARM, 0x4000},
		{"O_DIRECT", seccomp.ArchX86_64, 0x4000},
		{"O_DIRECT", seccomp.ArchAARCH64, 0x10000},
		{"O_NOFOLLOW", seccomp.ArchX86_64, 0x20000},
		{"O_NOFOLLOW", seccomp.ArchAARCH64, 0x8000},
		{"O_CLOEXEC", seccomp.ArchX86_64, 0x80000},
		{"O_CREAT", seccomp.ArchARM, 0x40},
		{"O_NONBLOCK", seccomp.ArchAARCH64, 0x800},
		// Families and the rest are the same everywhere.
		{"AF_UNIX", seccomp.ArchARM, 1},
		{"AF_INET", seccomp.ArchX86_64, 2},
		{"AF_INET6", seccomp.ArchRISCV64, 10},
		{"AF_NETLINK", seccomp.ArchAARCH64, 16},
		{"AF_PACKET", seccomp.ArchX86_64, 17},
		{"SOCK_STREAM", seccomp.ArchX86_64, 1},
		{"SOCK_RAW", seccomp.ArchARM, 3},
		{"SOCK_CLOEXEC", seccomp.ArchX86_64, 0x80000},
		{"SOCK_NONBLOCK", seccomp.ArchAARCH64, 0x800},
		{"IPPROTO_TCP", seccomp.ArchX86_64, 6},
		{"IPPROTO_RAW", seccomp.ArchX86_64, 255},
		{"CLONE_NEWNS", seccomp.ArchX86_64, 0x20000},
		{"CLONE_NEWUSER", seccomp.ArchAARCH64, 0x10000000},
		{"CLONE_NEWTIME", seccomp.ArchX86_64, 0x80},
		{"CLONE_CLEAR_SIGHAND", seccomp.ArchX86_64, 1 << 32},
		{"PROT_EXEC", seccomp.ArchX86_64, 4},
		{"PROT_WRITE", seccomp.ArchARM, 2},
		{"MAP_ANONYMOUS", seccomp.ArchRISCV64, 0x20},
		{"MAP_32BIT", seccomp.ArchX86_64, 0x40},
		{"PR_SET_NO_NEW_PRIVS", seccomp.ArchX86_64, 38},
		{"PER_LINUX", seccomp.ArchX86_64, 0},
		{"PER_LINUX32", seccomp.ArchX86_64, 8},
		{"READ_IMPLIES_EXEC", seccomp.ArchX86_64, 0x400000},
		{"F_GETFL", seccomp.ArchX86_64, 3},
		{"F_GETLK", seccomp.ArchX86_64, 5},
		{"F_GETLK", seccomp.ArchI386, 5},
		{"MADV_DONTNEED", seccomp.ArchX86_64, 4},
		{"FUTEX_WAIT", seccomp.ArchX86_64, 0},
		{"FUTEX_PRIVATE_FLAG", seccomp.ArchX86_64, 128},
		{"S_ISUID", seccomp.ArchX86_64, 0o4000},
		{"S_ISGID", seccomp.ArchAARCH64, 0o2000},
		{"S_IFMT", seccomp.ArchX86_64, 0o170000},
		{"SCHED_FIFO", seccomp.ArchX86_64, 1},
		{"SCHED_RR", seccomp.ArchX86_64, 2},
		{"SHM_EXEC", seccomp.ArchX86_64, 0o100000},
		{"AT_FDCWD", seccomp.ArchX86_64, ^uint64(99)},
		{"AT_FDCWD", seccomp.ArchARM, ^uint64(99)},
		{"AT_SYMLINK_NOFOLLOW", seccomp.ArchX86_64, 0x100},
	} {
		got, ok := Constant(f.name, f.arch)
		if !ok || got != f.want {
			t.Errorf("%s on %s = %#x (%v), want %#x", f.name, f.arch, got, ok, f.want)
		}
	}

	// A constant that exists on some architectures only.
	if _, ok := Constant("MAP_32BIT", seccomp.ArchAARCH64); ok {
		t.Error("MAP_32BIT is x86 only")
	}

	if _, ok := Constant("NO_SUCH_CONSTANT", seccomp.ArchX86_64); ok {
		t.Error("an unknown constant resolved")
	}

	// The families the specification lists are all there.
	for _, prefix := range []string{"AF_", "SOCK_", "IPPROTO_", "O_", "AT_", "CLONE_", "PROT_", "MAP_", "PR_", "PER_", "F_", "MADV_", "FUTEX_", "S_I"} {
		n := 0

		for _, name := range ConstantNames() {
			if strings.HasPrefix(name, prefix) {
				n++
			}
		}

		if n == 0 {
			t.Errorf("no constants with the prefix %s", prefix)
		}
	}
}

// TestWidthTable checks the table of declared argument widths against what
// is known about the calls the language is used on, and that it covers the
// system call tables of every architecture but for the calls that have no
// prototype of the kernel to read.
func TestWidthTable(t *testing.T) {
	for _, f := range []struct {
		call   string
		widths []uint8
	}{
		{"socket", []uint8{32, 32, 32}},
		{"socketpair", []uint8{32, 32, 32, 64}},
		{"personality", []uint8{32}},
		{"clone", []uint8{64, 64, 64, 64, 64}},
		{"unshare", []uint8{64}},
		{"setns", []uint8{32, 32}},
		{"openat", []uint8{32, 64, 32, 32}},
		{"mmap", []uint8{64, 64, 64, 64, 64, 64}},
		{"mprotect", []uint8{64, 64, 64}},
		{"pkey_mprotect", []uint8{64, 64, 64, 32}},
		{"shmat", []uint8{32, 64, 32}},
		{"sched_setscheduler", []uint8{32, 32, 64}},
		{"chmod", []uint8{64, 32}},
		{"fchmod", []uint8{32, 32}},
		{"mkdir", []uint8{64, 32}},
		{"prctl", []uint8{32, 64, 64, 64, 64}},
		{"read", []uint8{32, 64, 64}},
		{"ioctl", []uint8{32, 32, 64}},
		{"ipc", []uint8{32, 32, 64, 64, 64, 64}},
		{"umount2", []uint8{64, 32}},
		{"clock_gettime64", []uint8{32, 64}},
	} {
		if got := argWidths[f.call]; !slices.Equal(got, f.widths) {
			t.Errorf("%s: widths %v, want %v", f.call, got, f.widths)
		}
	}

	if w, ok := ArgWidth("socket", 0); !ok || w != 32 {
		t.Errorf("ArgWidth(socket, 0) = %d, %v", w, ok)
	}

	if _, ok := ArgWidth("socket", 3); ok {
		t.Error("socket has three arguments")
	}

	// Calls with no prototype in include/linux/syscalls.h to read: removed
	// from the kernel long ago, never implemented there, or private to an
	// architecture.
	noPrototype := []string{
		"create_module", "get_kernel_syms", "query_module", "nfsservctl", "getpmsg", "putpmsg", "afs_syscall", "tuxcall",
		"security", "lookup_dcookie", "epoll_ctl_old", "epoll_wait_old", "vserver", "break", "oldstat", "oldfstat",
		"stty", "gtty", "ftime", "prof", "lock", "mpx", "ulimit", "oldolduname", "oldlstat", "readdir", "profil", "idle",
		"vm86old", "bdflush", "vm86", "arm_fadvise64_64", "arm_sync_file_range", "breakpoint", "usr26", "usr32",
		"set_tls", "get_tls",
	}

	for _, a := range seccomp.Arches() {
		for name := range a.Syscalls() {
			if _, ok := argWidths[name]; !ok && !slices.Contains(noPrototype, name) {
				t.Errorf("%s: %s has no entry in the width table", a, name)
			}
		}
	}

	// Calls the table says nothing about are compared as 64 bits.
	if w, known, _ := declaredWidth("create_module", 0); known || w != 64 {
		t.Errorf("create_module: %d, %v", w, known)
	}
}
