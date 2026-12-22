package lint

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/kernel/symbols"
	"github.com/tehmaze/bpf/tetragon"
)

// probeNotes builds the data of a note section with a note of another owner and
// one per probe: provider, name and arguments.
func probeNotes(probes ...[3]string) []byte {
	var out []byte

	note := func(owner string, typ uint32, desc []byte) {
		name := append([]byte(owner), 0)

		for _, v := range []uint32{uint32(len(name)), uint32(len(desc)), typ} { //nolint:gosec // small.
			out = binary.LittleEndian.AppendUint32(out, v)
		}

		for _, b := range [][]byte{name, desc} {
			out = append(out, b...)
			for len(out)%4 != 0 {
				out = append(out, 0)
			}
		}
	}

	note("GNU", 3, []byte{1, 2, 3, 4, 5})

	for _, p := range probes {
		note("stapsdt", 3, append(make([]byte, 24), strings.Join(p[:], "\x00")+"\x00"...))
	}

	return out
}

// noteFile builds an ELF file that has nothing but a note section.
func noteFile(machine elf.Machine, notes []byte) []byte {
	const ehsize, shsize = 64, 64

	names := "\x00.notes\x00.shstrtab\x00"

	var out bytes.Buffer

	_ = binary.Write(&out, binary.LittleEndian, elf.Header64{
		Ident: [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:  uint16(elf.ET_DYN), Machine: uint16(machine), Version: 1,
		Shoff: uint64(ehsize + len(notes) + len(names)), Ehsize: ehsize, Shentsize: shsize, Shnum: 3, Shstrndx: 2, //nolint:gosec // small.
	})
	out.Write(notes)
	out.WriteString(names)

	for _, s := range []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_NOTE), Off: ehsize, Size: uint64(len(notes)), Addralign: 4},
		{Name: 8, Type: uint32(elf.SHT_STRTAB), Off: uint64(ehsize + len(notes)), Size: uint64(len(names)), Addralign: 1}, //nolint:gosec // small.
	} {
		_ = binary.Write(&out, binary.LittleEndian, s)
	}

	return out.Bytes()
}

func TestReadProbes(t *testing.T) {
	data := noteFile(elf.EM_AARCH64, probeNotes([3]string{"app", "request", "-4@w1 8@[sp, 16]"}, [3]string{"app", "none", ""}))

	arch, got, err := readProbes(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	want := []probeSite{{"app", "request", "-4@w1 8@[sp, 16]"}, {"app", "none", ""}}
	if arch != "arm64" || !reflect.DeepEqual(got, want) {
		t.Errorf("arch %s, probes %v, want %v", arch, got, want)
	}

	notes := probeNotes([3]string{"app", "request", ""})
	for _, n := range []int{3, 11, 20, len(notes) - 4} {
		if _, _, err := readProbes(bytes.NewReader(noteFile(elf.EM_X86_64, notes[:n]))); err == nil {
			t.Errorf("%d of %d bytes of notes: no error", n, len(notes))
		}
	}

	if _, _, err := readProbes(strings.NewReader("#!/bin/sh\n")); err == nil {
		t.Error("a script: no error")
	}
}

func FuzzReadProbes(f *testing.F) {
	f.Add(noteFile(elf.EM_X86_64, probeNotes([3]string{"app", "request", "-4@%eax 8@16(%rsp)"})))
	f.Add(noteFile(elf.EM_AARCH64, probeNotes([3]string{"app", "request", "-4@w1 8@[sp, 16]"}, [3]string{"", "", ""})))

	f.Fuzz(func(_ *testing.T, data []byte) {
		arch, sites, err := readProbes(bytes.NewReader(data))
		if err != nil {
			return
		}

		for _, s := range sites {
			probeArgs(arch, s.args)
		}
	})
}

// TestReadProbesReadelf compares the probes of the C library of this machine
// with those that GNU readelf prints.
func TestReadProbesReadelf(t *testing.T) {
	libs, _ := filepath.Glob("/lib*/*/libc.so.6")
	more, _ := filepath.Glob("/lib*/libc.so.6")

	libs = append(libs, more...)
	if len(libs) == 0 {
		t.Skip("no C library with USDT probes")
	}

	tool, err := exec.LookPath("readelf")
	if err != nil {
		t.Skip("no readelf")
	}

	out, err := exec.CommandContext(t.Context(), tool, "-W", "-n", libs[0]).Output()
	if err != nil {
		t.Fatal(err)
	}

	var want []probeSite

	// The provider is at the end of the line that names the owner of the note.
	for _, line := range strings.Split(string(out), "\n") {
		if _, provider, ok := strings.Cut(line, "Provider: "); ok {
			want = append(want, probeSite{provider: strings.TrimSpace(provider)})
		}

		if len(want) == 0 {
			continue
		}

		last := &want[len(want)-1]

		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "Name: "); ok {
			last.name = name
		}

		if args, ok := strings.CutPrefix(strings.TrimSpace(line), "Arguments: "); ok {
			last.args = args
		}
	}

	if len(want) == 0 {
		t.Skipf("%s has no USDT probes", libs[0])
	}

	f, err := os.Open(libs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	_, got, err := readProbes(f)
	if err != nil {
		t.Fatal(err)
	}

	for i := range got {
		got[i].args = strings.TrimSpace(got[i].args)
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %d probes, readelf has %d\n got %v\nwant %v", libs[0], len(got), len(want), got, want)
	}

	t.Logf("%s: %d probes", libs[0], len(got))
}

func TestProbeArgs(t *testing.T) {
	const (
		zero   = "zero"
		memory = "memory"
		value  = "value"
	)

	tests := []struct {
		arch, desc string
		want       []string
	}{
		{"x86_64", "", nil},
		{"x86_64", "-4@-1372(%rbp) -8@(%rbp) 8@%rax -4@$-9", []string{memory, memory, value, value}},
		{"x86_64", "1@-96(%rbp,%rax,8) 1@(%rbp,%rax,8) 1@-96(%rbp,%rax) 1@(%rbp,%rax)", []string{value, value, value, value}},
		{"x86_64", "4@counter(%rip) 8@table+16(%rip) 4@%eax", []string{zero, zero, value}},
		{"x86_64", "4@8(%rip)", []string{memory}},
		{"x86_64", "4@%eax 8@%xmm0 4@%ebx", []string{value}},
		{"x86_64", "4@%eax 16@(%rsp) 4@%ebx", []string{value}},
		{"x86_64", "8f@%rax 4@%ebx", []string{zero, value}},
		{"arm64", "-1@x0 4@5 8@[x12] -4@[x30,-40] 8@[sp,120] -1@[x0,x1] -4@[sp, 12]", []string{value, value, memory, memory, memory, value, memory}},
		{"arm64", "4@w0 8@d0 4@w1", []string{value}},
		{"arm64", "4@w0 4@counter", []string{value}},
	}

	for _, tt := range tests {
		var got []string

		for _, a := range probeArgs(tt.arch, tt.desc) {
			switch {
			case a.zero:
				got = append(got, zero)
			case a.memory:
				got = append(got, memory)
			default:
				got = append(got, value)
			}
		}

		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s %q: got %v, want %v", tt.arch, tt.desc, got, tt.want)
		}
	}
}

func usdtSpec(probe, rest string) string {
	return "  usdts:\n  - path: /usr/bin/app\n    provider: app\n    name: " + probe + "\n" + rest
}

func TestLintUSDTKernel(t *testing.T) {
	const (
		set  = "    args: [{index: 0, type: int32}]\n    selectors:\n    - matchActions: [{action: Set, argIndex: 0, argValue: 1}]\n"
		str  = "    args: [{index: 0, type: string}]\n"
		kill = "    selectors:\n    - matchActions: [{action: Sigkill}]\n"

		noBinary = "warning: cannot tell whether the binary has this probe"
	)

	kern := loadProfile(t, "mainline-6.12")
	old := *kern
	old.Release, old.Functions = "6.6.0", nil
	other := *kern
	other.Release, other.Functions = "", nil

	feat := func(change func(*kernel.Builder)) *kernel.Set {
		b := kernel.NewBuilder("x")
		b.SetProgramType(progs.TypeKprobe, kernel.Present)
		b.SetHelper(ebpf.HelperProbeWriteUser, kernel.Present)
		b.SetHelper(ebpf.HelperSendSignal, kernel.Present)

		if change != nil {
			change(b)
		}

		return b.Set()
	}

	tests := []struct {
		name string
		rest string
		kern *symbols.Profile
		feat *kernel.Set
		want []string
	}{
		{"observe", "", kern, feat(nil), []string{noBinary}},
		{"no kprobe programs", "", kern, feat(func(b *kernel.Builder) { b.SetProgramType(progs.TypeKprobe, kernel.Absent) }), []string{"error: kernel has no kprobe programs, which USDT probes load as", noBinary}},
		{"no UPROBE_EVENTS", "", kern, feat(func(b *kernel.Builder) { b.SetConfig("UPROBE_EVENTS", "n") }), []string{"error: kernel is built without CONFIG_UPROBE_EVENTS"}},
		{"set", set, kern, feat(nil), []string{noBinary}},
		{"set without the helper", set, kern, feat(func(b *kernel.Builder) { b.SetHelper(ebpf.HelperProbeWriteUser, kernel.Absent) }), []string{"error: Set on a USDT probe needs bpf_probe_write_user", noBinary}},
		{"string", str, kern, feat(nil), []string{noBinary}},
		{"string on an old kernel", str, &old, feat(nil), []string{"error: a string argument needs the function bpf_copy_from_user_str, which mainline has since 6.12", noBinary}},
		{"string on an unknown kernel", str, &other, feat(nil), []string{"warning: cannot tell: a string argument needs the function bpf_copy_from_user_str", noBinary}},
		{"sigkill without the helper", kill, kern, feat(func(b *kernel.Builder) { b.SetHelper(ebpf.HelperSendSignal, kernel.Absent) }), []string{noBinary, "error: Sigkill/Signal needs bpf_send_signal"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkFindings(t, Lint(parseRelease(t, usdtSpec("request", tt.rest), "v1.8.0"), tt.kern, tt.feat, LintOptions{}), tt.want)
		})
	}
}

func checkFindings(t *testing.T, got []Finding, want []string) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("got %v, want %q", got, want)
	}

	for i, w := range want {
		if s := got[i].Severity.String() + ": " + got[i].Message; !strings.HasPrefix(s, w) {
			t.Errorf("finding %d is %q, want %q", i, s, w)
		}

		if unknown := strings.HasPrefix(want[i], "warning: cannot tell"); got[i].Unknown != unknown {
			t.Errorf("finding %d: Unknown = %v", i, got[i].Unknown)
		}
	}
}

func TestLintUSDTBinary(t *testing.T) {
	file := func(m elf.Machine) io.ReaderAt {
		return bytes.NewReader(noteFile(m, probeNotes(
			[3]string{"app", "request", "-4@(%rax) -4@%ebx 8@16(%rsp)"},
			[3]string{"app", "global", "4@counter(%rip)"},
			[3]string{"app", "twice", "4@%eax 4@%ebx"},
			[3]string{"app", "twice", "4@%eax"},
			[3]string{"lib", "reply", ""},
		)))
	}

	args := func(index string) string { return "    args: [{index: " + index + ", type: int32}]\n" }
	set := func(index string) string {
		return args(index) + "    selectors:\n    - matchActions: [{action: Set, argIndex: 0, argValue: 1}]\n"
	}

	tests := []struct {
		name, probe, rest string
		release           tetragon.Release
		file              io.ReaderAt
		want              []string
	}{
		{name: "found", probe: "request", rest: args("2")},
		{name: "missing", probe: "reply", want: []string{"error: the binary has no such probe"}},
		{name: "one letter off", probe: "requests", want: []string{`error: the binary has no such probe, so Tetragon refuses the policy; did you mean "app:request"?`}},
		{name: "index", probe: "request", rest: args("3"), want: []string{"error: argument index 3 is out of bounds: Tetragon can read 3 arguments of the probe, and refuses the policy"}},
		{name: "index with v1.7.1", release: "v1.7.1", probe: "request", rest: args("3"), want: []string{"error: argument index 3 is out of bounds: Tetragon can read 3 arguments of the probe, and refuses the policy or reads the value as 0"}},
		{name: "read as 0", probe: "global", rest: args("0"), want: []string{`error: argument 0 is "4@counter(%rip)", a form that Tetragon does not know`}},
		{name: "one site of two", probe: "twice", rest: args("1"), want: []string{"error: argument index 1 is out of bounds"}},
		{name: "set", probe: "request", rest: set("0")},
		{name: "set in a register", probe: "request", rest: set("1"), want: []string{`error: Set writes 4 bytes at a register plus an offset, and argument 1 is "-4@%ebx"`}},
		{name: "set on 8 bytes", probe: "request", rest: set("2"), want: []string{`error: Set writes 4 bytes at a register plus an offset, and argument 2 is "8@16(%rsp)"`}},
		{name: "other architecture", probe: "request", file: file(elf.EM_AARCH64), want: []string{"warning: cannot tell whether the binary has this probe: the file is for arm64 and the kernel profile is for x86_64"}},
		{name: "not a binary", probe: "request", file: strings.NewReader("#!/bin/sh\n"), want: []string{"error: the probes of the binary cannot be read"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.file == nil {
				tt.file = file(elf.EM_X86_64)
			}

			if tt.release == "" {
				tt.release = "v1.8.0"
			}

			opts := LintOptions{Binaries: map[string]io.ReaderAt{"/usr/bin/app": tt.file}}
			checkFindings(t, Lint(parseRelease(t, usdtSpec(tt.probe, tt.rest), tt.release), loadProfile(t, "mainline-6.12"), nil, opts), tt.want)
		})
	}
}
