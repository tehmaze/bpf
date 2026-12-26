package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// btfWriter encodes BTF.
type btfWriter struct {
	types, strings []byte
	n              uint32
}

func (w *btfWriter) str(s string) uint32 {
	off := uint32(len(w.strings))
	w.strings = append(append(w.strings, s...), 0)

	return off
}

// add appends a type and returns its ID. ref is the size or the type that the
// kind has in that place.
func (w *btfWriter) add(name string, kind btf.Kind, vlen int, ref uint32, rest ...uint32) uint32 {
	for _, v := range append([]uint32{w.str(name), uint32(kind)<<24 | uint32(vlen), ref}, rest...) {
		w.types = binary.LittleEndian.AppendUint32(w.types, v)
	}

	w.n++

	return w.n
}

func (w *btfWriter) bytes() []byte {
	out := []byte{0x9f, 0xeb, 1, 0}
	for _, v := range []int{24, 0, len(w.types), len(w.types), len(w.strings)} {
		out = binary.LittleEndian.AppendUint32(out, uint32(v))
	}

	return append(append(out, w.types...), w.strings...)
}

// writeKernelBTF writes the BTF of a kernel to a file, as far as the tests need
// it: the enumerations of the BPF interface for the release name, and the
// function "int do_test(int)".
func writeKernelBTF(t *testing.T, name string) string {
	t.Helper()

	target, err := parseTarget(name)
	if err != nil {
		t.Fatal(err)
	}

	w := &btfWriter{strings: []byte{0}}

	enum := func(first string, has func(uint64) kernel.State) {
		values := []uint32{w.str(first), 0}

		for v := uint32(1); v < 1024; v++ {
			if has(uint64(v)) == kernel.Present {
				values = append(values, w.str(fmt.Sprintf("%s_%d", first, v)), v)
			}
		}

		w.add("", btf.KindEnum, len(values)/2, 4, values...)
	}

	enum("BPF_FUNC_unspec", func(v uint64) kernel.State { return target.set.Helper(int32(v)) })
	enum("BPF_PROG_TYPE_UNSPEC", func(v uint64) kernel.State { return target.set.ProgramType(progs.Type(v)) })
	enum("BPF_MAP_TYPE_UNSPEC", func(v uint64) kernel.State { return target.set.MapType(maps.Type(v)) })
	enum("BPF_CGROUP_INET_INGRESS", func(v uint64) kernel.State { return anyAttachType(target.set, progs.AttachType(v)) })

	integer := w.add("int", btf.KindInt, 0, 4, 1<<24|32)
	proto := w.add("", btf.KindFuncProto, 1, integer, w.str("a"), integer)
	w.add("do_test", btf.KindFunc, 0, proto)

	file := filepath.Join(t.TempDir(), name+".btf")
	if err := os.WriteFile(file, w.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	return file
}

// TestBTF judges a program that needs the BTF of the kernel, on two kernels of
// which one has it.
func TestBTF(t *testing.T) {
	code, err := ebpf.Encode([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	file := writeKernelBTF(t, "6.1")
	stdin := string(buildObject("fentry/do_test", code))

	status, stdout, stderr := exec(t, stdin, "-kernel", "6.1,7.3", "-btf", "6.1="+file, "-format", "json", "-")
	if status != exitUnverified || stderr != "" {
		t.Errorf("exit %d, stderr %q", status, stderr)
	}

	var r jsonReport
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}

	if r.Kernels[0].BTF != file || r.Kernels[0].BTFWarning != "" || r.Kernels[1].BTF != "" {
		t.Errorf("kernels %+v, want %s for 6.1", r.Kernels, file)
	}

	with, without := r.Programs[0].Results[0], r.Programs[0].Results[1]
	if with.Verdict != accepted {
		t.Errorf("with BTF: %+v, want accepted", with)
	}

	if without.Verdict != unverified || !slices.Equal(without.Missing, []input{inputKernelBTF}) {
		t.Errorf("without BTF: %+v, want unverified for the kernel BTF", without)
	}

	if _, stdout, _ = exec(t, stdin, "-kernel", "6.1", "-btf", file, "-"); !strings.Contains(stdout, "kernel Linux 6.1, with the BTF in "+file+"\n") {
		t.Errorf("the output does not name the BTF:\n%s", stdout)
	}
}

func TestForeignBTF(t *testing.T) {
	xdp := netprogDir + "xdp_parse.o"
	file := writeKernelBTF(t, "6.1")

	for name, want := range map[string]string{
		"5.10": "it has BPF_FUNC_unspec_",
		"6.1":  "",
		"7.3":  "it lacks helper",
	} {
		_, stdout, stderr := exec(t, "", "-kernel", name, "-btf", file, "-format", "json", xdp)

		var r jsonReport
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatal(err)
		}

		if got := r.Kernels[0].BTFWarning; !strings.HasPrefix(got, want) || want == "" && got != "" {
			t.Errorf("%s: warning %q, want %q", name, got, want)
		}

		if want == "" && stderr != "" || want != "" && !strings.Contains(stderr, "may not be the BTF of "+name+": "+want) {
			t.Errorf("%s: stderr %q, want %q", name, stderr, want)
		}
	}

	// BTF that says nothing about the kernel, here that of an object.
	if _, _, stderr := exec(t, "", "-btf", objectDir+"lines.bpfel.o", xdp); !strings.Contains(stderr, "nothing in it shows") {
		t.Errorf("stderr %q, want a warning", stderr)
	}
}

func TestSameKernel(t *testing.T) {
	for _, tt := range []struct {
		release, kernel string
		want            bool
	}{
		{"6.1.194", "6.1", true},
		{"6.1.0-9-amd64", "6.1", true},
		{"6.12.1", "6.1", false},
		{"5.14.0-427.13.1.el9_4.x86_64", "rhel-9.4", true},
		{"5.14.0-503.11.1.el9_5.x86_64", "rhel-9.4", false},
		{"5.14.21", "rhel-9.4", false},
	} {
		target, err := parseTarget(tt.kernel)
		if err != nil {
			t.Fatal(err)
		}

		if got := sameKernel(tt.release, target); got != tt.want {
			t.Errorf("%s for %s: %v, want %v", tt.release, tt.kernel, got, tt.want)
		}
	}
}

func TestEncode(t *testing.T) {
	for _, tt := range []struct {
		value string
		size  uint32
		want  []byte
	}{
		{"1", 1, []byte{1}},
		{"-1", 2, []byte{0xff, 0xff}},
		{"0x1234", 4, []byte{0x34, 0x12, 0, 0}},
		{"true", 1, []byte{1}},
		{"18446744073709551615", 8, bytes.Repeat([]byte{0xff}, 8)},
		{"hex:0a0b0c", 3, []byte{10, 11, 12}},
		{"-129", 1, nil},
		{"256", 1, nil},
		{"1", 3, nil},
		{"x", 4, nil},
		{"", 4, nil},
		{"hex:0a", 4, nil},
		{"hex:0", 1, nil},
	} {
		got, err := encode(tt.value, tt.size, binary.LittleEndian)
		if !bytes.Equal(got, tt.want) || (err == nil) != (tt.want != nil) {
			t.Errorf("encode(%q, %d) = %x, %v, want %x", tt.value, tt.size, got, err, tt.want)
		}
	}

	if got, _ := encode("0x1234", 4, binary.BigEndian); !bytes.Equal(got, []byte{0, 0, 0x12, 0x34}) {
		t.Errorf("big-endian: %x", got)
	}
}

func TestLog(t *testing.T) {
	config := objectDir + "config.bpfel.o"
	_, plainOut, _ := exec(t, "", config)
	code, stdout, stderr := exec(t, "", "-log", "-set", "cfg_port=4242", config)

	if code != exitOK || stdout != plainOut {
		t.Errorf("exit %d, stdout %q, want that without -log: %q", code, stdout, plainOut)
	}

	// The walk knows the values of .rodata, so the log shows the one set.
	if !strings.Contains(stderr, "imm=4242") || !strings.HasPrefix(stderr, "0: ") {
		t.Errorf("no walk with cfg_port=4242 in the log:\n%s", stderr)
	}
}
