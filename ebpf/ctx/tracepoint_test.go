package ctx

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
)

func readFormat(t *testing.T, path string) *Format {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseFormat(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return f
}

func TestParseFormatHandmade(t *testing.T) {
	f := readFormat(t, "testdata/tracefs/handmade/syscalls/sys_enter_openat/format")
	if f.Name != "sys_enter_openat" || f.ID != 623 || len(f.Fields) != 9 {
		t.Fatalf("format = %+v", f)
	}
	want := map[string]FormatField{
		"common_pid": {Decl: "int common_pid", Name: "common_pid", Off: 4, Size: 4, Signed: true},
		"filename":   {Decl: "const char * filename", Name: "filename", Off: 24, Size: 8},
		"mode":       {Decl: "umode_t mode", Name: "mode", Off: 40, Size: 8},
	}
	for _, ff := range f.Fields {
		if w, ok := want[ff.Name]; ok {
			if ff != w {
				t.Errorf("%s = %+v, want %+v", ff.Name, ff, w)
			}
			delete(want, ff.Name)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing fields %v", want)
	}

	e := readFormat(t, "testdata/tracefs/handmade/sched/sched_process_exec/format")
	var fn, comm FormatField
	for _, ff := range e.Fields {
		switch ff.Name {
		case "filename":
			fn = ff
		case "comm":
			comm = ff
		}
	}
	if !fn.DataLoc || fn.Off != 8 || fn.Size != 4 || fn.Decl != "__data_loc char[] filename" {
		t.Errorf("filename = %+v", fn)
	}
	if comm.Name != "comm" || comm.Size != 16 || comm.DataLoc {
		t.Errorf("comm = %+v", comm)
	}
}

func TestParseFormatErrors(t *testing.T) {
	for name, in := range map[string]string{
		"empty":        "",
		"no name":      "ID: 1\nformat:\n\tfield:int a;\toffset:0;\tsize:4;\tsigned:1;\n",
		"no fields":    "name: x\nID: 1\nformat:\n",
		"bad id":       "name: x\nID: z\nformat:\n\tfield:int a;\toffset:0;\tsize:4;\tsigned:1;\n",
		"missing size": "name: x\nID: 1\nformat:\n\tfield:int a;\toffset:0;\tsigned:1;\n",
		"bad offset":   "name: x\nID: 1\nformat:\n\tfield:int a;\toffset:-1;\tsize:4;\tsigned:1;\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseFormat([]byte(in)); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

func TestDeclName(t *testing.T) {
	for in, want := range map[string]string{
		"int dfd":                      "dfd",
		"const char * filename":        "filename",
		"char comm[16]":                "comm",
		"__data_loc char[] filename":   "filename",
		"__rel_loc char[] name":        "name",
		"unsigned long args[6]":        "args",
		"struct foo * p":               "p",
		"unsigned char common_flags":   "common_flags",
		"__u8 ctx_name[TASK_COMM_LEN]": "ctx_name",
	} {
		if got := declName(in); got != want {
			t.Errorf("declName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestParseFormatRecorded parses every recorded format file under
// testdata/tracefs/*/ and checks what holds for any kernel's format: the
// common fields lead, fields do not overlap, and the layout covers them.
func TestParseFormatRecorded(t *testing.T) {
	files, _ := filepath.Glob("testdata/tracefs/*/*/*/format")
	deep, _ := filepath.Glob("testdata/tracefs/*/*/*/*/format")
	files = append(files, deep...)
	if len(files) == 0 {
		t.Skip("no recorded format files")
	}
	for _, path := range files {
		t.Run(strings.TrimPrefix(filepath.ToSlash(path), "testdata/tracefs/"), func(t *testing.T) {
			f := readFormat(t, path)
			if f.Name != filepath.Base(filepath.Dir(path)) {
				t.Errorf("name %q does not match directory", f.Name)
			}
			if len(f.Fields) < 4 || f.Fields[0].Name != "common_type" {
				t.Fatalf("common fields missing: %+v", f.Fields)
			}
			l := f.Layout()
			if l.Type != progs.TypeTracepoint || !l.Direct {
				t.Errorf("layout = %+v", l)
			}
			var end uint32
			for _, fl := range l.Fields {
				if fl.Off < end {
					t.Errorf("field %s at %d overlaps the previous one (end %d)", fl.Name, fl.Off, end)
				}
				end = fl.Off + fl.Size
				if fl.Write {
					t.Errorf("field %s writable", fl.Name)
				}
			}
			if l.Size != 8192 || l.Floor != 8 || end > l.Size {
				t.Errorf("size %d floor %d, last field ends at %d", l.Size, l.Floor, end)
			}
			rec := NewTracepoint(f)
			for _, ff := range f.Fields {
				if ff.DataLoc {
					if err := rec.SetString(ff.Name, "x"); err != nil {
						t.Errorf("SetString(%s): %v", ff.Name, err)
					}
				}
			}
		})
	}
}

func TestTracepointRecord(t *testing.T) {
	f := readFormat(t, "testdata/tracefs/handmade/sched/sched_process_exec/format")
	l := f.Layout()
	if l.Size != 8192 || l.Struct != "sched_process_exec" || !l.Direct {
		t.Fatalf("layout = %+v", l)
	}
	for _, fl := range l.Fields {
		if fl.Write || !fl.Read {
			t.Errorf("field %s: read=%v write=%v", fl.Name, fl.Read, fl.Write)
		}
	}
	tp := NewTracepoint(f)
	if err := tp.Set("pid", 0x1_0000_0007); err != nil { // truncated to 4 bytes
		t.Fatal(err)
	}
	if err := tp.Set("common_type", 0x12345); err != nil { // truncated to 2 bytes
		t.Fatal(err)
	}
	if err := tp.SetBytes("comm", []byte("bash")); err != nil {
		t.Fatal(err)
	}
	if err := tp.SetString("filename", "/bin/ls"); err != nil {
		t.Fatal(err)
	}
	if err := tp.SetString("filename", "/bin/cat"); err != nil { // replaces the pointer
		t.Fatal(err)
	}

	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{12, 4, 7},
		{0, 2, 0x2345},
		{20, 4, uint64('b') | 'a'<<8 | 's'<<16 | 'h'<<24},
		{24, 8, 0},
	} {
		v, err := tp.Load(tc.off, tc.size)
		if err != nil || v.V != tc.want {
			t.Errorf("Load(%d, %d) = %#x, %v; want %#x", tc.off, tc.size, v.V, err, tc.want)
		}
	}
	// "/bin/ls\0" sits at 36, "/bin/cat\0" at 44.
	v, _ := tp.Load(8, 4)
	if v.V != 44|9<<16 {
		t.Errorf("data_loc = %#x, want offset 44 length 9", v.V)
	}
	rec := tp.Bytes()
	if got := string(rec[44 : 44+8]); got != "/bin/cat" || rec[52] != 0 {
		t.Errorf("dynamic data = %q", rec[36:])
	}
	if binary.LittleEndian.Uint32(rec[8:]) != uint32(v.V) {
		t.Error("Bytes disagrees with Load")
	}

	// The layout lets a program read past the record; the bytes are zero.
	for _, tc := range []struct {
		off, size uint32
		want      uint64
	}{
		{53, 1, 0},
		{56, 8, 0},
		{8184, 8, 0},
		{48, 8, uint64('/') | 'c'<<8 | 'a'<<16 | 't'<<24},
		{52, 4, 0},
	} {
		if v, err := tp.Load(tc.off, tc.size); err != nil || v.V != tc.want {
			t.Errorf("Load(%d, %d) = %#x, %v; want %#x", tc.off, tc.size, v.V, err, tc.want)
		}
	}
	if v, err := tp.Load(52, 2); err != nil || v.V != 0 {
		t.Errorf("Load of the NUL and the bytes behind it = %#x, %v", v.V, err)
	}
	if err := tp.Store(12, 4, 1); !errors.Is(err, ErrAccess) {
		t.Errorf("Store = %v", err)
	}
	if err := tp.Set("nope", 1); err == nil {
		t.Error("Set of an unknown field")
	}
	if err := tp.SetBytes("comm", make([]byte, 17)); err == nil {
		t.Error("oversized SetBytes")
	}
	if err := tp.SetString("pid", "x"); err == nil {
		t.Error("SetString on a plain field")
	}
	if p, w := tp.Packet(); p != nil || w {
		t.Error("tracepoint has a packet")
	}
}
