package bpfpolicy

import (
	"errors"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/tracingpolicy"
)

func tpPolicy(t *testing.T, body string) *tracingpolicy.Policy {
	t.Helper()
	ps, err := tracingpolicy.Parse([]byte(fmtPolicy("unit", body)), tracingpolicy.ParseOptions{Release: tracingpolicy.ReleaseLatest})
	if err != nil {
		t.Fatal(err)
	}
	return ps[0]
}

func TestEncodeTracepointCorpus(t *testing.T) {
	pol := parse(t, corpus+"/list-syscalls-tracepoint-adapted")
	f := tpFormat(t, "raw_syscalls", "sys_enter")
	enc, err := EncodeTracepoint(pol, pol.Hooks()[0], f)
	if err != nil {
		t.Fatal(err)
	}
	// The identifier of the system call is field 4 of the format, at offset
	// 8 of the record.
	if want := []HookArg{{Type: typeSyscall, Index: 4, Offset: 8}}; !slices.Equal(enc.Args, want) {
		t.Errorf("arguments %+v, want %+v", enc.Args, want)
	}
	// dup and dup2 of the x86_64 table, without the bit of the 32-bit ABI.
	if want := [][]uint64{{32, 33}}; len(enc.ValueMaps) != 1 || !slices.Equal(enc.ValueMaps[0], want[0]) {
		t.Errorf("value maps %v, want %v", enc.ValueMaps, want)
	}
	if enc.Features&featMatchBinaries == 0 || enc.Features&featMatchArgFilters == 0 {
		t.Errorf("features %#x lack matchBinaries or matchArgs", enc.Features)
	}
}

func TestSyscallID(t *testing.T) {
	for _, c := range []struct {
		entry string
		want  uint32
	}{
		{"sys_dup", 32},
		{"dup", 32},
		{"__x64_sys_dup2", 33},
		{"x64/sys_dup2", 33},
		{"i386/sys_dup", 41 | is32Bit},
		{"__ia32_sys_dup2", 63 | is32Bit},
		{"arm32/sys_dup", 41 | is32Bit},
		{"arm64/sys_dup", 23},
	} {
		got, err := syscallID(c.entry)
		if err != nil || got != c.want {
			t.Errorf("%s: %d, %v; want %d", c.entry, got, err, c.want)
		}
	}
	for _, bad := range []string{"sys_nothing", "ppc/sys_dup", "x64/i386/sys_dup", ""} {
		if id, err := syscallID(bad); err == nil {
			t.Errorf("%q: got %d, want an error", bad, id)
		}
	}
}

func TestEncodeTracepointTypes(t *testing.T) {
	for _, c := range []struct {
		name, subsystem, event string
		arg                    string
		want                   int32
	}{
		// Integers take the type of their size and sign, whatever the C
		// type says: the syscall arguments of the format are 8 bytes.
		{"int field", "sched", "sched_process_exit", "{index: 6}", typeS32},
		{"common_pid", "raw_syscalls", "sys_enter", "{index: 3}", typeS32},
		{"long field", "raw_syscalls", "sys_enter", "{index: 4}", typeS64},
		{"unsigned int argument", "syscalls", "sys_enter_write", "{index: 5}", typeU64},
		{"int argument", "syscalls", "sys_enter_openat", "{index: 5}", typeU64},
		{"named", "raw_syscalls", "sys_enter", "{index: 4, type: syscall64}", typeSyscall},
		{"named wins", "sched", "sched_process_exit", "{index: 6, type: uint64}", typeU64},
	} {
		t.Run(c.name, func(t *testing.T) {
			pol := tpPolicy(t, "  tracepoints:\n  - subsystem: "+c.subsystem+"\n    event: "+c.event+"\n    args:\n    - "+c.arg+"\n")
			enc, err := EncodeTracepoint(pol, pol.Hooks()[0], tpFormat(t, c.subsystem, c.event))
			if err != nil {
				t.Fatal(err)
			}
			if got := enc.Args[0].Type; got != c.want {
				t.Errorf("type %d, want %d", got, c.want)
			}
		})
	}
}

func TestEncodeTracepointRefusals(t *testing.T) {
	for _, c := range []struct {
		name, subsystem, event, args string
		unsupported                  bool
	}{
		{"array", "raw_syscalls", "sys_enter", "{index: 5}", true},
		{"pointer", "syscalls", "sys_enter_openat", "{index: 6}", true},
		{"size_t", "syscalls", "sys_enter_write", "{index: 7}", true},
		{"pid_t", "sched", "sched_process_exit", "{index: 5}", false},
		{"short", "raw_syscalls", "sys_enter", "{index: 0}", false},
		{"no such field", "raw_syscalls", "sys_enter", "{index: 9}", false},
		{"string type", "raw_syscalls", "sys_enter", "{index: 4, type: string}", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			pol := tpPolicy(t, "  tracepoints:\n  - subsystem: "+c.subsystem+"\n    event: "+c.event+"\n    args:\n    - "+c.args+"\n")
			_, err := EncodeTracepoint(pol, pol.Hooks()[0], tpFormat(t, c.subsystem, c.event))
			switch {
			case err == nil:
				t.Error("no error")
			case errors.Is(err, ErrUnsupported) != c.unsupported:
				t.Errorf("error %v, unsupported %v", err, c.unsupported)
			}
		})
	}
	raw := tpPolicy(t, "  tracepoints:\n  - subsystem: raw_syscalls\n    event: sys_enter\n    raw: true\n")
	if _, err := EncodeTracepoint(raw, raw.Hooks()[0], tpFormat(t, "raw_syscalls", "sys_enter")); !errors.Is(err, ErrUnsupported) {
		t.Errorf("raw tracepoint: %v", err)
	}
}
