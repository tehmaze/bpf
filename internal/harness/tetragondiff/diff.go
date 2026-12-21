package tetragondiff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf/btf"
)

// eventStruct is the struct the generic programs send for a call.
const eventStruct = "msg_generic_kprobe"

// span is a range of bytes in an event.
type span struct {
	path     string
	off, len int
}

// Layout is where the fields the comparison needs sit in an event. It is
// read from the BTF of the object at run time, so the differential keeps no
// layout of its own.
type Layout struct {
	size   span
	pid    span
	action span
	args   span

	// funcID is the id the config of the hook gives its events.
	funcID span

	// header are the fields of the header that a difference report masks.
	header []span
}

// HeaderMask are the fields of the event header that differ between the
// machine and the kernel by nature, and the reason for each. A report of a
// difference compares the rest of the header to help explain it; these fields
// are left out. The paths are members of struct msg_generic_kprobe.
var HeaderMask = []struct{ Path, Why string }{
	{"common.ktime", "the time of the event, from the clock of the host or the machine"},
	{"current.ktime", "the start time of the process, which the machine fixes at 1"},
	{"tid", "the machine runs the call on the main thread; the helper's call may come from another thread"},
	{"ns", "the machine models the namespaces of the task; the kernel has its real ones"},
	{"caps", "the machine models the capabilities of the task; the kernel has its real ones"},
	{"kernel_stack_id", "an id the kernel hands out for a stack, 0 in the machine"},
	{"user_stack_id", "an id the kernel hands out for a stack, 0 in the machine"},
}

// LayoutOf finds the members of the event struct in the BTF of an object.
func LayoutOf(spec *btf.Spec) (*Layout, error) {
	l := &Layout{}
	for _, f := range []struct {
		dst  *span
		path string
	}{
		{&l.size, "common.size"},
		{&l.pid, "current.pid"},
		{&l.action, "action"},
		{&l.funcID, "func_id"},
		{&l.args, "args"},
	} {
		s, err := fieldSpan(spec, eventStruct, f.path)
		if err != nil {
			return nil, err
		}
		*f.dst = s
	}
	for _, m := range HeaderMask {
		s, err := fieldSpan(spec, eventStruct, m.Path)
		if err != nil {
			return nil, err
		}
		l.header = append(l.header, s)
	}
	return l, nil
}

// fieldSpan is the range of the member path (names joined by dots) of the
// struct called name.
func fieldSpan(spec *btf.Spec, name, path string) (span, error) {
	var t *btf.Type
	for _, c := range spec.TypesByName(name, btf.KindStruct) {
		if c.Size > 0 {
			t = c
			break
		}
	}
	if t == nil {
		return span{}, fmt.Errorf("the BTF has no struct %s", name)
	}
	off := 0
	for _, part := range strings.Split(path, ".") {
		t = resolve(spec, t)
		var found *btf.Member
		for i := range t.Members {
			if t.Members[i].Name == part {
				found = &t.Members[i]
				break
			}
		}
		if found == nil {
			return span{}, fmt.Errorf("struct %s has no member %q (in %s)", name, part, path)
		}
		off += int(found.Offset / 8)
		t = spec.Type(found.Type)
	}
	n, err := sizeOf(spec, t)
	if err != nil {
		return span{}, fmt.Errorf("%s.%s: %w", name, path, err)
	}
	return span{path: path, off: off, len: n}, nil
}

// resolve follows typedefs and qualifiers to the type they name.
func resolve(spec *btf.Spec, t *btf.Type) *btf.Type {
	for t != nil && (t.Kind == btf.KindTypedef || t.Kind == btf.KindConst || t.Kind == btf.KindVolatile) {
		t = spec.Type(t.Ref)
	}
	return t
}

func sizeOf(spec *btf.Spec, t *btf.Type) (int, error) {
	t = resolve(spec, t)
	if t == nil {
		return 0, errors.New("unknown type")
	}
	switch t.Kind {
	case btf.KindInt, btf.KindStruct, btf.KindUnion, btf.KindEnum:
		return int(t.Size), nil
	case btf.KindPtr:
		return 8, nil
	case btf.KindArray:
		n, err := sizeOf(spec, spec.Type(t.Ref))
		return n * int(t.Nelems), err
	}
	return 0, fmt.Errorf("size of a type of kind %v", t.Kind)
}

// Event is the part of a record the comparison reads.
type Event struct {
	// PID is the process that made the call, the TGID of the kernel.
	PID uint32

	// FuncID is the func_id of the event: the one the config of the hook
	// gave it.
	FuncID uint64

	// Action is the action the record carries, in the numbering of the
	// selector encoding.
	Action uint64

	// Args are the bytes of the arguments, from their offset to the end of
	// the record.
	Args []byte

	// Raw is the whole record.
	Raw []byte
}

// perfPadding is the most bytes the kernel adds to a perf sample: it rounds
// the 4-byte size word and the data up to a multiple of 8.
const perfPadding = 7

// Unpad cuts a record from a perf event down to the bytes the program sent.
// The kernel's size of a sample includes the padding, so the length comes
// from the event: its common.size counts the bytes of the arguments. A size
// that does not fit the sample is an error.
func (l *Layout) Unpad(rec []byte) ([]byte, error) {
	if len(rec) < l.args.off {
		return nil, fmt.Errorf("a record of %d bytes is shorter than the header of %d", len(rec), l.args.off)
	}
	n := uint64(l.args.off) + uint64(binary.LittleEndian.Uint32(rec[l.size.off:])) //nolint:gosec // an offset in a struct
	if got := uint64(len(rec)); n > got || got-n > perfPadding {
		return nil, fmt.Errorf("the event says it has %d bytes, the sample has %d", n, got)
	}
	return rec[:n], nil
}

// Decode reads the fields of a record. The record is as the program sent it.
func (l *Layout) Decode(rec []byte) (Event, error) {
	if len(rec) < l.args.off {
		return Event{}, fmt.Errorf("a record of %d bytes is shorter than the header of %d", len(rec), l.args.off)
	}
	return Event{
		PID:    binary.LittleEndian.Uint32(rec[l.pid.off:]),
		FuncID: binary.LittleEndian.Uint64(rec[l.funcID.off:]),
		Action: binary.LittleEndian.Uint64(rec[l.action.off:]),
		Args:   rec[l.args.off:],
		Raw:    rec,
	}, nil
}

// Observation is what the programs did for one call on one side.
type Observation struct {
	// Posted says that the programs sent the event of the call. For a hook
	// with a return probe both of its programs must have sent theirs.
	Posted bool

	// Events is the number of records the programs sent.
	Events int

	// Action and Args are those of the record the entry program sent, valid
	// when Posted. ReturnPosted says that the return probe sent a record too,
	// and ReturnAction is the action of that one.
	Action       uint64
	Args         []byte
	ReturnPosted bool
	ReturnAction uint64

	// Killed says that the process died of SIGKILL.
	Killed bool

	// Returned is the value the call returned to the process, as a register
	// image. The machine reports the override of an action if there is one
	// and else what the process saw on the kernel side, so that only an
	// override can make the two differ.
	Returned uint64

	// Header is the record of the entry program without its arguments;
	// HeaderDiff uses it to explain a difference.
	Header []byte
}

// Compare lists the differences between what the kernel and the machine did.
// Every line names the compared value and has both sides; a difference in the
// bytes of the arguments carries a hex diff.
func Compare(l *Layout, kernel, machine Observation) []string {
	var out []string
	if kernel.Posted != machine.Posted {
		out = append(out, fmt.Sprintf("posted: kernel %v, machine %v", kernel.Posted, machine.Posted))
	}
	if kernel.Events != machine.Events {
		out = append(out, fmt.Sprintf("events: kernel %d, machine %d", kernel.Events, machine.Events))
	}
	if kernel.Posted && machine.Posted {
		if kernel.Action != machine.Action {
			out = append(out, fmt.Sprintf("action: kernel %d, machine %d", kernel.Action, machine.Action))
		}
		if !slices.Equal(kernel.Args, machine.Args) {
			out = append(out, "args: kernel and machine differ\n"+HexDiff(kernel.Args, machine.Args))
		}
	}
	if kernel.ReturnPosted != machine.ReturnPosted {
		out = append(out, fmt.Sprintf("return probe posted: kernel %v, machine %v", kernel.ReturnPosted, machine.ReturnPosted))
	} else if kernel.ReturnPosted && kernel.ReturnAction != machine.ReturnAction {
		out = append(out, fmt.Sprintf("return action: kernel %d, machine %d", kernel.ReturnAction, machine.ReturnAction))
	}
	if kernel.Killed != machine.Killed {
		out = append(out, fmt.Sprintf("killed: kernel %v, machine %v", kernel.Killed, machine.Killed))
	}
	if kernel.Returned != machine.Returned {
		out = append(out, fmt.Sprintf("returned: kernel %d, machine %d", int64(kernel.Returned), int64(machine.Returned))) //nolint:gosec // register image.
	}
	if len(out) > 0 && l != nil && kernel.Posted && machine.Posted {
		if d := l.HeaderDiff(kernel.Header, machine.Header); d != "" {
			out = append(out, "header (masked fields left out):\n"+d)
		}
	}
	return out
}

// HeaderDiff lists the bytes of two event headers that differ outside the
// fields of [HeaderMask], by offset.
func (l *Layout) HeaderDiff(a, b []byte) string {
	n := min(len(a), len(b), l.args.off)
	var out []string
	for i := 0; i < n; {
		if m := l.masked(i); m != nil {
			i = m.off + m.len
			continue
		}
		if a[i] == b[i] {
			i++
			continue
		}
		j := i
		for j < n && a[j] != b[j] && l.masked(j) == nil {
			j++
		}
		out = append(out, fmt.Sprintf("  offset %d: kernel %x, machine %x", i, a[i:j], b[i:j]))
		i = j
	}
	return strings.Join(out, "\n")
}

func (l *Layout) masked(off int) *span {
	for i := range l.header {
		if s := &l.header[i]; off >= s.off && off < s.off+s.len {
			return s
		}
	}
	return nil
}

// HexDiff shows the rows of 16 bytes at which kernel and machine differ,
// each side as hex, and a note when the lengths differ.
func HexDiff(kernel, machine []byte) string {
	var out []string
	if len(kernel) != len(machine) {
		out = append(out, fmt.Sprintf("  length: kernel %d, machine %d", len(kernel), len(machine)))
	}
	n := max(len(kernel), len(machine))
	for row := 0; row < n; row += 16 {
		end := min(row+16, n)
		k := kernel[min(row, len(kernel)):min(end, len(kernel))]
		m := machine[min(row, len(machine)):min(end, len(machine))]
		if slices.Equal(k, m) {
			continue
		}
		out = append(out,
			fmt.Sprintf("  %04x kernel  % x", row, k),
			fmt.Sprintf("  %04x machine % x", row, m))
	}
	return strings.Join(out, "\n")
}
