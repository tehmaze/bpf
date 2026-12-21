package ciliumdiff

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Entry is one element of a map: its key and its value. A per-CPU map has one
// value per CPU, in CPU order; every other map has one.
type Entry struct {
	Key    []byte
	Values [][]byte
}

// MapDump is the contents of one map. Entries are sorted by key.
type MapDump struct {
	Name    string
	PerCPU  bool
	Entries []Entry
}

// Dump is the contents of the maps of a run, by map name.
type Dump map[string]*MapDump

// Sort orders the entries of every map by key, so that two dumps of the same
// contents are equal whatever order the map iterated in.
func (d Dump) Sort() {
	for _, m := range d {
		sort.Slice(m.Entries, func(i, j int) bool { return bytes.Compare(m.Entries[i].Key, m.Entries[j].Key) < 0 })
	}
}

// CtxOut is the part of the skb that BPF_PROG_TEST_RUN returns and that the
// comparison covers.
type CtxOut struct {
	Mark, QueueMapping, Priority, TCIndex uint32
	CB                                    [5]uint32
	Tstamp                                uint64
}

// Result is what one side, the kernel or the interpreter, made of a scenario.
type Result struct {
	// Ret is the return value of the program.
	Ret uint32

	// DataOut is the packet after the run, Ethernet header included.
	DataOut []byte

	// Ctx is the skb as the run left it.
	Ctx CtxOut

	// Before and After are the maps before and after the run.
	Before, After Dump

	// Now is the clock of the run in whole seconds, as the program reads it
	// (bpf_ktime_get_ns / 1e9): the first and the last value seen while the
	// program ran. A [Mask] with Relative set uses it.
	Now [2]uint64

	// Prandom is the number of times the program called bpf_get_prandom_u32.
	// Only the interpreter counts them; the kernel's answers cannot be
	// controlled, so a step with a non-zero count is reported, and agrees
	// with the kernel only where the value does not matter.
	Prandom int

	// Tunnel is the tunnel key the program set on the packet, as the
	// interpreter saw it. A kernel test run does not report it.
	Tunnel *ctx.TunnelKey

	// Redirect is the target of the last bpf_redirect of the interpreter's
	// run; the kernel's test run does not show it. It is nil when the program
	// made none, and it is not compared.
	Redirect *ctx.Redirect
}

// MapTypes tells the differ how to read the keys and values of one map.
type MapTypes struct {
	// Key and Value are BTF type ids; 0 compares and prints raw bytes.
	Key, Value uint32

	// Vars are the variables of a global data map, whose value is a whole
	// data section. Each is read as its own BTF type and its fields are named
	// "variable.field". When set, Value is not used.
	Vars []VarSpan
}

// VarSpan is a variable's place in the value of a global data map.
type VarSpan struct {
	Name      string
	Off, Size uint32
	Type      uint32 // BTF type, 0 for none
}

// typed says whether values of the map can be read field by field.
func (mt MapTypes) typed() bool { return mt.Value != 0 || len(mt.Vars) > 0 }

// leaves reads one value of the map.
func (mt MapTypes) leaves(f *Fields, val []byte) ([]Leaf, error) {
	if len(mt.Vars) == 0 {
		return f.Leaves(mt.Value, val)
	}
	var out []Leaf
	for _, v := range mt.Vars {
		if int(v.Off+v.Size) > len(val) {
			return nil, fmt.Errorf("%w: variable %s is outside the value", ErrField, v.Name)
		}
		raw := val[v.Off : v.Off+v.Size]
		if v.Type == 0 {
			out = append(out, Leaf{Path: v.Name, Bit: v.Off * 8, Bits: v.Size * 8, Bytes: slices.Clone(raw)})
			continue
		}
		ls, err := f.Leaves(v.Type, raw)
		if err != nil {
			return nil, err
		}
		for _, l := range ls {
			if l.Path == "" {
				l.Path = v.Name
			} else {
				l.Path = v.Name + "." + l.Path
			}
			l.Bit += v.Off * 8
			out = append(out, l)
		}
	}
	return out, nil
}

// Types are the BTF types of the maps of an object, by map name.
type Types struct {
	Fields *Fields
	Maps   map[string]MapTypes
}

// Mask excludes fields of a map value from the comparison. Path is a field
// path of the value type; it covers everything below it. The reason is
// required: a mask is a statement that the two sides cannot agree on the
// field, and it says why.
//
// A mask with Relative set is for a field that holds a time in seconds of the
// clock of the run. The sides do not share a clock, so the field is not
// ignored: each side's value is taken relative to its own clock
// ([Result.Now]), and the two must agree on that. A field that means "expires
// 60 seconds from now" passes, and one that is off by some other amount does
// not.
type Mask struct {
	Map      string
	Path     string
	Reason   string
	Relative bool
}

// CtxMask excludes a field of [CtxOut] ("Mark", "Tstamp", "CB[2]") from the
// comparison, with the reason.
type CtxMask struct {
	Field  string
	Reason string
}

// Masks are the exclusions of a comparison.
type Masks struct {
	Values []Mask
	Ctx    []CtxMask
}

// Report is the outcome of [Compare].
type Report struct {
	// Diffs are the differences, one block of text each, in the order the
	// report lists them: return value, packet, ctx_out, maps by name.
	Diffs []string

	// Changes summarises, for every map that either side changed, what the
	// run did to it on each side.
	Changes []string

	// Unused are the masks that hid nothing: the sides agreed on the field
	// anyway, or the field does not exist.
	Unused []string
}

// Equal reports whether the two sides agree on everything outside the masks.
func (r *Report) Equal() bool { return len(r.Diffs) == 0 }

// String formats the report.
func (r *Report) String() string {
	var sb strings.Builder
	if len(r.Diffs) == 0 {
		sb.WriteString("kernel and interpreter agree\n")
	}
	for _, d := range r.Diffs {
		sb.WriteString(d)
		sb.WriteByte('\n')
	}
	if len(r.Changes) > 0 {
		sb.WriteString("changes of the run (kernel | interpreter):\n")
		for _, c := range r.Changes {
			sb.WriteString("  " + c + "\n")
		}
	}
	for _, u := range r.Unused {
		sb.WriteString("unused mask: " + u + "\n")
	}
	return sb.String()
}

// Compare diffs the run of the kernel with that of the interpreter: the
// return value, the packet, the ctx_out fields and the contents of every map.
// The interpreter has one CPU, so the kernel's CPU 0 is compared with it and
// every other CPU of a per-CPU map must be as it was before the run; the
// kernel run is pinned to CPU 0.
func Compare(kernel, interp *Result, ty Types, masks Masks) *Report {
	r := &Report{}
	if kernel.Ret != interp.Ret {
		r.Diffs = append(r.Diffs, fmt.Sprintf("return value: kernel %d, interpreter %d", kernel.Ret, interp.Ret))
	}
	if d := diffBytes("data_out", kernel.DataOut, interp.DataOut); d != "" {
		r.Diffs = append(r.Diffs, d)
	}
	r.diffCtx(kernel.Ctx, interp.Ctx, masks)
	clocks := clocks{kernel: kernel.Now, interp: interp.Now}

	used := map[int]bool{}
	names := map[string]bool{}
	for n := range kernel.After {
		names[n] = true
	}
	for n := range interp.After {
		names[n] = true
	}
	for _, name := range slices.Sorted(mapsKeys(names)) {
		km, im := kernel.After[name], interp.After[name]
		if km == nil || im == nil {
			r.Diffs = append(r.Diffs, fmt.Sprintf("map %s: dumped by the %s only", name, map[bool]string{true: "kernel", false: "interpreter"}[km != nil]))
			continue
		}
		mt := ty.Maps[name]
		if line := summary(name, kernel.Before[name], km, interp.Before[name], im); line != "" {
			r.Changes = append(r.Changes, line)
		}
		if d := diffMap(name, kernel.Before[name], interp.Before[name], km, im, mt, ty.Fields, masks, used, clocks); d != "" {
			r.Diffs = append(r.Diffs, d)
		}
	}
	for i, m := range masks.Values {
		if !used[i] {
			r.Unused = append(r.Unused, fmt.Sprintf("%s %s (%s)", m.Map, m.Path, m.Reason))
		}
	}
	return r
}

func mapsKeys[V any](m map[string]V) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// diffBytes describes how two byte strings differ, or returns "" when equal.
func diffBytes(what string, k, v []byte) string {
	if bytes.Equal(k, v) {
		return ""
	}
	n := min(len(k), len(v))
	first := n
	for i := range n {
		if k[i] != v[i] {
			first = i
			break
		}
	}
	lo := max(first-8, 0)
	window := func(b []byte) string { return hex.EncodeToString(b[min(lo, len(b)):min(first+24, len(b))]) }
	return fmt.Sprintf("%s: kernel %d bytes, interpreter %d bytes, first difference at offset %d\n  kernel      from %d: %s\n  interpreter from %d: %s",
		what, len(k), len(v), first, lo, window(k), lo, window(v))
}

func (r *Report) diffCtx(k, v CtxOut, masks Masks) {
	type field struct {
		name string
		k, v uint64
	}
	fields := []field{
		{"Mark", uint64(k.Mark), uint64(v.Mark)},
		{"Priority", uint64(k.Priority), uint64(v.Priority)},
		{"TCIndex", uint64(k.TCIndex), uint64(v.TCIndex)},
		{"QueueMapping", uint64(k.QueueMapping), uint64(v.QueueMapping)},
		{"Tstamp", k.Tstamp, v.Tstamp},
	}
	for i := range k.CB {
		fields = append(fields, field{fmt.Sprintf("CB[%d]", i), uint64(k.CB[i]), uint64(v.CB[i])})
	}
	var lines []string
	for _, f := range fields {
		if f.k == f.v || slices.ContainsFunc(masks.Ctx, func(m CtxMask) bool { return m.Field == f.name }) {
			continue
		}
		lines = append(lines, fmt.Sprintf("  %s: kernel %#x, interpreter %#x", f.name, f.k, f.v))
	}
	if len(lines) > 0 {
		r.Diffs = append(r.Diffs, "ctx_out:\n"+strings.Join(lines, "\n"))
	}
}

// summary says what the run did to a map on each side: keys added, removed
// and changed against the dump before the run. It is empty when neither side
// changed the map.
func summary(name string, kb, ka, ib, ia *MapDump) string {
	ka1, ki1, kc := churn(kb, ka)
	ia1, ii1, ic := churn(ib, ia)
	if ka1+ki1+kc+ia1+ii1+ic == 0 {
		return ""
	}
	return fmt.Sprintf("%s: +%d -%d ~%d | +%d -%d ~%d", name, ka1, ki1, kc, ia1, ii1, ic)
}

func churn(before, after *MapDump) (added, removed, changed int) {
	if before == nil || after == nil {
		return
	}
	b := entryMap(before)
	a := entryMap(after)
	for k, av := range a {
		bv, ok := b[k]
		switch {
		case !ok:
			added++
		case !equalValues(av, bv):
			changed++
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			removed++
		}
	}
	return
}

func entryMap(m *MapDump) map[string]Entry {
	out := make(map[string]Entry, len(m.Entries))
	for _, e := range m.Entries {
		out[string(e.Key)] = e
	}
	return out
}

func equalValues(a, b Entry) bool {
	return slices.EqualFunc(a.Values, b.Values, bytes.Equal)
}

// diffMap compares two dumps of one map and describes the differences.
func diffMap(name string, kb, ib, k, v *MapDump, mt MapTypes, f *Fields, masks Masks, used map[int]bool, c clocks) string {
	ke, ve := entryMap(k), entryMap(v)
	var be, ibe map[string]Entry
	if kb != nil {
		be = entryMap(kb)
	}
	if ib != nil {
		ibe = entryMap(ib)
	}
	keys := map[string]bool{}
	for key := range ke {
		keys[key] = true
	}
	for key := range ve {
		keys[key] = true
	}
	var blocks []string
	for _, key := range slices.Sorted(mapsKeys(keys)) {
		kEnt, kok := ke[key]
		vEnt, vok := ve[key]
		label := describeKey(f, mt.Key, []byte(key))
		switch {
		case !kok:
			blocks = append(blocks, fmt.Sprintf("  key %s: only in the interpreter%s", label, describeValue(f, mt, vEnt)))
		case !vok:
			blocks = append(blocks, fmt.Sprintf("  key %s: only in the kernel%s", label, describeValue(f, mt, kEnt)))
		default:
			if lines := diffValue(name, f, mt, kEnt, vEnt, be[key], ibe[key], k.PerCPU || v.PerCPU, masks, used, c); len(lines) > 0 {
				blocks = append(blocks, fmt.Sprintf("  key %s differs:\n    %s", label, strings.Join(lines, "\n    ")))
			}
		}
	}
	if len(blocks) == 0 {
		return ""
	}
	return fmt.Sprintf("map %s (%d entries in the kernel, %d in the interpreter):\n%s", name, len(k.Entries), len(v.Entries), strings.Join(blocks, "\n"))
}

func describeKey(f *Fields, id uint32, key []byte) string {
	if id != 0 && f != nil {
		if leaves, err := f.Leaves(id, key); err == nil && len(leaves) > 0 {
			parts := make([]string, len(leaves))
			for i, l := range leaves {
				parts[i] = leafText(l)
			}
			return "{" + strings.Join(parts, ", ") + "}"
		}
	}
	return hex.EncodeToString(key)
}

// leafText is a leaf as "path=value", short enough for a key.
func leafText(l Leaf) string {
	if l.Path == "" {
		if l.Bytes != nil {
			return fmt.Sprintf("%x", l.Bytes)
		}
		if l.Signed {
			return fmt.Sprintf("%d", int64(l.Value))
		}
		return fmt.Sprintf("%d", l.Value)
	}
	if l.Bytes != nil {
		return fmt.Sprintf("%s=%x", l.Path, l.Bytes)
	}
	if l.Signed {
		return fmt.Sprintf("%s=%d", l.Path, int64(l.Value))
	}
	return fmt.Sprintf("%s=%d", l.Path, l.Value)
}

func describeValue(f *Fields, mt MapTypes, e Entry) string {
	if !mt.typed() || f == nil || len(e.Values) == 0 {
		if len(e.Values) == 1 {
			return " = " + hex.EncodeToString(e.Values[0])
		}
		return ""
	}
	leaves, err := mt.leaves(f, e.Values[0])
	if err != nil {
		return ""
	}
	var parts []string
	for _, l := range leaves {
		if l.Bytes == nil && l.Value == 0 || l.Bytes != nil && allZero(l.Bytes) {
			continue
		}
		parts = append(parts, leafText(l))
	}
	if len(parts) == 0 {
		return " = all zero"
	}
	return " = {" + strings.Join(parts, ", ") + "}"
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// clocks are the clocks of the two runs, in seconds.
type clocks struct {
	kernel [2]uint64
	interp [2]uint64
}

// maskFor returns the mask of the map that covers the field path.
func maskFor(name, path string, masks Masks) (int, bool) {
	for i, m := range masks.Values {
		if m.Map != name {
			continue
		}
		if m.Path == "" || path == m.Path || strings.HasPrefix(path, m.Path+".") || strings.HasPrefix(path, m.Path+"[") {
			return i, true
		}
	}
	return 0, false
}

// sameRelative reports whether two clock readings are the same distance from
// the clocks of their runs: some reading of the kernel's clock during the run
// puts kv at the distance that iv has from the interpreter's.
func sameRelative(kv, iv uint64, c clocks) bool {
	for ni := c.interp[0]; ni <= c.interp[1]; ni++ {
		for nk := c.kernel[0]; nk <= c.kernel[1]; nk++ {
			if int64(kv)-int64(nk) == int64(iv)-int64(ni) {
				return true
			}
		}
	}
	return false
}

// diffValue compares two entries with the same key and returns one line for
// every field that differs.
// For a per-CPU map the interpreter has one CPU: the kernel's CPU 0 is compared
// with it, and every other CPU of the kernel must hold what it held before the
// run (before; all zero if the key was not there).
func diffValue(name string, f *Fields, mt MapTypes, k, v, before, ibefore Entry, perCPU bool, masks Masks, used map[int]bool, c clocks) []string {
	var other []string
	if perCPU {
		other = otherCPUs(k, before)
	}
	if !mt.typed() || f == nil {
		if perCPU {
			if len(k.Values) > 0 && len(v.Values) > 0 && bytes.Equal(k.Values[0], v.Values[0]) {
				return other
			}
			return append([]string{fmt.Sprintf("per CPU: kernel %x, interpreter %x", k.Values, v.Values)}, other...)
		}
		if slices.EqualFunc(k.Values, v.Values, bytes.Equal) {
			return nil
		}
		return []string{fmt.Sprintf("kernel %x, interpreter %x", k.Values, v.Values)}
	}
	if len(k.Values) == 0 || len(v.Values) == 0 {
		return []string{"no value"}
	}
	kl, kerr := mt.leaves(f, k.Values[0])
	vl, verr := mt.leaves(f, v.Values[0])
	if kerr != nil || verr != nil || len(kl) != len(vl) {
		return []string{fmt.Sprintf("cannot decode: kernel %v, interpreter %v", kerr, verr)}
	}
	// A relative field that neither side changed in this run was judged in
	// the run that wrote it: it is not judged again against this run's clocks.
	kb0, ib0 := beforeLeaves(f, mt, before), beforeLeaves(f, mt, ibefore)
	var lines []string
	for i := range kl {
		a, b := kl[i], vl[i]
		if a.Value == b.Value && bytes.Equal(a.Bytes, b.Bytes) {
			continue
		}
		if mi, ok := maskFor(name, a.Path, masks); ok {
			if !masks.Values[mi].Relative {
				used[mi] = true
				continue
			}
			if a.Bytes == nil && (sameRelative(a.Value, b.Value, c) || unchanged(kb0, ib0, i, a, b)) {
				used[mi] = true
				continue
			}
			lines = append(lines, fmt.Sprintf("%s: kernel %s, interpreter %s, and they are not the same distance from the clocks (kernel %v, interpreter %v)", a.Path, leafValue(a), leafValue(b), c.kernel, c.interp))
			continue
		}
		lines = append(lines, fmt.Sprintf("%s: kernel %s, interpreter %s", a.Path, leafValue(a), leafValue(b)))
	}
	if perCPU {
		return append(lines, other...)
	}
	if len(lines) > 0 {
		return lines
	}
	// The fields agree: look at the bytes between them, which no field names,
	// with the masked fields cleared.
	if len(k.Values) == 1 && len(v.Values) == 1 {
		kb, vb := slices.Clone(k.Values[0]), slices.Clone(v.Values[0])
		for _, l := range kl {
			if _, ok := maskFor(name, l.Path, masks); ok {
				clearBits(kb, l)
				clearBits(vb, l)
			}
		}
		if !bytes.Equal(kb, vb) {
			lines = append(lines, "bytes outside the fields differ: "+diffBytes("value", kb, vb))
		}
	}
	return lines
}

func leafValue(l Leaf) string {
	if l.Bytes != nil {
		return hex.EncodeToString(l.Bytes)
	}
	if l.Signed {
		return fmt.Sprintf("%d", int64(l.Value))
	}
	return fmt.Sprintf("%d (%#x)", l.Value, l.Value)
}

func clearBits(b []byte, l Leaf) {
	for i := range l.Bits {
		bit := l.Bit + i
		if int(bit/8) < len(b) {
			b[bit/8] &^= 1 << (bit % 8)
		}
	}
}

// otherCPUs describes the CPUs of the kernel other than CPU 0 whose value
// changed in the run: the interpreter models one CPU, and the test run is
// pinned to CPU 0.
func otherCPUs(after, before Entry) []string {
	var out []string
	for i := 1; i < len(after.Values); i++ {
		was := make([]byte, len(after.Values[i]))
		if i < len(before.Values) {
			was = before.Values[i]
		}
		if !bytes.Equal(was, after.Values[i]) {
			out = append(out, fmt.Sprintf("kernel CPU %d changed: before %x, after %x", i, was, after.Values[i]))
		}
	}
	return out
}

// beforeLeaves decodes the value an entry had before the run, or nil.
func beforeLeaves(f *Fields, mt MapTypes, e Entry) []Leaf {
	if len(e.Values) == 0 {
		return nil
	}
	l, err := mt.leaves(f, e.Values[0])
	if err != nil {
		return nil
	}
	return l
}

// unchanged says whether field i has, on each side, the value it had before
// the run.
func unchanged(kb, ib []Leaf, i int, a, b Leaf) bool {
	return i < len(kb) && i < len(ib) && kb[i].Path == a.Path && ib[i].Path == b.Path &&
		kb[i].Value == a.Value && ib[i].Value == b.Value
}
