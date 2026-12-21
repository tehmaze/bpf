package kernel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
)

// FormatVersion is the version of the JSON format of a set.
const FormatVersion = 1

// The JSON of a set: one object, with a fixed order of keys, one category
// per line. Whatever is not listed is [Unknown]: IDs are stored as ranges of
// strings ("1-9,12"), so a diff of two profiles stays small.
//
//	{
//	  "format": 1,
//	  "name": "mainline-6.1",
//	  "aliases": [],
//	  "distro": {"id": "mainline", "version": "6.1", "flavor": "", "build": ""},
//	  "arch": "",
//	  "kernel": {"version": "6.1", "mainline": true, "release": "", "package": "", "sha256": "", "url": ""},
//	  "userspace": {"systemd": "", "libseccomp": "", "runc": "", "crun": "", "defaultRuntime": ""},
//	  "config": {},
//	  "sysctl": {},
//	  "isa": {"present": ["jmp32", ...], "absent": ["gotol", ...]},
//	  "features": {"present": [...], "absent": ["uprobe_regs_write"]},
//	  "progTypes": {"present": "0-31", "absent": "32"},
//	  "attachTypes": {"present": "0-47", "absent": "48-61", "progs": {}},
//	  "mapTypes": {"present": "0-31", "absent": "32-35"},
//	  "mapFlags": {"present": ["no_prealloc", ...], "absent": [...]},
//	  "helpers": {"known": "1-193", "absent": "194-211"},
//	  "progHelpers": {},
//	  "btfKinds": {"present": "0-18", "absent": "19"},
//	  "limits": {"maxInsns": 1000000, ...},
//	  "seccomp": {"actions": {...}, "flags": {...}, "notify": {...}},
//	  "syscalls": {"x86_64": {"absent": [...], "unknown": [], "extra": {...}}, ...},
//	  "unknown": {}
//	}
//
// Program types, map types, attach types, helpers and BTF kinds are listed
// by ID, the instruction set features, map flags and seccomp actions and
// flags by name (a flag or action the since tables do not name by its value
// in hex, "0x1000"). The attach types and helpers of a program type, which
// are complete records, are listed under the type's name in "progs" and
// "progHelpers" with their own "present" and "absent" ranges. The system
// calls of an architecture list only what differs from the since table of
// the architecture: the calls it names under "absent" or "unknown", and
// calls the table lacks under "extra"; every other call of the table is
// present. "unknown" at the end has the notes of the set.

// jsonIDs is a state of an ID space as ranges.
type jsonIDs struct {
	Present string `json:"present"`
	Absent  string `json:"absent"`
}

// jsonNames is a state of a named space as lists.
type jsonNames struct {
	Present []string `json:"present"`
	Absent  []string `json:"absent"`
}

type jsonHelpers struct {
	Known  string `json:"known"`
	Absent string `json:"absent"`
}

type jsonAttach struct {
	Present string             `json:"present"`
	Absent  string             `json:"absent"`
	Progs   map[string]jsonIDs `json:"progs"`
}

type jsonSyscalls struct {
	Absent  []string  `json:"absent"`
	Unknown []string  `json:"unknown"`
	Extra   jsonNames `json:"extra"`
}

type jsonSeccomp struct {
	Actions jsonNames `json:"actions"`
	Flags   jsonNames `json:"flags"`
	Notify  jsonNames `json:"notify"`
}

type jsonDistro struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Flavor  string `json:"flavor"`
	Build   string `json:"build"`
}

type jsonKernel struct {
	Version  string `json:"version"`
	Mainline bool   `json:"mainline"`
	Release  string `json:"release"`
	Package  string `json:"package"`
	SHA256   string `json:"sha256"`
	URL      string `json:"url"`
}

type jsonUserspace struct {
	Systemd        string `json:"systemd"`
	Libseccomp     string `json:"libseccomp"`
	Runc           string `json:"runc"`
	Crun           string `json:"crun"`
	DefaultRuntime string `json:"defaultRuntime"`
}

// jsonSet is the decoded form of a set.
type jsonSet struct {
	Format      int                     `json:"format"`
	Name        string                  `json:"name"`
	Aliases     []string                `json:"aliases"`
	Distro      jsonDistro              `json:"distro"`
	Arch        string                  `json:"arch"`
	Kernel      jsonKernel              `json:"kernel"`
	Userspace   jsonUserspace           `json:"userspace"`
	Config      map[string]string       `json:"config"`
	Sysctl      map[string]string       `json:"sysctl"`
	ISA         jsonNames               `json:"isa"`
	Feature     jsonNames               `json:"features"`
	ProgTypes   jsonIDs                 `json:"progTypes"`
	AttachTypes jsonAttach              `json:"attachTypes"`
	MapTypes    jsonIDs                 `json:"mapTypes"`
	MapFlags    jsonNames               `json:"mapFlags"`
	Helpers     jsonHelpers             `json:"helpers"`
	ProgHelpers map[string]jsonIDs      `json:"progHelpers"`
	BTFKinds    jsonIDs                 `json:"btfKinds"`
	Limits      map[string]uint64       `json:"limits"`
	Seccomp     jsonSeccomp             `json:"seccomp"`
	Syscalls    map[string]jsonSyscalls `json:"syscalls"`
	Unknown     map[string]string       `json:"unknown"`
}

// ErrFormat is wrapped by the errors of [Set.UnmarshalJSON].
var ErrFormat = errors.New("kernel: bad set")

// idsWith returns the sorted IDs of a category (and program type) that have a
// state.
func (s *Set) idsWith(cat category, sub int64, st State) []int64 {
	var ids []int64
	for k, v := range s.states {
		if k.cat == cat && k.sub == sub && v == st {
			ids = append(ids, k.id)
		}
	}
	slices.Sort(ids)
	return ids
}

// progTypesOf returns the program types that have records in a per-type
// category, sorted.
func (s *Set) progTypesOf(cat category) []int64 {
	seen := map[int64]bool{}
	for k := range s.states {
		if k.cat == cat {
			seen[k.sub] = true
		}
	}
	out := make([]int64, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

func (s *Set) rangesOf(cat category, sub int64) jsonIDs {
	return jsonIDs{
		Present: formatRanges(s.idsWith(cat, sub, Present)),
		Absent:  formatRanges(s.idsWith(cat, sub, Absent)),
	}
}

// namesOf lists the names of a category with a state, by value order.
func (s *Set) namesOf(cat category, name func(int64) string) jsonNames {
	out := jsonNames{Present: []string{}, Absent: []string{}}
	for _, id := range s.idsWith(cat, 0, Present) {
		out.Present = append(out.Present, name(id))
	}
	for _, id := range s.idsWith(cat, 0, Absent) {
		out.Absent = append(out.Absent, name(id))
	}
	return out
}

// formatRanges writes sorted IDs as "1-9,12".
func formatRanges(ids []int64) string {
	var b strings.Builder
	for i := 0; i < len(ids); {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(ids[i], 10))
		if j > i {
			b.WriteByte('-')
			b.WriteString(strconv.FormatInt(ids[j], 10))
		}
		i = j + 1
	}
	return b.String()
}

// maxRange bounds the IDs of one category, so that a malformed file cannot
// make the decoder allocate without limit.
const maxRange = 1 << 20

// parseRanges reads "1-9,12". The IDs must ascend.
func parseRanges(s string) ([]int64, error) {
	if s == "" {
		return nil, nil
	}
	var ids []int64
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.ParseInt(lo, 10, 64)
		if err != nil || a < 0 {
			return nil, fmt.Errorf("bad range %q", part)
		}
		b := a
		if isRange {
			if b, err = strconv.ParseInt(hi, 10, 64); err != nil || b <= a {
				return nil, fmt.Errorf("bad range %q", part)
			}
		}
		if len(ids) > 0 && a <= ids[len(ids)-1] {
			return nil, fmt.Errorf("range %q is not in ascending order", part)
		}
		if b-a >= maxRange || int64(len(ids))+b-a >= maxRange {
			return nil, fmt.Errorf("range %q is too large", part)
		}
		for id := a; id <= b; id++ {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// MarshalJSON encodes the set in the format described at [FormatVersion]. The
// output is deterministic and has no timestamps: it depends only on what the
// set records. Called directly it returns the indented, human readable
// form that profile files use; json.Marshal compacts it. The nil set encodes
// as null.
func (s *Set) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	for k := range s.states {
		if k.cat == catSyscall {
			if c, ok := canonicalArch(k.arch); !ok || c != k.arch {
				return nil, fmt.Errorf("kernel: system calls of unknown architecture %q", k.arch)
			}
		}
	}
	d := s.jsonDoc()
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, e := range d {
		buf.WriteString("  " + strconv.Quote(e.k) + ": ")
		if err := e.write(&buf, "  "); err != nil {
			return nil, err
		}
		if i < len(d)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

// An entry is a member of the JSON document, either a compact value or an
// object with one member per line.
type entry struct {
	k string
	v any
	o []entry // set for an expanded object
	x bool
}

func compact(k string, v any) entry { return entry{k: k, v: v} }

func expanded(k string, members []entry) entry { return entry{k: k, o: members, x: true} }

func (e entry) write(buf *bytes.Buffer, indent string) error {
	if !e.x || len(e.o) == 0 {
		v := e.v
		if e.x {
			v = struct{}{}
		}
		enc := json.NewEncoder(buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return err
		}
		buf.Truncate(buf.Len() - 1) // the newline of Encode
		return nil
	}
	buf.WriteString("{\n")
	in := indent + "  "
	for i, m := range e.o {
		buf.WriteString(in + strconv.Quote(m.k) + ": ")
		if err := m.write(buf, in); err != nil {
			return err
		}
		if i < len(e.o)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString(indent + "}")
	return nil
}

// jsonDoc lists the members of the document in order.
func (s *Set) jsonDoc() []entry {
	aliases := s.aliases
	if aliases == nil {
		aliases = []string{}
	}
	version := ""
	if !s.kernel.IsZero() {
		version = s.kernel.String()
	}
	strMap := func(k string, m map[string]string) entry {
		var es []entry
		for _, name := range sortedStrings(m) {
			es = append(es, compact(name, m[name]))
		}
		return expanded(k, es)
	}

	attach := []entry{
		compact("present", formatRanges(s.idsWith(catAttach, 0, Present))),
		compact("absent", formatRanges(s.idsWith(catAttach, 0, Absent))),
	}
	var progs []entry
	for _, t := range s.progTypesOf(catAttachProg) {
		progs = append(progs, compact(progName(t), s.rangesOf(catAttachProg, t)))
	}
	attach = append(attach, expanded("progs", progs))

	var helperProgs []entry
	for _, t := range s.progTypesOf(catHelperProg) {
		helperProgs = append(helperProgs, compact(progName(t), s.rangesOf(catHelperProg, t)))
	}

	var limits []entry
	for l := Limit(0); l < numLimits; l++ {
		if v, ok := s.limits[l]; ok {
			limits = append(limits, compact(limitName[l].json, v))
		}
	}

	var syscalls []entry
	for _, arch := range archNames {
		if sc, ok := s.jsonSyscalls(arch); ok {
			syscalls = append(syscalls, compact(arch, sc))
		}
	}

	notes := s.notes
	var noteEntries []entry
	for _, name := range sortedStrings(notes) {
		noteEntries = append(noteEntries, compact(name, notes[name]))
	}

	flag := func(table []since.Enum) func(int64) string {
		return func(id int64) string { return flagName(table, id) }
	}
	feats := s.namesOf(catFeature, func(id int64) string { return Feature(id).String() })
	es := []entry{
		compact("format", FormatVersion),
		compact("name", s.name),
		compact("aliases", aliases),
		compact("distro", jsonDistro(s.distro)),
		compact("arch", s.arch),
		compact("kernel", jsonKernel{
			Version: version, Mainline: s.mainline, Release: s.release,
			Package: s.pkg.Name, SHA256: s.pkg.SHA256, URL: s.pkg.URL,
		}),
		compact("userspace", jsonUserspace(s.user)),
		strMap("config", s.config),
		strMap("sysctl", s.sysctl),
		compact("isa", s.namesOf(catISA, func(id int64) string { return ISA(id).String() })),
		compact("features", feats),
		compact("progTypes", s.rangesOf(catProg, 0)),
		expanded("attachTypes", attach),
		compact("mapTypes", s.rangesOf(catMap, 0)),
		compact("mapFlags", s.namesOf(catMapFlag, flag(since.MapFlags))),
		compact("helpers", jsonHelpers{
			Known:  formatRanges(s.idsWith(catHelper, 0, Present)),
			Absent: formatRanges(s.idsWith(catHelper, 0, Absent)),
		}),
		expanded("progHelpers", helperProgs),
		compact("btfKinds", s.rangesOf(catBTF, 0)),
		compact("limits", limitsObject(limits)),
		expanded("seccomp", []entry{
			compact("actions", s.namesOf(catSeccompAction, func(id int64) string { return flagName(since.SeccompActions, id) })),
			compact("flags", s.namesOf(catSeccompFlag, flag(since.SeccompFlags))),
			compact("notify", s.namesOf(catNotify, func(id int64) string { return SeccompNotify(id).String() })),
		}),
		expanded("syscalls", syscalls),
		expanded("unknown", noteEntries),
	}
	// Features is omitted when empty, so a profile recorded before the
	// feature category still round-trips.
	if len(feats.Present) == 0 && len(feats.Absent) == 0 {
		es = slices.DeleteFunc(es, func(e entry) bool { return e.k == "features" })
	}
	return es
}

// limitsObject renders limit entries as an ordered object.
type limitsObject []entry

func (l limitsObject) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, e := range l {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(e.k) + ": " + strconv.FormatUint(e.v.(uint64), 10))
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func sortedStrings(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// jsonSyscalls describes the system calls of an architecture against the
// since table, if the set has any for it.
func (s *Set) jsonSyscalls(arch string) (jsonSyscalls, bool) {
	has := false
	for k := range s.states {
		if k.cat == catSyscall && k.arch == arch {
			has = true
			break
		}
	}
	if !has {
		return jsonSyscalls{}, false
	}
	out := jsonSyscalls{Absent: []string{}, Unknown: []string{}, Extra: jsonNames{Present: []string{}, Absent: []string{}}}
	inTable := map[string]bool{}
	for _, name := range tableSyscalls(arch) {
		inTable[name] = true
		switch s.states[key{cat: catSyscall, arch: arch, name: name}] {
		case Absent:
			out.Absent = append(out.Absent, name)
		case Unknown:
			out.Unknown = append(out.Unknown, name)
		}
	}
	var extra []string
	for k := range s.states {
		if k.cat == catSyscall && k.arch == arch && !inTable[k.name] {
			extra = append(extra, k.name)
		}
	}
	slices.Sort(extra)
	for _, name := range extra {
		if s.states[key{cat: catSyscall, arch: arch, name: name}] == Present {
			out.Extra.Present = append(out.Extra.Present, name)
		} else {
			out.Extra.Absent = append(out.Extra.Absent, name)
		}
	}
	return out, true
}

// UnmarshalJSON decodes a set from the format of [Set.MarshalJSON]. It is
// strict: an unknown member, a format other than [FormatVersion], an
// unknown name or a malformed range is an error wrapping [ErrFormat].
// Decoding null leaves the set unchanged.
func (s *Set) UnmarshalJSON(data []byte) error {
	if string(bytes.TrimSpace(data)) == "null" {
		return nil
	}
	var d jsonSet
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrFormat)
	}
	if d.Format != FormatVersion {
		return fmt.Errorf("%w: format %d, want %d", ErrFormat, d.Format, FormatVersion)
	}
	b, err := d.build()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFormat, err)
	}
	*s = *b
	return nil
}

// build makes the set of a decoded document.
func (d *jsonSet) build() (*Set, error) {
	b := NewBuilder(d.Name)
	b.SetAliases(d.Aliases...)
	b.SetDistro(Distro(d.Distro))
	b.s.arch = d.Arch
	if d.Kernel.Version != "" {
		v, err := bpf.ParseKernelVersion(d.Kernel.Version)
		if err != nil {
			return nil, err
		}
		b.SetKernel(v)
	}
	b.SetRelease(d.Kernel.Release)
	b.SetPackage(KernelPackage{Name: d.Kernel.Package, SHA256: d.Kernel.SHA256, URL: d.Kernel.URL})
	b.SetUserspace(Userspace(d.Userspace))
	for k, v := range d.Config {
		b.SetConfig(k, v)
	}
	for k, v := range d.Sysctl {
		b.SetSysctl(k, v)
	}
	for k, v := range d.Unknown {
		b.Note(k, v)
	}

	fill := func(cat category, sub int64, in jsonIDs) error {
		for st, text := range map[State]string{Present: in.Present, Absent: in.Absent} {
			ids, err := parseRanges(text)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if _, dup := b.s.states[key{cat: cat, sub: sub, id: id}]; dup {
					return fmt.Errorf("ID %d is both present and absent", id)
				}
				b.set(key{cat: cat, sub: sub, id: id}, st)
			}
		}
		return nil
	}
	if err := fill(catProg, 0, d.ProgTypes); err != nil {
		return nil, fmt.Errorf("progTypes: %w", err)
	}
	if err := fill(catMap, 0, d.MapTypes); err != nil {
		return nil, fmt.Errorf("mapTypes: %w", err)
	}
	if err := fill(catBTF, 0, d.BTFKinds); err != nil {
		return nil, fmt.Errorf("btfKinds: %w", err)
	}
	if err := fill(catHelper, 0, jsonIDs{Present: d.Helpers.Known, Absent: d.Helpers.Absent}); err != nil {
		return nil, fmt.Errorf("helpers: %w", err)
	}
	if err := fill(catAttach, 0, jsonIDs{Present: d.AttachTypes.Present, Absent: d.AttachTypes.Absent}); err != nil {
		return nil, fmt.Errorf("attachTypes: %w", err)
	}
	for _, kv := range []struct {
		name string
		cat  category
		m    map[string]jsonIDs
	}{{"attachTypes.progs", catAttachProg, d.AttachTypes.Progs}, {"progHelpers", catHelperProg, d.ProgHelpers}} {
		for name, in := range kv.m {
			t, err := parseProgType(name)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", kv.name, err)
			}
			if err := fill(kv.cat, int64(t), in); err != nil {
				return nil, fmt.Errorf("%s %s: %w", kv.name, name, err)
			}
		}
	}

	for _, n := range []struct {
		what  string
		in    jsonNames
		cat   category
		parse func(string) (int64, error)
	}{
		{"isa", d.ISA, catISA, parseISA},
		{"features", d.Feature, catFeature, parseFeature},
		{"mapFlags", d.MapFlags, catMapFlag, func(s string) (int64, error) { return parseFlag(since.MapFlags, s) }},
		{"seccomp.actions", d.Seccomp.Actions, catSeccompAction, func(s string) (int64, error) { return parseFlag(since.SeccompActions, s) }},
		{"seccomp.flags", d.Seccomp.Flags, catSeccompFlag, func(s string) (int64, error) { return parseFlag(since.SeccompFlags, s) }},
		{"seccomp.notify", d.Seccomp.Notify, catNotify, parseNotify},
	} {
		for st, names := range map[State][]string{Present: n.in.Present, Absent: n.in.Absent} {
			for _, name := range names {
				id, err := n.parse(name)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", n.what, err)
				}
				if _, dup := b.s.states[key{cat: n.cat, id: id}]; dup {
					return nil, fmt.Errorf("%s: %s listed twice", n.what, name)
				}
				b.set(key{cat: n.cat, id: id}, st)
			}
		}
	}

	for name, v := range d.Limits {
		l, ok := limitByJSON(name)
		if !ok || v == 0 {
			return nil, fmt.Errorf("limits: bad limit %q = %d", name, v)
		}
		b.SetLimit(l, v)
	}

	for arch, sc := range d.Syscalls {
		a, ok := canonicalArch(arch)
		if !ok || a != arch {
			return nil, fmt.Errorf("syscalls: unknown architecture %q", arch)
		}
		if err := fillSyscalls(b, a, sc); err != nil {
			return nil, fmt.Errorf("syscalls %s: %w", arch, err)
		}
	}
	s := b.Set()
	s.mainline = d.Kernel.Mainline
	if s.mainline && s.kernel.IsZero() {
		return nil, errors.New("kernel: mainline set without a version")
	}
	return s, nil
}

// fillSyscalls adds the calls of one architecture: every call of the table
// is present except the listed ones.
func fillSyscalls(b *Builder, arch string, sc jsonSyscalls) error {
	table := map[string]bool{}
	for _, name := range tableSyscalls(arch) {
		table[name] = true
		b.set(key{cat: catSyscall, arch: arch, name: name}, Present)
	}
	for st, names := range map[State][]string{Absent: sc.Absent, Unknown: sc.Unknown} {
		for _, name := range names {
			if !table[name] {
				return fmt.Errorf("%s is not in the table", name)
			}
			b.set(key{cat: catSyscall, arch: arch, name: name}, st)
		}
	}
	for st, names := range map[State][]string{Present: sc.Extra.Present, Absent: sc.Extra.Absent} {
		for _, name := range names {
			if table[name] {
				return fmt.Errorf("%s is in the table", name)
			}
			b.set(key{cat: catSyscall, arch: arch, name: name}, st)
		}
	}
	return nil
}

func limitByJSON(name string) (Limit, bool) {
	for l := Limit(0); l < numLimits; l++ {
		if limitName[l].json == name {
			return l, true
		}
	}
	return 0, false
}

func parseISA(name string) (int64, error) {
	for f := ISA(0); f < numISA; f++ {
		if isaName[f].name == name {
			return int64(f), nil
		}
	}
	return 0, fmt.Errorf("unknown instruction set feature %q", name)
}

func parseFeature(name string) (int64, error) {
	for f := Feature(0); f < numFeatures; f++ {
		if featureInfo[f].name == name {
			return int64(f), nil
		}
	}
	return 0, fmt.Errorf("unknown feature %q", name)
}

func parseNotify(name string) (int64, error) {
	for n := SeccompNotify(0); n < numNotify; n++ {
		if notifyName[n] == name {
			return int64(n), nil
		}
	}
	return 0, fmt.Errorf("unknown notify feature %q", name)
}

// parseFlag reads a name of a table, or a value in hex.
func parseFlag(table []since.Enum, name string) (int64, error) {
	if e, ok := since.ByName(table, name); ok {
		return e.ID, nil
	}
	if hex, ok := strings.CutPrefix(name, "0x"); ok {
		v, err := strconv.ParseInt(hex, 16, 64)
		if err == nil && v >= 0 {
			return v, nil
		}
	}
	return 0, fmt.Errorf("unknown name %q", name)
}

// parseProgType reads a program type by name or number.
func parseProgType(name string) (progs.Type, error) {
	if e, ok := since.ByName(since.ProgTypes, name); ok {
		return progs.Type(e.ID), nil
	}
	n, err := strconv.ParseUint(name, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("unknown program type %q", name)
	}
	return progs.Type(n), nil
}
