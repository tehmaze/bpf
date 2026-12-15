package selftests

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// HostArch is the architecture name, as the __arch_* tags spell it, that the
// corpus is evaluated for.
const HostArch = "X86_64"

// PointerValue is the __retval that test_loader treats as "any value": the
// program returns a pointer, whose value cannot be known (POINTER_VALUE in
// bpf_misc.h).
const PointerValue int32 = 0xbadcafe

// TestDataLen is TEST_DATA_LEN of bpf_misc.h, the size of the packet that
// test_loader passes to BPF_PROG_TEST_RUN.
const TestDataLen = 64

// Program flags that a __flag tag can set, as in include/uapi/linux/bpf.h.
const (
	FlagStrictAlignment   uint32 = 1 << 0
	FlagAnyAlignment      uint32 = 1 << 1
	FlagTestRndHi32       uint32 = 1 << 2
	FlagTestStateFreq     uint32 = 1 << 3
	FlagSleepable         uint32 = 1 << 4
	FlagXDPHasFrags       uint32 = 1 << 5
	FlagTestRegInvariants uint32 = 1 << 7
)

// LoadMode says in which JIT setting test_loader runs a program.
type LoadMode uint8

// The values of the load_mode tag. A program without the tag runs in both.
const (
	// LoadAny is the default: with or without the JIT.
	LoadAny LoadMode = iota

	// LoadJITed is __load_if_JITed: only when the JIT is enabled.
	LoadJITed

	// LoadNoJITed is __load_if_no_JITed: only when the JIT is disabled.
	LoadNoJITed
)

// Msg is one expected line pattern: a __msg, __not_msg, __xlated, __jited,
// __stderr or __stdout.
type Msg struct {
	// Raw is the pattern as written, including any {{regex}} parts.
	Raw string

	// Negative marks a __not_msg: the pattern must not occur in its span.
	Negative bool

	// OnNextLine is set on disassembly patterns (__xlated, __jited, ...):
	// the match must be on the line after the previous match, unless a "..."
	// pattern came in between.
	OnNextLine bool

	// re is the compiled pattern when Raw has a {{...}} part, else nil and
	// the pattern is a plain substring.
	re *regexp.Regexp
}

// IsRegex reports whether the pattern has a {{...}} part.
func (m Msg) IsRegex() bool { return m.re != nil }

// find returns the byte range of the first match in s.
func (m Msg) find(s string) (start, end int, ok bool) {
	if m.re == nil {
		i := strings.Index(s, m.Raw)
		if i < 0 {
			return 0, 0, false
		}
		return i, i + len(m.Raw), true
	}
	loc := m.re.FindStringIndex(s)
	if loc == nil {
		return 0, 0, false
	}
	return loc[0], loc[1], true
}

// compileMsg builds a Msg. The pattern is verbatim text with regular
// expressions, in POSIX extended syntax, between "{{" and "}}".
func compileMsg(raw string, negative, onNextLine bool) (Msg, error) {
	m := Msg{Raw: raw, Negative: negative, OnNextLine: onNextLine}
	if !strings.Contains(raw, "{{") {
		return m, nil
	}
	var b strings.Builder
	rest := raw
	for rest != "" {
		open := strings.Index(rest, "{{")
		if open < 0 {
			b.WriteString(regexp.QuoteMeta(rest))
			break
		}
		b.WriteString(regexp.QuoteMeta(rest[:open]))
		rest = rest[open+2:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return Msg{}, fmt.Errorf("pattern %q has an open {{ and no closing }}", raw)
		}
		b.WriteString(rest[:end])
		rest = rest[end+2:]
	}
	re, err := regexp.CompilePOSIX(b.String())
	if err != nil {
		// Go's POSIX mode is stricter than regcomp(3); accept what the
		// full syntax accepts.
		var err2 error
		re, err2 = regexp.Compile(b.String())
		if err2 != nil {
			return Msg{}, fmt.Errorf("pattern %q: %w", raw, err)
		}
	}
	m.re = re
	return m, nil
}

// Mode is what a test expects when its program is loaded in one mode,
// privileged or unprivileged.
type Mode struct {
	// Failure is true when the load is expected to fail. Without a
	// __success or __failure tag the test expects success.
	Failure bool

	// Msgs are the __msg and __not_msg patterns, in order, matched against
	// the verifier log.
	Msgs []Msg

	// HasRetval is true when a __retval was given: the program is run and
	// its return value compared, unless the load is expected to fail.
	HasRetval bool

	// Retval is the expected return value, compared as a 32-bit integer;
	// PointerValue accepts any.
	Retval int32

	// Caps are the capabilities (a bit set indexed by capability number)
	// that __caps_unpriv asks for; zero in privileged mode.
	Caps uint64

	// Xlated, Jited, Stderr and Stdout are the patterns of the checks that
	// need a kernel. They are recorded and never evaluated here. Jited is
	// only filled when an __arch_* tag for the host architecture came
	// before it, as in test_loader.
	Xlated []Msg
	Jited  []Msg
	Stderr []Msg
	Stdout []Msg
}

// Expect is the specification test_loader derives from the BTF decl tags of
// one program (parse_test_spec).
type Expect struct {
	// Description is the __description, or "" when there is none; the
	// program name is then the test name.
	Description string

	// Priv and Unpriv are the expectations of the two modes. Unpriv is
	// filled even when RunUnpriv is false; it then equals Priv, inherited
	// as test_loader does.
	Priv   Mode
	Unpriv Mode

	// RunPriv and RunUnpriv say which modes the tags ask for. Any
	// unprivileged tag (__success_unpriv, __msg_unpriv, __retval_unpriv,
	// __caps_unpriv, ...) selects unprivileged mode; any other tag selects
	// privileged mode; with no such tag privileged mode is implied. Both
	// can be true.
	RunPriv   bool
	RunUnpriv bool

	// Auxiliary marks a program that is loaded along with the tests that
	// need it, and is no test of its own.
	Auxiliary bool

	// LogLevel is the __log_level, 0 when absent.
	LogLevel int

	// Flags are the program flags that the __flag tags set, ClearFlags the
	// ones that "!"-prefixed tags clear from test_loader's default flags
	// (which depend on the running kernel and are not modelled here).
	Flags      uint32
	ClearFlags uint32

	// BTFPath is the __btf_path, "" when absent.
	BTFPath string

	// BTFFuncPath is the __btf_func_path (Linux 7.x), "" when absent.
	BTFFuncPath string

	// LinearSize is the __linear_size (Linux 7.x): the size of the linear
	// area of a non-linear skb, 0 for a linear one. HasLinearSize says the
	// tag was given; test_loader only accepts it for sched_act, sched_cls
	// and cgroup_skb programs.
	LinearSize    int
	HasLinearSize bool

	// Arch are the architectures of the __arch_* tags, spelled as the tags
	// do ("X86_64", "ARM64", "RISCV64", "s390x"). Empty means every
	// architecture.
	Arch []string

	// Load is the JIT condition of __load_if_JITed and __load_if_no_JITed.
	Load LoadMode

	// Unrecognised are the tags of the "comment:" family that parse_test_spec
	// does not understand, and so ignores.
	Unrecognised []string
}

// RunsOn reports whether the tests run on an architecture, spelled as in
// the __arch_* tags.
func (e *Expect) RunsOn(arch string) bool {
	if len(e.Arch) == 0 {
		return true
	}
	for _, a := range e.Arch {
		if a == arch {
			return true
		}
	}
	return false
}

// Name returns the test name of a mode: the description or program name, and
// for unprivileged mode a " @unpriv" suffix.
func (e *Expect) Name(prog string, unpriv bool) string {
	n := e.Description
	if n == "" {
		n = prog
	}
	if unpriv {
		n += " @unpriv"
	}
	return n
}

// Tag prefixes of test_loader.c.
const (
	tagFailure       = "comment:test_expect_failure"
	tagSuccess       = "comment:test_expect_success"
	tagFailureUnpriv = "comment:test_expect_failure_unpriv"
	tagSuccessUnpriv = "comment:test_expect_success_unpriv"
	tagAuxiliary     = "comment:test_auxiliary"
	tagAuxiliaryUnpr = "comment:test_auxiliary_unpriv"
	tagMsg           = "comment:test_expect_msg="
	tagNotMsg        = "comment:test_expect_not_msg="
	tagMsgUnpriv     = "comment:test_expect_msg_unpriv="
	tagNotMsgUnpriv  = "comment:test_expect_not_msg_unpriv="
	tagXlated        = "comment:test_expect_xlated="
	tagXlatedUnpriv  = "comment:test_expect_xlated_unpriv="
	tagJited         = "comment:test_jited="
	tagJitedUnpriv   = "comment:test_jited_unpriv="
	tagStderr        = "comment:test_expect_stderr="
	tagStderrUnpriv  = "comment:test_expect_stderr_unpriv="
	tagStdout        = "comment:test_expect_stdout="
	tagStdoutUnpriv  = "comment:test_expect_stdout_unpriv="
	tagDescription   = "comment:test_description="
	tagRetval        = "comment:test_retval="
	tagRetvalUnpriv  = "comment:test_retval_unpriv="
	tagLogLevel      = "comment:test_log_level="
	tagProgFlags     = "comment:test_prog_flags="
	tagArch          = "comment:test_arch="
	tagBTFPath       = "comment:test_btf_path="
	tagCapsUnpriv    = "comment:test_caps_unpriv="
	tagBTFFuncPath   = "comment:test_btf_func_path="
	tagLinearSize    = "comment:test_linear_size="
	tagLoadMode      = "comment:load_mode="
	tagCommentFamily = "comment:"
)

// dynamicValue returns the text of a message tag. In the form of Linux 6.x,
// "<prefix><counter>=<text>", it skips the counter, which the selftests add
// because the compiler drops a repeated decl tag. In the form of Linux 7.x
// (current is true) the tag has been stripped of its "comment:<N>:" prefix,
// which makes it unique, and the text follows the prefix.
func dynamicValue(tag, prefix string, current bool) (string, bool) {
	if !strings.HasPrefix(tag, prefix) {
		return "", false
	}
	rest := tag[len(prefix):]
	if current {
		// Linux 7.x: the order comes from the "comment:<N>:" prefix, so
		// the text follows the "=" directly.
		return rest, true
	}
	i := strings.IndexByte(rest, '=')
	if i < 0 {
		return "", false
	}
	return rest[i+1:], true
}

// parseInt parses the numbers of the tags like test_loader's parse_int: hex
// after "0x", decimal otherwise, then truncated to 32 bits.
func parseInt(s string) (int32, error) {
	var v int64
	var err error
	if rest, ok := strings.CutPrefix(s, "0x"); ok {
		v, err = strconv.ParseInt(rest, 16, 64)
	} else {
		v, err = strconv.ParseInt(s, 10, 64)
	}
	if err != nil {
		return 0, fmt.Errorf("cannot parse %q as a number", s)
	}
	return int32(v), nil //nolint:gosec // truncation is test_loader's behaviour
}

// parseRetval is parse_retval: the literal _INT_MIN, or a number. The macro
// POINTER_VALUE reaches the tag already expanded.
func parseRetval(s string) (int32, error) {
	if s == "_INT_MIN" {
		return math.MinInt32, nil
	}
	return parseInt(s)
}

// parseCaps is parse_caps: capability numbers separated by "|".
func parseCaps(s string) (uint64, error) {
	var caps uint64
	for tok := range strings.SplitSeq(s, "|") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "CAP_") {
			return 0, fmt.Errorf("capability %s has no numeric value", tok)
		}
		n, err := strconv.ParseInt(tok, 10, 32)
		if err != nil || n <= 0 || n > 63 {
			return 0, fmt.Errorf("cannot parse capability %q", tok)
		}
		caps |= 1 << uint(n)
	}
	return caps, nil
}

var flagNames = map[string]uint32{
	"BPF_F_STRICT_ALIGNMENT":    FlagStrictAlignment,
	"BPF_F_ANY_ALIGNMENT":       FlagAnyAlignment,
	"BPF_F_TEST_RND_HI32":       FlagTestRndHi32,
	"BPF_F_TEST_STATE_FREQ":     FlagTestStateFreq,
	"BPF_F_SLEEPABLE":           FlagSleepable,
	"BPF_F_XDP_HAS_FRAGS":       FlagXDPHasFrags,
	"BPF_F_TEST_REG_INVARIANTS": FlagTestRegInvariants,
}

// dynTag describes a tag of the "<prefix><counter>=<text>" family.
type dynTag struct {
	prefix   string
	list     func(*Expect) *[]Msg
	negative bool // a __not_msg
	disasm   bool // matched line by line, "..." allowed
	mode     int  // 0 privileged, 1 unprivileged, -1 selects no mode
	jit      bool // only collected after an __arch_* tag for the host
}

var dynTags = []dynTag{
	{tagMsg, func(e *Expect) *[]Msg { return &e.Priv.Msgs }, false, false, 0, false},
	{tagNotMsg, func(e *Expect) *[]Msg { return &e.Priv.Msgs }, true, false, 0, false},
	{tagMsgUnpriv, func(e *Expect) *[]Msg { return &e.Unpriv.Msgs }, false, false, 1, false},
	{tagNotMsgUnpriv, func(e *Expect) *[]Msg { return &e.Unpriv.Msgs }, true, false, 1, false},
	{tagXlated, func(e *Expect) *[]Msg { return &e.Priv.Xlated }, false, true, 0, false},
	{tagXlatedUnpriv, func(e *Expect) *[]Msg { return &e.Unpriv.Xlated }, false, true, 1, false},
	{tagJited, func(e *Expect) *[]Msg { return &e.Priv.Jited }, false, true, 0, true},
	{tagJitedUnpriv, func(e *Expect) *[]Msg { return &e.Unpriv.Jited }, false, true, 1, true},
	{tagStderr, func(e *Expect) *[]Msg { return &e.Priv.Stderr }, false, true, -1, false},
	{tagStderrUnpriv, func(e *Expect) *[]Msg { return &e.Unpriv.Stderr }, false, true, -1, false},
	{tagStdout, func(e *Expect) *[]Msg { return &e.Priv.Stdout }, false, true, -1, false},
	{tagStdoutUnpriv, func(e *Expect) *[]Msg { return &e.Unpriv.Stdout }, false, true, -1, false},
}

// specParser is the state of one ParseExpect call.
type specParser struct {
	e         Expect
	mode      [2]bool // modes selected by tags: privileged, unprivileged
	unprivRes bool    // an unprivileged __success or __failure was given
	unprivRet bool    // an unprivileged __retval was given

	// current is true while parsing a tag of the Linux 7.x form.
	current    bool
	archSeen   bool
	collectJit bool

	// follows says, per message list, whether the next disassembly pattern
	// must match on the line after the previous one. A "..." clears it for
	// one pattern.
	follows map[*[]Msg]bool
}

func (p *specParser) disasm(list *[]Msg, raw string) error {
	if raw == "..." {
		p.follows[list] = false
		return nil
	}
	on, seen := p.follows[list]
	if !seen {
		on = true
	}
	m, err := compileMsg(raw, false, on)
	if err != nil {
		return err
	}
	*list = append(*list, m)
	p.follows[list] = true
	return nil
}

func (p *specParser) dynamic(tag string) (handled bool, err error) {
	for _, d := range dynTags {
		raw, ok := dynamicValue(tag, d.prefix, p.current)
		if !ok {
			continue
		}
		if d.jit {
			if !p.archSeen {
				return true, errors.New("__jited used before __arch_*")
			}
			if !p.collectJit {
				return true, nil
			}
		}
		list := d.list(&p.e)
		if d.mode >= 0 {
			p.mode[d.mode] = true
		}
		if d.disasm {
			return true, p.disasm(list, raw)
		}
		m, err := compileMsg(raw, d.negative, false)
		if err != nil {
			return true, err
		}
		*list = append(*list, m)
		return true, nil
	}
	return false, nil
}

func (p *specParser) flag(val string) error {
	clr := strings.HasPrefix(val, "!")
	val = strings.TrimPrefix(val, "!")
	f, known := flagNames[val]
	if !known {
		n, err := parseInt(val)
		if err != nil {
			return err
		}
		f = uint32(n) //nolint:gosec // a bit pattern
	}
	if clr {
		p.e.ClearFlags |= f
		p.e.Flags &^= f
	} else {
		p.e.Flags |= f
		p.e.ClearFlags &^= f
	}
	return nil
}

func (p *specParser) tag(tag string) error {
	e := &p.e
	switch tag {
	case tagFailure:
		e.Priv.Failure, p.mode[0] = true, true
		return nil
	case tagSuccess:
		e.Priv.Failure, p.mode[0] = false, true
		return nil
	case tagFailureUnpriv:
		e.Unpriv.Failure, p.mode[1], p.unprivRes = true, true, true
		return nil
	case tagSuccessUnpriv:
		e.Unpriv.Failure, p.mode[1], p.unprivRes = false, true, true
		return nil
	case tagAuxiliary:
		e.Auxiliary, p.mode[0] = true, true
		return nil
	case tagAuxiliaryUnpr:
		e.Auxiliary, p.mode[1] = true, true
		return nil
	}
	if handled, err := p.dynamic(tag); handled {
		return err
	}
	var err error
	switch {
	case strings.HasPrefix(tag, tagDescription):
		e.Description = tag[len(tagDescription):]
	case strings.HasPrefix(tag, tagRetvalUnpriv):
		e.Unpriv.Retval, err = parseRetval(tag[len(tagRetvalUnpriv):])
		e.Unpriv.HasRetval, p.unprivRet, p.mode[1] = true, true, true
	case strings.HasPrefix(tag, tagRetval):
		e.Priv.Retval, err = parseRetval(tag[len(tagRetval):])
		e.Priv.HasRetval, p.mode[0] = true, true
	case strings.HasPrefix(tag, tagLogLevel):
		var n int32
		n, err = parseInt(tag[len(tagLogLevel):])
		e.LogLevel = int(n)
	case strings.HasPrefix(tag, tagProgFlags):
		err = p.flag(tag[len(tagProgFlags):])
	case strings.HasPrefix(tag, tagArch):
		arch := tag[len(tagArch):]
		switch arch {
		case "X86_64", "ARM64", "RISCV64", "s390x", "LOONGARCH":
		default:
			return fmt.Errorf("bad arch spec %q", arch)
		}
		e.Arch = append(e.Arch, arch)
		p.archSeen = true
		p.collectJit = arch == HostArch
		p.follows[&e.Priv.Jited], p.follows[&e.Unpriv.Jited] = true, true
	case strings.HasPrefix(tag, tagBTFPath):
		e.BTFPath = tag[len(tagBTFPath):]
	case strings.HasPrefix(tag, tagBTFFuncPath):
		e.BTFFuncPath = tag[len(tagBTFFuncPath):]
	case strings.HasPrefix(tag, tagLinearSize):
		var n int32
		n, err = parseInt(tag[len(tagLinearSize):])
		e.LinearSize, e.HasLinearSize = int(n), true
	case strings.HasPrefix(tag, tagCapsUnpriv):
		e.Unpriv.Caps, err = parseCaps(tag[len(tagCapsUnpriv):])
		p.mode[1] = true
	case strings.HasPrefix(tag, tagLoadMode):
		switch val := tag[len(tagLoadMode):]; val {
		case "jited":
			e.Load = LoadJITed
		case "no_jited":
			e.Load = LoadNoJITed
		default:
			return fmt.Errorf("bad load spec %q", val)
		}
	default:
		e.Unrecognised = append(e.Unrecognised, tag)
	}
	return err
}

// orderedTag is a tag with its position resolved.
type orderedTag struct {
	n       int    // the counter of a Linux 7.x tag, -1 for the 6.x form
	tag     string // "comment:" and the rest, without the counter
	orig    string
	current bool
}

// orderTags returns the tags in the order test_loader processes them. Linux
// 7.x writes tags as "comment:<N>:<text>" and sorts them by N, because the
// compiler does not keep the order of the attributes; the form of 6.x,
// "comment:<text>", relies on BTF order and is kept as it is. Tags outside
// the "comment:" family are dropped, and so are tags whose "comment:<N>:"
// prefix is malformed.
func orderTags(tags []string) []orderedTag {
	var out []orderedTag
	for _, t := range tags {
		rest, ok := strings.CutPrefix(t, tagCommentFamily)
		if !ok {
			continue
		}
		if i := strings.IndexByte(rest, ':'); i > 0 {
			if n, err := strconv.Atoi(rest[:i]); err == nil && n >= 0 {
				out = append(out, orderedTag{n, tagCommentFamily + rest[i+1:], t, true})
				continue
			}
		}
		out = append(out, orderedTag{-1, t, t, false})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].n < out[j].n })
	return out
}

// ParseExpect derives the expectations of a program from the strings of the
// BTF decl tags on its function, in BTF order, following parse_test_spec of
// test_loader.c. Tags outside the "comment:" family are ignored. An
// unparsable value or pattern is an error, which makes test_loader skip the
// program (it is not a test).
//
// Two encodings are understood. Linux 7.x writes "comment:<N>:<tag>" and is
// processed in the order of N, with the message text directly after the "=".
// Linux 6.x writes "comment:<tag>" in BTF order, with a counter inside message
// tags ("comment:test_expect_msg=<counter>=<text>"); a 6.x message tag
// without the counter is listed in Expect.Unrecognised, as that test_loader
// ignored it.
func ParseExpect(tags []string) (*Expect, error) {
	p := specParser{follows: map[*[]Msg]bool{}}
	for _, it := range orderTags(tags) {
		p.current = it.current
		if err := p.tag(it.tag); err != nil {
			return nil, fmt.Errorf("tag %q: %w", it.orig, err)
		}
	}
	e := &p.e
	e.RunPriv, e.RunUnpriv = p.mode[0], p.mode[1]
	if !e.RunPriv && !e.RunUnpriv {
		e.RunPriv = true
	}

	// Unprivileged expectations default to the privileged ones.
	if !p.unprivRes {
		e.Unpriv.Failure = e.Priv.Failure
	}
	if !p.unprivRet {
		e.Unpriv.Retval = e.Priv.Retval
		e.Unpriv.HasRetval = e.Priv.HasRetval
	}
	inherit := func(dst *[]Msg, src []Msg) {
		if len(*dst) == 0 {
			*dst = append([]Msg(nil), src...)
		}
	}
	inherit(&e.Unpriv.Msgs, e.Priv.Msgs)
	inherit(&e.Unpriv.Xlated, e.Priv.Xlated)
	inherit(&e.Unpriv.Jited, e.Priv.Jited)
	inherit(&e.Unpriv.Stderr, e.Priv.Stderr)
	inherit(&e.Unpriv.Stdout, e.Priv.Stdout)
	return e, nil
}

// WillExecute reports whether test_loader runs the program after loading it
// in a mode: a retval was given and the load is expected to succeed. The
// alignment rule of BPF_F_ANY_ALIGNMENT only matters for architectures
// without efficient unaligned access, which x86_64 has.
func (m *Mode) WillExecute() bool { return m.HasRetval && !m.Failure }

// MatchLog checks a verifier log (or another text) against expected
// patterns the way test_loader's validate_msgs does. Positive patterns must
// occur in order, each after the end of the previous match; a negative
// pattern must not occur between the positive matches around it; a pattern
// with OnNextLine must match on the line after the previous positive
// match. It returns nil when all hold, else an error naming the first
// pattern that does not.
func MatchLog(msgs []Msg, log string) error {
	type span struct {
		start, end, line int
		ok               bool
	}
	matches := make([]span, len(msgs))

	// Positive patterns, sequentially.
	cursor, prev, line := 0, 0, 0
	for i, m := range msgs {
		if m.Negative {
			continue
		}
		s, e, ok := m.find(log[cursor:])
		if !ok {
			continue
		}
		s, e = s+cursor, e+cursor
		line += strings.Count(log[prev:s], "\n")
		matches[i] = span{s, e, line, true}
		cursor, prev = e, s
	}

	// Negative patterns, each within the span between the positive matches
	// around it. An unmatched following positive pattern leaves the span
	// unbounded on the right, as no failure is reported for it twice.
	spanStart := 0
	for i := 0; i < len(msgs); i++ {
		if !msgs[i].Negative {
			if matches[i].ok {
				spanStart = matches[i].end
			}
			continue
		}
		spanEnd := len(log)
		j := i
		for ; j < len(msgs); j++ {
			if msgs[j].Negative {
				continue
			}
			if matches[j].ok {
				spanEnd = matches[j].start
			} else {
				spanEnd = -1
			}
			break
		}
		for k := i; k < j; k++ {
			s, e, ok := msgs[k].find(log[spanStart:])
			if ok && spanEnd >= 0 && e+spanStart <= spanEnd {
				matches[k] = span{s + spanStart, e + spanStart, 0, true}
			}
		}
		i = j - 1
	}

	var last *span
	for i, m := range msgs {
		sp := matches[i]
		switch {
		case m.Negative && sp.ok:
			return fmt.Errorf("unexpected %q", m.Raw)
		case m.Negative:
			continue
		case !sp.ok:
			return fmt.Errorf("expected %q", m.Raw)
		case m.OnNextLine && last != nil && last.line+1 != sp.line:
			return fmt.Errorf("%q: expected on line %d, found on line %d", m.Raw, last.line+1, sp.line)
		}
		last = &matches[i]
	}
	return nil
}
