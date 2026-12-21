package selftests

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
)

// Verify outcomes: how ebpf.Validate compares with the annotation.
const (
	// AgreeAccept: we accept and the kernel accepts.
	AgreeAccept = "agree-accept"

	// AgreeReject: we reject and the kernel rejects.
	AgreeReject = "agree-reject"

	// FalseAccept: we accept a program the kernel rejects. Expected in
	// bulk, since Verify is structural.
	FalseAccept = "false-accept"

	// FalseReject: we reject a program the kernel accepts. A bug or a
	// missing feature.
	FalseReject = "false-reject"
)

// Retval outcomes: how a run compares with the expected return value.
const (
	// RetvalMatch: the return value is the expected one.
	RetvalMatch = "match"

	// RetvalMismatch: the program returned another value.
	RetvalMismatch = "mismatch"

	// RetvalNeedsCtx: the run faulted reading through the context pointer,
	// which the interpreter does not model per program type.
	RetvalNeedsCtx = "needs-ctx"

	// RetvalUnsupportedHelper: the program calls a helper that is not
	// registered.
	RetvalUnsupportedHelper = "unsupported-helper"

	// RetvalVerifyRejected: Verify rejected the program (for another reason
	// than a helper), so it was not run.
	RetvalVerifyRejected = "verify-rejected"

	// RetvalError: the run failed in another way, a fault of the program
	// such as an out of bounds access or the instruction limit.
	RetvalError = "error"

	// RetvalInternal: the interpreter failed in a way that is not a fault of
	// the program, or panicked. It is a bug in this module.
	RetvalInternal = "internal"
)

// Result is the outcome of evaluating one case. TestCorpus writes one per
// line as JSON.
//
// loadcheck.Record is not reused: it describes a feature check against a
// running kernel (suite, kernel release, errno), has one verdict per line
// and no place for a program identity, a second dimension (the run) or a
// root cause. A Result keeps the program identity and carries both
// comparisons with a category each.
type Result struct {
	File        string `json:"file"`
	Func        string `json:"func"`
	Section     string `json:"section"`
	ProgType    string `json:"prog_type"`
	AttachType  string `json:"attach_type,omitempty"`
	Description string `json:"description,omitempty"`
	Insns       int    `json:"insns"`

	// ExpectFailure is the kernel's expected verdict in privileged mode.
	ExpectFailure bool `json:"expect_failure"`

	// Verify is one of the four Verify outcomes, or "panic".
	Verify string `json:"verify"`

	// VerifyErr is our verifier's error, "" on accept.
	VerifyErr string `json:"verify_err,omitempty"`

	// VerifyCategory and VerifyDetail classify the disagreement. For a
	// false reject: why we rejected. For a false accept: what the kernel's
	// expected message is about, the check we lack. For an agreeing reject:
	// why we rejected.
	VerifyCategory string `json:"verify_category,omitempty"`
	VerifyDetail   string `json:"verify_detail,omitempty"`

	// VerifyStubbed is set for a program that Verify rejected for an
	// unregistered helper: the verdict of a second Verify with every helper
	// ID registered, "accept" or the error. It shows what the helper hid.
	// VerifyStubbedOutcome is the outcome of that second Verify, and equals
	// Verify for a program with no helper problem.
	VerifyStubbed        string `json:"verify_stubbed,omitempty"`
	VerifyStubbedOutcome string `json:"verify_stubbed_outcome,omitempty"`

	// Retval is the outcome of the run, "" when the case has no expected
	// retval or expects a failure.
	Retval string `json:"retval,omitempty"`

	// Want and Got are the expected and the returned value, as 32-bit
	// signed integers, when the program ran to completion. WantAny is set
	// for POINTER_VALUE.
	Want    *int32 `json:"want,omitempty"`
	Got     *int32 `json:"got,omitempty"`
	WantAny bool   `json:"want_any,omitempty"`

	// RetvalErr is the error of a run that did not complete.
	RetvalErr string `json:"retval_err,omitempty"`

	// RetvalCategory and RetvalDetail classify a mismatch or error.
	RetvalCategory string `json:"retval_category,omitempty"`
	RetvalDetail   string `json:"retval_detail,omitempty"`

	// Notes records substitutions made to build the case, such as a map
	// type this module lacks.
	Notes []string `json:"notes,omitempty"`
}

// slotIndex returns the index in insns of the instruction at raw slot pc,
// or -1. An LD_IMM64 occupies two slots.
func slotIndex(insns []ebpf.Instruction, pc int) int {
	slot := 0
	for i, in := range insns {
		if slot == pc {
			return i
		}
		slot++
		if in.Op == ebpf.OpLdImm64 {
			slot++
		}
	}
	return -1
}

func pcOf(err error) (int, bool) {
	var ie *bpf.InstructionError
	if errors.As(err, &ie) {
		return ie.PC, true
	}
	return 0, false
}

// helperTable returns a helper set with the default helpers, or with every
// ID up to the highest known registered as a stub when all is true.
func helperTable(all bool) *ebpf.HelperSet {
	h := ebpf.DefaultHelpers()
	if all {
		for id := int32(1); id <= 260; id++ {
			if !h.Has(id) {
				h.Register(id, func(*ebpf.Call) (uint64, error) { return 0, nil })
			}
		}
	}
	return h
}

// stubKfuncs returns the default kfuncs with every other kfunc of c
// registered as a stub, as helperTable(true) does for helpers.
func stubKfuncs(c *Case) *ebpf.KfuncSet {
	s := ebpf.DefaultKfuncs()
	for _, e := range c.Externs {
		if e.Kind == ebpf.ExternKfunc && !s.Has(e.Name) {
			s.Register(e.Name, func(*ebpf.Call) (uint64, error) { return 0, nil })
		}
	}
	return s
}

// verifyCategory classifies an error of ebpf.Validate. The category is a short
// stable name, the detail the specifics.
func verifyCategory(c *Case, err error) (category, detail string) {
	insns := c.Insns
	pc, hasPC := pcOf(err)
	idx := -1
	if hasPC {
		idx = slotIndex(insns, pc)
	}
	msg := err.Error()
	if idx >= 0 {
		if cat := isaCategory(insns[idx]); cat != "" {
			return cat, fmt.Sprintf("insn %d (%s): %s", idx, insns[idx], msg)
		}
	}
	switch {
	case errors.Is(err, bpf.ErrUnknownHelper):
		if idx >= 0 {
			id := insns[idx].Imm
			if insns[idx].Src == ebpf.CallKfunc && id >= 0 && int(id) < len(c.Externs) {
				return "helper-unsupported", "kfunc " + c.Externs[id].Name
			}
			if c.Object && id == object.PoisonHelper {
				return "helper-unsupported", "poisoned CO-RE relocation"
			}
			if name, ok := ebpf.HelperName(id); ok {
				return "helper-unsupported", fmt.Sprintf("bpf_%s (%d)", name, id)
			}
			return "helper-unsupported", fmt.Sprintf("helper %d", id)
		}
		return "helper-unsupported", msg
	case errors.Is(err, ebpf.ErrUnsupportedByKernel):
		return "kernel-feature", msg
	}
	for _, r := range verifyMessageRules {
		if r.re.MatchString(msg) {
			d := msg
			if idx >= 0 {
				d = fmt.Sprintf("insn %d (%s): %s", idx, insns[idx], msg)
			}
			return r.category, d
		}
	}
	d := msg
	if idx >= 0 {
		d = fmt.Sprintf("insn %d (%s): %s", idx, insns[idx], msg)
	}
	return "verify-other", d
}

// isaCategory names an instruction that this module's codec lacks, one the
// kernel has had since the release in the name.
func isaCategory(in ebpf.Instruction) string {
	switch {
	case in.Op == 0xe5:
		return "isa-may-goto" // BPF_JMP | BPF_JCOND, Linux 6.9
	case in.Op == 0x0d:
		return "isa-gotox" // BPF_JMP | BPF_JA | BPF_X, indirect jump through a jump table, Linux 7.x
	case in.Op == 0xbf && in.Off == 1:
		return "isa-addr-space-cast" // BPF_MOV64_X with off 1, Linux 6.9
	case in.Op&0x07 == 0x03 && in.Op&0xe0 == 0xc0 && (in.Imm == 0x100 || in.Imm == 0x110):
		return "isa-load-acquire-store-release" // BPF_ATOMIC with BPF_LOAD_ACQ or BPF_STORE_REL, Linux 6.15
	}
	return ""
}

// verifyMessageRules map the text of Verify errors to categories. The order
// matters.
var verifyMessageRules = []struct {
	re       *regexp.Regexp
	category string
}{
	{regexp.MustCompile(`(?i)map`), "map-load"},
	{regexp.MustCompile(`(?i)unknown opcode|invalid opcode|unsupported opcode`), "opcode-unknown"},
	{regexp.MustCompile(`(?i)reserved|nonzero|must be zero`), "reserved-field"},
	{regexp.MustCompile(`(?i)write to r10`), "write-r10"},
	{regexp.MustCompile(`(?i)jump|branch|target|out of range`), "jump-target"},
	{regexp.MustCompile(`(?i)call`), "call-target"},
	{regexp.MustCompile(`(?i)exit|last instruction|fall`), "program-end"},
	{regexp.MustCompile(`(?i)register`), "register"},
	{regexp.MustCompile(`(?i)empty|too long|too many`), "program-size"},
}

// kernelMessageRules classify the message the kernel's verifier is expected
// to print for a program that we accept: they name the check that we lack.
var kernelMessageRules = []struct {
	re       *regexp.Regexp
	category string
}{
	{regexp.MustCompile(`(?i)should have been in|at program exit`), "return-value-range"},
	{regexp.MustCompile(`(?i)map_type|map_ptr|bpf_map|prog array|different pointers`), "map-type-checks"},
	{regexp.MustCompile(`(?i)disabled hook|attach|not allowed for this|program type`), "attach-and-program-type"},
	{regexp.MustCompile(`(?i)subtract pointer|from stack pointer|pointer.*(?:scalar|and \d+)`), "pointer-misuse"},
	{regexp.MustCompile(`(?i)invalid write|zero-sized|cannot write into|forbidden`), "memory-bounds"},
	{regexp.MustCompile(`(?i)loop detected`), "loops-and-limits"},
	{regexp.MustCompile(`(?i)!read_ok|uninit|not init|invalid read from stack`), "uninitialised-read"},
	{regexp.MustCompile(`(?i)leaks? addr|pointer comparison|pointer arithmetic|pointer.*prohibited|ptr.*prohibited|R\d+ pointer`), "pointer-misuse"},
	{regexp.MustCompile(`(?i)invalid mem access|invalid access to|invalid (?:bpf_context|stack|map|packet|ctx)|out of bounds|outside of the|min value is|max value is|off=|unbounded|offset|beyond`), "memory-bounds"},
	{regexp.MustCompile(`(?i)back.?edge|infinite loop|call stack|frames|loop is not|too many (?:insns|instructions)|processed \d+ insns|combined stack|stack depth`), "loops-and-limits"},
	{regexp.MustCompile(`(?i)unreachable|dead code`), "unreachable-code"},
	{regexp.MustCompile(`(?i)misaligned|unaligned`), "alignment"},
	{regexp.MustCompile(`(?i)expected=|must be|should be|type=|R\d+ type|invalid arg|arg#|argument|helper|kfunc|func#|cannot call|not allowed|unknown func|program of this type`), "helper-and-type-checks"},
	{regexp.MustCompile(`(?i)reference|acquire|release|lock|spin|rcu|dynptr|iter|refcount`), "resource-tracking"},
	{regexp.MustCompile(`(?i)div|shift|mod `), "alu-checks"},
	{regexp.MustCompile(`(?i)jump|jmp|call|exit|insn|opcode|invalid bpf_ld|BPF_`), "instruction-checks"},
}

func classifyKernelMessage(msgs []Msg) string {
	var raw []string
	for _, m := range msgs {
		if !m.Negative {
			raw = append(raw, m.Raw)
		}
	}
	if len(raw) == 0 {
		return "no-message"
	}
	all := strings.Join(raw, "\n")
	for _, r := range kernelMessageRules {
		if r.re.MatchString(all) {
			return r.category
		}
	}
	return "other"
}

// Evaluate compares one case with this module: ebpf.Validate against the
// expected verdict, and, for a case that expects success and a return
// value, a run in the interpreter as do_prog_test_run does it (a zeroed
// 64-byte packet, one repetition). A panic in the code under test is turned
// into Verify "panic" or Retval RetvalInternal.
func Evaluate(c *Case) (res Result) {
	exp := c.Expect
	res = Result{
		File: c.File, Func: c.Func, Section: c.Section,
		ProgType: string(c.Type), AttachType: string(c.Attach),
		Description: exp.Description, Insns: len(c.Insns),
		ExpectFailure: exp.Priv.Failure,
	}
	built, notes := BuildMaps(c.Maps)
	res.Notes = notes
	if err := Seed(c, built); err != nil {
		res.Notes = append(res.Notes, err.Error())
	}

	func() {
		defer func() {
			if r := recover(); r != nil {
				res.Verify = "panic"
				res.VerifyErr = fmt.Sprint(r)
			}
		}()
		evalVerify(c, built, &res)
	}()

	if exp.Priv.WillExecute() {
		want := exp.Priv.Retval
		res.WantAny = want == PointerValue
		if !res.WantAny {
			res.Want = &want
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					res.Retval = RetvalInternal
					res.RetvalErr = fmt.Sprint(r)
					res.RetvalCategory = "panic"
				}
			}()
			evalRetval(c, built, &res)
		}()
	}
	return res
}

// outcome compares Verify's error with the expected verdict.
func outcome(err error, expectFailure bool) string {
	switch {
	case err == nil && !expectFailure:
		return AgreeAccept
	case err == nil:
		return FalseAccept
	case expectFailure:
		return AgreeReject
	}
	return FalseReject
}

func evalVerify(c *Case, built []maps.Map, res *Result) {
	err := ebpf.Validate(c.Insns, caseOptions(c, built)...)
	res.Verify = outcome(err, res.ExpectFailure)
	res.VerifyStubbedOutcome = res.Verify
	switch {
	case err == nil:
		if res.ExpectFailure {
			res.VerifyCategory = classifyKernelMessage(c.Expect.Priv.Msgs)
			res.VerifyDetail = firstMsg(c.Expect.Priv.Msgs)
		}
		return
	case errors.Is(err, bpf.ErrUnknownHelper):
		err2 := ebpf.Validate(c.Insns, append(caseOptions(c, built), ebpf.WithHelpers(helperTable(true)), ebpf.WithKfuncs(stubKfuncs(c)))...)
		res.VerifyStubbedOutcome = outcome(err2, res.ExpectFailure)
		if err2 == nil {
			res.VerifyStubbed = "accept"
		} else {
			cat, d := verifyCategory(c, err2)
			res.VerifyStubbed = cat + ": " + d
		}
	}
	res.VerifyErr = err.Error()
	res.VerifyCategory, res.VerifyDetail = verifyCategory(c, err)
}

func firstMsg(msgs []Msg) string {
	for _, m := range msgs {
		if !m.Negative {
			return m.Raw
		}
	}
	return ""
}

// caseOptions are the options of a VM for c: its maps and, for a program
// that ebpf/object loaded, its externs.
func caseOptions(c *Case, built []maps.Map) []ebpf.Option {
	opts := []ebpf.Option{ebpf.WithMaps(built...)}
	if len(c.Externs) > 0 {
		opts = append(opts, ebpf.WithExterns(c.Externs))
	}
	return opts
}
