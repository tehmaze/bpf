package loadcheck

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
)

// Verdicts of a [Record].
const (
	// VerdictPresent means the kernel has the feature.
	VerdictPresent = "present"

	// VerdictAbsent means the kernel lacks the feature.
	VerdictAbsent = "absent"

	// VerdictInconclusive means the outcome says nothing about the feature,
	// for instance because the program was rejected for another reason.
	VerdictInconclusive = "inconclusive"
)

// Record is one line of the machine-readable results that the oracle tests
// write to the file named by the LOADCHECK_RESULTS environment variable (one
// JSON object per line, appended), so that a runner can combine the results
// of many kernels.
type Record struct {
	// Suite groups the checks: "isa", "helper", "seccomp-action",
	// "seccomp-flag", "seccomp-policy", "seccomp-fixture", "classic-fixture",
	// "classic-diff" or [SuiteSelftests].
	Suite string `json:"suite"`

	// Feature names what was checked, for example "jmp32",
	// "helper:ktime_get_boot_ns" or, for a selftest, "file:function".
	Feature string `json:"feature"`

	// Since is the release that introduced the feature according to this
	// library's tables ("5.1"), or "" when there is no prediction.
	Since string `json:"since,omitempty"`

	// Kernel is the running kernel as "major.minor"; Release the full uname
	// release.
	Kernel  string `json:"kernel"`
	Release string `json:"release,omitempty"`

	// Loaded reports whether the program (or filter) was accepted.
	Loaded bool `json:"loaded"`

	// Errno is the numeric error of a rejection, ErrnoName its name.
	Errno     int    `json:"errno,omitempty"`
	ErrnoName string `json:"errno_name,omitempty"`

	// Verdict is one of the Verdict constants.
	Verdict string `json:"verdict"`

	// Expected is the prediction for this kernel, VerdictPresent or
	// VerdictAbsent, or "" without a prediction.
	Expected string `json:"expected,omitempty"`

	// Agree is false when a conclusive Verdict contradicts Expected. It is
	// omitted when there is nothing to compare.
	Agree *bool `json:"agree,omitempty"`

	// Detail is a short explanation: the verifier's complaint, or why the
	// check is inconclusive.
	Detail string `json:"detail,omitempty"`

	// VerifierErrors are all the error lines of a rejecting verifier log,
	// in order, as [ParseLog] found them. A kernel that words a complaint
	// over several lines yields several entries; the first is the start of
	// the message. Detail keeps the last one.
	VerifierErrors []string `json:"verifier_errors,omitempty"`

	// Reason is a machine-readable cause for an inconclusive verdict, one
	// of the Reason constants. The oracle suites leave it empty.
	Reason string `json:"reason,omitempty"`

	// Selftest is set on the records of [SuiteSelftests].
	Selftest *Selftest `json:"selftest,omitempty"`
}

// SuiteSelftests is the suite of the records that compare the kernel's
// verifier selftests with the kernel (see [Selftest]). Its Feature is
// "file:function", Verdict the kernel's answer, and Expected what the
// annotations of the program say: [VerdictPresent] for __success,
// [VerdictAbsent] for __failure.
const SuiteSelftests = "selftests"

// Reasons that make a selftest record inconclusive: the kernel's verdict says
// something about the harness or the release, not about the verifier. A
// reason that starts with ReasonSkipPrefix marks a program that was never
// loaded, with the reason of internal/harness/selftests behind it.
const (
	// ReasonProgType: the kernel does not know the program type.
	ReasonProgType = "prog-type-unsupported"

	// ReasonAttachType: the kernel does not know the expected attach type
	// for the program type.
	ReasonAttachType = "attach-type-unsupported"

	// ReasonFlags: the kernel does not know a program flag.
	ReasonFlags = "flags-unsupported"

	// ReasonMapCreate: a map of the program could not be created, for
	// instance a map type that the release does not have.
	ReasonMapCreate = "map-create-failed"

	// ReasonSlot: an entry of a program array or map of maps could not be
	// filled: the tail call target did not load.
	ReasonSlot = "slot-failed"

	// ReasonNeedsTarget: the program attaches to another program or needs
	// another kind of target (freplace, struct_ops, ...), or the release
	// has no vmlinux BTF to find its kernel target in.
	ReasonNeedsTarget = "needs-attach-target"

	// ReasonNoTarget: the program attaches to a kernel function, LSM hook,
	// raw tracepoint or iterator that the release's BTF does not describe,
	// so the kernel cannot judge it.
	ReasonNoTarget = "attach-target-missing"

	// ReasonNeedsBTF: the verifier wants BTF for a map or a function (a
	// bpf_spin_lock in a map value, an argument tag), which the harness
	// does not load.
	ReasonNeedsBTF = "needs-btf"

	// ReasonNeedsArena: the program uses an arena map that was not mapped
	// into the process, as libbpf does.
	ReasonNeedsArena = "needs-arena-mmap"

	// ReasonBTFUnsupported: the release refused the program's BTF or
	// func_info (a BTF kind it lacks, no func_info before 5.0), so the
	// program was judged without BTF, and the verdict differs from the
	// annotation.
	ReasonBTFUnsupported = "btf-unsupported"

	// ReasonKernelCrash: the program is known to crash this release (a
	// verifier oops) and was not loaded.
	ReasonKernelCrash = "kernel-crash"

	// ReasonUnknownSection: the section name has no program type.
	ReasonUnknownSection = "unknown-section"

	// ReasonDenied: the kernel answered EPERM to this one program.
	ReasonDenied = "permission-denied"

	// ReasonSkipPrefix starts the reason of a program that the corpus
	// loader skipped, such as "skip:load:core".
	ReasonSkipPrefix = "skip:"
)

// Selftest is the part of a [Record] of [SuiteSelftests] that describes a
// kernel selftest program and how this module compares with the kernel on
// it. A nil pointer means "not applicable" for the fields that are pointers.
type Selftest struct {
	// File is the object ("verifier_and.bpf.o"), Func the program function,
	// ProgType and AttachType what the section name implies.
	File       string `json:"file"`
	Func       string `json:"func"`
	ProgType   string `json:"prog_type,omitempty"`
	AttachType string `json:"attach_type,omitempty"`

	// BTF is [BTFUsed] when the program was loaded with its BTF and
	// func_info, [BTFDropped] when the release refused them, and empty when
	// the program has none.
	BTF string `json:"btf,omitempty"`

	// BTFErr is why the release refused the BTF: the last line of its log.
	BTFErr string `json:"btf_err,omitempty"`

	// Flags are the program flags of the load, LogLevel the log level.
	Flags    uint32 `json:"flags,omitempty"`
	LogLevel int    `json:"log_level,omitempty"`

	// Msgs is the number of __msg and __not_msg patterns of the
	// annotation. MsgMatch reports whether the verifier log satisfies them
	// (selftests.MatchLog), nil without patterns. MsgErr is the first
	// pattern that did not.
	Msgs     int    `json:"msgs,omitempty"`
	MsgMatch *bool  `json:"msg_match,omitempty"`
	MsgErr   string `json:"msg_err,omitempty"`

	// Ours is this module's verdict, ebpf.Validate: "accept" or "reject"
	// ("panic" if it panicked). OursAgree reports whether it equals the
	// kernel's; nil when the kernel's verdict is inconclusive.
	Ours      string `json:"ours,omitempty"`
	OursAgree *bool  `json:"ours_agree,omitempty"`

	// Retval is the annotation's __retval, when the kernel was asked to run
	// the program: Want unless WantAny (POINTER_VALUE). Got is the kernel's
	// return value from BPF_PROG_TEST_RUN, RetvalAgree whether it equals
	// Want. RunErr is the failure of the run, in which case Got is nil.
	Want        *int32 `json:"want,omitempty"`
	WantAny     bool   `json:"want_any,omitempty"`
	Got         *int32 `json:"got,omitempty"`
	RetvalAgree *bool  `json:"retval_agree,omitempty"`
	RunErr      string `json:"run_err,omitempty"`

	// VMGot is the result of this module's interpreter, when it ran the
	// program to completion, and VMAgree whether it equals Got; nil unless
	// both ran.
	VMGot   *int32 `json:"vm_got,omitempty"`
	VMAgree *bool  `json:"vm_agree,omitempty"`
}

// Compare fills Expected-dependent fields: it sets Agree from Verdict and
// Expected.
func (r *Record) Compare() {
	if r.Expected == "" || r.Verdict == VerdictInconclusive || r.Verdict == "" {
		r.Agree = nil
		return
	}
	a := r.Verdict == r.Expected
	r.Agree = &a
}

// WriteRecord writes r to w as one JSON line.
func WriteRecord(w io.Writer, r Record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ReadRecords reads the JSON lines written by WriteRecord. Blank lines are
// skipped.
func ReadRecords(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return out, fmt.Errorf("loadcheck: results line %d: %w", n, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}
