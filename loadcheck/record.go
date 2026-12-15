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
	// "seccomp-flag", "seccomp-policy", "seccomp-fixture", "classic-fixture"
	// or "classic-diff".
	Suite string `json:"suite"`

	// Feature names what was checked, for example "jmp32" or
	// "helper:ktime_get_boot_ns".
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
