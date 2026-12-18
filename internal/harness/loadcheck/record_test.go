package loadcheck_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func ptr[T any](v T) *T { return &v }

// Records of the oracle suites must not grow keys: runners and older
// aggregators read them.
func TestRecordOldShape(t *testing.T) {
	var buf bytes.Buffer
	err := loadcheck.WriteRecord(&buf, loadcheck.Record{
		Suite: "isa", Feature: "jmp32", Since: "5.1", Kernel: "6.1", Loaded: true,
		Verdict: loadcheck.VerdictPresent, Expected: loadcheck.VerdictPresent,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"reason", "selftest"} {
		if strings.Contains(buf.String(), `"`+key+`"`) {
			t.Errorf("an isa record carries %q: %s", key, buf.String())
		}
	}
	// A line written before the corpus existed still decodes.
	recs, err := loadcheck.ReadRecords(strings.NewReader(`{"suite":"isa","feature":"x","kernel":"5.4","loaded":false,"verdict":"absent"}` + "\n\n"))
	if err != nil || len(recs) != 1 || recs[0].Selftest != nil || recs[0].Reason != "" {
		t.Fatalf("old line: %+v, %v", recs, err)
	}
}

func TestSelftestRecordRoundTrip(t *testing.T) {
	in := loadcheck.Record{
		Suite: loadcheck.SuiteSelftests, Feature: "verifier_and.bpf.o:and_zero", Kernel: "6.18",
		Loaded: true, Verdict: loadcheck.VerdictPresent, Expected: loadcheck.VerdictAbsent,
		Selftest: &loadcheck.Selftest{
			File: "verifier_and.bpf.o", Func: "and_zero", ProgType: "xdp", LogLevel: 1, Msgs: 2,
			MsgMatch: ptr(false), MsgErr: `expected "x"`, Ours: "accept", OursAgree: ptr(true),
			Want: ptr(int32(-1)), Got: ptr(int32(0)), RetvalAgree: ptr(false), VMGot: ptr(int32(0)), VMAgree: ptr(true),
		},
	}
	in.Compare()
	if in.Agree == nil || *in.Agree {
		t.Fatalf("loaded against __failure must disagree: %v", in.Agree)
	}
	var buf bytes.Buffer
	if err := loadcheck.WriteRecord(&buf, in); err != nil {
		t.Fatal(err)
	}
	recs, err := loadcheck.ReadRecords(&buf)
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v, %d records", err, len(recs))
	}
	a, _ := json.Marshal(in)
	b, _ := json.Marshal(recs[0])
	if !bytes.Equal(a, b) {
		t.Errorf("round trip changed the record:\n%s\n%s", a, b)
	}
}

// An inconclusive record never counts as a disagreement.
func TestSelftestInconclusive(t *testing.T) {
	r := loadcheck.Record{
		Suite: loadcheck.SuiteSelftests, Feature: "f:g", Verdict: loadcheck.VerdictInconclusive,
		Expected: loadcheck.VerdictPresent, Reason: loadcheck.ReasonProgType,
	}
	r.Compare()
	if r.Agree != nil {
		t.Errorf("Agree = %v for an inconclusive record", *r.Agree)
	}
}
