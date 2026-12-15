package ebpf

import (
	"strconv"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
)

// TestClassicAncillaryLoadsPredate419 checks the premise that classic BPF
// needs no kernel gating: every SKF_AD_* ancillary load that package cbpf
// accepts is in include/uapi/linux/filter.h at Linux 4.19 (golden derived by
// testdata/kernel/gen.sh), the oldest kernel the tables cover. It lives here
// beside the other kernel-version data and uses only the public Validate.
func TestClassicAncillaryLoadsPredate419(t *testing.T) {
	const skfAdOff = -0x1000
	golden := map[int]string{}
	max := -1
	for _, r := range readTable(t, "skf_ad_v4.19.txt", 2) {
		v, err := strconv.Atoi(r[1])
		if err != nil {
			t.Fatal(err)
		}
		if r[0] == "SKF_AD_MAX" {
			max = v
			continue
		}
		golden[v] = r[0]
	}
	if max != 64 || len(golden) != 16 {
		t.Fatalf("golden has SKF_AD_MAX %d and %d loads, want 64 and 16", max, len(golden))
	}
	// A load of SKF_AD_OFF+n followed by RET A is valid exactly when the
	// root package supports ancillary n.
	supported := func(n int) bool {
		prog := []cbpf.RawInstruction{
			{Op: 0x20, K: uint32(int32(skfAdOff + n))}, // ld [SKF_AD_OFF+n]
			{Op: 0x16}, // ret a
		}
		return cbpf.Validate(prog) == nil
	}
	for n := 0; n < max+64; n += 4 {
		name, inGolden := golden[n]
		switch got := supported(n); {
		case got && !inGolden:
			t.Errorf("package cbpf supports ancillary load %d, which Linux 4.19 does not have", n)
		case !got && inGolden:
			t.Errorf("package cbpf rejects %s (%d), which Linux 4.19 has", name, n)
		}
	}
}
