package vmrun

import (
	"slices"
	"strings"
	"testing"
)

const goodDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestEmbeddedKernels(t *testing.T) {
	ks, err := Kernels()
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) == 0 {
		t.Fatal("no pinned kernels")
	}
	have := map[string]bool{}
	for _, k := range ks {
		have[k.Version] = true
	}
	for _, v := range []string{"4.19", "5.4", "5.10", "5.15", "6.1", "6.6", "6.12"} {
		if !have[v] {
			t.Errorf("kernel %s is not pinned", v)
		}
	}
	for i := 1; i < len(ks); i++ {
		if CompareVersions(ks[i-1].Version, ks[i].Version) >= 0 {
			t.Errorf("kernels not sorted: %s before %s", ks[i-1].Version, ks[i].Version)
		}
	}
}

func TestParseKernels(t *testing.T) {
	ks, err := ParseKernels("# comment\n\n6.10 6.10.1 " + goodDigest + " # trailing\n6.9 6.9.0 " + goodDigest + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 2 || ks[0].Version != "6.9" || ks[1].Tag != "6.10.1" || ks[1].Digest != goodDigest {
		t.Errorf("ks = %+v", ks)
	}
	k, err := Find(ks, "6.10")
	if err != nil || k.Tag != "6.10.1" {
		t.Errorf("Find = %+v, %v", k, err)
	}
	if _, err := Find(ks, "1.0"); err == nil || !strings.Contains(err.Error(), "6.9, 6.10") {
		t.Errorf("Find of unknown version: %v", err)
	}
}

func TestParseKernelsErrors(t *testing.T) {
	tests := map[string]string{
		"fields":    "6.1 6.1.0\n",
		"version":   "six 6.1.0 " + goodDigest + "\n",
		"tag":       "6.1 6.2.0 " + goodDigest + "\n",
		"tag shape": "6.1 6.1.x " + goodDigest + "\n",
		"digest":    "6.1 6.1.0 sha256:abc\n",
		"duplicate": "6.1 6.1.0 " + goodDigest + "\n6.1 6.1.1 " + goodDigest + "\n",
	}
	for name, text := range tests {
		if _, err := ParseKernels(text); err == nil {
			t.Errorf("%s: accepted %q", name, text)
		} else if !strings.Contains(err.Error(), "kernels.txt:") {
			t.Errorf("%s: error %q does not name the line", name, err)
		}
	}
}

func TestFormatKernelsRoundTrip(t *testing.T) {
	ks, err := Kernels()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseKernels(FormatKernels(ks))
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(ks) {
		t.Fatalf("round trip changed the count: %d -> %d", len(ks), len(again))
	}
	for i := range ks {
		if ks[i] != again[i] {
			t.Errorf("kernel %d: %+v -> %+v", i, ks[i], again[i])
		}
	}
	if FormatKernels(ks) != kernelsTxt {
		t.Error("kernels.txt is not in canonical form; run make loadcheck-refresh")
	}
}

func TestNewestPatch(t *testing.T) {
	tags := []string{"6.1", "6.1.9", "6.1.10", "6.1-debug", "6.1.11-debug", "6.10.1", "6.7", "6.7-rc4", "stable"}
	tests := []struct{ series, want string }{
		{"6.1", "6.1.10"}, // numeric, not lexical; not 6.10.x or -debug
		{"6.7", "6.7"},    // no patch tag: the series tag itself
	}
	for _, tt := range tests {
		if got, ok := newestPatch(tags, tt.series); !ok || got != tt.want {
			t.Errorf("newestPatch(%s) = %q, %v; want %q", tt.series, got, ok, tt.want)
		}
	}
	if _, ok := newestPatch(tags, "9.9"); ok {
		t.Error("found a tag for a missing series")
	}
}

func TestProfileNames(t *testing.T) {
	got := ProfileNames([]Kernel{{Version: "6.6"}, {Version: "6.12"}, {Version: "7.3"}})
	want := []string{"mainline-6.6", "mainline-6.12", "mainline-6.12-arm64", "mainline-7.3"}
	if !slices.Equal(got, want) {
		t.Errorf("ProfileNames = %q, want %q", got, want)
	}
}

func TestKernelRelease(t *testing.T) {
	for tag, want := range map[string]string{"7.4": "7.4.0", "7.4.1": "7.4.1", "6.12.123": "6.12.123"} {
		if got := (Kernel{Tag: tag}).Release(); got != want {
			t.Errorf("tag %s: release %s, want %s", tag, got, want)
		}
	}
}
