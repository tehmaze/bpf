package distro

import (
	"strings"
	"testing"
)

func TestCompareDeb(t *testing.T) {
	// Each row is ordered: every version is lower than the ones below it. The
	// rules are deb-version(7): "~" sorts before everything, letters before
	// other characters, digit runs as numbers, epoch first.
	for _, chain := range [][]string{
		{"1.0~rc1", "1.0", "1.0-1", "1.0-1+deb12u1", "1.0-2", "1.0+b1", "1.0.1", "1.1", "1:0.5"},
		{"6.1.192-1", "6.1.192-2", "6.1.192-3", "6.1.194-1"},
		{"6.12.9-1", "6.12.74-2", "6.12.121-1"},
		{"7.4~rc4+1~exp1", "7.4~rc6+1~exp1", "7.4+1"},
		{"1.1.15+ds1-2+b4", "1.1.15+ds1-2+deb13u1"},
		{"1.0-1~bpo12+1", "1.0-1"},
		{"2.5.4-1", "2.5.4-1+deb12u1", "2.5.4-1+deb12u2"},
		{"1a", "1+"},
		{"1.002", "1.3"},
		{"0:1.0", "1.0.0.1"},
	} {
		for i := range chain {
			for j := range chain {
				want := 0
				switch {
				case i < j:
					want = -1
				case i > j:
					want = 1
				}
				if got := CompareDeb(chain[i], chain[j]); got != want {
					t.Errorf("CompareDeb(%q, %q) = %d, want %d", chain[i], chain[j], got, want)
				}
			}
		}
	}
	for _, eq := range [][2]string{{"1.0", "1.0"}, {"0:1.0", "1.0"}, {"1.0-0", "1.0"}, {"1.01", "1.1"}} {
		if got := CompareDeb(eq[0], eq[1]); got != 0 {
			t.Errorf("CompareDeb(%q, %q) = %d, want 0", eq[0], eq[1], got)
		}
	}
}

func TestStripEpochAndStem(t *testing.T) {
	if StripEpoch("1:2.3-4") != "2.3-4" || StripEpoch("2.3-4") != "2.3-4" {
		t.Error("StripEpoch")
	}
	stem := DebFileStem("libfoo", "1:2.3-4~x", "amd64")
	if stem != "libfoo_2.3-4~x_amd64" {
		t.Errorf("stem %q", stem)
	}
	n, v, a, err := SplitDebStem(stem)
	if err != nil || n != "libfoo" || v != "2.3-4~x" || a != "amd64" {
		t.Errorf("%q %q %q %v", n, v, a, err)
	}
	for _, bad := range []string{"", "a_b", "a_b_c_d", "_b_c", "a__c"} {
		if _, _, _, err := SplitDebStem(bad); err == nil {
			t.Errorf("SplitDebStem(%q) accepted", bad)
		}
	}
}

const packagesSample = `Package: systemd
Version: 252.39-1~deb12u2
Architecture: amd64
Filename: pool/main/s/systemd/systemd_252.39-1~deb12u2_amd64.deb
SHA256: 1111111111111111111111111111111111111111111111111111111111111111
Description: system and service manager
 systemd is a system and service manager.
 .
 It is the init.

# a comment between stanzas

Package: bash
Version: 5.2.15-2+b8
Architecture: amd64

Package: containers-common
Version: 1:0.50.1+ds1-4
Architecture: all
`

func TestParsePackagesKeepsWhatIsAsked(t *testing.T) {
	all, err := ParsePackages(strings.NewReader(packagesSample), nil)
	if err != nil || len(all) != 3 {
		t.Fatalf("%d packages, %v", len(all), err)
	}
	if all[0] != (DebPackage{
		Name: "systemd", Version: "252.39-1~deb12u2", Arch: "amd64",
		Filename: "pool/main/s/systemd/systemd_252.39-1~deb12u2_amd64.deb",
		SHA256:   "1111111111111111111111111111111111111111111111111111111111111111",
	}) {
		t.Errorf("first package %+v", all[0])
	}
	some, err := ParsePackages(strings.NewReader(packagesSample), func(name, arch string) bool { return arch == "all" })
	if err != nil || len(some) != 1 || some[0].Name != "containers-common" {
		t.Errorf("filtered: %+v, %v", some, err)
	}
	if p, ok := NewestDeb([]DebPackage{{Name: "x", Version: "1.0~a"}, {Name: "x", Version: "1.0"}, {Name: "y", Version: "9"}}, "x"); !ok || p.Version != "1.0" {
		t.Errorf("NewestDeb: %+v %v", p, ok)
	}
}

func TestParseControlRejectsGarbage(t *testing.T) {
	for _, in := range []string{" continuation first\n", "no colon here\n", "", ": empty name\n"} {
		if _, err := ParseControl(strings.NewReader(in)); err == nil {
			t.Errorf("ParseControl(%q) accepted", in)
		}
	}
	s, err := ParseControl(strings.NewReader("Package: a\nDepends: b,\n c\n\nPackage: z\n"))
	if err != nil || s.Get("DEPENDS") != "b,\nc" || s.Get("package") != "a" {
		t.Errorf("%v, %v", s, err)
	}
}

const releaseSample = `Origin: Debian
Suite: oldstable
Codename: bookworm
MD5Sum:
 f230d61720e789abf5df55d6026230c6 50060337 main/binary-amd64/Packages
SHA256:
 515e692f2c4121c6fcec444ef100cc18f79a991910615f3a88c8b7becfc94d2f 50060337 main/binary-amd64/Packages
 b838d31986207780a596ce3e8010f90f515e692f2c4121c6fcec444ef100cc18 8790396 main/binary-amd64/Packages.xz
`

func TestParseDebRelease(t *testing.T) {
	r, err := ParseDebRelease(strings.NewReader(releaseSample))
	if err != nil {
		t.Fatal(err)
	}
	f, ok := r.Files["main/binary-amd64/Packages.xz"]
	if !ok || f.Size != 8790396 || f.SHA256 != "b838d31986207780a596ce3e8010f90f515e692f2c4121c6fcec444ef100cc18" || r.Codename != "bookworm" {
		t.Errorf("%+v", r)
	}
	for _, bad := range []string{"Suite: x\n", "SHA256:\n notahash 12 main/Packages\n", "SHA256:\n " + strings.Repeat("a", 64) + " x main/Packages\n"} {
		if _, err := ParseDebRelease(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
