package distro

import (
	"strings"
	"testing"
)

const (
	sumA = "dd6db79dfa425f432062215de60d475772f8ee5bb3d612ea0fa7f596547d27e3"
	sumB = "bf876dedffc91c86a5018c3b82e08224371bf63e13ae57b7a706f07a6c85bd7a"
)

const sampleManifest = `# comment
rhel-9.4  almalinux  kernel-core-5.14.0-427.42.1.el9_4.x86_64  ` + sumA + `  https://vault.almalinux.org/9.4/BaseOS/x86_64/os/Packages/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm  # trailing
userspace rhel-9.4 almalinux https://vault.almalinux.org/9.4/BaseOS/x86_64/os/repodata/repomd.xml ` + sumB + `

rhel-9.10 almalinux kernel-core-5.14.0-1.el9_10.x86_64 ` + sumA + ` https://vault.almalinux.org/9.10/BaseOS/x86_64/os/Packages/k.rpm
rhel-9.9 almalinux kernel-core-5.14.0-1.el9_9.x86_64 ` + sumA + ` https://vault.almalinux.org/9.9/BaseOS/x86_64/os/Packages/k.rpm
rhel-9.4/rocky rocky kernel-core-5.14.0-427.42.1.el9_4.x86_64 ` + sumB + ` https://dl.rockylinux.org/vault/rocky/9.4/BaseOS/x86_64/os/Packages/k/k.rpm
`

func TestParseManifest(t *testing.T) {
	m, err := ParseManifest(sampleManifest)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(m.Entries); got != 4 {
		t.Fatalf("%d entries, want 4", got)
	}
	e := m.Entries[0]
	if e.Profile != "rhel-9.4" || e.Source != "almalinux" || e.SHA256 != sumA || !strings.HasSuffix(e.URL, ".x86_64.rpm") {
		t.Errorf("first entry: %+v", e)
	}
	pins := m.PinsOf("rhel-9.4")
	if len(pins) != 1 || pins[0].SHA256 != sumB || !strings.HasSuffix(pins[0].URL, "repomd.xml") {
		t.Errorf("pins: %+v", pins)
	}
	if got := m.PinsOf("rhel-9.9"); len(got) != 0 {
		t.Errorf("rhel-9.9 has pins %+v, want none", got)
	}
}

func TestManifestFormatSortsNumericallyAndRoundTrips(t *testing.T) {
	m, err := ParseManifest(sampleManifest)
	if err != nil {
		t.Fatal(err)
	}
	text := m.Format()

	var order []string
	for _, l := range strings.Split(text, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, userspaceKeyword) {
			order = append(order, strings.Fields(l)[0])
		}
	}
	want := []string{"rhel-9.4", "rhel-9.4/rocky", "rhel-9.9", "rhel-9.10"}
	if strings.Join(order, " ") != strings.Join(want, " ") {
		t.Errorf("order %v, want %v (9.10 must follow 9.9; a cross-check follows its profile)", order, want)
	}

	m2, err := ParseManifest(text)
	if err != nil {
		t.Fatalf("Format output does not parse: %v\n%s", err, text)
	}
	if text2 := m2.Format(); text2 != text {
		t.Errorf("Format is not idempotent:\n%s\n---\n%s", text, text2)
	}
	if len(m2.Entries) != len(m.Entries) || len(m2.Pins) != len(m.Pins) {
		t.Errorf("round trip lost lines: %d/%d entries, %d/%d pins", len(m2.Entries), len(m.Entries), len(m2.Pins), len(m.Pins))
	}
}

func TestParseManifestRejects(t *testing.T) {
	good := "rhel-9.4 almalinux kernel-core-1.x86_64 " + sumA + " https://example.org/k.rpm\n"
	for name, tc := range map[string]struct{ text, want string }{
		"too few fields":      {"rhel-9.4 almalinux kernel-core-1\n", "got 3 fields"},
		"bad sha":             {"rhel-9.4 almalinux kernel-core-1 abc https://example.org/k.rpm\n", "bad sha256"},
		"upper case sha":      {"rhel-9.4 almalinux kernel-core-1 " + strings.ToUpper(sumA) + " https://example.org/k.rpm\n", "bad sha256"},
		"plain http":          {"rhel-9.4 almalinux kernel-core-1 " + sumA + " http://example.org/k.rpm\n", "not https"},
		"bad profile":         {"RHEL_9 almalinux kernel-core-1 " + sumA + " https://example.org/k.rpm\n", "bad profile"},
		"bad source":          {"rhel-9.4 Alma kernel-core-1 " + sumA + " https://example.org/k.rpm\n", "bad source"},
		"duplicate package":   {good + good, "duplicate package"},
		"userspace arity":     {good + "userspace rhel-9.4 almalinux https://example.org/repomd.xml\n", "userspace profile source url sha256"},
		"userspace no kernel": {"userspace rhel-9.4 almalinux https://example.org/repomd.xml " + sumA + "\n", "no package line"},
		"duplicate index": {good + "userspace rhel-9.4 almalinux https://example.org/repomd.xml " + sumA + "\n" +
			"userspace rhel-9.4 almalinux https://example.org/repomd.xml " + sumB + "\n", "duplicate userspace index"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseManifest(tc.text)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestManifestReplace(t *testing.T) {
	m, err := ParseManifest(sampleManifest)
	if err != nil {
		t.Fatal(err)
	}
	fresh := []Entry{{Profile: "rhel-9.9", Source: "almalinux", Package: "kernel-core-5.14.0-2.el9_9.x86_64", SHA256: sumB, URL: "https://example.org/n.rpm"}}
	pins := []Pin{{Profile: "rhel-9.9", Source: "almalinux", URL: "https://example.org/repomd.xml", SHA256: sumA}}
	m.Replace("rhel-9.9", fresh, pins)
	if got := m.Profile("rhel-9.9"); len(got) != 1 || got[0].Package != fresh[0].Package {
		t.Errorf("rhel-9.9 after replace: %+v", got)
	}
	if got := m.PinsOf("rhel-9.9"); len(got) != 1 {
		t.Errorf("pins after replace: %+v", got)
	}
	if got := m.Profile("rhel-9.4"); len(got) != 1 {
		t.Errorf("another profile was touched: %+v", got)
	}
	m.Replace("rhel-10.0", []Entry{{Profile: "rhel-10.0", Source: "almalinux", Package: "p", SHA256: sumA, URL: "https://example.org/p"}}, nil)
	if len(m.Profiles()) != 5 {
		t.Errorf("a new profile was not appended: %v", m.Profiles())
	}
}

// The compiled-in manifest is data a release ships: it must parse, and each
// line must be consistent with itself and with how its source resolves.
func TestEmbeddedManifest(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Profiles()) == 0 {
		t.Fatal("the embedded manifest is empty")
	}
	for _, e := range m.Entries {
		if isDebSource(e.Source) {
			continue // see TestEmbeddedManifestDebFamily
		}
		if !strings.HasSuffix(e.URL, "/"+e.Package+".rpm") {
			t.Errorf("%s: URL %s does not end in /%s.rpm", e.Profile, e.URL, e.Package)
		}
		if _, ok := rpmSources[e.Source]; !ok {
			t.Errorf("%s: source %q is not an RPM source", e.Profile, e.Source)
			continue
		}
		if _, err := rpmSources[e.Source](e.Profile); err != nil {
			t.Errorf("%s: %v", e.Profile, err)
		}
	}
	for _, name := range m.Profiles() {
		if isDebSource(m.Profile(name)[0].Source) {
			continue
		}
		if len(m.PinsOf(name)) < 2 {
			t.Errorf("%s: %d userspace indexes, want BaseOS and AppStream", name, len(m.PinsOf(name)))
		}
		for _, p := range m.PinsOf(name) {
			if p.Source != m.Profile(name)[0].Source {
				t.Errorf("%s: userspace index from %s, kernel from %s", name, p.Source, m.Profile(name)[0].Source)
			}
		}
	}
}
