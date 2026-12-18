package distro

import (
	"os"
	"strings"
	"testing"
)

func parseFixtureConfig(t *testing.T) Config {
	t.Helper()
	f, err := os.Open("testdata/rpm/config-rhel-9.4.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	c, err := ParseConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParseConfigRealRHEL(t *testing.T) {
	c := parseFixtureConfig(t)
	for opt, want := range map[string]string{
		"BPF_SYSCALL":         "y",
		"DEBUG_INFO_BTF":      "y",
		"NR_CPUS":             "8192",
		"DEFAULT_HOSTNAME":    "(none)", // a quoted string loses its quotes
		"LOCALVERSION":        "",
		"BPF_LIRC_MODE2":      "", // not in the config at all
		"SERIAL_8250_CONSOLE": "y",
	} {
		if got := c[opt]; got != want {
			t.Errorf("CONFIG_%s = %q, want %q", opt, got, want)
		}
	}
}

func TestParseConfigIgnoresNotSet(t *testing.T) {
	c, err := ParseConfig(strings.NewReader("# CONFIG_BPF_LSM is not set\nCONFIG_BPF=y\nnot a config line\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c["BPF_LSM"]; ok {
		t.Error("an \"is not set\" option is in the map")
	}
	if c["BPF"] != "y" {
		t.Errorf("BPF = %q", c["BPF"])
	}
	if _, err := ParseConfig(strings.NewReader("hello\n")); err == nil {
		t.Error("a file without CONFIG_ options parsed")
	}
}

func TestFactsRecordsEveryOptionEvenWhenUnset(t *testing.T) {
	f := Facts(parseFixtureConfig(t))
	if len(f) != len(FactOptions()) {
		t.Errorf("%d facts for %d options", len(f), len(FactOptions()))
	}
	if v, ok := f["BPF_LIRC_MODE2"]; !ok || v != "" {
		t.Errorf("BPF_LIRC_MODE2 = %q, %v: an unset option must be present and empty", v, ok)
	}
	if f["BPF_JIT"] != "y" || f["SECCOMP_FILTER"] != "y" {
		t.Errorf("facts: %v", f)
	}
}

func TestCheckBootAcceptsRealRHEL(t *testing.T) {
	if got := CheckBoot(parseFixtureConfig(t)); len(got) != 0 {
		t.Errorf("findings for a kernel that boots: %v", got)
	}
}

func TestCheckBootRanksBlockersFirst(t *testing.T) {
	c := parseFixtureConfig(t)
	c["BPF_JIT"] = "n"             // a probe loses a feature
	c["SERIAL_8250_CONSOLE"] = "m" // the guest cannot talk to us
	delete(c, "BLK_DEV_INITRD")
	got := CheckBoot(c)
	if len(got) != 3 {
		t.Fatalf("findings %v, want 3", got)
	}
	if !got[0].Critical || !got[1].Critical || got[2].Critical {
		t.Errorf("blockers must come first: %v", got)
	}
	if got[2].Option != "BPF_JIT" || got[2].Got != "n" {
		t.Errorf("last finding %+v", got[2])
	}
	if s := got[0].String(); !strings.Contains(s, "boot blocker") || !strings.Contains(s, "CONFIG_BLK_DEV_INITRD is not set") {
		t.Errorf("rendered %q", s)
	}
}
