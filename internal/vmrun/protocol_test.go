package vmrun

import (
	"bytes"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 57, 58, 1000, 100000} {
		data := bytes.Repeat([]byte{0, 1, 2, 250, 255}, size/5+1)[:size]
		var log bytes.Buffer
		log.WriteString("[    0.1] kernel noise\n")
		log.WriteString(Marker + " START 6.1.194\n")
		if err := Frame(&log, "/tmp/r", data); err != nil {
			t.Fatal(err)
		}
		log.WriteString("test output\r\n" + Marker + " EXIT 3 exit status 3\r\n")
		c, err := ParseConsole(&log)
		if err != nil {
			t.Fatal(err)
		}
		if !c.Started || c.Release != "6.1.194" || !c.Exited || c.ExitCode != 3 || c.ExitMessage != "exit status 3" {
			t.Errorf("size %d: console = %+v", size, c)
		}
		if got, ok := c.Files["/tmp/r"]; !ok || !bytes.Equal(got, data) {
			t.Errorf("size %d: file did not round trip (present %v)", size, ok)
		}
	}
}

func TestParseConsoleDamage(t *testing.T) {
	var good bytes.Buffer
	if err := Frame(&good, "f", []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(good.String()), "\n")
	// lines: FILE, DATA, END
	if len(lines) != 3 {
		t.Fatalf("unexpected frame %q", lines)
	}
	tests := []struct {
		name string
		log  string
		want string // substring of FileErrors["f"], "" for absent file without error
	}{
		{"flipped payload", strings.Replace(good.String(), "MDEy", "MDEz", 1), "sha256"},
		{"short", strings.Replace(good.String(), lines[0], strings.Replace(lines[0], " 10 ", " 11 ", 1), 1), "size"},
		{"bad base64", strings.Replace(good.String(), lines[1], Marker+" DATA !!!!", 1), "base64"},
		{"no end", lines[0] + "\n" + lines[1] + "\n", ""},
	}
	for _, tt := range tests {
		c, err := ParseConsole(strings.NewReader(tt.log))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if _, ok := c.Files["f"]; ok {
			t.Errorf("%s: damaged file was accepted", tt.name)
		}
		if got := c.FileErrors["f"]; !strings.Contains(got, tt.want) {
			t.Errorf("%s: error %q, want it to mention %q", tt.name, got, tt.want)
		}
	}
}

func TestParseConsoleNothing(t *testing.T) {
	c, err := ParseConsole(strings.NewReader("[ 0.0] Linux version\nkernel panic\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Started || c.Exited || len(c.Files) != 0 {
		t.Errorf("console = %+v, want nothing recognised", c)
	}
}
