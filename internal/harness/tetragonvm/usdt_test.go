package tetragonvm

import (
	"debug/elf"
	"encoding/binary"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/workload"
)

// TestAddProbes builds the helper for both architectures and reads the notes
// that addProbes adds: every probe is there, on a NOP, and the file is still a
// program with its symbols.
func TestAddProbes(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the helper")
	}

	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			b, err := BuildFor(t.Context(), arch, "..", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}

			f, err := elf.Open(b.Helper)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()

			sec := f.Section(probeSection)
			if sec == nil {
				t.Fatal("no note section")
			}

			notes, err := sec.Data()
			if err != nil {
				t.Fatal(err)
			}

			text := f.Section(".text")
			site := probeSites[f.Machine]

			for _, want := range workload.Probes(arch) {
				le := binary.LittleEndian
				desc := int(le.Uint32(notes[4:]))

				body := notes[12+8:][:desc]
				if got := string(body[24:]); got != strings.Join([]string{want.Provider, want.Name, want.Args, ""}, "\x00") {
					t.Errorf("note %q, want %+v", got, want)
				}

				code := make([]byte, len(site))
				if _, err := text.ReadAt(code, int64(le.Uint64(body)-text.Addr)); err != nil || string(code) != string(site) { //nolint:gosec // in .text.
					t.Errorf("%s: % x at the site: %v", want.Name, code, err)
				}

				notes = notes[12+8+(desc+3)/4*4:]
			}

			if len(notes) != 0 {
				t.Errorf("%d bytes after the last note", len(notes))
			}

			if tool, err := exec.LookPath("readelf"); err == nil {
				if out, err := exec.CommandContext(t.Context(), tool, "-n", filepath.Clean(b.Helper)).CombinedOutput(); err != nil || !strings.Contains(string(out), "unknown_form") { //nolint:gosec // the helper.
					t.Errorf("readelf -n: %v\n%s", err, out)
				}
			}
		})
	}
}
