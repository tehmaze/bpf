package rootdir

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Module is the module a -root directory must hold: the commands that
// write tables, profiles and docs write them into this module.
const Module = "github.com/tehmaze/bpf"

// Flag adds the -root flag to a command that reads or writes files of the
// repository. Its other paths are relative to that directory.
func Flag(fs *flag.FlagSet) *string {
	return fs.String("root", "", "root directory of the "+Module+" checkout (required); the relative repository paths of the other flags are taken from it")
}

// Check fails unless dir is the root of the checkout: its go.mod names
// Module. A wrong -root then stops the command before it writes anything.
func Check(dir string) error {
	if dir == "" {
		return errors.New("-root is required: the directory of the " + Module + " checkout")
	}

	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return fmt.Errorf("-root %s: %w", dir, err)
	}

	if got := modulePath(data); got != Module {
		return fmt.Errorf("-root %s: go.mod is module %q, want %s", dir, got, Module)
	}

	return nil
}

// modulePath returns the path of the module directive of a go.mod file.
func modulePath(gomod []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}

	return ""
}

// Join resolves a path given relative to root; empty and absolute paths are
// left as they are.
func Join(root, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}

	return filepath.Join(root, p)
}
