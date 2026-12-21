//go:build linux

package tetragondiff

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestChildExec runs a helper that execs itself, as the exec steps do: the
// process keeps its pid over the exec, passes its gate once, and the new image
// makes the call and reports. It loads no program.
func TestChildExec(t *testing.T) {
	for _, args := range [][]string{
		{"exec", "/opt/tvm/other/tvw", "unlink", "/tmp/tetragondiff-no-such-file"},
		{"exec", "/opt/tvm/other/tvw", "exec", "/usr/local/sbin/tvw-third", "unlink", "/tmp/tetragondiff-no-such-file"},
	} {
		c, err := startChild(args)
		if err != nil {
			t.Fatal(err)
		}
		res, killed, err := c.release()
		if err != nil || killed {
			t.Fatalf("%v: killed %v, %v", args, killed, err)
		}
		if res.Op != "unlink" || res.Errno != int(unix.ENOENT) {
			t.Errorf("%v: report %+v, want unlink failing with ENOENT", args, res)
		}
	}
	if os.Getenv(childEnv) != "" {
		t.Error("the test process is a helper")
	}
}
