//go:build linux && (amd64 || arm64)

package workload

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
)

func call(t *testing.T, args ...string) (scenario.HelperResult, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Main(args, &stdout, &stderr)
	var r scenario.HelperResult
	if code == 0 {
		if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
			t.Fatalf("%v: stdout %q", err, stdout.String())
		}
	}
	return r, code
}

func TestWorkload(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")

	t.Run("open missing", func(t *testing.T) {
		r, code := call(t, "open", f, "rdonly")
		if code != 0 || r.Ret != -1 || r.ErrName != "ENOENT" || r.Errno != 2 {
			t.Errorf("%+v exit %d", r, code)
		}
	})
	t.Run("write creates", func(t *testing.T) {
		r, code := call(t, "write", f, "hello")
		if code != 0 || r.Ret != 5 || r.Errno != 0 || len(r.Calls) != 2 {
			t.Errorf("%+v exit %d", r, code)
		}
		if b, _ := os.ReadFile(f); string(b) != "hello" {
			t.Errorf("file = %q", b)
		}
	})
	t.Run("open and openat", func(t *testing.T) {
		for _, args := range [][]string{{"open", f, "rdonly"}, {"openat", "cwd", f, "rdonly"}} {
			if r, _ := call(t, args...); r.Ret < 0 || r.Errno != 0 {
				t.Errorf("%v: %+v", args, r)
			}
		}
		if r, _ := call(t, "openat", "9999", "x", "rdonly"); r.ErrName != "EBADF" {
			t.Errorf("bad dirfd: %+v", r)
		}
	})
	t.Run("read", func(t *testing.T) {
		if r, _ := call(t, "read", f, "3"); r.Ret != 3 {
			t.Errorf("%+v", r)
		}
	})
	t.Run("excl", func(t *testing.T) {
		if r, _ := call(t, "open", f, "wronly|creat|excl"); r.ErrName != "EEXIST" {
			t.Errorf("%+v", r)
		}
	})
	t.Run("link and symlink", func(t *testing.T) {
		h, l := filepath.Join(dir, "hard"), filepath.Join(dir, "soft")
		if r, _ := call(t, "link", f, h); r.Ret != 0 || r.Errno != 0 {
			t.Errorf("link: %+v", r)
		}
		if r, _ := call(t, "link", f, h); r.ErrName != "EEXIST" {
			t.Errorf("second link: %+v", r)
		}
		if r, _ := call(t, "symlink", f, l); r.Ret != 0 || r.Errno != 0 {
			t.Errorf("symlink: %+v", r)
		}
		if got, err := os.Readlink(l); err != nil || got != f {
			t.Errorf("symlink target %q, %v", got, err)
		}
	})
	t.Run("dup", func(t *testing.T) {
		if r, _ := call(t, "dup", "1"); r.Ret < 0 || r.Errno != 0 {
			t.Errorf("dup: %+v", r)
		}
		if r, _ := call(t, "dup2", "999", "5"); r.ErrName != "EBADF" {
			t.Errorf("dup2 of a closed fd: %+v", r)
		}
	})
	t.Run("unlink", func(t *testing.T) {
		if r, _ := call(t, "unlink", f); r.Ret != 0 || r.Errno != 0 {
			t.Errorf("%+v", r)
		}
		if r, _ := call(t, "unlink", f); r.ErrName != "ENOENT" {
			t.Errorf("second unlink: %+v", r)
		}
	})
	t.Run("connect refused", func(t *testing.T) {
		// Nothing listens on port 1 of the loopback; where the loopback is
		// down the call fails differently, which is also a failure.
		r, code := call(t, "connect", "tcp", "127.0.0.1:1")
		if code != 0 || r.Ret != -1 || r.Errno == 0 || len(r.Calls) != 2 {
			t.Errorf("%+v exit %d", r, code)
		}
	})
	t.Run("mount denied or invalid", func(t *testing.T) {
		r, code := call(t, "mount", "none", dir, "nonexistentfs")
		if code != 0 || r.Ret != -1 || r.Errno == 0 {
			t.Errorf("%+v exit %d", r, code)
		}
	})
	t.Run("exec missing", func(t *testing.T) {
		r, code := call(t, "exec", filepath.Join(dir, "nope"))
		if code != 0 || r.ErrName != "ENOENT" {
			t.Errorf("%+v exit %d", r, code)
		}
	})
	t.Run("noop", func(t *testing.T) {
		if r, code := call(t, "noop"); code != 0 || r.Op != "noop" || r.Ret != 0 {
			t.Errorf("%+v exit %d", r, code)
		}
	})
	t.Run("usage errors", func(t *testing.T) {
		for _, args := range [][]string{
			nil, {"bogus"}, {"open"}, {"open", "x", "nonsense"}, {"write", "x"}, {"connect", "icmp", "1.2.3.4:1"},
			{"connect", "tcp", "nope"}, {"setuid", "x"}, {"mount", "a"}, {"ptrace-attach"}, {"sleep", "soon"},
		} {
			if _, code := call(t, args...); code != 2 {
				t.Errorf("%v: exit %d, want 2", args, code)
			}
		}
	})
}
