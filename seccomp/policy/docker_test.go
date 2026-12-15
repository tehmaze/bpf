//go:build docker

package policy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}

	return strings.TrimSpace(string(out))
}

// TestDockerNginx runs nginx:stable under the compiled baseline as an
// ordinary seccomp profile of one container (docker run --security-opt
// seccomp=FILE), and checks that it serves a request and that the profile is
// in force: a mount that the capability would allow fails. Run with
// go test -tags docker -run TestDockerNginx ./seccomp/policy; it needs docker
// and nginx:stable.
func TestDockerNginx(t *testing.T) {
	c := compileCase(t, "", "internet-facing-daemon", Target{})

	js, err := c.Docker()
	if err != nil {
		t.Fatal(err)
	}

	profile := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(profile, js, 0o644); err != nil {
		t.Fatal(err)
	}

	id := docker(t, "run", "-d", "--rm", "--security-opt", "seccomp="+profile, "-p", "127.0.0.1::80", "nginx:stable")
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", id).Run() })

	port := docker(t, "port", id, "80/tcp")
	url := "http://" + strings.TrimSpace(strings.Split(port, "\n")[0])

	var status int

	for range 20 {
		time.Sleep(500 * time.Millisecond)

		resp, err := http.Get(url)
		if err != nil {
			continue
		}

		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		status = resp.StatusCode

		break
	}

	if status != http.StatusOK {
		t.Fatalf("GET %s: status %d\n%s", url, status, docker(t, "logs", id))
	}

	t.Logf("nginx:stable under the baseline served %s with %d", url, status)

	// The profile is in force: with CAP_SYS_ADMIN a tmpfs mount works
	// unconfined and fails under the baseline.
	mount := []string{"run", "--rm", "--cap-add", "SYS_ADMIN", "--security-opt"}

	free := exec.Command("docker", append(mount, "seccomp=unconfined", "alpine", "mount", "-t", "tmpfs", "none", "/mnt")...)
	if out, err := free.CombinedOutput(); err != nil {
		t.Fatalf("mount without a profile: %v\n%s", err, out)
	}

	jailed := exec.Command("docker", append(mount, "seccomp="+profile, "alpine", "mount", "-t", "tmpfs", "none", "/mnt")...)

	out, err := jailed.CombinedOutput()
	if lower := strings.ToLower(string(out)); err == nil || !(strings.Contains(lower, "not permitted") || strings.Contains(lower, "permission denied")) {
		t.Fatalf("mount under the baseline: want EPERM, got %v\n%s", err, out)
	}

	fmt.Printf("mount under the baseline: %s", out)
}
