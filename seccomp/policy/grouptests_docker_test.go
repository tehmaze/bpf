//go:build docker

package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The runners of the real-command tests need Docker and the network. Run
//
//	go test -tags docker -run 'TestDockerGroups|TestDockerWorkloads|TestSystemdWorkloads' ./seccomp/policy
//
// See testdata/grouptests.yaml for what is run and why a control is run too.

// dockerHostArch returns the architecture of the Docker host as GOARCH names
// it.
func dockerHostArch(t testing.TB) string {
	t.Helper()

	switch out := docker2(t, "info", "--format", "{{.Architecture}}"); out {
	case "aarch64", "arm64":
		return "arm64"
	case "x86_64", "amd64":
		return "amd64"
	default:
		t.Fatalf("unsupported Docker host architecture %q", out)

		return ""
	}
}

// docker2 runs docker and returns its trimmed combined output, failing the
// test on an error.
func docker2(t testing.TB, args ...string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}

	return strings.TrimSpace(string(out))
}

var (
	scallOnce sync.Once
	scallPath string
	scallErr  error
)

// scallBinary builds the helper for the Docker host once.
func scallBinary(t testing.TB) string {
	t.Helper()

	arch := dockerHostArch(t)

	scallOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scall")
		if err != nil {
			scallErr = err

			return
		}

		scallPath = filepath.Join(dir, "scall")

		// scall has a module of its own (testdata/go.mod).
		cmd := exec.Command("go", "build", "-o", scallPath, ".")
		cmd.Dir = filepath.Join("testdata", "scall")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOWORK=off")

		if out, err := cmd.CombinedOutput(); err != nil {
			scallErr = fmt.Errorf("building scall: %w\n%s", err, out)
		}
	})

	if scallErr != nil {
		t.Fatal(scallErr)
	}

	return scallPath
}

var imageBuilds sync.Map

// imageRef returns the image reference of an image of the data file, building
// it first when it comes from a Dockerfile.
func imageRef(t testing.TB, f *gtFile, name string) string {
	t.Helper()

	img := f.Images[name]
	if img.Ref != "" {
		return img.Ref
	}

	once, _ := imageBuilds.LoadOrStore(name, &sync.Once{})
	once.(*sync.Once).Do(func() {
		docker2(t, "build", "-q", "-t", img.Tag, filepath.Join("testdata", img.Build))
	})

	return img.Tag
}

// runResult is what one container run did.
type runResult struct {
	output   string
	exit     int
	timedOut bool
}

var runCounter atomic.Int64

// runContainer runs one case with a seccomp profile (a file, or
// "unconfined"), with the case's capabilities added and nothing else
// changed: the container is not privileged and has no network.
func runContainer(t testing.TB, profile, image, scall string, c gtCase) runResult {
	t.Helper()

	timeout := 20 * time.Second

	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil {
			t.Fatalf("%s: timeout: %v", c.Name, err)
		}

		timeout = d
	}

	name := fmt.Sprintf("bpfgt-%d-%d", os.Getpid(), runCounter.Add(1))
	args := []string{"run", "--rm", "--name", name, "--network", "none", "--security-opt", "seccomp=" + profile}

	for _, o := range c.SecurityOpt {
		args = append(args, "--security-opt", o)
	}

	for _, cp := range c.Caps {
		args = append(args, "--cap-add", cp)
	}

	args = append(args, "-v", scall+":/scall:ro", image)
	args = append(args, c.Cmd...)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var buf bytes.Buffer

	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout, cmd.Stderr = &buf, &buf
	cmd.Cancel = func() error {
		// Only the container this call started.
		_ = exec.Command("docker", "kill", name).Run()

		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 15 * time.Second

	err := cmd.Run()
	res := runResult{output: buf.String()}

	var ee *exec.ExitError

	switch {
	case ctx.Err() != nil:
		res.timedOut, res.exit = true, -1
	case errors.As(err, &ee):
		res.exit = ee.ExitCode()
	case err != nil:
		t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
	}

	return res
}

// exitOK reports whether a result has the exit status a blocks entry wants.
func (c gtCase) exitOK(r runResult) bool {
	switch c.Exit {
	case "any":
		return true
	case "", "nonzero":
		return r.exit != 0 && !r.timedOut
	default:
		n, _ := parseExit(c.Exit)

		return r.exit == n
	}
}

func (c gtCase) runsOn(arch string) bool { return len(c.Arch) == 0 || slices.Contains(c.Arch, arch) }

// TestDockerGroups runs every group's blocks and allows under a policy that
// denies only that group, and every blocks entry once more without a filter
// as the control.
func TestDockerGroups(t *testing.T) {
	f := loadGroupTests(t)
	arch := dockerHostArch(t)
	scall := scallBinary(t)
	sem := make(chan struct{}, 6)

	var blocks, controls, allows, skipped atomic.Int64

	start := time.Now()

	t.Run("groups", func(t *testing.T) {
		for _, g := range BuiltinGroups() {
			gt := f.Groups[g.Name]

			profile := filepath.Join(t.TempDir(), g.Name+".json")

			js, err := denyOnly(t, g.Name).Docker()
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(profile, js, 0o644); err != nil {
				t.Fatal(err)
			}

			var allowCases []gtCase

			if gt.Common == nil || *gt.Common {
				allowCases = append(allowCases, f.CommonAllows...)
			}

			allowCases = append(allowCases, gt.Allows...)

			t.Run(g.Name, func(t *testing.T) {
				t.Parallel()

				for _, c := range gt.Blocks {
					t.Run("blocks/"+c.Name, func(t *testing.T) {
						t.Parallel()

						if !c.runsOn(arch) {
							skipped.Add(1)
							t.Skipf("runs on %v only, the host is %s", c.Arch, arch)
						}

						sem <- struct{}{}
						defer func() { <-sem }()

						img := imageRef(t, f, c.Image)

						got := runContainer(t, profile, img, scall, c)
						if !c.exitOK(got) || !strings.Contains(got.output, c.Output) {
							t.Errorf("under the filter: exit %d (timeout %v), want exit %q and output containing %q\n%s",
								got.exit, got.timedOut, c.Exit, c.Output, got.output)
						}

						blocks.Add(1)

						ctl := runContainer(t, "unconfined", img, scall, c)
						controls.Add(1)

						switch c.Control {
						case "fails":
							if ctl.exit == 0 || ctl.timedOut || !strings.Contains(ctl.output, c.ControlOutput) {
								t.Errorf("control without the filter: exit %d, want a failure with %q\n%s", ctl.exit, c.ControlOutput, ctl.output)
							}
						case "differs":
							if ctl.timedOut || strings.Contains(ctl.output, c.Output) {
								t.Errorf("control without the filter: exit %d, want success or a failure without %q\n%s", ctl.exit, c.Output, ctl.output)
							}
						default:
							if ctl.exit != 0 || ctl.timedOut {
								t.Errorf("control without the filter: exit %d, want success\n%s", ctl.exit, ctl.output)
							}
						}

						t.Logf("filter: exit %d %q; control: exit %d %q", got.exit, firstLine(got.output), ctl.exit, firstLine(ctl.output))
					})
				}

				for _, c := range allowCases {
					t.Run("allows/"+c.Name, func(t *testing.T) {
						t.Parallel()

						if !c.runsOn(arch) {
							skipped.Add(1)
							t.Skip()
						}

						sem <- struct{}{}
						defer func() { <-sem }()

						got := runContainer(t, profile, imageRef(t, f, c.Image), scall, c)
						if got.exit != 0 || got.timedOut || !strings.Contains(got.output, c.Output) {
							t.Errorf("under the filter: exit %d (timeout %v), want success with %q\n%s", got.exit, got.timedOut, c.Output, got.output)
						}

						allows.Add(1)
					})
				}
			})
		}
	})

	t.Logf("%d blocks (each with a control: %d), %d allows, %d skipped on %s, in %s",
		blocks.Load(), controls.Load(), allows.Load(), skipped.Load(), arch, time.Since(start).Round(time.Second))
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	line, _, _ := strings.Cut(s, "\n")

	return line
}
